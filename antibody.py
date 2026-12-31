#!/usr/bin/env python3
"""Antibody, stage 1: Record and Recover for Redis.

A proxy that clients talk to instead of Redis. It gives all requests one order, logs each request before Redis sees
it and each reply before the client sees it. When Redis dies it rebuilds the server, checks every confirmed reply,
finds the unanswered request that kills it, blocks that request and goes on. Clients stay connected.

Stand-in: a "snapshot" here is an empty Redis plus a replay of the whole log. Snapshots of a virtual machine
replace `Server.start`.
"""
import argparse
import asyncio
import json
import os
import signal
import time

# One upstream connection carries every client, so commands that change the connection's state are refused.
STATEFUL = {b"MULTI", b"EXEC", b"DISCARD", b"WATCH", b"UNWATCH", b"SELECT", b"SUBSCRIBE", b"PSUBSCRIBE", b"SSUBSCRIBE",
            b"MONITOR", b"BLPOP", b"BRPOP", b"BLMOVE", b"BRPOPLPUSH", b"BZPOPMIN", b"BZPOPMAX", b"BLMPOP", b"BZMPOP",
            b"HELLO", b"AUTH", b"CLIENT", b"QUIT", b"RESET", b"SYNC", b"PSYNC", b"REPLICAOF", b"SLAVEOF", b"WAIT"}
# These would do something else in a replay, and change data, so they are refused.
RANDOM_WRITES = {b"SPOP", b"EVAL", b"EVALSHA", b"FCALL", b"XADD", b"SETEX", b"PSETEX", b"EXPIRE", b"PEXPIRE",
                 b"GETEX", b"HEXPIRE", b"HPEXPIRE"}
# Replies that may differ between runs: the checker looks only at whether they are errors.
VARIABLE = {b"TIME", b"INFO", b"RANDOMKEY", b"SRANDMEMBER", b"HRANDFIELD", b"ZRANDMEMBER", b"TTL", b"PTTL", b"MEMORY",
            b"OBJECT", b"DBSIZE", b"SLOWLOG", b"LATENCY", b"SCAN", b"DEBUG", b"LASTSAVE"}


class Died(Exception):
    """The server went away."""


class Stopped(Exception):
    """Antibody will not guess, and hands over to a person."""


async def read_frame(reader):
    """Reads one RESP value and returns its raw bytes."""
    line = await reader.readuntil(b"\r\n")
    kind, rest = line[:1], line[1:-2]
    if kind == b"$":
        size = int(rest)
        return line if size < 0 else line + await reader.readexactly(size + 2)
    if kind in b"*~>" or kind == b"%":
        count = int(rest) * (2 if kind == b"%" else 1)
        parts = [line]
        for _ in range(max(count, 0)):
            parts.append(await read_frame(reader))
        return b"".join(parts)
    if kind in b"+-:_#,(":
        return line
    raise ValueError(f"not RESP: {line[:40]!r}")


def words(frame):
    """The words of a request, which is an array of bulk strings."""
    out, at = [], frame.index(b"\r\n") + 2
    for _ in range(int(frame[1:frame.index(b"\r\n")])):
        end = frame.index(b"\r\n", at)
        size = int(frame[at + 1:end])
        out.append(frame[end + 2:end + 2 + size])
        at = end + 2 + size + 2
    return out


def shape(frame):
    """What the temporary block compares: the exact request, whatever the case of its command."""
    said = words(frame)
    return (said[0].upper(), *said[1:]) if said else ()


def refusal(frame):
    said = words(frame)
    if not said:
        return b"-ERR empty command\r\n"
    name = said[0].upper()
    if name in STATEFUL:
        return b"-ERR antibody: " + name + b" changes the connection and is not supported yet\r\n"
    if name in RANDOM_WRITES or (name == b"SET" and {w.upper() for w in said[3:]} & {b"EX", b"PX"}):
        return b"-ERR antibody: " + name + b" would not replay the same way and is not supported yet\r\n"
    return None


def same_reply(frame, before, now):
    if words(frame)[0].upper() in VARIABLE:
        return before[:1] == now[:1]
    return before == now


class Server:
    """A Redis process that keeps nothing on disk."""

    def __init__(self, binary, port):
        self.binary, self.port, self.process = binary, port, None

    async def start(self):
        self.process = await asyncio.create_subprocess_exec(
            self.binary, "--port", str(self.port), "--bind", "127.0.0.1", "--save", "", "--appendonly", "no",
            "--enable-debug-command", "yes", stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        for _ in range(500):
            try:
                self.reader, self.writer = await asyncio.open_connection("127.0.0.1", self.port, limit=1 << 26)
                return self
            except OSError:
                if self.process.returncode is not None:
                    raise Stopped("Redis does not start")
                await asyncio.sleep(0.01)
        raise Stopped("Redis does not listen")

    async def ask(self, frame):
        try:
            self.writer.write(frame)
            await self.writer.drain()
            return await read_frame(self.reader)
        except (asyncio.IncompleteReadError, OSError):
            raise Died()

    async def end(self):
        if self.process and self.process.returncode is None:
            self.process.kill()
        if self.process:
            await self.process.wait()


class Entry:
    __slots__ = ("id", "frame", "reply", "answer", "skipped")

    def __init__(self, number, frame, answer):
        self.id, self.frame, self.answer, self.reply, self.skipped = number, frame, answer, None, False


class Antibody:
    def __init__(self, binary, port, log, blocking=True):
        self.binary, self.port, self.blocking = binary, port, blocking
        self.log = open(log, "wb", buffering=0)     # unbuffered: a record is with the kernel before anything goes on
        self.entries, self.waiting, self.blocked = [], asyncio.Queue(), set()
        self.running = asyncio.Event()
        self.events, self.stopped = [], None

    def record(self, kind, number, data):
        self.log.write(b"%s %d %d\n" % (kind, number, len(data)) + data + b"\n")

    def event(self, what, **more):
        self.events.append({"what": what, "at": round(time.time(), 3), **more})
        print(json.dumps(self.events[-1]), flush=True)

    async def run(self):
        self.server = await Server(self.binary, self.port).start()
        while True:
            sender = asyncio.create_task(self.send())
            try:
                await self.receive()
            except Died:
                pass
            finally:
                sender.cancel()
                await asyncio.gather(sender, return_exceptions=True)
            try:
                await self.recover()
            except Stopped as why:
                self.stop(str(why))
                return

    async def send(self):
        """Gives requests their order: logged first, then sent, one after another on one connection."""
        while True:
            frame, answer = await self.waiting.get()
            no = b"-ERR antibody: this request crashed the server and is blocked\r\n" \
                if self.blocking and shape(frame) in self.blocked else refusal(frame)
            if no:
                answer.set_result(no)
                continue
            entry = Entry(len(self.entries), frame, answer)
            self.record(b"Q", entry.id, frame)
            self.entries.append(entry)
            try:
                self.server.writer.write(frame)
                await self.server.writer.drain()
            except OSError:
                return  # the entry is logged and unanswered: recovery takes it from here

    async def receive(self):
        done = self.first_unanswered()
        while True:
            try:
                reply = await read_frame(self.server.reader)
            except (asyncio.IncompleteReadError, OSError):
                raise Died()
            self.confirm(self.entries[done], reply)
            done += 1

    def confirm(self, entry, reply):
        self.record(b"R", entry.id, reply)
        entry.reply = reply
        if not entry.answer.done():
            entry.answer.set_result(reply)

    def first_unanswered(self):
        at = len(self.entries)
        while at and self.entries[at - 1].reply is None:
            at -= 1
        return at

    async def rebuild(self, upto):
        """A server as it was after the confirmed requests. Every reply has to be the one its client was given."""
        server = await Server(self.binary, self.port).start()
        batch = 512
        kept = [e for e in self.entries[:upto] if not e.skipped]
        for at in range(0, len(kept), batch):
            part = kept[at:at + batch]
            try:
                server.writer.write(b"".join(e.frame for e in part))
                await server.writer.drain()
                for entry in part:
                    now = await read_frame(server.reader)
                    if not same_reply(entry.frame, entry.reply, now):
                        await server.end()
                        raise Stopped(f"request {entry.id} was answered {entry.reply[:60]!r} and now {now[:60]!r}")
            except (asyncio.IncompleteReadError, OSError):
                await server.end()
                raise Stopped("the server dies on requests that were answered before: this needs Trace")
        return server

    async def recover(self):
        began = time.monotonic()
        await self.server.end()
        upto = self.first_unanswered()
        open_ones = self.entries[upto:]
        self.event("died", confirmed=upto, unanswered=len(open_ones))
        if not open_ones:
            raise Stopped("the server died with no request open, so none can be named as the trigger")
        triggers, starts = [], 0
        while True:
            server = await self.rebuild(upto)
            starts += 1
            answers = []
            for entry in open_ones:
                if entry.skipped:
                    continue
                try:
                    answers.append((entry, await server.ask(entry.frame)))
                except Died:
                    await server.end()
                    entry.skipped = True
                    triggers.append(entry)
                    self.blocked.add(shape(entry.frame))
                    # The same request may be open more than once.
                    for other in open_ones:
                        if shape(other.frame) == shape(entry.frame):
                            other.skipped = True
                    break
            else:
                break
        if not triggers:
            # Nobody's request killed it this time. It is back, and that has to be said.
            self.event("no trigger", note="the server survives the same requests now")
        for entry in open_ones:
            if entry.skipped:
                self.confirm(entry, b"-ERR antibody: this request crashed the server and is blocked\r\n")
        for entry, reply in answers:
            self.confirm(entry, reply)
        self.server = server
        self.event("recovered", seconds=round(time.monotonic() - began, 3), replayed=upto, starts=starts,
                   triggers=[" ".join(w.decode("latin1") for w in words(e.frame))[:80] for e in triggers])

    def stop(self, why):
        self.stopped = why
        self.event("stopped", why=why)
        no = b"-ERR antibody: stopped, a person has to look\r\n"
        for entry in self.entries:
            if not entry.answer.done():
                entry.answer.set_result(no)
        while not self.waiting.empty():
            _, answer = self.waiting.get_nowait()
            answer.set_result(no)

    async def client(self, reader, writer):
        """Reads ahead, so a client may pipeline, and answers in its own order."""
        answers = asyncio.Queue()

        async def reply():
            while (answer := await answers.get()) is not None:
                writer.write(await answer)
                await writer.drain()

        replying = asyncio.create_task(reply())
        try:
            while True:
                frame = await read_frame(reader)
                answer = asyncio.get_running_loop().create_future()
                answers.put_nowait(answer)
                if self.stopped:
                    answer.set_result(b"-ERR antibody: stopped, a person has to look\r\n")
                else:
                    self.waiting.put_nowait((frame, answer))
        except (asyncio.IncompleteReadError, OSError, ValueError):
            pass
        finally:
            answers.put_nowait(None)
            await asyncio.gather(replying, return_exceptions=True)
            writer.close()


async def serve(options):
    antibody = Antibody(options.redis, options.server_port, options.log, not options.no_block)
    listener = await asyncio.start_server(antibody.client, "127.0.0.1", options.port, limit=1 << 26, backlog=4096)
    running = asyncio.create_task(antibody.run())
    stop = asyncio.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(name, stop.set)
    await stop.wait()
    listener.close()
    running.cancel()
    await asyncio.gather(running, return_exceptions=True)
    await antibody.server.end()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=7000, help="where clients connect")
    parser.add_argument("--server-port", type=int, default=7001, help="where the Redis behind it listens")
    parser.add_argument("--redis", default="redis-server")
    parser.add_argument("--log", default="antibody.log")
    parser.add_argument("--no-block", action="store_true", help="the control: recover, but block nothing")
    asyncio.run(serve(parser.parse_args()))
