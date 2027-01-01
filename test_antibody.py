#!/usr/bin/env python3
"""Checks Record and Recover against a real Redis. Run: python3 test_antibody.py

The crash is Redis's own DEBUG SEGFAULT command: a real segfault of the process, but asked for, not a bug.
"""
import asyncio
import os
import random
import sys
import tempfile
import time

from antibody import Antibody
from snapshots import Processes, Server, read_frame

REDIS = os.environ.get("REDIS", "redis-server")
CRASH = ("DEBUG", "SEGFAULT")


def say(*said):
    said = [str(w).encode() for w in said]
    return b"*%d\r\n" % len(said) + b"".join(b"$%d\r\n%s\r\n" % (len(w), w) for w in said)


class Client:
    async def open(self, port):
        self.reader, self.writer = await asyncio.open_connection("127.0.0.1", port, limit=1 << 26)
        return self

    async def ask(self, *said):
        self.writer.write(say(*said))
        return await asyncio.wait_for(read_frame(self.reader), 60)


class Rig:
    """An Antibody with its Redis, in this process, so that a test can look inside."""
    port = 7100

    def __init__(self, blocking=True, snapshots=None, **more):
        Rig.port += 2
        Rig.latest = self
        self.at = Rig.port
        self.log = tempfile.mktemp(prefix="antibody-", suffix=".log")
        self.antibody = Antibody(snapshots or Processes(REDIS, self.at + 1), self.log, blocking, **more)
        self.antibody.event = lambda what, **more: self.antibody.events.append(
            {"what": what, "at": time.time(), **more})

    async def __aenter__(self):
        self.listener = await asyncio.start_server(self.antibody.client, "127.0.0.1", self.at, limit=1 << 26,
                                                   backlog=4096)
        self.running = asyncio.create_task(self.antibody.run())
        assert await (await self.client()).ask("PING") == b"+PONG\r\n"
        return self

    async def __aexit__(self, *_):
        self.listener.close()
        self.running.cancel()
        await asyncio.gather(self.running, return_exceptions=True)
        await self.antibody.server.end()
        await self.antibody.snapshots.close()
        os.unlink(self.log)

    async def client(self):
        return await Client().open(self.at)

    def count(self, what):
        return sum(e["what"] == what for e in self.antibody.events)


async def load(rig, clients, each, crashes):
    """Clients count and write while attackers crash the server. Returns what was confirmed and the slowest answer."""
    confirmed, slowest, sent = {}, 0.0, 0
    clock = asyncio.get_running_loop().time

    async def one(name):
        nonlocal slowest, sent
        client = await rig.client()     # opened once: a dropped connection fails the test
        for step in range(1, each + 1):
            for said, right in ((("INCR", f"n:{name}"), b":%d\r\n" % step),
                                (("SET", f"v:{name}:{step}", f"{name}-{step}"), b"+OK\r\n"),
                                (("INCR", "all"), None)):
                began = clock()
                got = await client.ask(*said)
                slowest = max(slowest, clock() - began)
                sent += 1
                assert got[:1] != b"-", got
                assert right is None or got == right, (said, got)
            confirmed[name] = step
            await asyncio.sleep(0)

    async def attacker(name):
        client = await rig.client()
        for turn in range(crashes):
            while sent < (turn + 1) * clients * each * 3 // (crashes + 1):
                await asyncio.sleep(0.001)
            # A different third word each time: the block is for the exact request, so each one crashes once.
            got = await client.ask(*CRASH, f"{name}-{turn}")
            assert b"blocked" in got, got

    await asyncio.gather(attacker("a"), *(one(n) for n in range(clients)))
    return confirmed, slowest


async def check(rig, confirmed, clients, each):
    client = await rig.client()
    for name, steps in confirmed.items():
        assert await client.ask("GET", f"n:{name}") == b"$%d\r\n%d\r\n" % (len(str(steps)), steps)
        for step in range(1, steps + 1):
            want = f"{name}-{step}".encode()
            assert await client.ask("GET", f"v:{name}:{step}") == b"$%d\r\n%s\r\n" % (len(want), want)
    total = str(clients * each).encode()
    assert await client.ask("GET", "all") == b"$%d\r\n%s\r\n" % (len(total), total)


async def test_plain_redis_loses_everything():
    """The control: what happens without Antibody."""
    server = await Server(REDIS, 7090).start()
    assert await server.ask(say("SET", "k", "v")) == b"+OK\r\n"
    try:
        await server.ask(say(*CRASH))
        raise AssertionError("it survived")
    except Exception as gone:
        assert type(gone).__name__ == "Died", gone
    await server.end()
    server = await Server(REDIS, 7090).start()
    assert await server.ask(say("GET", "k")) == b"$-1\r\n"
    await server.end()
    return "data gone after the crash"


async def test_one_crash_1000_clients():
    async with Rig() as rig:
        confirmed, slowest = await load(rig, 1000, 5, 1)
        await check(rig, confirmed, 1000, 5)
        assert rig.count("recovered") == 1
        back = next(e for e in rig.antibody.events if e["what"] == "recovered")
        died = next(e for e in rig.antibody.events if e["what"] == "died")
        return (f"15,000 confirmed answers right, 0 dropped connections, {died['unanswered']} requests open at the "
                f"crash, back after {back['seconds']} s, slowest answer {slowest:.2f} s")


async def test_many_crashes():
    async with Rig() as rig:
        confirmed, slowest = await load(rig, 50, 40, 100)
        await check(rig, confirmed, 50, 40)
        assert rig.count("recovered") == 100, rig.count("recovered")
        times = sorted(e["seconds"] for e in rig.antibody.events if e["what"] == "recovered")
        return f"100 crashes, 6,000 confirmed answers right, back after {times[50]} s median, {times[-1]} s at worst"


async def test_retry_is_blocked():
    async with Rig() as rig:
        client = await rig.client()
        for _ in range(20):
            assert b"blocked" in await client.ask("debug", "SEGFAULT")
        assert rig.count("died") == 1, rig.count("died")
        return "20 tries, 1 crash"


async def test_without_the_block_it_dies_each_time():
    """The control for the block."""
    async with Rig(blocking=False) as rig:
        client = await rig.client()
        for _ in range(5):
            await client.ask(*CRASH)
        assert rig.count("died") == 5, rig.count("died")
        return "5 tries, 5 crashes"


async def test_trigger_found_among_many_open_requests():
    async with Rig() as rig:
        client = await rig.client()
        at = random.randrange(200)
        said = [("INCR", "x") if n != at else CRASH for n in range(200)]
        client.writer.write(b"".join(say(*s) for s in said))    # all at once, without waiting
        got = [await asyncio.wait_for(read_frame(client.reader), 60) for _ in said]
        assert b"blocked" in got.pop(at)
        assert got == [b":%d\r\n" % n for n in range(1, 200)], "each counted exactly once"
        return f"request {at} of 200 named, the 199 others each done exactly once"


async def test_two_different_triggers_open_at_once():
    async with Rig() as rig:
        client = await rig.client()
        said = [("INCR", "x"), CRASH, ("INCR", "x"), (*CRASH, "again"), ("INCR", "x")]
        client.writer.write(b"".join(say(*s) for s in said))
        got = [await asyncio.wait_for(read_frame(client.reader), 60) for _ in said]
        assert [g for g in got if g[:1] == b":"] == [b":1\r\n", b":2\r\n", b":3\r\n"], got
        back = next(e for e in rig.antibody.events if e["what"] == "recovered")
        assert len(back["triggers"]) == 2, back
        return "both named in one recovery"


async def test_a_wrong_reply_stops_it():
    """The checker has to be able to fail: one confirmed reply is changed, and recovery must refuse to go on."""
    async with Rig() as rig:
        client = await rig.client()
        for _ in range(10):
            await client.ask("INCR", "x")
        rig.antibody.entries[5].reply = b":999\r\n"
        assert b"stopped" in await client.ask(*CRASH)
        assert "999" in rig.antibody.stopped
        return "stopped, and named the request"


async def test_no_open_request_stops_it():
    async with Rig() as rig:
        client = await rig.client()
        await client.ask("SET", "k", "v")
        rig.antibody.server.process.kill()
        await asyncio.sleep(0.3)
        assert b"stopped" in await client.ask("GET", "k")
        return "stopped, no trigger invented"


async def test_log_order():
    """Every request is in the log before its reply, and every reply a client was given is there."""
    async with Rig() as rig:
        confirmed, _ = await load(rig, 20, 20, 3)
        asked, answered = set(), set()
        data, at = open(rig.log, "rb").read(), 0
        while at < len(data):
            end = data.index(b"\n", at)
            kind, number, size = data[at:end].split()
            if kind == b"Q":
                asked.add(int(number))
            else:
                assert int(number) in asked and int(number) not in answered
                answered.add(int(number))
            at = end + 1 + int(size) + 1
        assert asked == answered and len(asked) >= 20 * 20 * 3
        return f"{len(asked)} requests, each logged once before its one reply"


def asked_in(path):
    """The numbers of the requests in a log file, in order. It must start with a request, and each reply come after
    its request."""
    data, at, asked, answered = open(path, "rb").read(), 0, [], set()
    while at < len(data):
        end = data.index(b"\n", at)
        kind, number, size = data[at:end].split()
        if kind == b"Q":
            asked.append(int(number))
        else:
            assert asked and asked[0] <= int(number) <= asked[-1] and int(number) not in answered, (kind, number)
            answered.add(int(number))
        at = end + 1 + int(size) + 1
    return asked


async def test_old_requests_are_forgotten():
    """With `forget`, points age out, the oldest too, and the log before the oldest point left goes, in memory and in
    the file. Crashes after that are recovered as before, also from points taken after a forgetting: so points come
    often. The control: without it nothing is forgotten, and the log and its file only grow."""
    import antibody as module
    import logfile
    saved, module.FORGET_AT_ONCE, said = module.FORGET_AT_ONCE, 200, {}
    least, logfile.LEAST = logfile.LEAST, 0
    try:
        for forget in (1.0, None):
            async with Rig(every=0.02, forget=forget) as rig:
                client = await rig.client()
                for n in range(500):
                    assert await client.ask("SET", f"a:{n}", n) == b"+OK\r\n"
                await asyncio.sleep(1.5)
                confirmed, _ = await load(rig, 20, 20, 2)
                await check(rig, confirmed, 20, 20)
                for n in range(500):
                    assert await client.ask("GET", f"a:{n}") == b"$%d\r\n%d\r\n" % (len(str(n)), n)
                await asyncio.sleep(1.5)        # so that the load ages out too, and more is to go than to stay
                assert await client.ask("SET", "last", 1) == b"+OK\r\n"
                await asyncio.sleep(0.6)
                for n in range(50):         # and these must be in the file after the cut
                    assert await client.ask("SET", f"b:{n}", n) == b"+OK\r\n"
                log = rig.antibody.log
                if log.cutting:
                    await log.cutting
                asked = asked_in(rig.log)
                first = asked[0] if asked else len(rig.antibody.entries)        # all may be forgotten
                assert asked == list(range(first, len(rig.antibody.entries))), "a request is missing"
                assert os.path.getsize(rig.log) == log.written - log.cut_at
                said[forget] = {"forgotten": rig.antibody.entries.start, "in_all": len(rig.antibody.entries),
                                "recovered": rig.count("recovered"), "file_starts_at": first,
                                "file": os.path.getsize(rig.log), "written": log.written}
    finally:
        module.FORGET_AT_ONCE, logfile.LEAST = saved, least
    assert said[1.0]["forgotten"] >= 500 and said[1.0]["recovered"] == 2, said
    assert said[None]["forgotten"] == 0 and said[None]["recovered"] == 2, said
    assert 0 < said[1.0]["file_starts_at"] <= said[1.0]["forgotten"] <= said[1.0]["in_all"] - 50, said
    assert 0 < said[1.0]["file"] < said[1.0]["written"] // 10, said
    assert said[None]["file_starts_at"] == 0 and said[None]["file"] == said[None]["written"], said
    return (f"{said[1.0]['forgotten']} of {said[1.0]['in_all']} requests forgotten, the file starts at request "
            f"{said[1.0]['file_starts_at']}: {said[1.0]['file']:,} of {said[1.0]['written']:,} bytes; 2 crashes "
            "recovered after; without it none forgotten and none cut")


async def main():
    only, failed = sys.argv[1:], 0
    for name, test in list(globals().items()):
        if name.startswith("test_") and (not only or name in only):
            try:
                print(f"PASS  {name[5:].replace('_', ' ')}: {await asyncio.wait_for(test(), 300)}", flush=True)
            except Exception as error:
                failed += 1
                print(f"FAIL  {name[5:].replace('_', ' ')}: {type(error).__name__}: {error}", flush=True)
    sys.exit(bool(failed))


if __name__ == "__main__":
    asyncio.run(main())
