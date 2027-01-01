#!/usr/bin/env python3
"""Antibody: Record and Recover.

A proxy that clients talk to instead of the server. It gives all requests one order, logs each request before the
server sees it and each reply before the client sees it, and takes a point, a snapshot of the running server, every
few seconds. When the server dies it starts one from the latest point, replays what came after, checks every confirmed
reply, finds the unanswered request that kills it, blocks that request and goes on. Clients stay connected.
"""
import argparse
import asyncio
import collections
import json
import signal
import time

from cleanse import LISTED, NotCleansed, cleanse
from alone import Alone
from immunise import NoRule, Search
from log import Log
from logfile import LogFile
from points import Point, thin, to_try
import share
from rules import Shelf
from share import Remote
from snapshots import Died, NoDebugger, NoPoint, Processes, Stopped, notes_arguments, read_frame, redis_arguments
from trace import Cold, Trace
from variations import Variations

FORGET_AT_ONCE = 100_000     # requests: fewer are not worth copying the rest of the log for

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


def words(frame):
    """The words of a request, which is an array of bulk strings."""
    out, at = [], frame.index(b"\r\n") + 2
    for _ in range(int(frame[1:frame.index(b"\r\n")])):
        end = frame.index(b"\r\n", at)
        size = int(frame[at + 1:end])
        out.append(frame[end + 2:end + 2 + size])
        at = end + 2 + size + 2
    return out


def say(*said):
    return b"*%d\r\n" % len(said) + b"".join(b"$%d\r\n%s\r\n" % (len(w), w) for w in said)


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


def tamed(frame, earlier):
    """Versions of a request with one argument put to 1, of each argument that no earlier request used: it names no
    data. If one of them is harmless where the request is not, the request itself does the harm."""
    said, taken = words(frame), {w for f in earlier for w in words(f)[1:]}
    return [say(*said[:n], b"1", *said[n + 1:]) for n in range(1, len(said)) if said[n] not in taken and said[n] != b"1"]


def printable(frame):
    return " ".join(w.decode("latin1") for w in words(frame))[:80]


class Entry:
    __slots__ = ("id", "frame", "reply", "answer", "skipped")

    def __init__(self, number, frame, answer):
        self.id, self.frame, self.answer, self.reply, self.skipped = number, frame, answer, None, False


class Antibody:
    def __init__(self, snapshots, log, blocking=True, every=None, release_early=False, patience=5,
                 trace=None, rules=None, cleanse=False, forget=None):
        """`every` is the time between points in seconds; without it only the first is taken, before any request.
        `release_early` is a control: it lets requests on before the point is ready. `trace` turns on the search for
        the cause of each crash; it is a dictionary of options for Trace. `rules` is the directory that rules are taken
        from, and where one goes that this server's crash has led to. `cleanse` replaces the server by one without the
        cause, once that is proven. `forget`: seconds after which a point goes, even the oldest, and the requests before
        the oldest point that is kept or held are forgotten. A cause written before that is out of Trace's reach. A
        server in machines allows it; as processes a point is the list of requests itself."""
        self.snapshots, self.blocking, self.every = snapshots, blocking, every
        self.release_early, self.patience = release_early, patience
        self.log = LogFile(log)
        self.entries, self.blocked, self.points = Log(), set(), []
        self.waiting, self.work = collections.deque(), asyncio.Event()
        self.held, self.unanswered, self.idle, self.taking = False, 0, asyncio.Event(), asyncio.Lock()
        self.idle.set()
        self.events, self.stopped = [], None
        self.trace, self.traces, self.traced, self.kept = trace, asyncio.Queue(), [], None
        self.shelf, self.rules, self.build = rules if rules is None or isinstance(rules, Shelf) else Shelf(rules), [], None
        self.cleansing, self.forgetting, self.held_points = cleanse, forget, set()
        self.forgotten = ()     # as processes: the frames the log has forgotten, which later points need as well

    def record(self, kind, number, data):
        self.log.write(b"%s %d %d\n" % (kind, number, len(data)) + data + b"\n")

    def event(self, what, **more):
        self.events.append({"what": what, "at": round(time.time(), 3), **more})
        print(json.dumps(self.events[-1]), flush=True)

    async def run(self):
        ticking, taking, tracing = None, None, asyncio.create_task(self.trace_all())
        try:
            self.server = await self.snapshots.start()
            await self.take()
            if not self.points:
                raise Stopped("the first point could not be taken")
            if self.shelf:
                self.build = await self.snapshots.build(self.server)
                taking = asyncio.create_task(self.take_rules())
            if self.every:
                ticking = asyncio.create_task(self.tick())
            while True:
                sender, server = asyncio.create_task(self.send()), self.server
                try:
                    await self.receive()
                except Died:
                    pass
                finally:
                    sender.cancel()
                    await asyncio.gather(sender, return_exceptions=True)
                if server is self.server:       # else it has not died: Cleanse has replaced it
                    await self.recover()
        except Stopped as why:
            self.stop(str(why))
            await self.traces.join()        # earlier crashes are still looked into
        finally:
            for task in filter(None, (ticking, taking, tracing, self.log.cutting)):
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def tick(self):
        while True:
            await asyncio.sleep(self.every)
            if len(self.entries) > max(p.position for p in self.points):
                await self.take()

    async def take(self):
        """Takes a point while no request is open, and holds new ones until it is ready.

        Holding only until the call returns is not enough: it returns once the snapshot is asked for, and a request let
        through then may still get into it, without being before its position in the log.
        """
        async with self.taking:
            began, self.held, point, released = time.monotonic(), True, None, None
            try:
                await self.idle.wait()
                quiet, position, offset = time.monotonic(), len(self.entries), self.log.written
                async with asyncio.timeout(self.patience):
                    point = Point(await self.snapshots.capture(self.server, self.history), position, quiet)
                    if self.release_early:
                        released = self.release()
                    await self.snapshots.ready(point.snapshot)
            except (NoPoint, TimeoutError) as why:
                self.event("no point", why=str(why) or "it took too long", held=round(time.monotonic() - began, 4))
                if point:
                    await self.snapshots.remove(point.snapshot)
                return None
            finally:
                waited = len(self.waiting)
                released = released or self.release()
            point.ready, point.offset = True, offset
            self.points.append(point)
            self.event("point", position=position, held=round(released - began, 4),
                       until_quiet=round(quiet - began, 4), waiting=waited)
            for old in thin(self.points, time.monotonic(), longest=self.forgetting):
                await self.forget(old)
            if self.forgetting:
                oldest = min([*self.points, *self.held_points, *filter(None, [self.kept])], key=lambda p: p.position)
                if oldest.position - self.entries.start >= FORGET_AT_ONCE:
                    if isinstance(oldest.snapshot, tuple):     # as processes a point is the frames before it
                        self.forgotten = oldest.snapshot
                    self.event("forgot", requests=self.entries.forget_before(oldest.position),
                               log_starts_at=oldest.position)
                    self.log.cut_before(oldest.offset)      # the file goes on to start where the log does
            return point

    def history(self):
        """The frames the server has done, in order, the forgotten ones too: as processes a point is this list."""
        return [*self.forgotten, *(e.frame for e in self.entries if not e.skipped)]

    def release(self):
        self.held = False
        self.work.set()
        return time.monotonic()

    async def forget(self, point):
        if not point.dropped:       # recovery and Cleanse may both want it gone
            self.points.remove(point)
            point.dropped = True
            await self.let_go(point)

    async def let_go(self, point):
        if not point.holders:
            self.held_points.discard(point)
        if point.dropped and not point.holders:
            await self.snapshots.remove(point.snapshot)

    def trace_later(self, trigger, upto):
        """Queues the search for the cause. Its points stay, also when newer ones push them out, and so does the log.
        The trigger is part of what it replays, though recovery skipped it."""
        points = sorted((p for p in self.points if p.usable(upto)), key=lambda p: p.position)[::-1]
        for point in points:
            point.holders += 1
            self.held_points.add(point)
        requests = [e for e in self.entries[:trigger.id] if not e.skipped] + [trigger]
        self.traces.put_nowait((points, requests, trigger))

    async def trace_all(self):
        """One trace after another, beside the server that clients are using."""
        while True:
            points, requests, trigger = await self.traces.get()
            options = dict(self.trace)
            kind = Trace
            if options.pop("outside", False):      # gdb in the machine unless asked; this one needs virtax
                from outside import Outside
                kind = Outside
            trace, kept = kind(self.snapshots, points, requests, trigger, same_reply, tame=tamed, **options), None
            try:
                said = await trace.find()
                said["said"] = [printable(r.frame) for r in requests if r.id in said.get("requests", ())]
                if trace.instead:
                    said["harmless_version"] = printable(trace.instead.frame)
                if said["found"]:
                    # Recovery replayed the cause, unless that is the trigger, which it left out.
                    said["server_still_corrupted"] = not said["trigger_is_the_cause"]
                # Several that only crash together: the guilty one is among them, and which it is stays open.
                name = "no cause found" if not said["found"] else \
                    "cause found" if len(said["requests"]) == 1 else "cause narrowed down"
                self.event(name, **said)
                if trace.case:
                    self.traced.append(trace)
                    kept = trace.case.point     # to try variations of the cause from
                if said["found"] and self.shelf:
                    await self.immunise(trace, said["requests"])
                if said["found"] and self.cleansing:
                    await self.take_out(said, points, requests, trigger)
            except Exception as why:        # whatever it is, clients must not notice, and the next trace must run
                self.event("trace failed", trigger=trigger.id, why=f"{type(why).__name__}: {why}")
            finally:
                if kept:        # only the last one
                    points, self.kept = [*points, *filter(None, [self.kept])], kept
                    points.remove(kept)
                for point in points:
                    point.holders -= 1
                    await self.let_go(point)
                self.traces.task_done()

    def refused(self, frame):
        if self.blocking and shape(frame) in self.blocked:
            return b"-ERR antibody: this request crashed the server and is blocked\r\n"
        if self.rules:
            said = words(frame)
            for rule in self.rules:
                if rule.refuses(said):
                    return f"-ERR antibody: {rule} harms this build of the server and is refused\r\n".encode()
        return refusal(frame)

    async def take_rules(self):
        """Takes what other proxies leave on the shelf, if it is for this build."""
        unread = None
        while True:
            for name, rule, why in await self.shelf.look():
                if name is None:        # the shelf could not be read; said once until it can be again
                    if why != unread:
                        self.event("rules not read", why=why)
                    unread = why
                    continue
                unread = None
                if not rule:
                    self.event("not a rule", file=name, why=why)
                elif rule.build != self.build:
                    self.event("rule for another build", rule=str(rule), build=rule.build, this_build=self.build)
                elif rule not in self.rules:
                    self.rules.append(rule)
                    self.event("rule taken", rule=str(rule), build=rule.build)
            await asyncio.sleep(0.05 if isinstance(self.shelf, Shelf) and not isinstance(self.shelf, Remote) else 0.5)

    async def immunise(self, trace, requests):
        """Looks for a rule that refuses the cause and everything like it, and nothing else. `requests` are the proven
        cause: without a case, the faulty line is not known."""
        began, search = time.monotonic(), None
        try:
            if trace.alone:
                cause = trace.trigger
                variations = Alone(self.snapshots, trace.alone, trace.after(trace.alone)[:-1], words(cause.frame),
                                   {w for r in trace.requests[:-1] for w in words(r.frame)[1:]})
            elif trace.case:
                cause = trace.case.suspect
                variations = Variations(self.snapshots, trace.case, same_reply, words, say)
            else:
                raise NoRule("the trace did not find the faulty line")
            suspect = words(cause.frame)
            if any(rule.refuses(suspect) for rule in self.rules):
                raise NoRule("there is one already that refuses this request")
            async with variations:
                if trace.case:
                    # Every verdict rests on telling the faulty line from others, so that is tried on the one sure case
                    # first.
                    sure = await variations.judge(suspect, fully=True)
                    if "writes to the address" not in sure["why"]:
                        seen = ", ".join(f"{t['file']}:{t['line']}" for t in sure["touched_by"]) or "nothing"
                        raise NoRule(f"the write of the cause itself is not seen at {trace.case.site['file']}:"
                                     f"{trace.case.site['line']}, only {seen}, so no variation can be called harmless")
                search = Search(suspect, variations.judge_all, self.build, keep=variations.names if trace.alone else ())
                rule = await search.rule()
                judged = await self.fits_the_log(rule, variations, cause)
            # Nothing was awaited since the last request in the log was looked at, so none has slipped through.
            self.rules.append(rule)
            self.shelf.put(rule)
            self.event("rule made", rule=str(rule), build=rule.build, variations=len(search.tried),
                       refused_though_harmless_every_time=[printable(say(*said)) for said in search.margin],
                       harmful=sum(t["harmful"] for t in search.tried), forks=variations.forks,
                       addresses_moved_for_requests_of=variations.moved,
                       seconds_in_all_forks={k: round(v, 1) for k, v in variations.spent.items()},
                       seconds=round(time.monotonic() - began, 2), log_checked=judged, tried=search.tried)
        except (NoRule, Cold, NoDebugger) as why:
            self.event("no rule", why=str(why), seconds=round(time.monotonic() - began, 2),
                       tried=search.tried if search else [])
        except Exception as why:        # as in trace_all: clients must not notice
            self.event("no rule", why=f"it failed: {type(why).__name__}: {why}")

    async def take_out(self, said, points, requests, trigger):
        """Cleanse, a new point, and then the trigger: if a fork of the new point survives it, it is let through."""
        cause = [r for r in requests if r.id in said["requests"]]
        try:
            if len(cause) > 1:
                raise NotCleansed("the cause is one of several requests, and the others did no harm")
            if cause == [trigger]:
                raise NotCleansed("the trigger is itself the cause, and recovery has left it out")
            done = {"already_removed": True} if cause[0].skipped else \
                await cleanse(self, cause[0], points, same_reply)
            self.event("cleansed", removed=[{"request": c.id, "said": printable(c.frame)} for c in cause], **done)
            point = await self.take()
            if not point:
                raise NotCleansed("the cause is gone, but no point could be taken, so the trigger stays blocked")
            server = await self.snapshots.fork(point.snapshot)
            try:
                reply = await server.ask(trigger.frame)
            except Died:
                raise NotCleansed("the cause is gone, but the trigger still crashes the server and stays blocked")
            finally:
                await server.end()
            self.blocked.discard(shape(trigger.frame))
            self.event("unblocked", request=printable(trigger.frame), point=point.position,
                       answer_in_a_fork=reply[:80].decode("latin1").strip())
        except NotCleansed as why:
            self.event("not cleansed", why=str(why), cause=[printable(c.frame) for c in cause], differ=[
                {"request": e.id, "said": printable(e.frame), "answered": e.reply[:80].decode("latin1"),
                 "would_be": now[:80].decode("latin1")} for e, now in why.differ[:LISTED]])
        except Exception as why:        # as in trace_all: clients must not notice
            self.event("not cleansed", why=f"it failed: {type(why).__name__}: {why}", differ=[])

    async def fits_the_log(self, rule, variations, suspect):
        """Goes through every confirmed request, also those that come meanwhile. One that the rule would refuse is
        tried in a fork: if it is harmless, there will be no rule."""
        at, refused = 0, []
        while True:
            upto = min(self.first_unanswered(), at + 2000)
            new = [e for e in self.entries[at:upto] if not e.skipped and e is not suspect
                   and (rule.longest is None or len(e.frame) > rule.longest) and rule.refuses(words(e.frame))]
            at, refused = upto, refused + new
            for entry, verdict in zip(new, await variations.judge_all([words(e.frame) for e in new]) if new else ()):
                if not verdict["harmful"]:
                    raise NoRule(f"{rule}: that would refuse request {entry.id}, which is harmless")
            if at == self.first_unanswered():
                return {"confirmed_requests": at, "would_be_refused": [suspect.id, *(e.id for e in refused)],
                        "of_these_harmless": 0}
            await asyncio.sleep(0)      # clients come first

    async def send(self):
        """Gives requests their order: logged first, then sent, one after another on one connection."""
        while True:
            while self.held or not self.waiting:
                self.work.clear()
                await self.work.wait()
            frame, answer = self.waiting.popleft()
            no = self.refused(frame)
            if no:
                answer.set_result(no)
                continue
            entry = Entry(len(self.entries), frame, answer)
            self.record(b"Q", entry.id, frame)
            self.entries.append(entry)
            self.unanswered += 1
            self.idle.clear()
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
            except ValueError as why:       # a broken server may say anything
                raise Stopped(f"the server does not speak RESP any more: {why}")
            self.confirm(self.entries[done], reply)
            done += 1

    def confirm(self, entry, reply):
        self.record(b"R", entry.id, reply)
        entry.reply = reply
        self.unanswered -= 1
        if not self.unanswered:
            self.idle.set()
        if entry.answer and not entry.answer.done():
            entry.answer.set_result(reply)
        entry.answer = None         # the client has it; kept here, a million of them would fill the memory

    def first_unanswered(self):
        at = len(self.entries)
        while at and self.entries[at - 1].reply is None:
            at -= 1
        return at

    async def rebuild(self, point, upto):
        """A server as it was after the confirmed requests: from the point, and what came after it. Every reply has to
        be the one its client was given. Died when the server does not get that far."""
        server = await self.snapshots.fork(point.snapshot)
        batch = 512
        kept = [e for e in self.entries[point.position:upto] if not e.skipped]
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
                raise Died()
            except ValueError as why:
                await server.end()
                raise Stopped(f"the server does not speak RESP any more: {why}")
        return server, len(kept)

    async def recover(self):
        began = time.monotonic()
        await self.server.end()
        upto = self.first_unanswered()
        open_ones = self.entries[upto:]
        self.event("died", confirmed=upto, unanswered=len(open_ones))
        if not open_ones:
            raise Stopped("the server died with no request open, so none can be named as the trigger")
        points, bad, triggers, starts = to_try(self.points, upto), [], [], 0
        while True:
            if not points:
                if self.trace is not None:
                    self.trace_later(open_ones[0], upto)
                raise Stopped(f"the server dies again on requests it had answered, from each of the last {len(bad)} "
                              "points: this needs Trace")
            starts += 1
            try:
                server, replayed = await self.rebuild(points[0], upto)
            except Died:
                bad.append(points.pop(0))
                self.event("stepped back", position=bad[-1].position)
                continue
            except Stopped:
                # A confirmed reply has changed. Damage in memory can do that too, and a person will ask what did it.
                if self.trace is not None:
                    self.trace_later(open_ones[0], upto)
                raise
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
        # The trigger may only have tripped over damage that an earlier, confirmed request did. That damage is in the
        # point or came back with the replay, so every recovery has to say so, until Trace can tell.
        self.event("recovered", seconds=round(time.monotonic() - began, 3), confirmed=upto,
                   point=points[0].position, replayed=replayed, starts=starts, stepped_back=len(bad),
                   triggers=[printable(e.frame) for e in triggers],
                   may_still_be_corrupted=True,
                   note="the trigger is blocked, its cause is not known: the server may still be corrupted")
        if self.trace is not None:
            for entry in triggers or open_ones[-1:]:
                self.trace_later(entry, upto)
        for point in bad:       # kept until now: had recovery stopped, Trace would need them
            await self.forget(point)

    def stop(self, why):
        self.stopped = why
        self.event("stopped", why=why)
        no = b"-ERR antibody: stopped, a person has to look\r\n"
        for entry in self.entries:
            if entry.answer and not entry.answer.done():
                entry.answer.set_result(no)
        while self.waiting:
            self.waiting.popleft()[1].set_result(no)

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
                    self.waiting.append((frame, answer))
                    self.work.set()
        except (asyncio.IncompleteReadError, OSError, ValueError):
            pass
        finally:
            answers.put_nowait(None)
            await asyncio.gather(replying, return_exceptions=True)
            writer.close()


def source(options):
    """Where the servers come from, as the command line asks for it."""
    notes = options.server == "notes"
    if options.machines:
        from machines import Machines       # only here: without machines nothing has to be installed
        return Machines.notes(options.binary, gdb=options.trace) if notes else Machines.redis()
    return Processes(options.binary or ("./notes" if notes else "redis-server"), options.server_port,
                     notes_arguments if notes else redis_arguments)


async def serve(options):
    key = share.key_from_environment() if options.serve_rules or (options.rules or "").startswith("http") else None
    rules = None if not options.rules else share.Remote(options.rules, key) if options.rules.startswith("http") \
        else Shelf(options.rules, key)
    antibody = Antibody(source(options), options.log, not options.no_block, options.every,
                        trace={} if options.trace else None, rules=rules, cleanse=options.cleanse,
                        forget=options.keep if options.machines else None)
    listener = await asyncio.start_server(antibody.client, options.host, options.port, limit=1 << 26, backlog=4096)
    if options.serve_rules:
        if not isinstance(rules, Shelf) or isinstance(rules, share.Remote):
            raise SystemExit("--serve-rules needs --rules with a directory")
        await share.serve(rules, options.serve_rules)
    running = asyncio.create_task(antibody.run())
    stop = asyncio.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(name, stop.set)
    await stop.wait()
    listener.close()
    running.cancel()
    await asyncio.gather(running, return_exceptions=True)
    if hasattr(antibody, "server"):
        await antibody.server.end()
    await antibody.snapshots.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=7000, help="where clients connect")
    parser.add_argument("--server", choices=("redis", "notes"), default="redis")
    parser.add_argument("--binary", help="the server's program: redis-server, or ./notes. In machines "
                                         "notes is built there, unless it is given")
    parser.add_argument("--server-port", type=int, default=7001, help="where a server on this computer listens")
    parser.add_argument("--machines", action="store_true", help="run the server in virtual machines")
    parser.add_argument("--every", type=float, help="seconds between points; none but the first unless given")
    parser.add_argument("--trace", action="store_true", help="look for the cause of each crash, in the background")
    parser.add_argument("--rules", help="a directory shared with other proxies: take rules from it, and with --trace "
                                        "make one for each cause that is found. Or http://HOST:PORT, another computer's "
                                        "--serve-rules, with the key in " + "ANTIBODY_RULES_KEY")
    parser.add_argument("--cleanse", action="store_true", help="with --trace: take a proven cause out of the server")
    parser.add_argument("--serve-rules", type=int, metavar="PORT",
                        help="serve the rules in --rules to other computers, signed with the key in " + share.KEY)
    parser.add_argument("--host", default="127.0.0.1", help="where clients connect: 0.0.0.0 for every network")
    parser.add_argument("--log", default="antibody.log")
    parser.add_argument("--keep", type=float, default=300, metavar="SECONDS",
                        help="with --machines: how long points and the log in memory are kept, and so how far back "
                             "Trace can find a cause")
    parser.add_argument("--no-block", action="store_true", help="the control: recover, but block nothing")
    asyncio.run(serve(parser.parse_args()))
