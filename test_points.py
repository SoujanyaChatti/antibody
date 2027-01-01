#!/usr/bin/env python3
"""Checks points, and recovery from them, with `notes` as processes on this computer. Run: python3 test_points.py

The bug is planted: see notes.c. `test_machines.py` runs the same checks on virtual machines.
"""
import asyncio
import os
import random
import subprocess
import sys
import tempfile
import time

from log import Forgotten, Log
from points import MOST, Point, thin
from snapshots import Died, NoPoint, Processes, Server, notes_arguments, read_frame
from test_antibody import Rig, say

HERE = os.path.dirname(os.path.abspath(__file__))
NOTES = os.path.join(tempfile.gettempdir(), f"notes-{os.getpid()}")
FATAL = "A" * 32        # 24 fit; the next 8 replace the pointer
BLOCKED = b"-ERR antibody: this request crashed the server and is blocked\r\n"


def bulk(text):
    text = str(text).encode()
    return b"$%d\r\n%s\r\n" % (len(text), text)


def processes():
    return Processes(NOTES, Rig.port + 3, notes_arguments)      # the port that the next Rig leaves for its server


def notes_rig(**more):
    return Rig(snapshots=processes(), **more)


def last(rig, what="recovered"):
    return [e for e in rig.antibody.events if e["what"] == what][-1]


async def ask_many(client, requests):
    """Sends them together and reads the answers."""
    for at in range(0, len(requests), 500):
        part = requests[at:at + 500]
        client.writer.write(b"".join(say(*r) for r in part))
        for _ in part:
            yield await asyncio.wait_for(read_frame(client.reader), 60)


class Spoiled:
    """Snapshots of which the newest `bad` are damaged, by the planted bug itself: every server that starts from one
    is given a fatal note before it is handed over. It makes recovery meet points that do not survive the replay."""

    def __init__(self, inside, bad):
        self.inside, self.bad, self.taken, self.forks = inside, bad, [], 0

    def __getattr__(self, name):
        return getattr(self.inside, name)

    async def capture(self, server, history):
        self.taken.append(await self.inside.capture(server, history))
        return self.taken[-1]

    async def fork(self, snapshot):
        self.forks += 1
        server = await self.inside.fork(snapshot)
        if any(snapshot is each for each in self.taken[len(self.taken) - self.bad:]):
            assert await server.ask(say("NOTE", "shared", FATAL)) == b"+OK\r\n"
        return server


# The checks that also run on machines take a rig that is not open yet.

async def corrupted_before_the_point(rig):
    """The corruption is inside the latest point, the crash comes after it."""
    async with rig:
        client = await rig.client()
        wrote = {}
        for n in range(20):
            assert await client.ask("SET", f"a{n}", n) == b"+OK\r\n"
            wrote[f"a{n}"] = n
        assert await client.ask("NOTE", "bad", FATAL) == b"+OK\r\n"     # confirmed: it must be kept
        wrote["bad"] = FATAL
        corrupted = len(rig.antibody.entries)
        point = await rig.antibody.take()
        assert point.position == corrupted
        for n in range(20):
            assert await client.ask("SET", f"b{n}", n) == b"+OK\r\n"
            wrote[f"b{n}"] = n
        assert await client.ask("SUM", "bad") == BLOCKED
        back = last(rig)
        assert back["point"] == corrupted and back["replayed"] == 20 and back["stepped_back"] == 0, back
        assert back["triggers"] == ["SUM bad"] and back["may_still_be_corrupted"], back
        for key, value in wrote.items():
            assert await client.ask("GET", key) == bulk(value), key
        assert await client.ask("SUM", "bad") == BLOCKED and rig.count("died") == 1
        # And it is still corrupted: a reworded trigger, which the block does not know, crashes it once more.
        assert await client.ask("SUM", "bad", "a1") == BLOCKED and rig.count("died") == 2
        for key, value in wrote.items():
            assert await client.ask("GET", key) == bulk(value), key
        return (f"trigger blocked, all {len(wrote)} confirmed writes kept, 20 requests replayed, reported that it may "
                "still be corrupted, and it was: a reworded trigger crashed it again")


async def steps_back(rig, bad):
    """`rig` has Spoiled snapshots. The confirmed SUM after the last point kills a server from a damaged one."""
    async with rig:
        client = await rig.client()
        assert await client.ask("NOTE", "shared", "1 2 3") == b"+OK\r\n"
        for n in range(6):
            assert await client.ask("INCR", "n") == b":%d\r\n" % (n + 1)
            assert await rig.antibody.take()
        assert await client.ask("SUM", "shared") == b":6\r\n"
        assert await client.ask("NOTE", "bad", FATAL) == b"+OK\r\n"
        got = await client.ask("SUM", "bad")
        if bad <= 3:
            assert got == BLOCKED, got
            back = last(rig)
            assert back["stepped_back"] == bad and rig.count("stepped back") == bad, back
            assert await client.ask("INCR", "n") == b":7\r\n" and await client.ask("SUM", "shared") == b":6\r\n"
            return f"{bad} damaged points passed over, {back['replayed']} requests replayed, nothing lost"
        assert b"stopped" in got, got
        assert "Trace" in rig.antibody.stopped and last(rig, "stopped")["why"] == rig.antibody.stopped
        assert rig.antibody.snapshots.forks == 4, "the latest and three older, no more"
        assert len(rig.antibody.points) == 7, "the points stay, Trace will need them"
        return f"stopped after 4 points: {rig.antibody.stopped}"


async def crash_rounds(rig, kind, crashes, every_seconds, clients=100):
    """Clients write without a pause while the server is crashed again and again. Everything confirmed is checked."""
    clock, confirmed, slowest, dropped, crashed = time.monotonic, {}, 0.0, [], asyncio.Event()

    async def one(name):
        nonlocal slowest
        client, step = await rig.client(), 0        # opened once: a dropped connection fails the test
        while not crashed.is_set():
            step += 1
            for said, right in ((("INCR", f"n:{name}"), b":%d\r\n" % step),
                                (("SET", f"v:{name}:{step}", f"{name}-{step}"), b"+OK\r\n")):
                began = clock()
                try:
                    got = await client.ask(*said)
                except (asyncio.IncompleteReadError, OSError) as why:
                    dropped.append(f"client {name}: {why}")
                    return
                slowest = max(slowest, clock() - began)
                assert got == right, (said, got)
            confirmed[name] = step
        client.writer.close()

    rounds = []

    async def attacker():
        client = await rig.client()
        try:
            for turn in range(crashes):
                corrupted = None
                await asyncio.sleep(random.uniform(0, every_seconds))
                if kind == "notes":         # a new key each time, so each trigger is another request
                    assert await client.ask("NOTE", f"bad:{turn}", FATAL) == b"+OK\r\n"
                    corrupted = len(rig.antibody.entries)
                    await asyncio.sleep(random.uniform(0, every_seconds))
                    got = await client.ask("SUM", f"bad:{turn}")
                elif kind == "hrandfield":      # CVE-2023-22458, as Redis's own regression test sends it
                    assert await client.ask("HSET", f"hr:{turn}", "a", "1") == b":1\r\n"
                    await asyncio.sleep(random.uniform(0, every_seconds))
                    got = await client.ask("HRANDFIELD", f"hr:{turn}", "-9223372036854770000", "WITHVALUES")
                else:
                    got = await client.ask("DEBUG", "SEGFAULT", turn)
                assert got == BLOCKED, got
                rounds.append({"corrupted_before_the_point": corrupted is not None
                               and corrupted <= last(rig)["point"], **last(rig)})
        finally:
            crashed.set()

    began = clock()
    await asyncio.gather(attacker(), *(one(n) for n in range(clients)))
    took = clock() - began
    client, wrong = await rig.client(), 0
    wanted = [(("GET", f"n:{name}"), bulk(steps)) for name, steps in confirmed.items()]
    wanted += [(("GET", f"v:{name}:{step}"), bulk(f"{name}-{step}"))
               for name, steps in confirmed.items() for step in range(1, steps + 1)]
    if kind == "notes":
        wanted += [(("GET", f"bad:{turn}"), bulk(FATAL)) for turn in range(crashes)]
    if kind == "hrandfield":
        wanted += [(("HGET", f"hr:{turn}", "a"), bulk(1)) for turn in range(crashes)]
    answers = ask_many(client, [said for said, _ in wanted])
    for _, right in wanted:
        wrong += await anext(answers) != right
    assert not wrong, f"{wrong} of {len(wanted)} values are wrong"
    assert not dropped, dropped
    assert len(confirmed) == clients and rig.count("died") == rig.count("recovered") == crashes
    assert len({t for r in rounds for t in r["triggers"]}) == crashes, "each crash has a trigger of its own"
    entries = rig.antibody.entries
    for each in rounds:     # what came after the point, and no more: never the whole log
        after = each["confirmed"] - each["point"]
        assert after - crashes <= each["replayed"] <= after, each       # less the triggers that were left out
    return {"clients": clients, "crashes": crashes, "seconds": round(took, 1),
            "confirmed_writes_checked": sum(confirmed.values()) * 2 + (crashes if kind in ("notes", "hrandfield") else 0),
            "values_read_back": len(wanted), "wrong": wrong, "dropped_connections": len(dropped),
            "slowest_answer_seconds": round(slowest, 3), "requests_in_the_log": len(entries), "rounds": rounds,
            "points": [e for e in rig.antibody.events if e["what"] == "point"],
            "no_point": rig.count("no point"), "stepped_back": rig.count("stepped back")}


async def changed_reply_stops_it(rig):
    async with rig:
        client = await rig.client()
        await rig.antibody.take()
        for _ in range(10):
            await client.ask("INCR", "x")
        rig.antibody.entries[-5].reply = b":999\r\n"
        await client.ask("NOTE", "bad", FATAL)
        assert b"stopped" in await client.ask("SUM", "bad")
        assert "999" in rig.antibody.stopped
        return "stopped, and named the request"


async def without_the_block_it_dies_each_time(rig):
    """`rig` does not block."""
    async with rig:
        client = await rig.client()
        await client.ask("NOTE", "bad", FATAL)
        for _ in range(5):
            await client.ask("SUM", "bad")
        assert rig.count("died") == 5
        return "5 tries, 5 crashes"


# Here, on processes.

async def test_notes_answers():
    async with notes_rig() as rig:
        client = await rig.client()
        for said, right in ((("SET", "k", "v"), b"+OK\r\n"), (("GET", "k"), bulk("v")), (("GET", "none"), b"$-1\r\n"),
                            (("INCR", "n"), b":1\r\n"), (("incr", "n"), b":2\r\n"),
                            (("NOTE", "s", "3 4 5"), b"+OK\r\n"),
                            (("SUM", "s"), b":12\r\n"), (("GET", "s"), bulk("3 4 5")), (("SUM", "s", "s"), b":24\r\n"),
                            (("SUM", "none"), b":0\r\n"), (("NOTE", "s", "9"), b"+OK\r\n"), (("SUM", "s"), b":9\r\n"),
                            (("SET", "big", "x" * 300_000), b"+OK\r\n"), (("GET", "big"), bulk("x" * 300_000))):
            got = await client.ask(*said)
            assert got == right, (said, got[:80])
        assert (await client.ask("INCR", "k"))[:4] == b"-ERR" and (await client.ask("WHAT"))[:4] == b"-ERR"
        return "SET, GET, INCR, NOTE and SUM are right"


async def test_the_planted_bug():
    server = await Server(NOTES, 7390, notes_arguments).start()
    assert await server.ask(say("NOTE", "k", "A" * 24)) == b"+OK\r\n"
    assert await server.ask(say("SUM", "k")) == b":0\r\n", "24 bytes fit"
    assert await server.ask(say("NOTE", "k", FATAL)) == b"+OK\r\n"
    assert await server.ask(say("GET", "k")) == bulk(FATAL), "nothing shows yet"
    try:
        await server.ask(say("SUM", "k"))
        raise AssertionError("it survived")
    except Died:
        pass
    code = await server.process.wait()
    assert code < 0, code
    return f"24 bytes are fine; 32 are taken quietly, and a later SUM dies of signal {-code}"


async def test_corrupted_before_the_point():
    return await corrupted_before_the_point(notes_rig())


async def test_three_steps_back():
    return await steps_back(Rig(snapshots=Spoiled(processes(), 3)), 3)


async def test_no_fourth_step_back():
    return await steps_back(Rig(snapshots=Spoiled(processes(), 4)), 4)


async def test_changed_reply_stops_it():
    return await changed_reply_stops_it(notes_rig())


async def test_without_the_block_it_dies_each_time():
    return await without_the_block_it_dies_each_time(notes_rig(blocking=False))


async def test_100_clients_20_crashes():
    said = await crash_rounds_here(notes_rig(every=0.3), "notes", 20, 0.15)
    assert any(r["point"] > 1 for r in said["rounds"]), "some recovery started from a later point"
    before = sum(r["corrupted_before_the_point"] for r in said["rounds"])
    return (f"{said['values_read_back']} values right, {len(said['points'])} points, corruption was inside the point "
            f"in {before} of 20 rounds")


async def crash_rounds_here(rig, *more):
    async with rig:
        return await crash_rounds(rig, *more)


async def test_only_ready_points_with_a_position():
    async with notes_rig() as rig:
        client = await rig.client()
        await client.ask("INCR", "n")
        good = await rig.antibody.take()
        await client.ask("INCR", "n")
        # A tuple is what Processes starts from; these would raise if anything tried to.
        rig.antibody.points += [Point("not ready", 3, time.monotonic(), ready=False),
                                Point("no position", None, time.monotonic(), ready=True)]
        await client.ask("NOTE", "bad", FATAL)
        assert await client.ask("SUM", "bad") == BLOCKED
        assert last(rig)["point"] == good.position and await client.ask("GET", "n") == bulk(2)
        return "two unusable points passed over"


async def test_requests_wait_until_the_point_is_ready():
    class Slow(Processes):
        async def ready(self, snapshot):
            await asyncio.sleep(0.3)

    async def let_in(**more):
        async with Rig(snapshots=Slow(NOTES, Rig.port + 3, notes_arguments), **more) as rig:
            clients = [await rig.client() for _ in range(5)]
            taking = asyncio.create_task(rig.antibody.take())
            await asyncio.sleep(0.05)
            asking = [asyncio.create_task(c.ask("INCR", "n")) for c in clients]
            await asyncio.sleep(0.1)
            assert not taking.done()
            inside = len(rig.antibody.entries)
            point = await taking
            await asyncio.gather(*asking)
            return inside - point.position

    held, early = await let_in(), await let_in(release_early=True)
    assert held == 0 and early == 5, (held, early)
    return "0 requests let in before it was ready; 5 in the control, which lets them in when the call returns"


async def test_a_failed_point_lets_clients_go_on():
    class Failing(Processes):
        mode = None

        async def ready(self, snapshot):
            if self.mode == "fails":
                raise NoPoint("said no")
            if self.mode == "hangs":
                await asyncio.sleep(60)

    snapshots = Failing(NOTES, Rig.port + 3, notes_arguments)
    async with Rig(snapshots=snapshots, patience=0.2) as rig:
        client = await rig.client()
        for snapshots.mode in "fails", "hangs":
            taking = asyncio.create_task(rig.antibody.take())
            await asyncio.sleep(0)
            assert (await client.ask("INCR", "n"))[:1] == b":"
            assert await taking is None
        assert len(rig.antibody.points) == 1 and rig.count("no point") == 2
        return "a point that fails and one that hangs are both given up, and requests go on"


async def test_a_crash_while_a_point_is_wanted():
    async with notes_rig() as rig:
        client = await rig.client()
        await client.ask("NOTE", "bad", FATAL)
        asking = asyncio.create_task(client.ask("SUM", "bad"))
        while len(rig.antibody.entries) < 3:
            await asyncio.sleep(0)
        point = await rig.antibody.take()       # waits for an answer that only recovery can give
        assert await asking == BLOCKED and rig.count("recovered") == 1
        assert point.position == 3 and await client.ask("INCR", "n") == b":1\r\n"
        await client.ask("NOTE", "worse", FATAL)
        assert await client.ask("SUM", "worse") == BLOCKED and last(rig)["point"] == 3
        return "the point waits for recovery, is taken of the new server, and works"


async def test_the_log_forgets():
    log = Log()
    for n in range(10):
        log.append(n)
    assert log.forget_before(4) == 4 and len(log) == 10 and log[4] == 4 and log[-1] == 9 and log[9] == 9
    assert log[2:6] == [4, 5] and log[:3] == [] and log[7:] == [7, 8, 9] and list(log) == list(range(4, 10))
    try:
        log[3]
        raise AssertionError("a forgotten entry was given")
    except Forgotten:
        pass
    assert log.forget_before(2) == 0 and log.forget_before(99) == 6 and len(log) == 10 and log[5:] == []
    log.append(10)
    assert log[10] == 10 and log[-1] == 10
    return "numbers stay, forgotten ones are an error, and slices give what is left"


async def test_points_get_sparser_with_age():
    points = []
    for at in range(0, 1000, 10):
        points.append(Point(None, at, at, True))
        for old in thin(points, at):
            points.remove(old)
        assert len(points) <= MOST and points[0].taken == 0 and points[-1].taken == at
    ages = [1000 - p.taken for p in points]
    gaps = [a - b for a, b in zip(ages, ages[1:])]
    assert gaps[0] > gaps[-1] and ages[-4] <= 200, ages
    return f"100 points taken 10 s apart, {len(points)} kept, aged {', '.join(map(str, ages))} s"


async def test_points_age_out_when_the_log_is_to_forget():
    points, oldest = [], []
    for at in range(0, 1000, 10):
        points.append(Point(None, at, at, True))
        for old in thin(points, at, longest=300):
            points.remove(old)
        oldest.append(points[0].taken)
        assert len(points) <= MOST and at - points[0].taken <= 300 and points[-1].taken == at
    assert oldest[-1] > 0, oldest       # the control is the test above: there the first point stays
    return f"100 points taken 10 s apart, {len(points)} kept, the oldest {1000 - 10 - oldest[-1]} s old"


async def run_all(tests, only):
    """Runs each test_... in `tests`, or only the named ones, and returns how many failed."""
    failed = 0
    for name, test in list(tests.items()):
        if name.startswith("test_") and callable(test) and (not only or name in only):
            began = time.monotonic()
            try:
                said = await asyncio.wait_for(test(), 120)
                print(f"PASS  {name[5:].replace('_', ' ')}: {said} ({time.monotonic() - began:.1f} s)", flush=True)
            except Exception as error:
                failed += 1
                print(f"FAIL  {name[5:].replace('_', ' ')}: {type(error).__name__}: {error}", flush=True)
                for event in Rig.latest.antibody.events[-8:] if hasattr(Rig, "latest") else ():
                    print("      ", str(event)[:400], flush=True)
    return failed


async def main():
    Rig.port = 7400         # so that it can run beside test_antibody.py
    subprocess.run([os.environ.get("CC", "cc"), "-g", "-O0", "-U_FORTIFY_SOURCE", "-Wall", "-Werror",
                    os.path.join(HERE, "notes.c"), "-o", NOTES], check=True)
    failed = await run_all(globals(), sys.argv[1:])
    os.unlink(NOTES)
    sys.exit(bool(failed))


if __name__ == "__main__":
    asyncio.run(main())
