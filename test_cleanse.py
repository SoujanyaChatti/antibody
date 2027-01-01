#!/usr/bin/env python3
"""Checks Cleanse, with `notes` as processes here. Run: python3 test_cleanse.py

`test_machines.py` runs the same checks on machines.
"""
import asyncio
import os
import random
import subprocess
import sys
import time

import test_points
from snapshots import Processes, Server, Stopped, notes_arguments
from test_antibody import Rig, say
from test_points import BLOCKED, FATAL, HERE, NOTES, ask_many, bulk
from test_trace import GDB, kill, processes, traffic

ENDS = "unblocked", "not cleansed"


async def ended(rig, count=1, seconds=300):
    async with asyncio.timeout(seconds):
        while len(found := [e for e in rig.antibody.events if e["what"] in ENDS]) < count:
            await asyncio.sleep(0.01)
    return found[-1]


def event(rig, what):
    return next(e for e in rig.antibody.events if e["what"] == what)


# The checks that also run on machines take a rig that is not open yet.

async def throughout(rig, clients=100, before=3, between=3, pace=0):
    """Clients write without a pause, through the corruption, a point after it, the crash, Cleanse, a second crash and
    its recovery. Then every confirmed write but the removed one is read back."""
    clock, stop, confirmed, longest, dropped = time.monotonic, asyncio.Event(), {}, [], []

    async def one(name):
        client, step = await rig.client(), 0        # opened once: a dropped connection fails the test
        while not stop.is_set():
            step += 1
            for said, right in ((("INCR", f"n:{name}"), b":%d\r\n" % step),
                                (("SET", f"v:{name}:{step}", f"{name}-{step}"), b"+OK\r\n"),
                                (("NOTE", f"t:{name}", f"{step} {name}"), b"+OK\r\n"),
                                (("SUM", f"t:{name}"), b":%d\r\n" % (step + name))):
                began = clock()
                try:
                    got = await client.ask(*said)
                except (asyncio.IncompleteReadError, OSError) as why:
                    dropped.append(f"client {name}: {why}")
                    return
                longest.append((clock() - began, began))
                assert got == right, (said, got, right)
            confirmed[name] = step
            await asyncio.sleep(pace)
        client.writer.close()

    async with rig:
        antibody, client = rig.antibody, await rig.client()
        assert await client.ask("NOTE", "bad", "1 2 3") == b"+OK\r\n"
        running = [asyncio.create_task(one(n)) for n in range(clients)]
        await asyncio.sleep(before)
        good = await antibody.take()
        assert await client.ask("NOTE", "bad", FATAL) == b"+OK\r\n"
        await asyncio.sleep(between)
        spoiled = await antibody.take()         # the corruption is inside this one
        assert await client.ask("SUM", "bad") == BLOCKED and rig.count("died") == 1
        last = await ended(rig)
        assert last["what"] == "unblocked", last
        cleansed = event(rig, "cleansed")
        cause = next(e for e in antibody.entries if e.frame == say("NOTE", "bad", FATAL))
        assert cleansed["removed"] == [{"request": cause.id, "said": f"NOTE bad {FATAL}"}], cleansed
        assert cleansed["point"] == good.position and spoiled not in antibody.points, cleansed
        assert all(p.position <= cause.id or p.position >= cleansed["replayed"] for p in antibody.points)
        # The request that crashed it, and a reworded one: both right, as if the bad note had never been.
        assert await client.ask("SUM", "bad") == b":6\r\n" and await client.ask("GET", "bad") == bulk("1 2 3")
        assert await client.ask("SUM", "bad", "none") == b":6\r\n"
        if antibody.shelf:
            assert rig.count("rule made") == 1, [e for e in antibody.events if e["what"] == "no rule"]
            assert b"is refused" in await client.ask("nOtE", "bad", FATAL + "B")
            assert await client.ask("SUM", "bad") == b":6\r\n"
        newest = antibody.points[-1].position
        # The server is crashed again, from outside, while a request is open.
        await kill(rig, antibody.server, "STOP")
        await asyncio.sleep(0.1)        # what it answered before it stopped has to arrive, or that looks open
        while not antibody.unanswered:
            await asyncio.sleep(0.001)
        await kill(rig, antibody.server, "KILL")
        async with asyncio.timeout(60):
            while rig.count("recovered") < 2:
                await asyncio.sleep(0.01)
        again = [e for e in antibody.events if e["what"] == "recovered"][1]
        assert again["point"] >= newest and not again["triggers"], again
        assert await client.ask("SUM", "bad") == b":6\r\n" and await client.ask("SUM", "bad", "none", "x") == b":6\r\n"
        await asyncio.sleep(1)
        stop.set()
        await asyncio.gather(*running)
        assert not dropped and len(confirmed) == clients and rig.count("died") == 2 and not antibody.stopped, dropped
        wanted = [(("GET", f"n:{name}"), bulk(steps)) for name, steps in confirmed.items()]
        wanted += [(("SUM", f"t:{name}"), b":%d\r\n" % (name + steps)) for name, steps in confirmed.items()]
        wanted += [(("GET", f"v:{name}:{step}"), bulk(f"{name}-{step}"))
                   for name, steps in confirmed.items() for step in range(1, steps + 1)]
        answers, wrong = ask_many(client, [said for said, _ in wanted]), 0
        for _, right in wanted:
            wrong += await anext(answers) != right
        assert not wrong, f"{wrong} of {len(wanted)} values are wrong"
        around = [took for took, began in longest
                  if began <= cleansed["clock"] <= began + took]        # the requests that were open at the switch
        return {"clients": clients, "confirmed_writes_checked": sum(confirmed.values()) * 3, "wrong": wrong,
                "values_read_back": len(wanted), "dropped_connections": 0, "cleansed": cleansed, "unblocked": last,
                "slowest_answer_around_the_switch_seconds": round(max(around, default=0), 3),
                "trigger_answered_after_it": 6, "requests_in_the_log": len(antibody.entries),
                "second_crash": again,
                "rule": next(({k: v for k, v in e.items() if k != "tried"} for e in antibody.events
                              if e["what"] == "rule made"), None)}


async def not_if_a_reply_differs(rig):
    """A client has read the bad note, and was told its text. Without the note that would not be true any more."""
    async with rig:
        client, rng = await rig.client(), random.Random(1)
        keys = [f"k{n}" for n in range(9)]
        for _ in range(30):
            await client.ask(*traffic(rng, keys))
        await client.ask("NOTE", "bad", FATAL)
        for _ in range(30):
            await client.ask(*traffic(rng, keys))
        assert await client.ask("GET", "bad") == bulk(FATAL)
        read = len(rig.antibody.entries) - 1
        await client.ask("INCR", "n")
        server = rig.antibody.server
        assert await client.ask("SUM", "bad") == BLOCKED
        live = rig.antibody.server
        last = await ended(rig)
        assert last["what"] == "not cleansed" and [d["request"] for d in last["differ"]] == [read], last
        assert last["differ"][0]["said"] == "GET bad" and last["differ"][0]["would_be"] == "$-1\r\n", last
        # Nothing has changed: the same server, the note still in it, the trigger still blocked.
        assert rig.antibody.server is live is not server and await client.ask("GET", "bad") == bulk(FATAL)
        assert await client.ask("SUM", "bad") == BLOCKED and rig.count("cleansed") == 0
        return last


async def without_it(rig):
    """The control, a rig that does not cleanse: the damage comes back with each recovery."""
    async with rig:
        client = await rig.client()
        await client.ask("NOTE", "bad", FATAL)
        await rig.antibody.take()
        for n in range(5):
            assert await client.ask("SUM", "bad", f"k{n}") == BLOCKED
        assert rig.count("died") == 5
        return "5 reworded requests, 5 crashes"


# Here, on processes.

def here(**more):
    return Rig(snapshots=processes(), trace={} if GDB else {"watch": False}, cleanse=True, **more)


async def test_clients_write_throughout():
    # As processes, each fork replays the whole log, so there is less of it than on machines.
    said = await throughout(here(), 20, 0.3, 0.3, 0.05)
    return (f"{said['confirmed_writes_checked']} confirmed writes checked, {said['cleansed']['removed'][0]['said'][:12]}... "
            f"removed, pause {said['cleansed']['pause']} s for the last {said['cleansed']['replayed_in_the_pause']} of "
            f"{said['cleansed']['replayed']} requests, the trigger is answered, also after a second crash")


async def test_not_if_a_reply_differs():
    said = await not_if_a_reply_differs(here())
    return f"no switch: {said['why']}: {said['differ'][0]['said']}"


async def test_without_it():
    return await without_it(Rig(snapshots=processes()))


async def test_two_triggers_of_one_cause():
    """The second is blocked before the cause is gone. Its own trace then finds the cause removed, and frees it."""
    async with here() as rig:
        client = await rig.client()
        await client.ask("NOTE", "k", "4 5")
        await client.ask("NOTE", "bad", FATAL)
        for said in ("SUM", "bad"), ("SUM", "bad", "k"):
            assert await client.ask(*said) == BLOCKED
        await ended(rig, 2)
        assert await client.ask("SUM", "bad") == b":0\r\n" and await client.ask("SUM", "bad", "k") == b":9\r\n"
        done = [e for e in rig.antibody.events if e["what"] == "cleansed"]
        assert len(done) == 2 and done[1]["already_removed"] and rig.count("died") == 2, done
        return "one cause removed once, both requests answered"


async def test_a_crash_while_it_catches_up():
    """The live server dies in the middle of Cleanse. Recovery brings it back, and the switch still loses nothing."""
    class Slow(Processes):
        forks = 0

        async def fork(self, snapshot):
            server = await super().fork(snapshot)
            if rig.count("cause found") and not Slow.forks:
                Slow.forks += 1         # once, or the recovery that this leads to would end up here too
                client = await rig.client()
                assert await client.ask("NOTE", "worse", FATAL) == b"+OK\r\n"
                crashed.append(asyncio.create_task(client.ask("SUM", "worse")))
                while not rig.count("died") == 2:
                    await asyncio.sleep(0.001)
            return server

    crashed, before = [], ("setarch", "-R") if sys.platform == "linux" else ()
    rig = Rig(snapshots=Slow(NOTES, Rig.port + 3, notes_arguments, before), trace={"watch": False}, cleanse=True)
    async with rig:
        client = await rig.client()
        for n in range(700):
            await client.ask("INCR", "n")
        await client.ask("NOTE", "bad", FATAL)
        assert await client.ask("SUM", "bad") == BLOCKED
        last = await ended(rig, 2)
        assert last["what"] == "unblocked" and await crashed[0] == BLOCKED, last
        assert rig.count("died") == 2 and rig.count("cleansed") == 2 and not rig.antibody.stopped
        assert await client.ask("GET", "n") == bulk(700)
        assert await client.ask("SUM", "bad") == b":0\r\n" and await client.ask("SUM", "worse") == b":0\r\n"
        return "the crash is recovered from, and both causes are removed in turn"


async def test_a_start_that_is_called_off():
    """It must leave no server behind, and a port that is in use must not be taken for our own."""
    source, called_off = processes(), 0
    server = await source.start()
    for turn in range(60):
        starting = asyncio.create_task(source.fork([say("INCR", "n")] * 300))
        await asyncio.sleep(turn / 3000)
        called_off += starting.cancel()
        for done in await asyncio.gather(starting, return_exceptions=True):
            if isinstance(done, Server):        # it was there already, and is ours to end
                await done.end()
    running = subprocess.run(["ps", "-axo", "pid,ppid,stat,etime,command"], capture_output=True, text=True).stdout.splitlines()
    left = [line for line in running if f" {NOTES} " in line]
    assert len(left) == 1, "\n".join(left)
    assert called_off >= 20, called_off
    try:
        await Server(NOTES, server.port, notes_arguments).start()
        raise AssertionError("it took another server's port")
    except Stopped as why:
        return f"{called_off} called off, none left; {str(why).split(',')[0]}"
    finally:
        await server.end()


async def main():
    Rig.port = int(os.environ.get("PORT", 8500))
    subprocess.run([os.environ.get("CC", "cc"), "-g", "-O0", "-U_FORTIFY_SOURCE", "-Wall", "-Werror",
                    os.path.join(HERE, "notes.c"), "-o", NOTES], check=True)
    failed = await test_points.run_all(globals(), sys.argv[1:])
    os.unlink(NOTES)
    sys.exit(bool(failed))


if __name__ == "__main__":
    asyncio.run(main())
