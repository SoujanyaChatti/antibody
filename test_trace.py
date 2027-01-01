#!/usr/bin/env python3
"""Checks Trace and Prove, with `notes` and Redis as processes here. Run: python3 test_trace.py

The tracer is never told which request is the bad one. The tests know, and compare. On x86-64 Linux with gdb the cause
is found by its write; elsewhere only by leaving requests out. `test_machines.py` runs the same checks on machines.
"""
import asyncio
import os
import platform
import random
import shutil
import signal
import subprocess
import sys
import time

import test_points
from antibody import same_reply, say as say_words, shape, words
from prove import prove
from replay import batches
from snapshots import Processes, notes_arguments, redis_arguments
from test_antibody import REDIS, Rig, say
from test_points import BLOCKED, FATAL, HERE, NOTES, bulk
from trace import Request
from variations import Variations

GDB = platform.system() == "Linux" and platform.machine() == "x86_64" and shutil.which("gdb")
with open(os.path.join(HERE, "notes.c")) as source:
    PLANTED = next(n for n, line in enumerate(source, 1) if "the planted bug: text.size" in line)
ENDS = "cause found", "cause narrowed down", "no cause found", "trace failed"


def processes(binary=None, arguments=notes_arguments):
    # Each start here is a new process, so its addresses repeat only with their randomisation off.
    before = ("setarch", "-R") if platform.system() == "Linux" else ()
    return Processes(binary or NOTES, Rig.port + 3, arguments, before)


async def traced(rig, count=1, seconds=240):
    """The report of the last of `count` traces."""
    async with asyncio.timeout(seconds):
        while len(ended := [e for e in rig.antibody.events if e["what"] in ENDS]) < count:
            await asyncio.sleep(0.02)
    return ended[-1]


def right(rig, said, bad, method):
    """Is this the request that did it, and is it proven?"""
    known = [e.id for e in rig.antibody.entries if e.frame == bad]
    assert said["what"] == "cause found" and said["requests"] == known, (known, said)
    assert said["method"] == method and not said["trigger_is_the_cause"] and said["server_still_corrupted"], said
    proof = said["prove"]
    assert (proof["crashes_with_it"], proof["crashes_without_it"], proof["crashes_without_another_request"]) \
        == (5, 0, len(proof["others_left_out"])), proof
    if method == "watchpoint":
        assert (said["file"], said["line"], said["function"]) == ("notes.c", PLANTED, "take_note"), said


# The checks that also run on machines take a rig that is not open yet.

def traffic(rng, keys):
    """A harmless request. A quarter of the notes are as long as a note may be."""
    key, kind = rng.choice(keys), rng.random()
    if kind < 0.4:
        text = " ".join(str(rng.randrange(1000)) for _ in range(rng.randrange(1, 6)))
        return "NOTE", key, (text + " 1234567890" * 3)[:24] if rng.random() < 0.25 else text
    if kind < 0.6:
        return "SUM", *rng.sample(keys, rng.randrange(1, 4))
    if kind < 0.75:
        return "SET", f"s{rng.randrange(20)}", "x" * rng.randrange(1, 80)
    if kind < 0.9:
        return "INCR", f"n{rng.randrange(5)}"
    return "GET", key


async def random_run(rig, seed, older, method="watchpoint"):
    """200 requests, the bad one at a random place and the crash at a random later one. `older` puts a point between
    the two, so that the latest point is of no use. The bad note has 29 to 40 bytes: enough to crash for sure, and not
    so many that it runs out of its own block, which is `runs_over_its_neighbours`."""
    rng = random.Random(seed)
    bad_at = rng.randrange(0, 190)
    crash_at = rng.randrange(bad_at + (5 if older else 1), 200)
    keys = [f"k{n}" for n in range(12)]
    bad_key = rng.choice(keys)
    others = [k for k in keys if k != bad_key]
    points_at = {rng.randrange(1, 200) for _ in range(rng.randrange(0, 4))}
    if older:
        points_at.add(rng.randrange(bad_at + 1, crash_at + 1))
    text = "".join(rng.choice("abcdefgh 0123456789") for _ in range(rng.randrange(29, 41)))
    exactly_24 = overwritten = 0
    noted = set()
    async with rig:
        client = await rig.client()
        for n in range(200):
            if n in points_at:
                assert await rig.antibody.take()
            if n == bad_at:
                overwritten += bad_key in noted
                assert await client.ask("NOTE", bad_key, text) == b"+OK\r\n"
            elif n == crash_at:
                newest = rig.antibody.points[-1].position
                trigger = "SUM", *rng.sample(others, rng.randrange(0, 3)), bad_key
                got = await client.ask(*trigger)
                assert got == BLOCKED, (got, trigger, text, rig.antibody.stopped)
            else:
                said = traffic(rng, keys if n < bad_at else others)
                if said[0] == "NOTE":
                    exactly_24 += len(said[2]) == 24
                    overwritten += said[1] in noted
                    noted.add(said[1])
                assert (await client.ask(*said))[:4] != b"-ERR"
        assert rig.count("died") == 1
        said = await traced(rig)
        right(rig, said, say("NOTE", bad_key, text), method)
        assert len(said["prove"]["others_left_out"]) == 5 or said["after_the_point"] < 7
        assert not older or said["point"] < newest, said
        assert all(p.holders == 0 or p is rig.antibody.traced[-1].case.point for p in rig.antibody.points)
        return {"seed": seed, "bad_request": said["requests"][0], "trigger": said["trigger"], "note_bytes": len(text),
                "notes_of_24_bytes": exactly_24, "notes_that_overwrite": overwritten, "latest_point": newest,
                "point_used": said["point"], "needed_an_older_point": said["point"] < newest, "method": said["method"],
                "line": said.get("line"), "seconds": said["seconds"], "prove": said["prove"],
                "replays": said["replays"]}


async def runs_over_its_neighbours(rig, seed):
    """A note of 200 bytes also breaks what lies behind it, so any later request may be the one that crashes. Requests
    that only decided what lies there are then needed for the crash too, which leaves three honest answers: the cause,
    a set that holds it, or a suspect that is not proven. What may not happen is that another request is named."""
    rng = random.Random(seed)
    keys = [f"k{n}" for n in range(12)]
    async with rig:
        client = await rig.client()
        for _ in range(60):
            await client.ask(*traffic(rng, keys))
        # The block of an overwritten note is free again, and lies in the middle of the others.
        assert await client.ask("NOTE", "k3", "z" * 200) in (b"+OK\r\n", BLOCKED)
        for _ in range(200):
            if rig.count("died"):
                break
            await client.ask(*traffic(rng, keys))
        if not rig.count("died"):
            return None         # it ran over memory that nobody uses: no crash, so nothing to trace
        said = {**await traced(rig), "recovery_stopped": rig.antibody.stopped}
        known = [e.id for e in rig.antibody.entries if e.frame == say("NOTE", "k3", "z" * 200)]
        if said["found"]:
            assert said["what"] == ("cause found" if len(said["requests"]) == 1 else "cause narrowed down"), said
            assert set(known) <= set(said["requests"]) and said["prove"]["proven"], (known, said)
        else:
            assert said["what"] == "no cause found", said
        assert said.get("unproven_suspect", {"request": known[0]})["request"] == known[0], (known, said)
        assert said["found"] or "unproven_suspect" in said or set(known) <= set(said.get("requests", ())), (known, said)
        return said


async def three_that_crash(make_rig):
    """The first three seeds with a crash, and how many overflows before them did nothing."""
    out, harmless = [], 0
    for seed in range(12):
        said = await runs_over_its_neighbours(make_rig(), seed)
        harmless += said is None
        out += [{"seed": seed, **said}] if said else []
        if len(out) == 3:
            return out, harmless
    raise AssertionError(f"only {len(out)} of 12 crashed")


async def edges(rig):
    """The question that Immunise will ask: does this request write where the server later crashed?"""
    def note(size):
        return "NOTE", "bad", ("1 " * 40)[:size]       # its sum is the number of ones

    async with rig:
        client = await rig.client()
        for n in range(20):
            await client.ask("NOTE", f"k{n % 7}", n)
        await client.ask(*note(32))
        await client.ask("INCR", "n")
        assert await client.ask("SUM", "bad") == BLOCKED
        right(rig, await traced(rig), say(*note(32)), "watchpoint")
        trace, out = rig.antibody.traced[-1], {}
        async with Variations(rig.antibody.snapshots, trace.case, same_reply, words, say_words) as variations:
            for size in 24, 25, 26, 27:
                said = await variations.judge(words(say(*note(size))), fully=True)
                out[size] = {"corrupts": "writes to the address" in said["why"], **said,
                             "right_answer": f":{(size + 1) // 2}"}
        assert [out[s]["corrupts"] for s in out] == [False, True, True, True], out
        assert out[24]["touched_by"] and out[24]["trigger_reply"] == out[24]["right_answer"], out
        # Where the few replaced bytes make the pointer lead depends on where the memory starts in this machine. So a
        # crash is not certain, and neither is its absence; what is certain is that the answer is not the right one.
        for size in 25, 26, 27:
            assert out[size]["trigger_crashes"] or out[size]["trigger_reply"] != out[size]["right_answer"], out
        return out


async def killed_from_outside(rig):
    """The control: a crash that no request caused. kill -9 while one is open."""
    async with rig:
        client, server = await rig.client(), rig.antibody.server
        for n in range(30):
            await client.ask("NOTE", f"k{n % 7}", n)
        await kill(rig, server, "STOP")
        asking = asyncio.create_task(client.ask("SUM", "k1"))
        while rig.antibody.unanswered == 0:
            await asyncio.sleep(0.001)
        await kill(rig, server, "KILL")
        assert await asking == b":29\r\n" and rig.count("no trigger") == 1
        said = await traced(rig)
        assert said["what"] == "no cause found" and "requests" not in said and "method" not in said, said
        return said


async def kill(rig, server, name):
    if hasattr(server, "process"):
        os.kill(server.process.pid, getattr(signal, "SIG" + name))
        return
    code, out = await rig.antibody.snapshots.run(
        server.machine, "sh", "-c", 'for each in /proc/[0-9]*; do [ "$(readlink $each/exe)" = /notes ] && '
        f"kill -{name} ${{each#/proc/}}; done; true")
    assert code == 0, out


async def redis_segfault(rig):
    """Nothing earlier is to blame, and nothing earlier may be named."""
    async with rig:
        client = await rig.client()
        for n in range(50):
            await client.ask("SET", f"k{n % 9}", n)
            if n == 25:
                await rig.antibody.take()
        assert await client.ask("DEBUG", "SEGFAULT") == BLOCKED
        said = await traced(rig)
        assert said["what"] == "cause found" and said["said"] == ["DEBUG SEGFAULT"], said
        assert said["trigger_is_the_cause"] and not said["server_still_corrupted"], said
        assert said["requests"] == [said["trigger"]] and said["prove"]["proven"], said
        return said


async def long_replay(rig, requests, clients=20):
    """The corruption comes first, `requests` more follow, then the crash. Clients go on while the cause is looked
    for, and every answer they get is checked."""
    clock, stop, served, slowest = time.monotonic, asyncio.Event(), 0, 0.0

    async def one(name):
        nonlocal served, slowest
        client, step = await rig.client(), 0
        while not stop.is_set():
            step += 1
            for said, answer in ((("INCR", f"n{name}"), b":%d\r\n" % step),
                                 (("NOTE", f"k{name}", f"{step} 1"), b"+OK\r\n"),
                                 (("SUM", f"k{name}"), b":%d\r\n" % (step + 1))):
                began = clock()
                assert await client.ask(*said) == answer, said
                slowest = max(slowest, clock() - began)
                served += 1
        return step

    async with rig:
        client = await rig.client()
        for n in range(random.randrange(500, 1500)):
            await client.ask("NOTE", f"early{n % 50}", n)
        assert await client.ask("NOTE", "bad", FATAL) == b"+OK\r\n"
        running = [asyncio.create_task(one(n)) for n in range(clients)]
        while len(rig.antibody.entries) < requests + 1500:
            await asyncio.sleep(0.01)
        before, began, slowest = served, clock(), 0.0
        await asyncio.sleep(3)
        without, slowest_without = (served - before) / (clock() - began), slowest
        assert await client.ask("SUM", "bad") == BLOCKED
        served_from, began, slowest = served, clock(), 0.0
        said = await traced(rig)
        meanwhile = (served - served_from) / (clock() - began)
        stop.set()
        steps = await asyncio.gather(*running)
        right(rig, said, say("NOTE", "bad", FATAL), said["method"])
        for name, step in enumerate(steps):
            assert await client.ask("GET", f"n{name}") == bulk(step)
        assert rig.count("died") == 1 and said["after_the_point"] >= requests, said
        return {"requests_after_the_point": said["after_the_point"], "requests_per_second_before": round(without),
                "requests_per_second_during_the_trace": round(meanwhile),
                "slowest_answer_in_3_seconds_before": round(slowest_without, 3),
                "slowest_answer_during_the_trace_seconds": round(slowest, 3), "answers_wrong": 0, "cause": said}


# Here, on processes.

async def test_random_runs():
    out = []
    for seed in range(4):
        out.append(await random_run(Rig(snapshots=processes(), trace={} if GDB else {"watch": False}), seed, seed % 2,
                                    "watchpoint" if GDB else "leaving requests out"))
    return f"4 of 4 named and proven, {sum(r['needed_an_older_point'] for r in out)} from an older point"


async def test_two_passes():
    if not GDB:
        return "not tested here: needs gdb on x86-64 Linux"
    said = await random_run(Rig(snapshots=processes(), trace={"one_by_one": 0}), 99, True)
    return f"named and proven, {sum(r['what'] == 'watch the address' for r in said['replays'])} replays under watch"


async def test_leaving_requests_out():
    said = await random_run(Rig(snapshots=processes(), trace={"watch": False}), 7, True, "leaving requests out")
    return f"request {said['bad_request']} named and proven in {len(said['replays'])} replays, without gdb"


async def test_the_trail_goes_cold():
    """Without symbols, or without gdb, the tracer has to say so and go the other way."""
    stripped = NOTES + "-stripped"
    subprocess.run(["strip", "-o", stripped, NOTES], check=True)
    try:
        rig = Rig(snapshots=processes(stripped), trace={})
        await random_run(rig, 11, False, "leaving requests out")
        why = [e for e in rig.antibody.events if e["what"] == "cause found"][0]["trail_went_cold"]
        assert not GDB or "without symbols" in why, why
        return f"said why ({why[:60]}), and named the request by leaving others out"
    finally:
        os.unlink(stripped)


async def test_runs_over_its_neighbours():
    if not GDB:
        return "not tested here: what lies behind a note is another thing in each start"
    said, harmless = await three_that_crash(lambda: Rig(snapshots=processes(), trace={}))
    return "no innocent request named alone: " + "; ".join(
        f"{s['what']}, {len(s.get('requests', ()))} by {s.get('method')}" for s in said) + f"; {harmless} never crashed"


async def test_edges():
    if not GDB:
        return "not tested here: needs gdb on x86-64 Linux"
    return "; ".join(f"{size} bytes: {'writes' if e['corrupts'] else 'does not write'}, "
                     f"{'crash' if e['trigger_crashes'] else e['trigger_reply']}"
                     for size, e in (await edges(Rig(snapshots=processes(), trace={}))).items())


async def test_killed_from_outside():
    return "no cause found: " + (await killed_from_outside(Rig(snapshots=processes(), trace={})))["why"]


async def test_redis_segfault():
    said = await redis_segfault(Rig(snapshots=processes(REDIS, redis_arguments), trace={}))
    return f"the cause is {said['said'][0]} itself, {said['method']}"


async def test_clients_go_on_meanwhile():
    said = await long_replay(Rig(snapshots=processes(), trace={} if GDB else {"watch": False}), 3000, 5)
    return f"{said['requests_per_second_during_the_trace']} requests/s during the trace, none wrong"


async def test_a_stop_is_traced_too():
    """Recovery stops when a confirmed request kills every fork. The trace then ends at that request."""
    async with Rig(snapshots=processes(), trace={} if GDB else {"watch": False}) as rig:
        client = await rig.client()
        for n in range(10):
            await client.ask("NOTE", f"k{n}", n)
        await client.ask("NOTE", "bad", FATAL)
        assert await client.ask("INCR", "n") == b":1\r\n"
        # Stands for a request that did no harm the first time: the log has its answer, and a replay dies of it.
        lucky = rig.antibody.entries[-1]
        lucky.frame = say("SUM", "bad")
        await client.ask("INCR", "m")
        assert b"stopped" in await client.ask("SUM", "bad", "k1") and "needs Trace" in rig.antibody.stopped
        said = await traced(rig)
        assert said["trigger"] == lucky.id, said
        right(rig, said, say("NOTE", "bad", FATAL), "watchpoint" if GDB else "leaving requests out")
        return f"stopped, then named request {said['requests'][0]}, with the crash at {said['trigger']}"


async def test_a_changed_reply_is_traced_too():
    """Recovery stops when a confirmed reply comes out differently. What crashed the server is looked for all the same."""
    async with Rig(snapshots=processes(), trace={} if GDB else {"watch": False}) as rig:
        client = await rig.client()
        for n in range(10):
            await client.ask("NOTE", f"k{n}", n)
        assert await client.ask("INCR", "n") == b":1\r\n"
        # Stands for an answer that damaged memory changed: the log has one, and a replay gives another.
        rig.antibody.entries[-1].reply = b":3\r\n"
        await client.ask("NOTE", "bad", FATAL)
        assert b"stopped" in await client.ask("SUM", "bad") and "and now" in rig.antibody.stopped
        said = await traced(rig)
        # Under the watchpoint every reply has to be that of the first time, so this goes the other way.
        right(rig, said, say("NOTE", "bad", FATAL), "leaving requests out")
        assert not GDB or "answered differently" in said["trail_went_cold"], said
        return f"stopped, then named request {said['requests'][0]}"


async def test_prove_refuses_an_innocent():
    """The control for Prove: blame another request, and it has to say no."""
    async with Rig(snapshots=processes()) as rig:
        client = await rig.client()
        for n in range(10):
            await client.ask("INCR", "n")
        await client.ask("NOTE", "bad", FATAL)
        await client.ask("SUM", "bad")
        entries = rig.antibody.entries
        guilty = next(e for e in entries if shape(e.frame) == (b"NOTE", b"bad", FATAL.encode()))
        point = rig.antibody.points[0]
        wrong = await prove(rig.antibody.snapshots, point, entries, [entries[3]], entries[-1])
        good = await prove(rig.antibody.snapshots, point, entries, [guilty], entries[-1])
        assert not wrong["proven"] and wrong["crashes_without_it"] == 5 and good["proven"], (wrong, good)
        return "an innocent request is not proven, the guilty one is"


async def test_points_stay_while_traced():
    class Watched(Processes):
        removed = []

        async def remove(self, snapshot):
            self.removed.append(snapshot)

    async with Rig(snapshots=Watched(NOTES, Rig.port + 3, notes_arguments), trace={"watch": False}) as rig:
        client = await rig.client()
        await client.ask("NOTE", "bad", FATAL)
        old = [await rig.antibody.take() for _ in range(5)]
        await client.ask("SUM", "bad")
        for _ in range(12):         # pushes the old ones out while they are in use
            await client.ask("INCR", "n")
            await rig.antibody.take()
        pushed = [p for p in old if p.dropped]
        early = [p for p in pushed if any(p.snapshot is s for s in Watched.removed)]
        assert rig.count("cause found") == 0, "the trace was over too soon to tell"
        assert pushed and not early, (len(pushed), len(early))
        assert (await traced(rig))["what"] == "cause found"
        await asyncio.sleep(0.05)
        assert all(any(p.snapshot is s for s in Watched.removed) for p in pushed)
        return f"{len(pushed)} points pushed out during the trace, removed only after it"


async def test_batches():
    requests = [Request(n, b"x" * (1 + n * 37 % 900)) for n in range(1000)]
    single = requests[300:310] + [requests[-1]]
    plan = batches(requests, single)
    assert [r for b in plan for r in b] == requests and all([r] in plan for r in single)
    assert all(len(b) <= 256 and sum(len(r.frame) for r in b) <= 8192 for b in plan)
    return f"1000 requests in {len(plan)} batches, in order, 11 of them alone"


async def main():
    Rig.port = int(os.environ.get("PORT", 7700))
    subprocess.run([os.environ.get("CC", "cc"), "-g", "-O0", "-U_FORTIFY_SOURCE", "-Wall", "-Werror",
                    os.path.join(HERE, "notes.c"), "-o", NOTES], check=True)
    failed = await test_points.run_all(globals(), sys.argv[1:])
    os.unlink(NOTES)
    sys.exit(bool(failed))


if __name__ == "__main__":
    asyncio.run(main())
