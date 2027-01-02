#!/usr/bin/env python3
"""Record and Recover on virtual machines. Needs a cluster: see .github/workflows/machines.yml.

    python3 test_machines.py WHAT RESULT.json      with ./notes built by: gcc -static-pie -g -O0 -U_FORTIFY_SOURCE

Each `on_...` below is one WHAT. The result is written also when a check fails, and then says which.
"""
import asyncio
import contextlib
import faulthandler
import json
import os
import platform
import secrets
import signal
import statistics
import subprocess
import sys
import tempfile
import time
import traceback

import virtax

import test_cleanse as cleanse
import test_immunise as rules
import test_points as points
import test_real as real
import test_stress as stress
import test_trace as traces
from datetime import timedelta

from machines import PORT, Machine, Machines
from snapshots import Died, Processes, Server, notes_arguments, redis_arguments
from test_antibody import Client, Rig, say
from test_points import BLOCKED, FATAL, Spoiled, bulk

HERE = os.path.dirname(os.path.abspath(__file__))
EVERY = 10      # seconds between points
KEEP = 300      # seconds that points, and the log back to the oldest, are kept in the hour of load


def machines(kind):
    if kind == "notes":
        return Machines.notes(os.path.join(HERE, "notes"))
    return Machines.redis({"hrandfield": "7.0.7", "7.0.7": "7.0.7", "7.0.8": "7.0.8"}.get(kind, "8.0"))


def spread(values):
    values = sorted(values)
    return {"count": len(values), "median": round(statistics.median(values), 4), "min": round(values[0], 4),
            "max": round(values[-1], 4)} if values else None


def pauses(events):
    """How long each point held requests up. A point that is due while the server is being recovered waits for that
    first, which is no cost of the point, so the wait for open requests stands on its own."""
    later = [e for e in events if e["what"] == "point"][1:]     # the first is taken before any client is there
    return {"pause_per_capture_seconds": spread([e["held"] - e["until_quiet"] for e in later]),
            "before_it_until_no_request_was_open_seconds": spread([e["until_quiet"] for e in later])}


async def on_first(result):
    """One client, one crash, one recovery, through the program itself and not from inside it."""
    program = await asyncio.create_subprocess_exec(
        sys.executable, os.path.join(HERE, "antibody.py"), "--machines", "--server", "notes", "--every", "2",
        "--binary", os.path.join(HERE, "notes"), "--log", os.path.join(tempfile.mkdtemp(), "first.log"),
        stdout=asyncio.subprocess.PIPE)
    events = result["events"] = []

    async def until(what):
        async for line in program.stdout:
            events.append(json.loads(line))
            print(line.decode().strip(), flush=True)
            if what(events[-1]):
                return events[-1]
        raise RuntimeError("antibody ended")

    try:
        await asyncio.wait_for(until(lambda e: e["what"] == "point"), 90)
        client = await Client().open(7000)
        for n in range(1, 51):
            assert await client.ask("INCR", "n") == b":%d\r\n" % n
        point = await asyncio.wait_for(until(lambda e: e["what"] == "point" and e["position"] == 50), 20)
        for n in range(51, 61):
            assert await client.ask("INCR", "n") == b":%d\r\n" % n
        assert await client.ask("NOTE", "bad", FATAL) == b"+OK\r\n"
        began = time.monotonic()
        assert await client.ask("SUM", "bad") == BLOCKED
        result["client_waited_seconds"] = round(time.monotonic() - began, 3)
        back = await asyncio.wait_for(until(lambda e: e["what"] == "recovered"), 5)
        assert await client.ask("GET", "n") == bulk(60) and await client.ask("GET", "bad") == bulk(FATAL)
        assert await client.ask("INCR", "n") == b":61\r\n"
        assert back["triggers"] == ["SUM bad"] and back["confirmed"] == 61, back
        assert back["point"] >= point["position"] and back["replayed"] == 61 - back["point"], back
        result["recovery"] = back
    finally:
        program.send_signal(signal.SIGTERM)
        rest = await program.stdout.read()
        result["exit_code"] = await program.wait()
        print(rest.decode())
    async with virtax.AsyncClient() as cluster:
        result["left_behind"] = {"machines": len(await cluster.machine.list()),
                                 "points": len(await cluster.point.list()), "disks": len(await cluster.disk.list())}
    assert result["exit_code"] == 0 and not any(result["left_behind"].values()), result


async def on_hold(result):
    """Does each point hold exactly the requests before its position in the log?"""
    for name, early in ("held_until_ready", False), ("control_released_when_the_call_returns", True):
        async with Rig(snapshots=machines("notes"), release_early=early) as rig:
            antibody, stop, off = rig.antibody, asyncio.Event(), []

            async def one():
                client = await rig.client()
                while not stop.is_set():
                    assert (await client.ask("INCR", "n"))[:1] == b":"

            clients = [asyncio.create_task(one()) for _ in range(20)]
            await asyncio.sleep(0.5)
            began = time.monotonic()
            for _ in range(60):
                point = await antibody.take()
                assert point, antibody.events[-1]
                wanted = sum(b"INCR" in e.frame for e in antibody.entries[:point.position])
                server = await antibody.snapshots.fork(point.snapshot)
                got = await server.ask(say("GET", "n"))
                await server.end()
                off.append(int(got.split(b"\r\n")[1]) - wanted)
            took = time.monotonic() - began
            stop.set()
            await asyncio.gather(*clients)
            taken = [e for e in antibody.events if e["what"] == "point"][1:]
            result[name] = {
                "points": len(off), "points_whose_counter_differs_from_the_log": sum(o != 0 for o in off),
                "counter_minus_log": off, "clients": 20,
                "requests_per_second_meanwhile": round(len(antibody.entries) / took),
                "points_at_which_requests_were_waiting": sum(e["waiting"] > 0 for e in taken),
                **pauses(antibody.events)}
    held = result["held_until_ready"]
    assert held["points_whose_counter_differs_from_the_log"] == 0
    assert held["points_at_which_requests_were_waiting"] >= 50, "the test has to press on the hold"


async def on_cases(result):
    result["corrupted_before_the_point"] = await points.corrupted_before_the_point(Rig(snapshots=machines("notes")))
    for bad in 3, 4:
        result[f"{bad}_damaged_points"] = await points.steps_back(Rig(snapshots=Spoiled(machines("notes"), bad)), bad)
    result["control_a_changed_reply"] = await points.changed_reply_stops_it(Rig(snapshots=machines("notes")))
    result["control_without_the_block"] = await points.without_the_block_it_dies_each_time(
        Rig(snapshots=machines("notes"), blocking=False))


async def crashes(result, kind, every_seconds):
    async with Rig(snapshots=machines(kind), every=EVERY) as rig:
        async def pool():
            return sum(v.used for v in (await rig.antibody.snapshots.client.cluster.pool()).volumes) // virtax.MiB

        before = await pool()
        try:
            said = await points.crash_rounds(rig, kind, 20, every_seconds)
        except BaseException:
            result["events"] = rig.antibody.events
            raise
        result["pool_mib_used_before_and_after"] = [before, await pool()]
        result["summary"] = {
            "recovery_seconds": spread([r["seconds"] for r in said["rounds"]]),
            "replayed": spread([r["replayed"] for r in said["rounds"]]),
            "rounds_with_the_corruption_inside_the_point": sum(r["corrupted_before_the_point"] for r in said["rounds"]),
            **pauses(rig.antibody.events)}
        result.update(said)


async def on_crashes_notes(result):
    await crashes(result, "notes", 3)       # up to 3 s until the corruption, and up to 3 s more until the crash


async def on_crashes_redis(result):
    await crashes(result, "redis", 6)


async def on_crashes_hrandfield(result):
    """The official image of Redis 7.0.7, stopped by CVE-2023-22458 as Redis's own regression test does it."""
    await crashes(result, "hrandfield", 6)


def real_rig(kind, shared):
    """Rigs for `real.whole`: the traced one is the one that makes rules."""
    if kind == "first":
        return Rig(snapshots=machines("7.0.7"), trace={}, rules=shared)
    return Rig(snapshots=machines("7.0.8" if kind == "fixed" else "7.0.7"), rules=shared)


async def on_real_immune(result, part="1"):
    """From Redis's own regression test to a rule, three others of the build protected, and the controls."""
    seed = f"{os.environ.get('GITHUB_RUN_ID')}-real-{part}"
    rule = await real.whole(real_rig, seed, result)
    result["controls"] = await real.controls(real_rig, seed, rule)


def code():
    """antibody.py and every module of this directory that it loads, found by loading it, and watcher.py for gdb."""
    found = subprocess.run([sys.executable, "-c", "import sys, antibody; print('\\n'.join(m.__file__ for m in "
                            "list(sys.modules.values()) if getattr(m, '__file__', None)))"], cwd=HERE,
                           capture_output=True, text=True, check=True).stdout.split()
    return sorted({os.path.basename(f) for f in found if os.path.dirname(os.path.abspath(f)) == HERE} | {"watcher.py"})


class Inside:
    """antibody.py in a machine of its own, and what it says."""

    def __init__(self, shop, machine, *options, key):
        self.shop, self.machine, self.options, self.key, self.events, self.noise = shop, machine, options, key, [], []

    async def __aenter__(self):
        # Without address randomisation, as on any computer where Trace runs servers as processes.
        self.running = await self.shop.client.inside.exec(
            self.machine, ["setarch", "-R", "python3", "/app/antibody.py", "--server", "notes", "--binary", "/notes",
                           "--host", "0.0.0.0", "--log", "/tmp/antibody.log", *self.options],
            env={"ANTIBODY_RULES_KEY": self.key, "PYTHONUNBUFFERED": "1"}, timeout=timedelta(minutes=30))
        self.listening = asyncio.create_task(self.listen())
        return self

    async def listen(self):
        rest = b""
        async for said in self.running:
            if isinstance(said, (virtax.Output, virtax.Errors)):
                *lines, rest = (rest + said.bytes).split(b"\n")
                for line in lines:
                    try:
                        self.events.append(json.loads(line))
                    except ValueError:
                        self.noise.append(line.decode(errors="replace"))

    async def until(self, what, seconds, count=1):
        async with asyncio.timeout(seconds):
            while len(found := [e for e in self.events if e["what"] in what]) < count:
                assert not self.listening.done(), f"antibody ended: {self.noise[-10:]}"
                await asyncio.sleep(0.05)
        return found[count - 1]

    async def __aexit__(self, *_):
        self.listening.cancel()
        await asyncio.gather(self.listening, return_exceptions=True)


async def on_rules_network(result):
    """Two proxies on two machines. The one whose server crashes makes a rule and serves it, signed; the other one takes
    it over their network, and takes no rule that is not signed with the shared key."""
    files = [(f"/app/{name}", open(os.path.join(HERE, name), "rb").read()) for name in code()]
    files.append(("/notes.c", open(os.path.join(HERE, "notes.c"), "rb").read()))
    shop = Machines(virtax.AsyncClient(), "docker.io/library/debian:13", [], files, memory=1024 * virtax.MiB,
                    packages=("python3", "gdb", "gcc", "libc6-dev"),
                    build=("gcc", "-g", "-O0", "-U_FORTIFY_SOURCE", "/notes.c", "-o", "/notes"))
    key = secrets.token_hex(24)
    try:
        await shop.join_network()
        base = await shop.prepare()
        one, two = [await shop.machine(await shop.client.image.point(base)) for _ in "12"]
        address = next(d.address for d in one.shape.devices if isinstance(d, virtax.NetDevice))
        result["machines"] = {"one": one.id, "two": two.id, "address_of_one": str(address)}
        async with Inside(shop, one, "--trace", "--every", "1", "--rules", "/rules", "--serve-rules", "7070",
                          key=key) as first, \
                Inside(shop, two, "--rules", f"http://{address}:7070", key=key) as second:
            try:
                await asyncio.gather(first.until(["point"], 60), second.until(["point"], 60))
                here, there = await Machine(shop, one).open(), await Machine(shop, two).open()
                assert await here.ask(say("NOTE", "witness", "1 2")) == b"+OK\r\n"
                for n in range(30):
                    await here.ask(say("INCR", "n"))
                await first.until(["point"], 10, 2)
                assert await here.ask(say("NOTE", "bad", FATAL)) == b"+OK\r\n"
                for n in range(30):
                    await here.ask(say("INCR", "n"))
                assert await here.ask(say("SUM", "bad")) == BLOCKED
                made = await first.until(["rule made", "no rule"], 300)
                assert made["what"] == "rule made", made
                taken = await second.until(["rule taken"], 15)
                died = next(e for e in first.events if e["what"] == "died")
                result["rule"] = made["rule"]
                result["seconds_from_the_crash"] = {"rule_made": round(made["at"] - died["at"], 2),
                                                    "taken_on_the_other_machine": round(taken["at"] - died["at"], 2)}
                assert b"is refused" in await there.ask(say("nOtE", "k", "x" * 40))
                assert await there.ask(say("NOTE", "k", "1 2 3")) == b"+OK\r\n"
                # Forged rules, left where the first proxy serves from: the second one has to turn them down.
                other = {"build": made["build"], "command": "SET", "words": 3, "argument": 2, "longest": 0}
                forged = {"unsigned.json": json.dumps(other),
                          "another_key.json": json.dumps({"rule": other, "signature": "0" * 64})}
                for name, text in forged.items():
                    await shop.client.fs.write(one, f"/rules/{name}", text.encode())
                await second.until(["not a rule"], 15, len(forged))
                refused = [e for e in second.events if e["what"] == "not a rule"]
                assert sorted(e["file"] for e in refused) == sorted(forged), refused
                assert await there.ask(say("SET", "k", "v")) == b"+OK\r\n", "a forged rule was taken"
                assert not [e for e in second.events if e["what"] == "rule taken" and "SET" in e["rule"]]
                result["forged"] = {e["file"]: e["why"] for e in refused}
                result["other_server_crashed"] = any(e["what"] == "died" for e in second.events)
                assert not result["other_server_crashed"]
                await here.hang_up()
                await there.hang_up()
            finally:
                result["first_said"] = [{k: v for k, v in e.items() if k not in ("tried", "replays")} for e in first.events]
                result["second_said"], result["noise"] = second.events, (first.noise + second.noise)[-20:]
    finally:
        await shop.close()


async def on_soak(result, minutes=60, clients=100):
    """An hour of 100 clients writing without a pause, a point every 10 s, and a crash at the end. Each minute: memory,
    the log, the pool, points, pauses and answers. Keys are used again and again, so the server's own data stays the
    same size and whatever grows is Antibody's or the cluster's."""
    async with Rig(snapshots=machines("notes"), every=EVERY, forget=KEEP) as rig:
        antibody, stop, clock = rig.antibody, asyncio.Event(), time.monotonic
        now = {"requests": 0, "wrong": 0, "slowest": 0.0, "examples": []}
        last = {}

        async def one(name):
            client, step = await rig.client(), 0
            while not stop.is_set():
                step += 1
                for said, right in ((("INCR", f"n:{name}"), b":%d\r\n" % step),
                                    (("SET", f"v:{name}:{step % 100}", f"{name}-{step}"), b"+OK\r\n")):
                    began = clock()
                    got = await client.ask(*said)
                    now["slowest"] = max(now["slowest"], clock() - began)
                    now["requests"] += 1
                    if got != right:
                        now["wrong"] += 1
                        now["examples"] = (now["examples"] + [[said, got.decode("latin1")[:60]]])[:5]
                last[name] = step

        async def pool():
            return sum(v.used for v in (await antibody.snapshots.client.cluster.pool()).volumes) // virtax.MiB

        async def inside():
            code, said = await antibody.snapshots.run(antibody.server.machine, "sh", "-c",
                "for p in /proc/[0-9]*; do [ \"$(readlink $p/exe)\" = /notes ] && grep VmRSS $p/status; done; "
                "grep MemAvailable /proc/meminfo")
            return [int(line.split()[1]) // 1024 for line in said.splitlines()] if code == 0 else said

        def rss():
            with open("/proc/self/status") as file:
                return next(int(line.split()[1]) // 1024 for line in file if line.startswith("VmRSS"))

        running = [asyncio.create_task(one(n)) for n in range(clients)]
        began, samples, counted = clock(), [], 0
        result["clients"], result["keep_seconds"] = clients, KEEP
        result["samples"] = samples
        try:
            for minute in range(1, minutes + 1):
                await asyncio.sleep(max(0, began + 60 * minute - clock()))
                points = [e for e in antibody.events if e["what"] == "point" and e["at"] > time.time() - 60]
                server_mib, available_mib = (await inside() + [None, None])[:2]
                samples.append({
                    "minute": minute, "requests_per_second": round((now["requests"] - counted) / 60),
                    "requests_in_all": len(antibody.entries), "requests_kept": len(antibody.entries.kept),
                    "proxy_and_clients_rss_mib": rss(), "log_file_mib": os.path.getsize(rig.log) // 2**20,
                    "pool_used_mib": await pool(), "points_kept": len(antibody.points),
                    "points_on_the_cluster": len(await antibody.snapshots.client.point.list(tags=[antibody.snapshots.tag])),
                    "pause_per_point_max_seconds": max((e["held"] - e["until_quiet"] for e in points), default=None),
                    "server_rss_mib": server_mib, "machine_available_mib": available_mib,
                    "wrong_so_far": now["wrong"], "slowest_answer_seconds": round(now["slowest"], 3)})
                counted, now["slowest"] = now["requests"], 0.0
                print(json.dumps(samples[-1]), flush=True)
            client = await rig.client()
            assert await client.ask("NOTE", "bad", FATAL) == b"+OK\r\n"
            crash = clock()
            answer = await client.ask("SUM", "bad")
            assert answer == BLOCKED, answer
            result["crash_after_the_hour"] = {"client_waited_seconds": round(clock() - crash, 3),
                                              **{k: v for k, v in points_last(rig).items() if k != "triggers"}}
        finally:
            stop.set()
            await asyncio.gather(*running, return_exceptions=True)
        client, wrong = await rig.client(), 0
        for name, step in last.items():
            wrong += await client.ask("GET", f"n:{name}") != bulk(step)
            for back in range(max(1, step - 99), step + 1):
                wrong += await client.ask("GET", f"v:{name}:{back % 100}") != bulk(f"{name}-{back}")
        result["read_back"] = {"values": sum(min(100, s) + 1 for s in last.values()), "wrong": wrong}
        result["forgot"] = [e for e in antibody.events if e["what"] == "forgot"][-3:]
        result["answers"] = {"requests": now["requests"], "wrong": now["wrong"], "examples": now["examples"]}
        assert not wrong and not now["wrong"] and len(last) == clients


def points_last(rig):
    return [e for e in rig.antibody.events if e["what"] == "recovered"][-1]


async def on_stress_three(result):
    """Three bad notes in the log at once, with Trace, rules and Cleanse on, and 100 clients writing."""
    with tempfile.TemporaryDirectory() as shared:
        async with tracing_rigs(result) as rig:
            made = rig()
            made.antibody.cleansing, made.antibody.shelf, made.antibody.every = True, rules.Shelf(shared), EVERY
            result.update(await stress.three_at_once(made))


async def on_stress_twenty(result):
    """Twenty different requests that stop Redis 7.0.7, with Trace, rules and Cleanse on, and 100 clients writing."""
    with tempfile.TemporaryDirectory() as shared:
        rig = Rig(snapshots=machines("7.0.7"), trace={}, rules=shared, cleanse=True, every=EVERY)
        try:
            result.update(await stress.twenty_stops(rig, seed=os.environ.get("GITHUB_RUN_ID")))
        finally:
            result["events"] = [{k: v for k, v in e.items() if k not in ("tried", "replays", "points")}
                                for e in rig.antibody.events if e["what"] != "point"]


async def on_disk(result):
    """What the kernel in the machine wrote to its disks, during load and points, and around a crash."""
    async def written(snapshots, machine):
        code, said = await snapshots.run(machine, "sh", "-c", "sync; cat /proc/diskstats")
        assert code == 0, said
        rows = [line.split() for line in said.splitlines()]
        assert rows, "no disks to look at"
        return {"writes": sum(int(r[7]) for r in rows), "sectors": sum(int(r[9]) for r in rows)}

    def grown(before, after):
        return {k: after[k] - before[k] for k in before}

    for kind in "notes", "redis":
        async with Rig(snapshots=machines(kind)) as rig:
            snapshots, live = rig.antibody.snapshots, rig.antibody.server.machine
            # What setting it up left to write: until two looks 2 s apart find no more sectors written, or 30 s.
            began, then = time.monotonic(), await written(snapshots, live)
            while time.monotonic() - began < 30:
                await asyncio.sleep(2)
                now = await written(snapshots, live)
                if now["sectors"] == then["sectors"]:
                    break
                then = now
            settled = round(time.monotonic() - began, 1)
            before = await written(snapshots, live)
            await asyncio.sleep(2)
            # The control for the look itself: its `sync` makes the disk flush, which counts as a write of 0 sectors.
            quiet = grown(before, await written(snapshots, live))
            before, stop = await written(snapshots, live), asyncio.Event()

            async def one(name):
                client, step = await rig.client(), 0
                while not stop.is_set():
                    step += 1
                    assert await client.ask("SET", f"{name}:{step}", "x" * 100) == b"+OK\r\n"

            clients = [asyncio.create_task(one(n)) for n in range(20)]
            for _ in range(3):
                await asyncio.sleep(4)
                point = await rig.antibody.take()
            stop.set()
            await asyncio.gather(*clients)
            during = grown(before, await written(snapshots, live))
            # A crash, looked at in the machine it happened in: recovery would throw that one away.
            server = await snapshots.fork(point.snapshot)
            before = await written(snapshots, server.machine)
            try:
                if kind == "notes":
                    await server.ask(say("NOTE", "bad", FATAL))
                    await server.ask(say("SUM", "bad"))
                else:
                    await server.ask(say("DEBUG", "SEGFAULT"))
                raise AssertionError("it survived")
            except Died:
                pass
            await asyncio.sleep(1)
            crash = grown(before, await written(snapshots, server.machine))
            code, _ = await snapshots.run(server.machine, "sh", "-c", "echo control > /written; sync")
            control = grown(before, await written(snapshots, server.machine))
            await server.end()
            result[kind] = {"requests": len(rig.antibody.entries), "setting_up_went_quiet_after_seconds": settled,
                            "control_nothing_between_two_looks": quiet,
                            "during_load_and_3_points": during,
                            "around_a_crash": crash, "control_after_writing_one_file": control}
    for kind in "notes", "redis":
        assert result[kind]["control_after_writing_one_file"]["writes"] > 0, "the counter does not see writes"
        for when in "during_load_and_3_points", "around_a_crash":
            assert result[kind][when] == result[kind]["control_nothing_between_two_looks"], result[kind]
            assert result[kind][when]["sectors"] == 0, result[kind]


async def on_trace_first(result):
    """From a live crash to the request and the line, through the program itself. It is told nothing but the crash."""
    program = await asyncio.create_subprocess_exec(
        sys.executable, os.path.join(HERE, "antibody.py"), "--machines", "--trace", "--server", "notes",
        "--binary", os.path.join(HERE, "notes"), "--every", "2",
        "--log", os.path.join(tempfile.mkdtemp(), "first.log"), stdout=asyncio.subprocess.PIPE)
    events = result["events"] = []

    async def until(what, seconds):
        async with asyncio.timeout(seconds):
            async for line in program.stdout:
                events.append(json.loads(line))
                print(line.decode().strip(), flush=True)
                if events[-1]["what"] in what:
                    return events[-1]
        raise RuntimeError("antibody ended")

    try:
        await until(["point"], 200)
        client = await Client().open(7000)
        for n in range(40):
            assert await client.ask("NOTE", f"k{n % 9}", f"{n} {n}") == b"+OK\r\n"
        await until(["point"], 20)
        assert await client.ask("NOTE", "shopping", "12 eggs, 3 loaves of bread and 1 cake") == b"+OK\r\n"
        for n in range(40):
            assert await client.ask("INCR", "n") == b":%d\r\n" % (n + 1)
        await until(["point"], 20)
        assert await client.ask("SUM", "k1") == b":74\r\n"
        assert await client.ask("SUM", "shopping") == BLOCKED
        assert await client.ask("INCR", "n") == b":41\r\n"
        cause = await until(traces.ENDS, 100)
        assert cause["what"] == "cause found" and cause["said"][0].startswith("NOTE shopping"), cause
        assert cause["line"] == traces.PLANTED and cause["prove"]["proven"], cause
        result["cause"] = cause
    finally:
        program.send_signal(signal.SIGTERM)
        await program.stdout.read()
        result["exit_code"] = await program.wait()
    async with virtax.AsyncClient() as cluster:
        result["left_behind"] = {"machines": len(await cluster.machine.list()),
                                 "points": len(await cluster.point.list()), "disks": len(await cluster.disk.list())}
    assert result["exit_code"] == 0 and not any(result["left_behind"].values()), result


@contextlib.asynccontextmanager
async def tracing_rigs(result):
    """Makes rigs with gdb in their machines. It is installed once, and a rig that fails leaves its events behind."""
    shop, made = Machines.notes(os.path.join(HERE, "notes"), gdb=True), []

    def rig(binary="notes", **options):
        made.append(Rig(snapshots=Machines.notes(os.path.join(HERE, binary), base=shop.base), trace=options))
        return made[-1]

    try:
        began = time.monotonic()
        shop.base = await shop.prepare()
        result["installing_gdb_seconds"] = round(time.monotonic() - began, 1)
        yield rig
    except BaseException:
        events = made[-1].antibody.events if made else []
        result["events"] = [{k: v for k, v in e.items() if k not in ("tried", "replays")}
                            for e in events if e["what"] != "point"][-60:] + events[-3:]
        raise
    finally:
        await shop.close()


async def on_trace_runs(result, part):
    """Five of the 20 random runs. The seeds come from the run of the workflow, so nobody has picked them."""
    result["runs"] = []
    async with tracing_rigs(result) as rig:
        for n in range(5):
            options = {"one_by_one": 0} if n % 2 else {}        # every other one in two passes, as for a long replay
            result["runs"].append(await traces.random_run(
                rig(**options), f"{os.environ.get('GITHUB_RUN_ID')}-{part}-{n}", older=n < 2))
    result["needed_an_older_point"] = sum(r["needed_an_older_point"] for r in result["runs"])
    assert result["needed_an_older_point"] >= 2


async def on_trace_edges(result):
    async with tracing_rigs(result) as rig:
        result["note_bytes"] = await traces.edges(rig())


async def on_trace_controls(result):
    async with tracing_rigs(result) as rig:
        result["kill_9_during_a_request"] = await traces.killed_from_outside(rig())
        subprocess.run(["strip", "-o", os.path.join(HERE, "notes-stripped"), os.path.join(HERE, "notes")], check=True)
        cold = rig("notes-stripped")
        result["the_trail_goes_cold"] = await traces.random_run(cold, "cold", True, "leaving requests out")
        result["the_trail_goes_cold"]["why"] = [
            e["trail_went_cold"] for e in cold.antibody.events if e["what"] == "cause found"][0]
        result["leaving_requests_out_alone"] = await traces.random_run(
            rig(watch=False), "alone", True, "leaving requests out")
        result["notes_of_200_bytes"], result["of_which_never_crashed"] = await traces.three_that_crash(rig)
    result["redis_debug_segfault"] = await traces.redis_segfault(Rig(snapshots=machines("redis"), trace={}))


async def on_trace_long(result):
    async with tracing_rigs(result) as rig:
        result.update(await traces.long_replay(rig(), 50_000))


async def on_trace_outside(result, cpus="1"):
    """Stage 4: Trace with no gdb in the machines. The crash is read from a core file here, and the last write is caught
    by a watchpoint that the VMM sets from outside the machine, asked through the API (machine.watchpoint, virtax/patches).
    The control: when the VMM is never told of the address, no write is seen, and Trace has to leave requests out.
    trace-outside-2 runs it in machines of two processors: the VMM sets the breakpoints on each."""
    import outside

    def rig(**options):
        return Rig(snapshots=Machines.notes(os.path.join(HERE, "notes"), cpus=int(cpus)),
                   trace={"outside": True, **options})

    probe = Machines.notes(os.path.join(HERE, "notes"), cpus=int(cpus))
    try:
        await probe.join_network()
        machine = await probe.bare()
        result["gdb_in_the_machines"] = (await probe.run(machine, "sh", "-c", "command -v gdb"))[0] == 0
        result["prlimit_in_the_machines"] = (await probe.run(machine, "prlimit", "--version"))[0] == 0
        result["processors_in_the_machines"] = int((await probe.run(machine, "nproc"))[1])
    finally:
        await probe.close()
    assert not result["gdb_in_the_machines"] and result["processors_in_the_machines"] == int(cpus), result
    result["runs"] = []
    for n in range(3):
        made = rig()
        try:
            run = await traces.random_run(made, f"{os.environ.get('GITHUB_RUN_ID')}-outside-{n}", older=n < 2)
        except BaseException:
            result["events"] = [{k: v for k, v in e.items() if k not in ("tried",)}
                                for e in made.antibody.events if e["what"] != "point"][-20:]
            raise
        run["watched_by"] = sorted({r.get("by") for r in run["replays"] if "address" in r} - {None})
        run["last_write_on_processor"] = [r["last_write"]["cpu"] for r in run["replays"] if "last_write" in r]
        assert run["watched_by"] == ["the VMM, through the API"], run["replays"]
        result["runs"].append(run)
    outside.ARM = False
    try:
        cold = rig()
        result["control_no_watch"] = await traces.random_run(cold, "outside-control", True, "leaving requests out")
        result["control_no_watch"]["why"] = [
            e["trail_went_cold"] for e in cold.antibody.events if e["what"] == "cause found"][0]
    finally:
        outside.ARM = True


async def on_watch_trace(result, how="outside"):
    """Gate 3: 20 random runs of the planted bug, traced with the API's machine.watchpoint and no gdb in the machines
    (outside), or with gdb inside them (gdb), on the same cluster. Each run plants the bad note at a random place and
    crashes later; the seeds come from the workflow's run. A run counts as right when Trace names the planted request
    and notes.c line 82, which the test knows and Trace does not."""
    result["runs"], times = [], []
    if how == "outside":
        def rig(**options):
            return Rig(snapshots=Machines.notes(os.path.join(HERE, "notes")), trace={"outside": True, **options})
        for n in range(20):
            try:
                run = await traces.random_run(rig(), f"{os.environ.get('GITHUB_RUN_ID')}-watch-{n}", older=n < 4)
            except Exception as failed:     # a failure, written down as one
                result["runs"].append({"failed": f"{type(failed).__name__}: {str(failed)[:300]}"})
                continue
            run["watched_by"] = sorted({r.get("by") for r in run["replays"] if "address" in r} - {None})
            result["runs"].append(run)
    else:
        async with tracing_rigs(result) as rig:
            for n in range(20):
                try:
                    run = await traces.random_run(rig(), f"{os.environ.get('GITHUB_RUN_ID')}-watch-{n}", older=n < 4)
                except Exception as failed:
                    result["runs"].append({"failed": f"{type(failed).__name__}: {str(failed)[:300]}"})
                    continue
                result["runs"].append(run)
    right = [r for r in result["runs"] if "failed" not in r]
    result["right"] = len(right)
    result["median_seconds"] = statistics.median(r["seconds"] for r in right) if right else None
    result["methods"] = sorted({r.get("method") for r in right} - {None})


async def on_watch_trace_outside(result):
    await on_watch_trace(result, "outside")


async def on_watch_trace_gdb(result):
    await on_watch_trace(result, "gdb")


async def on_watch_rate(result):
    """Gate 3: a busy notes server, clients in a second machine: requests per second with no watch, and with a watch
    armed through the API on an address that nothing writes (a constant of the program), so never hit."""
    snapshots = Machines.notes(os.path.join(HERE, "notes"))
    await snapshots.join_network()
    server = await snapshots.start()
    try:
        pid = int((await snapshots.run(server.machine, "sh", "-c", "pidof notes || pgrep -x notes"))[1].split()[0])
        maps = (await snapshots.run(server.machine, "cat", f"/proc/{pid}/maps"))[1]
        base = int(next(l for l in maps.splitlines() if l.rstrip().endswith("/notes")).split("-")[0], 16)
        symbols = subprocess.run(["nm", os.path.join(HERE, "notes")], capture_output=True, text=True).stdout
        constant = next(int(l.split()[0], 16) for l in symbols.splitlines() if l.split()[1:2] == ["R"])
        address = (base + constant) & ~7
        result["watched"] = {"address": hex(address), "what": "a constant of notes (.rodata), never written"}
        for name in ("no_watch_1", "armed_not_hit", "no_watch_2"):
            if name == "armed_not_hit":
                stream = await snapshots.client.machine.watchpoint(server.machine, virtax.WatchPoint(address=address))
                result["armed"] = str(await anext(stream))
            result[name] = await load_from_a_machine(snapshots, server.machine, 20)
            if name == "armed_not_hit":
                await stream.aclose()
    finally:
        await server.end()
        await snapshots.close()


def maker(rig):
    """Rigs for `rules.whole`: gdb only where a crash is traced, and the fixed build in one."""
    def make(kind, shared):
        if kind == "first":
            made = rig()
            made.antibody.shelf = rules.Shelf(shared)
            return made
        return Rig(snapshots=Machines.notes(os.path.join(HERE, "notes-fixed" if kind == "fixed" else "notes")),
                   rules=shared)
    return make


async def on_immune_servers(result, part="1"):
    async with tracing_rigs(result) as rig:
        result.update(await rules.whole(maker(rig), f"{os.environ.get('GITHUB_RUN_ID')}-{part}"))


async def on_immune_controls(result):
    with tempfile.TemporaryDirectory() as shared:
        async with tracing_rigs(result) as rig:
            result["the_log_is_checked"] = await rules.refuses_a_harmless_one(maker(rig)("first", shared))
        result["redis_debug_segfault"] = await rules.no_case_no_rule(
            Rig(snapshots=machines("redis"), trace={}, rules=shared))


async def on_cleanse_clients(result):
    async with tracing_rigs(result) as rig:
        made = rig()
        made.antibody.cleansing = True
        result.update(await cleanse.throughout(made))
        result["pauses_for_points"] = pauses(made.antibody.events)


async def on_everything_clients(result, _=None):
    """The same with Immunise before Cleanse, so the clients write for longer until the switch."""
    with tempfile.TemporaryDirectory() as shared:
        async with tracing_rigs(result) as rig:
            made = rig()
            made.antibody.cleansing, made.antibody.shelf = True, rules.Shelf(shared)
            result.update(await cleanse.throughout(made))


class Program:
    """antibody.py itself, and what it says."""

    def __init__(self, port, *options):
        self.port, self.options, self.events = port, options, []

    async def __aenter__(self):
        self.process = await asyncio.create_subprocess_exec(
            sys.executable, os.path.join(HERE, "antibody.py"), "--machines", "--server", "notes", "--binary",
            os.path.join(HERE, "notes"), "--port", str(self.port), "--log", tempfile.mktemp(), *self.options,
            stdout=asyncio.subprocess.PIPE)
        self.listening = asyncio.create_task(self.listen())
        return self

    async def listen(self):
        async for line in self.process.stdout:
            self.events.append(json.loads(line))
            print(self.port, line.decode().strip()[:600], flush=True)

    async def until(self, what, seconds, count=1):
        async with asyncio.timeout(seconds):
            while len(found := [e for e in self.events if e["what"] in what]) < count:
                assert self.process.returncode is None, "antibody ended"
                await asyncio.sleep(0.02)
        return found[count - 1]

    async def __aexit__(self, *_):
        self.process.send_signal(signal.SIGTERM)
        await self.process.wait()
        await self.listening


async def on_everything_program(result):
    """Two of the program itself, each with a server of its own. One crashes: it finds the cause, makes a rule, and
    takes the cause out. The other never crashes, and has the rule by then."""
    with tempfile.TemporaryDirectory() as shared:
        one = Program(7000, "--every", "2", "--trace", "--cleanse", "--rules", shared)
        two = Program(7100, "--rules", shared)
        async with one, two:
            try:
                await asyncio.gather(one.until(["point"], 200), two.until(["point"], 200))
                client, other = await Client().open(7000), await Client().open(7100)
                assert await client.ask("NOTE", "shopping", "12 eggs") == b"+OK\r\n"
                for n in range(40):
                    assert await client.ask("NOTE", f"k{n % 9}", f"{n} {n}") == b"+OK\r\n"
                await one.until(["point"], 20, 2)
                assert await client.ask("NOTE", "shopping", "12 eggs, 3 loaves of bread and 1 cake") == b"+OK\r\n"
                for n in range(40):
                    assert await client.ask("INCR", "n") == b":%d\r\n" % (n + 1)
                await one.until(["point"], 20, 3)
                assert await client.ask("SUM", "shopping") == BLOCKED
                end = await one.until(cleanse.ENDS, 200)
                assert end["what"] == "unblocked", end
                assert await client.ask("SUM", "shopping") == b":12\r\n" and await client.ask("GET", "n") == bulk(40)
                taken = await two.until(["rule taken"], 5)
                died = await one.until(["died"], 1)
                result["seconds_from_the_crash"] = {
                    what: round((await one.until([what], 1))["at"] - died["at"], 2)
                    for what in ("recovered", "cause found", "rule made", "cleansed", "unblocked")}
                result["seconds_from_the_crash"]["the other server is protected"] = round(taken["at"] - died["at"], 2)
                for each in client, other:
                    assert b"is refused" in await each.ask("note", "list", "6 apples, 3 pears and a melon")
                    assert await each.ask("NOTE", "list", "6 apples, 3 pears") == b"+OK\r\n"
                    assert await each.ask("SUM", "list") == b":9\r\n"
                assert not [e for e in two.events if e["what"] == "died"]
            finally:
                result["program_said"], result["other_said"] = one.events, two.events
        assert one.process.returncode == 0 and two.process.returncode == 0
    async with virtax.AsyncClient() as cluster:
        result["left_behind"] = {"machines": len(await cluster.machine.list()),
                                 "points": len(await cluster.point.list()), "disks": len(await cluster.disk.list())}
    assert not any(result["left_behind"].values()), result["left_behind"]


async def on_cleanse_controls(result):
    async with tracing_rigs(result) as rig:
        made = rig()
        made.antibody.cleansing = True
        result["another_reply_differs"] = await cleanse.not_if_a_reply_differs(made)
    result["without_cleanse"] = await cleanse.without_it(Rig(snapshots=machines("notes")))


async def load(host, port, seconds, clients=100):
    running = await asyncio.create_subprocess_exec(
        sys.executable, os.path.join(HERE, "load.py"), host, str(port), str(clients), str(seconds),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, errors = await running.communicate()
    if running.returncode:
        return {"failed": errors.decode().strip().splitlines()[-1]}
    return json.loads(out)


async def load_from_a_machine(snapshots, server, seconds, clients=100):
    """The clients in a second machine on the same network: plain TCP, with no tunnel and no proxy on the way."""
    client = snapshots.client
    address = next(d.address for d in server.shape.devices if isinstance(d, virtax.NetDevice))
    image = await client.image.oci("docker.io/library/python:3.13-slim", tags=[snapshots.tag])
    machine = await snapshots.machine(image, args=["sleep", "infinity"], memory=1024 * virtax.MiB, cpus=2)
    for name in "load.py", "snapshots.py":
        with open(os.path.join(HERE, name), "rb") as file:
            await client.fs.write(machine, f"/load/{name}", file.read())
    code, said = await snapshots.run(machine, "python3", "/load/load.py", str(address), str(PORT), str(clients),
                                     str(seconds))
    await snapshots.gone(machine)
    return json.loads(said) if code == 0 else {"failed": said.strip()[-300:]}


async def on_rate_processes(result):
    """What the proxy alone costs: servers and clients as processes on one computer, no machines and no tunnels."""
    Rig.port = 7600
    for kind, binary, arguments in (("notes", os.path.join(HERE, "notes"), notes_arguments),
                                    ("redis", "redis-server", redis_arguments)):
        server = await Server(binary, 7500, arguments).start()
        result[f"{kind}_without"] = await load("127.0.0.1", 7500, 8)
        await server.end()
        async with Rig(snapshots=Processes(binary, Rig.port + 3, arguments)) as rig:
            result[f"{kind}_with"] = await load("127.0.0.1", rig.at, 8)
    assert all(not r["wrong"] for r in result.values() if isinstance(r, dict) and "requests" in r)


async def rate(result, kind):
    """The same clients against the same kind of machine, with and without Antibody between them."""
    snapshots = machines(kind)
    server = await snapshots.start()

    async def relay(reader, writer):
        """Without Antibody: a tunnel for each client, and bytes passed on as they come."""
        far = await Machine(snapshots, server.machine).open()

        async def back():
            while data := await far.reader.read(65536):
                writer.write(data)
                await writer.drain()

        backwards = asyncio.create_task(back())
        with contextlib.suppress(OSError):
            while data := await reader.read(65536):
                far.writer.write(data)
                await far.writer.drain()
        backwards.cancel()
        await asyncio.gather(backwards, return_exceptions=True)
        await far.hang_up()
        writer.close()

    listener = await asyncio.start_server(relay, "127.0.0.1", 7050, backlog=4096)
    result["without_a_tunnel_for_each_client"] = await load("127.0.0.1", 7050, 10)
    listener.close()
    result["without_from_another_machine"] = await load_from_a_machine(snapshots, server.machine, 10)
    await server.end()
    await snapshots.close()
    for name, every, seconds in (("with_antibody_only_the_first_point", None, 10),
                                 (f"with_antibody_a_point_every_{EVERY}_s", EVERY, 25)):
        async with Rig(snapshots=machines(kind), every=every) as rig:
            result[name] = await load("127.0.0.1", rig.at, seconds)
            if every:
                result[name].update(pauses(rig.antibody.events))
    measured = [r for name, r in result.items() if name.startswith("with")]
    assert len(measured) == 4 and all("failed" not in r and not r["wrong"] for r in measured)


async def on_rate_notes(result):
    await rate(result, "notes")


async def on_rate_redis(result):
    await rate(result, "redis")


def main():
    what, path = sys.argv[1:]
    limit = {"real": 1500, "soak": 4500, "stress": 2400, "watch": 1400}.get(what.split("-")[0], 500)
    faulthandler.dump_traceback_later(limit, exit=True)        # says where it hangs, if it hangs
    run = os.environ.get("GITHUB_RUN_ID")
    with open("/proc/cpuinfo") as file:
        cpu = next(line for line in file if line.startswith("model name")).split(":")[1].strip()
    result = {"what": what, "passed": False, "commit": os.environ.get("GITHUB_SHA"),
              "run": f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run}" if run else None,
              "host": {"release": os.environ.get("RELEASE"), "client": virtax.__version__, "kernel": platform.release(),
                       "cpu": cpu, "cpus": os.cpu_count()}}
    began = time.monotonic()
    try:
        name, _, part = what.rpartition("-")        # trace-runs-3 is part 3 of trace-runs
        name, more = (name, [part]) if part.isdigit() else (what, [])
        asyncio.run(globals()["on_" + name.replace("-", "_")](result, *more))
        result["passed"] = True
    except Exception as error:
        traceback.print_exc()
        result["error"] = f"{type(error).__name__}: {error}"
    result["test_took_seconds"] = round(time.monotonic() - began, 1)
    with open(path, "w") as file:
        json.dump(result, file, indent=1)
        file.write("\n")
    print(json.dumps({k: v for k, v in result.items() if k not in ("rounds", "points", "events")}, indent=1))
    sys.exit(not result["passed"])


if __name__ == "__main__":
    main()
