#!/usr/bin/env python3
"""Checks with everything on at once: Trace, rules and Cleanse, while 100 clients write. Run: python3 test_stress.py

Here with `notes` as processes; `test_machines.py` runs the same on machines, and there also the stops of a real Redis.
Every confirmed write is read back at the end.
"""
import asyncio
import os
import random
import subprocess
import sys
import tempfile

import test_points
from test_antibody import Rig
from test_points import BLOCKED, HERE, NOTES, ask_many, bulk
from test_trace import GDB, processes

ENDS = "unblocked", "not cleansed"


class Writers:
    """Clients that write without a pause, each on one connection, until told to stop. Each counts up one counter and
    sets values in 100 slots of its own, over and over: with a new key for every write, 100 clients fill a 512 MiB
    server in minutes. Checked at the end: every counter, which every confirmed INCR went into, and the last 100
    values of each client."""

    SLOTS = 100

    def __init__(self, rig, clients=100):
        self.rig, self.clients, self.stop, self.confirmed, self.dropped, self.wrong = rig, clients, asyncio.Event(), {}, [], []

    async def one(self, name):
        client, step = await self.rig.client(), 0
        while not self.stop.is_set():
            step += 1
            for said, right in ((("INCR", f"n:{name}"), b":%d\r\n" % step),
                                (("SET", f"v:{name}:{step % self.SLOTS}", f"{name}-{step}"), b"+OK\r\n")):
                try:
                    got = await client.ask(*said)
                except (asyncio.IncompleteReadError, OSError) as why:
                    self.dropped.append(f"client {name}: {why}")
                    return
                if got != right:
                    self.wrong.append([said, got[:80].decode("latin1")])
            self.confirmed[name] = step
        client.writer.close()

    def __enter__(self):
        self.running = [asyncio.create_task(self.one(n)) for n in range(self.clients)]
        return self

    def __exit__(self, *_):
        self.stop.set()

    async def check(self):
        self.stop.set()
        await asyncio.gather(*self.running)
        client = await self.rig.client()
        wanted = [(("GET", f"n:{name}"), bulk(steps)) for name, steps in self.confirmed.items()]
        wanted += [(("GET", f"v:{name}:{step % self.SLOTS}"), bulk(f"{name}-{step}"))
                   for name, steps in self.confirmed.items() for step in range(max(1, steps - self.SLOTS + 1), steps + 1)]
        answers, wrong = ask_many(client, [said for said, _ in wanted]), 0
        for _, right in wanted:
            wrong += await anext(answers) != right
        assert not wrong and not self.wrong and not self.dropped and len(self.confirmed) == self.clients, \
            (wrong, self.wrong[:5], self.dropped[:5])
        counted = sum(self.confirmed.values())
        return {"clients": self.clients, "confirmed_incr_checked_by_the_counters": counted,
                "confirmed_set_checked_one_by_one": len(wanted) - len(self.confirmed),
                "confirmed_set_overwritten_later": counted - (len(wanted) - len(self.confirmed)),
                "values_read_back": len(wanted), "wrong": 0, "dropped_connections": 0}


async def three_at_once(rig, clients=100, seconds=1500):
    """Three bad notes in the log at once, each on a key of its own, with other writes between them. Then the sums that
    find them, each after the cause before it is dealt with. Each cause is to be found and taken out, or the report has
    to say which was not. After a Cleanse the clean points are the ones before the first cause, so each trace replays
    more of the log than the one before: `seconds` is for all three."""
    keys = ["alpha", "beta", "gamma"]
    fatal = {k: (k[0].upper() * 24 + "ZZZZZZZZ" + k) for k in keys}     # three different requests, all too long
    async with rig:
        antibody, client = rig.antibody, await rig.client()
        for n, key in enumerate(keys):
            assert await client.ask("NOTE", key, f"{n} {n}") == b"+OK\r\n"
        with Writers(rig, clients) as writers:
            await asyncio.sleep(2)
            await antibody.take()
            for key in keys:
                assert await client.ask("NOTE", key, fatal[key]) == b"+OK\r\n"
                await asyncio.sleep(1)
            await antibody.take()           # all three are inside this point
            ends = []
            async with asyncio.timeout(seconds):
                for n, key in enumerate(keys):
                    assert await client.ask("SUM", key) == BLOCKED, key
                    while len([e for e in antibody.events if e["what"] in ENDS]) <= n:
                        assert not antibody.stopped, f"Antibody stopped after SUM {key}: {antibody.stopped}"
                        await asyncio.sleep(0.05)
                    ends.append([e for e in antibody.events if e["what"] in ENDS][n])
            said = await writers.check()
        found = [e for e in antibody.events if e["what"] in ("cause found", "cause narrowed down", "no cause found")]
        report = []
        for n, key in enumerate(keys):
            cause = next((e for e in found if any(s.startswith(f"NOTE {key} ") for s in e.get("said", []))), None)
            report.append({"key": key, "found": bool(cause and cause["what"] == "cause found"),
                           "by": cause and cause.get("method"), "line": cause and cause.get("line"),
                           "trace_seconds": cause and cause.get("seconds"),
                           "replayed_from_the_point": cause and cause.get("after_the_point"),
                           "end": ends[n]["what"], "why_not": ends[n].get("why")})
        unaccounted = [r for r in report if not r["found"] and not r["why_not"]]
        assert not unaccounted, unaccounted
        answers = {k: (await client.ask("SUM", k)).decode().strip() for k in keys}
        return {"causes": report, "sums_afterwards": answers, "traces": len(found),
                "rules": [e["rule"] for e in antibody.events if e["what"] == "rule made"], **said}


STOPS = [
    # The real bug, CVE-2023-22458, as Redis's regression test sends it, with other keys, counts and cases.
    ("HSET", "HRANDFIELD {key} {count} {withvalues}"),
    ("ZADD", "ZRANDMEMBER {key} {count} {withscores}"),
    # The deliberate crash command of Redis. It is no bug, but it stops the server for real.
    (None, "DEBUG SEGFAULT {n}"),
    # CVE-2023-25155, fixed in 7.0.9: the count -2**63 without WITHVALUES, for hashes and sets.
    ("HSET", "HRANDFIELD {key} -9223372036854775808"),
    ("SADD", "SRANDMEMBER {key} -9223372036854775808"),
]


async def twenty_stops(rig, stops=20, clients=100, seed=1, seconds=1500):
    """Twenty different requests that stop Redis 7.0.7, one after another, while clients write. A rule made on the way
    may refuse later ones: those are counted, and the next kind is sent, until twenty have stopped it."""
    rng, sent, stopped, refused = random.Random(seed), [], [], []
    async with rig:
        antibody, client = rig.antibody, await rig.client()
        with Writers(rig, clients) as writers:
            for n in range(stops * 3):
                if len(stopped) == stops:
                    break
                make, form = STOPS[n % len(STOPS)]
                key = f"k:{n}"
                if make:
                    filler = {"HSET": ("HSET", key, "a", "1"), "ZADD": ("ZADD", key, "1", "a"), "SADD": ("SADD", key, "a")}
                    assert (await client.ask(*filler[make]))[:1] == b":"
                text = form.format(key=key, n=n, count=-rng.randrange(2**62 + 1, 2**63 + 1),
                                   withvalues=rng.choice(["WITHVALUES", "withvalues", "WithValues"]),
                                   withscores=rng.choice(["WITHSCORES", "withscores"]))
                await asyncio.sleep(rng.uniform(1, 4))
                got = await client.ask(*text.split())
                sent.append(text)
                if got == BLOCKED:
                    stopped.append(text)
                elif b"antibody:" in got and b"refused" in got:
                    refused.append({"said": text, "answer": got.decode().strip()})
                else:
                    raise AssertionError(f"{text}: {got[:100]!r}")
            assert len(stopped) == stops, (len(stopped), refused)
            # Each crash is traced in turn; the clients go on meanwhile.
            async with asyncio.timeout(seconds):
                while len([e for e in antibody.events if e["what"] in
                           ("cause found", "cause narrowed down", "no cause found", "trace failed")]) < stops:
                    assert not antibody.stopped, f"Antibody stopped: {antibody.stopped}"
                    await asyncio.sleep(0.2)
                await antibody.traces.join()
            said = await writers.check()
        events = antibody.events
        traced = [e for e in events if e["what"] in ("cause found", "cause narrowed down", "no cause found", "trace failed")]
        rules = [e for e in events if e["what"] == "rule made"]
        assert rig.count("died") == rig.count("recovered") == stops and not antibody.stopped
        return {"stops": stops, "attacks_sent": len(sent), "refused_by_a_rule_made_earlier": refused,
                "recoveries_seconds": sorted(e["seconds"] for e in events if e["what"] == "recovered"),
                "traces": {"cause found": sum(e["what"] == "cause found" for e in traced),
                           "other": [{k: e.get(k) for k in ("what", "why", "said")} for e in traced
                                     if e["what"] != "cause found"]},
                "methods": sorted({e.get("method") for e in traced if e.get("method")}),
                "rules": [{"rule": e["rule"], "seconds": e["seconds"], "variations": e["variations"]} for e in rules],
                "no_rule": sorted({e["why"][:120] for e in events if e["what"] == "no rule"}),
                "not_cleansed": sorted({e["why"][:120] for e in events if e["what"] == "not cleansed"}),
                "stopped": stopped, **said}


# Here, on processes.

async def test_three_at_once():
    if not GDB:
        # Without gdb, Trace leaves requests out, and as processes each try replays the whole log.
        return "not tested here: needs gdb on x86-64 Linux"
    with tempfile.TemporaryDirectory() as shared:
        rig = Rig(snapshots=processes(), trace={}, rules=shared, cleanse=True)
        said = await three_at_once(rig, clients=20)
    return f"{[(c['key'], c['found'], c['by'], c['end']) for c in said['causes']]}, sums {said['sums_afterwards']}"


async def main():
    Rig.port = int(os.environ.get("PORT", 8300))
    subprocess.run([os.environ.get("CC", "cc"), "-g", "-O0", "-U_FORTIFY_SOURCE", "-Wall", "-Werror",
                    os.path.join(HERE, "notes.c"), "-o", NOTES], check=True)
    failed = await test_points.run_all(globals(), sys.argv[1:])
    os.unlink(NOTES)
    sys.exit(bool(failed))


if __name__ == "__main__":
    asyncio.run(main())
