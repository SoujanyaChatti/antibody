#!/usr/bin/env python3
"""One real run of Antibody on a Virtax cluster, from the crash to the cure: make demo

First a real bug, CVE-2023-22458, in the official image of Redis 7.0.7 as it is: Redis's own regression test stops it.
Then a bug planted on purpose in a small server, notes, for what Trace and Cleanse do about damage in memory.

It needs VIRTAX_API and VIRTAX_API_KEY in the environment, and nothing else of the cluster but that its processors are
x86-64 and that machines may fetch packages and the image debian:13. What it makes carries a tag and is removed at the end.
Every time shown is the time since the start, as it happened. `--cast FILE` also records what it says, with those times, in
the format of asciinema.
"""
import argparse
import asyncio
import json
import os
import random
import sys
import tempfile
import time

import virtax

from antibody import Antibody, say
from machines import Machines
from snapshots import Died, Stopped, read_frame

# Redis's regression test for CVE-2023-22458, fixed in 7.0.8, and the same attack reworded: other case, another count.
ATTACK = "HRANDFIELD", "myhash", "-9223372036854770000", "WITHVALUES"
REWORDED_ATTACK = "hrandfield", "myhash", "-4611686018427387905", "WithValues"
NORMAL = "HRANDFIELD", "myhash", "-3", "WITHVALUES"
BAD = "12 eggs, 3 loaves of bread and 1 cake"     # 37 bytes, and a note holds 24
REWORDED = "6 apples, 3 pears and a melon"
BOLD, DIM, RED, GREEN, END = "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[0m"


class Story:
    """Says what happens, with the time."""

    def __init__(self, cast):
        self.began, self.cast = time.monotonic(), open(cast, "w") if cast else None
        if self.cast:
            self.cast.write(json.dumps({"version": 2, "width": 118, "height": 40, "timestamp": int(time.time())}) + "\n")

    def put(self, text=""):
        print(text, flush=True)
        if self.cast:
            self.cast.write(json.dumps([round(time.monotonic() - self.began, 3), "o", text + "\r\n"]) + "\n")

    def part(self, name):
        self.put(f"\n{BOLD}{name}{END}")

    def tell(self, text, colour=""):
        self.put(f"{DIM}{time.monotonic() - self.began:7.2f} s{END}  {colour}{text}{END if colour else ''}")


class Protected:
    """A server in a machine, behind Antibody."""

    def __init__(self, snapshots, **options):
        self.log = tempfile.mktemp(prefix="antibody-")
        self.antibody = Antibody(snapshots, self.log, **options)
        self.antibody.event = lambda what, **more: self.antibody.events.append({"what": what, "at": time.time(), **more})

    async def __aenter__(self):
        self.listener = await asyncio.start_server(self.antibody.client, "127.0.0.1", 0, limit=1 << 26)
        self.running = asyncio.create_task(self.antibody.run())
        try:
            await self.event("point", seconds=120)      # a machine from an image fetches it first
        except BaseException:
            await self.__aexit__()
            raise
        return self

    async def __aexit__(self, *_):
        self.listener.close()
        self.running.cancel()
        await asyncio.gather(self.running, return_exceptions=True)
        if hasattr(self.antibody, "server"):
            await self.antibody.server.end()
        await self.antibody.snapshots.close()
        os.unlink(self.log)

    async def event(self, *names, seconds=150):
        """The first event of one of these names. One that says why it did not work out ends the demo."""
        async with asyncio.timeout(seconds):
            while True:
                for event in self.antibody.events:
                    if event["what"] in names:
                        return event
                    if event["what"] in ("stopped", "no cause found", "cause narrowed down", "trace failed", "no rule",
                                         "not cleansed"):
                        raise Stopped(f"{event['what']}: {event.get('why')}")
                await asyncio.sleep(0.01)

    async def client(self):
        port = self.listener.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port, limit=1 << 26)

        async def ask(*said):
            writer.write(say(*(str(w).encode() for w in said)))
            return (await asyncio.wait_for(read_frame(reader), 60)).decode("latin1").strip()
        return ask


class Writers:
    """Clients that write without a pause and check every answer. Each keeps one connection from start to end."""

    def __init__(self, server, count=20):
        self.server, self.count, self.stopping, self.steps, self.wrong = server, count, False, {}, 0

    async def one(self, name):
        ask, step = await self.server.client(), 0
        while not self.stopping:
            step += 1
            self.wrong += await ask("INCR", f"n{name}") != f":{step}"
            self.wrong += await ask("SET", f"v{name}:{step}", step * 7) != "+OK"
            self.steps[name] = step
            await asyncio.sleep(0.01)

    def start(self):
        self.tasks = [asyncio.create_task(self.one(n)) for n in range(self.count)]

    async def check(self):
        """Stops them, and reads everything back that they were told is written."""
        self.stopping = True
        await asyncio.gather(*self.tasks)
        reading = [await self.server.client() for _ in range(20)]

        async def back(name, step, ask):
            right = str(step * 7)
            self.wrong += await ask("GET", f"v{name}:{step}") != f"${len(right)}\r\n{right}"

        async def some(at):
            for name, step in wanted[at::20]:
                await back(name, step, reading[at])
        wanted = [(name, step) for name, steps in self.steps.items() for step in range(1, steps + 1)]
        await asyncio.gather(*map(some, range(20)))
        for name, steps in self.steps.items():
            self.wrong += await reading[0]("GET", f"n{name}") != f"${len(str(steps))}\r\n{steps}"
        return 2 * len(wanted)


async def demo(story, result):
    tell, rng = story.tell, random.Random()
    story.part("Getting ready")
    tell("One machine with a way out fetches gdb and gcc, and builds notes, for the second story. That goes on meanwhile.")
    shop = Machines.notes(None, gdb=True)
    preparing = asyncio.create_task(shop.prepare())
    try:
        with tempfile.TemporaryDirectory() as shared:
            one = Protected(Machines.redis("7.0.7"), every=2, trace={}, rules=shared)
            two, three = Protected(Machines.redis("7.0.7"), rules=shared), Protected(Machines.redis("7.0.8"), rules=shared)
            async with one, two, three:
                result["real"] = {}
                await story_of_redis(story, result["real"], one, two, three)
        shop.base = await preparing
        tell("The machine that built notes is captured as a point. All other machines come from points or images, and "
             "none of them has a way out.")
        with tempfile.TemporaryDirectory() as shared:
            one = Protected(Machines.notes(None, base=shop.base), every=2, trace={}, rules=shared, cleanse=True)
            two = Protected(Machines.notes(None, base=shop.base), rules=shared)
            async with one, two:
                await story_of_two(story, result, one, two, rng)
        tell("Removing every machine, point, disk and network.")
    finally:
        preparing.cancel()
        await asyncio.gather(preparing, return_exceptions=True)
        await shop.close()


async def story_of_redis(story, result, one, two, three):
    tell = story.tell
    story.part("A real bug: CVE-2023-22458 in Redis 7.0.7, fixed in 7.0.8")
    tell("Three servers run the official Redis image, unchanged, each behind Antibody: servers 1 and 2 run 7.0.7, "
         "server 3 runs 7.0.8.")
    tell("20 clients write to server 1, and check every answer.")
    writers, ask, other, fixed = Writers(one), await one.client(), await two.client(), await three.client()
    writers.start()
    assert await ask("HMSET", "myhash", "a", "1") == "+OK"      # as the regression test has it
    await asyncio.sleep(3)

    story.part("1  The crash")
    asked = time.monotonic()
    got = await ask(*ATTACK)
    waited = time.monotonic() - asked
    died, back = await one.event("died"), await one.event("recovered")
    tell(f"A client sends Redis's own regression test for the bug:  {' '.join(ATTACK)}.  Server 1 dies.", RED)
    assert "blocked" in got, got

    story.part("2  Recover")
    tell(f"Back after {back['seconds']} s, from a point {back['confirmed'] - back['point']:,} requests old. All "
         f"{back['confirmed']:,} confirmed requests are kept.", GREEN)
    tell(f"Nobody was disconnected. Only that request is refused, after {waited:.2f} s.")

    story.part("3  Trace and Prove, while server 1 goes on")
    cause = await one.event("cause found")
    proof = cause["prove"]
    assert cause["said"] == [" ".join(ATTACK)] and cause["trigger_is_the_cause"], cause
    tell(f"The request stops the server by itself, with the data before it in place. In a fork of a point just before "
         f"it,  {cause['harmless_version']}  does no harm.", GREEN)
    tell(f"Proof, 5 forks each:  {proof['crashes_with_it']} crash with it,  {proof['crashes_without_it']} with that "
         f"harmless version instead,  {proof['crashes_without_another_request']} without some other request instead.")

    story.part("4  Immunise")
    made = await one.event("rule made", seconds=200)
    tell(f"{made['variations']} variations of it, each in a fork of that point; {made['harmful']} of them stopped the "
         "server. Numbers are bisected, nobody tells it the limit. The rule for this build:")
    tell(f"refuse {made['rule']}.", GREEN)
    taken = await two.event("rule taken", seconds=10)
    tell(f"Server 2, which never crashed, has it {taken['at'] - died['at']:.1f} s after the crash.")
    assert await other("HMSET", "myhash", "a", "1") == "+OK"
    refused = await other(*REWORDED_ATTACK)
    assert "is refused" in refused and not [e for e in two.antibody.events if e["what"] == "died"], refused
    tell(f"A reworded attack on server 2:  {' '.join(REWORDED_ATTACK)}.  Refused.", GREEN)
    normal = await other(*NORMAL)
    assert normal.startswith("*6"), normal
    tell(f"A normal one:  {' '.join(NORMAL)}.  Answered.")
    await three.event("rule for another build", seconds=10)
    assert await fixed("HMSET", "myhash", "a", "1") == "+OK"
    answer = await fixed(*ATTACK)
    assert not three.antibody.rules and answer == "-ERR value is out of range", answer
    tell(f"Server 3 runs 7.0.8, another build, and does not take the rule. It answers the attack itself:  {answer}")
    tell("What the rule leaves out: HRANDFIELD without WITHVALUES, and ZRANDMEMBER. The README lists what the tests found.")
    checked = await writers.check()
    assert not writers.wrong and len([e for e in one.antibody.events if e["what"] == "died"]) == 1, writers.wrong
    tell(f"The 20 clients wrote {checked:,} times meanwhile. Every confirmed write is there, and no answer was wrong.", GREEN)
    result.update(
        recovered_seconds=back["seconds"], client_waited_seconds=round(waited, 3),
        cause_seconds=round(cause["at"] - died["at"], 1), method=cause["method"], prove=proof,
        harmless_version=cause["harmless_version"], rule=made["rule"], variations=made["variations"],
        harmful=made["harmful"], rule_seconds=round(made["at"] - died["at"], 1),
        other_server_protected_seconds=round(taken["at"] - died["at"], 1), fixed_answers=answer,
        writes_checked=checked, wrong=writers.wrong)


async def outside(story, result):
    """Stage 4, on a cluster whose virtax-vmm has Antibody's patch: the planted bug traced with no gdb in the machine."""
    tell = story.tell
    story.part("Getting ready")
    tell("One machine with a way out fetches gcc, and builds notes. No gdb: not in it, nor in any machine after it.")
    shop = Machines.notes(None)
    try:
        shop.base = await shop.prepare()
        one = Protected(Machines.notes(None, base=shop.base), every=2, trace={"outside": True})
        async with one:
            story.part("A bug planted on purpose, traced from outside the machine")
            machine = one.antibody.server.machine
            code, _ = await one.antibody.snapshots.run(machine, "sh", "-c", "command -v gdb")
            assert code != 0, "gdb is in the machine"
            tell("notes runs in a machine without gdb, behind Antibody. 20 clients write to it, and check every answer.")
            writers, ask = Writers(one), await one.client()
            writers.start()
            assert await ask("NOTE", "shopping", "12 eggs") == "+OK"
            await asyncio.sleep(3)
            assert await ask("NOTE", "shopping", BAD) == "+OK"
            tell(f'A client writes  NOTE shopping "{BAD}".  The answer is OK, and nothing shows.')
            await asyncio.sleep(3)
            got = await ask("SUM", "shopping")
            died, back = await one.event("died"), await one.event("recovered")
            assert "blocked" in got, got
            tell(f"3 seconds later:  SUM shopping.  The server dies, and is back after {back['seconds']} s.", RED)
            cause = await one.event("cause found")
            assert cause["method"] == "watchpoint", cause
            watched = [r for r in cause["replays"] if r.get("by") == "the VMM, through the API"]
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), cause["file"])) as source:
                line = source.read().splitlines()[cause["line"] - 1].split("/*")[0].strip()
            tell("Trace reads the crash from a core file here. Then it asks Virtax's API to watch a fork: the VMM, not "
                 "gdb, puts a hardware watchpoint on the address the crash read, from outside the machine.")
            tell(f"The cause is request {cause['requests'][0]:,} of {cause['trigger']:,}:  {cause['said'][0]}", GREEN)
            tell(f"It wrote {watched[-1]['address']} last, in {cause['function']}, {cause['file']} line "
                 f"{cause['line']}:  {line}", GREEN)
            proof = cause["prove"]
            tell(f"Proof, 5 forks each:  {proof['crashes_with_it']} crash with it,  {proof['crashes_without_it']} "
                 f"without it,  {proof['crashes_without_another_request']} without some other request instead.")
            assert cause["said"][0].startswith("NOTE shopping 12 eggs, 3"), cause
            checked = await writers.check()
            assert not writers.wrong, writers.wrong
            tell(f"The 20 clients wrote {checked:,} times meanwhile. Every confirmed write is there, and no answer was "
                 "wrong.", GREEN)
            result.update(recovered_seconds=back["seconds"], cause_seconds=round(cause["at"] - died["at"], 1),
                          line=cause["line"], function=cause["function"], address=watched[-1]["address"],
                          prove=proof, writes_checked=checked, wrong=writers.wrong, gdb_in_the_machine=False)
        tell("Removing every machine, point, disk and network.")
    finally:
        await shop.close()


async def story_of_two(story, result, one, two, rng):
    tell = story.tell
    story.part("A bug planted on purpose, for Trace and Cleanse")
    tell("Two servers run notes, each behind Antibody. 20 clients write to server 1, and check every answer.")
    writers, ask, other = Writers(one), await one.client(), await two.client()
    writers.start()
    assert await ask("NOTE", "shopping", "12 eggs") == "+OK"
    await asyncio.sleep(3)

    story.part("1  The crash")
    assert await ask("NOTE", "shopping", BAD) == "+OK"
    tell(f'A client writes  NOTE shopping "{BAD}".  The answer is OK, and nothing shows.')
    await asyncio.sleep(3)
    asked = time.monotonic()
    got = await ask("SUM", "shopping")
    waited = time.monotonic() - asked
    died, back = await one.event("died"), await one.event("recovered")
    tell("3 seconds later:  SUM shopping.  Server 1 dies.", RED)
    assert "blocked" in got, got

    story.part("2  Recover")
    tell(f"Back after {back['seconds']} s, from a point {back['confirmed'] - back['point']:,} requests old. All "
         f"{back['confirmed']:,} confirmed requests are kept.", GREEN)
    tell(f"Nobody was disconnected. Only that SUM is refused, after {waited:.2f} s. The cause is still unknown.")

    story.part("3  Trace and Prove, while server 1 goes on")
    cause = await one.event("cause found")
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), cause["file"])) as source:
        line = source.read().splitlines()[cause["line"] - 1].split("/*")[0].strip()
    proof = cause["prove"]
    tell(f"The cause is request {cause['requests'][0]:,} of {cause['trigger']:,}:  {cause['said'][0]}", GREEN)
    tell(f"It overwrote a pointer in {cause['function']}, {cause['file']} line {cause['line']}:  {line}")
    tell(f"Proof, 5 forks each:  {proof['crashes_with_it']} crash with it,  {proof['crashes_without_it']} without it,  "
         f"{proof['crashes_without_another_request']} without some other request instead.")
    assert cause["said"][0].startswith("NOTE shopping 12 eggs, 3"), cause

    story.part("4  Immunise")
    made = await one.event("rule made")
    tell(f"{made['variations']} variations of it in forks, {made['harmful']} of them harmful. The rule for this build:")
    tell(f"refuse {made['rule']}.", GREEN)
    taken = await two.event("rule taken", seconds=10)
    tell(f"Server 2, which never crashed, has it {taken['at'] - died['at']:.1f} s after the crash.")
    refused = await other("nOtE", "fruit", REWORDED)
    assert "is refused" in refused and not [e for e in two.antibody.events if e["what"] == "died"], refused
    tell(f'A reworded attack on server 2:  nOtE fruit "{REWORDED}".  Refused.', GREEN)
    assert await other("NOTE", "fruit", "6 apples, 3 pears") == "+OK" and await other("SUM", "fruit") == ":9"
    copy = await two.antibody.snapshots.fork(two.antibody.points[0].snapshot)
    try:
        for said in ("nOtE", "fruit", REWORDED), ("SUM", "fruit"):
            await copy.ask(say(*(w.encode() for w in said)))
        end = "gives a wrong sum"
    except Died:
        end = "dies"
    finally:
        await copy.end()
    tell(f"The same attack on a copy of server 2 without the rule:  it {end}.", RED)

    story.part("5  Cleanse")
    gone = await one.event("cleansed")
    pause = f"{1000 * gone['pause']:.1f} ms" if gone["pause"] >= 0.0001 else "less than 0.1 ms"
    tell(f"Server 1 is replaced by a fork that was given all {gone['replayed']:,} requests since the last clean point but "
         "the bad one.", GREEN)
    tell(f"Clients waited {pause} for the switch. Removed:  {gone['removed'][0]['said']}")
    await one.event("unblocked")
    answer = await ask("SUM", "shopping")
    assert answer == ":12", answer
    tell("SUM shopping, which killed the server, now answers 12: the note from before, 12 eggs.", GREEN)
    checked = await writers.check()
    assert not writers.wrong and len([e for e in one.antibody.events if e["what"] == "died"]) == 1, writers.wrong
    tell(f"The 20 clients wrote {checked:,} times meanwhile. Every confirmed write is there, and no answer was wrong.", GREEN)
    result.update(
        recovered_seconds=back["seconds"], client_waited_seconds=round(waited, 3),
        cause_seconds=round(cause["at"] - died["at"], 1), rule_seconds=round(made["at"] - died["at"], 1),
        other_server_protected_seconds=round(taken["at"] - died["at"], 1),
        cleansed_seconds=round(gone["at"] - died["at"], 1), pause_seconds=gone["pause"], line=cause["line"],
        prove=proof, rule=made["rule"], writes_checked=checked, wrong=writers.wrong, without_the_rule=end)


async def main(options):
    missing = [name for name in ("VIRTAX_API", "VIRTAX_API_KEY") if not os.environ.get(name)]
    if missing:
        sys.exit(f"{' and '.join(missing)} must be set: the demo runs on a Virtax cluster. Without one, start the workflow "
                 '"demo" on GitHub: it makes a cluster first.')
    story, result = Story(options.cast), {"client": virtax.__version__, "passed": False}
    try:
        async with asyncio.timeout(290):
            if options.outside:
                result["outside"] = {}
                await outside(story, result["outside"])
            else:
                await demo(story, result)
        result["passed"] = True
    finally:
        result["seconds"] = round(time.monotonic() - story.began, 1)
        if options.result:
            with open(options.result, "w") as file:
                json.dump(result, file, indent=1)
    story.tell(f"Done, in {result['seconds']:.0f} s.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cast", help="record it to this file")
    parser.add_argument("--result", help="write the times to this file, as JSON")
    parser.add_argument("--outside", action="store_true",
                        help="the other demo: Trace with no gdb in the machine. Needs a VMM with Antibody's patch")
    asyncio.run(main(parser.parse_args()))
