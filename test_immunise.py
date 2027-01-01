#!/usr/bin/env python3
"""Checks Immunise, with `notes` as processes here. Run: python3 test_immunise.py

The search for a rule is not told what matters or where the limit is. Its decisions are also checked alone, with made-up
judges in place of the forks, for answers that `notes` does not give. What needs forks needs x86-64 Linux with gdb;
`test_machines.py` runs the same on machines.
"""
import asyncio
import hashlib
import os
import random
import re
import subprocess
import sys
import tempfile
import json
from dataclasses import asdict

import test_points
from antibody import same_reply, say, words
from immunise import NoRule, Search, cases, contents
import share
from rules import Rule, Shelf, sign
from snapshots import Died, Processes, notes_arguments, read_frame, redis_arguments
from test_antibody import REDIS, Rig
from test_points import BLOCKED, HERE, NOTES, bulk
from test_trace import GDB, processes, traced, traffic
from variations import Variations

FITS, BUILD = 24, "b" * 64      # what a note holds; the code under test does not know it


# The search alone.

async def search(harmful, suspect=(b"NOTE", b"bad", b"z" * 33), keep=()):
    async def judge(several):
        return [{"harmful": harmful(said), "why": []} for said in several]

    found = Search(suspect, judge, BUILD, keep)
    try:
        return await found.rule(), found
    except NoRule as why:
        return str(why), found


async def test_finds_any_limit():
    for limit in 1, 7, 24, 31, 32:
        rule, _ = await search(lambda said: len(said[2]) > limit)
        assert rule == Rule(BUILD, "NOTE", 3, 2, limit), (limit, rule)
    rule, found = await search(lambda said: len(said[1]) > 100, (b"set", b"k" * 150, b"1", b"NX"))
    assert rule == Rule(BUILD, "SET", 4, 1, 100), rule
    return f"1, 7, 24, 31 and 32 in one argument, 100 in another; {len(found.tried)} variations for the last"


async def test_no_rule_when_nothing_fits():
    answers = {
        "the content": (lambda s: len(s[2]) > 24 and b"z" in s[2], "what matters is"),
        "the case of the command": (lambda s: len(s[2]) > 24 and s[0].isupper(), "what matters is"),
        "both arguments": (lambda s: len(s[1]) + len(s[2]) > 35, "what matters is"),
        "only some lengths": (lambda s: 24 < len(s[2]) < 200, "no one limit"),
        "a hole above the limit": (lambda s: len(s[2]) > 24 and len(s[2]) != 4096, "no one limit"),
        "any request": (lambda s: True, "every variation is harmful"),
        "no request": (lambda s: False, "is not harmful"),
        "the content, but only at the limit": (lambda s: len(s[2]) > 25 or len(s[2]) == 25 and b"z" in s[2],
                                               "does not fit"),
        "a long key too, if the text is short": (lambda s: len(s[2]) > 24 or len(s[1]) > 1000, "does not fit")}
    for name, (harmful, why) in answers.items():
        got, _ = await search(harmful)
        assert isinstance(got, str) and why in got, (name, got)
    return f"{len(answers)} kinds of answer that one limit cannot say, no rule for any"


async def test_varies_one_thing_at_a_time():
    suspect = (b"NOTE", b"bad", b"z" * 33)
    _, found = await search(lambda said: len(said[2]) > 24, suspect)
    for said in found.verdicts:
        other = sum(a != b for a, b in zip(said, suspect))
        assert other <= 1 or len(said[2]) == 24 and said[2] == b"z" * 24 and other == 2, said
    sizes = {len(s[2]) for s in found.verdicts}
    assert {24, 25, 200, 4096, 65536} <= sizes and len(set(cases(b"NOTE"))) == 4
    for size in 24, 25, 200, 4096, 65536:
        assert set(contents(size).values()) <= {s[2] for s in found.verdicts}, size
    return f"{len(found.tried)} variations, each of them one step from the cause or from its harmless version"


async def test_the_rule_is_narrow():
    rule = Rule(BUILD, "NOTE", 3, 2, FITS)
    for name in cases(b"NOTE"):
        assert rule.refuses([name, b"k", b"x" * 25]) and not rule.refuses([name, b"k", b"x" * 24])
    for said in ([b"SET", b"k", b"x" * 65536], [b"NOTE", b"k" * 65536, b"x" * 24], [b"NOTE", b"k" * 30],
                 [b"NOTES", b"k", b"x" * 25], [b"PING"]):
        assert not rule.refuses(said), said[0]
    return "any case of the command, one argument, nothing else"


HRANDFIELD = (b"HRANDFIELD", b"myhash", b"-9223372036854770000", b"WITHVALUES")


def harmful_count(said, limit, above):
    if len(said) != 4 or said[0].upper() != b"HRANDFIELD" or said[3].upper() != b"WITHVALUES":
        return False
    if not re.fullmatch(rb"0|-?[1-9][0-9]*", said[2]) or len(said[2]) > 20:
        return False
    value = int(said[2])
    return value < limit or above is not None and value > above


def near(said, limit):
    return len(said) == 4 and bool(re.fullmatch(rb"-?[0-9]{1,19}", said[2])) and abs(int(said[2]) - limit) <= 20


async def test_finds_a_number_limit():
    for limit in -3, -25_000_000, -10**7 - 7, -2**62:
        rule, found = await search(lambda said: harmful_count(said, limit, None), HRANDFIELD, keep={1})
        assert isinstance(rule, Rule) and rule.highest is None and rule.keywords == ((3, "WITHVALUES"),), (limit, rule)
        assert limit <= rule.lowest <= limit + max(1, abs(limit) // 100), (limit, rule)
        assert {s[1] for s in found.verdicts} == {b"myhash"}, "a name that data is kept under was varied"
    rule, _ = await search(lambda said: harmful_count(said, -1000, 5 * 10**9), HRANDFIELD, keep={1})
    assert rule.lowest >= -1000 and 5 * 10**9 * 0.99 <= rule.highest <= 5 * 10**9, rule
    # Near the limit a count is harmful only at times, as when the machine's free memory decides. Harmful once is
    # harmful: the limit moves in, to a number that was harmless every time, and nothing harmful gets past it.
    flaky = random.Random(2)
    noisy, found = await search(lambda s: harmful_count(s, -1000, None) or near(s, -1000) and flaky.random() < 0.5,
                                HRANDFIELD, keep={1})
    assert isinstance(noisy, Rule) and -1000 <= noisy.lowest, noisy
    tries = [t for t in found.tried if t.get("numbers", [None, None])[1] == noisy.lowest]
    assert len(tries) >= 4 and not any(t["harmful"] for t in tries), tries
    return f"four limits below, one with a limit above as well: {rule}; with a noisy edge: {noisy.lowest}"


async def test_no_number_rule_when_nothing_fits():
    answers = {
        "a harmless hole": (lambda s: harmful_count(s, -1000, None) and s[2] != b"%d" % -10**12, "no one range"),
        "WITHVALUES only in capitals": (lambda s: harmful_count(s, -1000, None) and s[3] == b"WITHVALUES",
                                        "what matters is"),
        "the command only in capitals": (lambda s: harmful_count(s, -1000, None) and s[0] == b"HRANDFIELD",
                                         "what matters is"),
        # Every number is harmful, so what tells harm apart is being a number at all, and that is no limit.
        "any number": (lambda s: len(s) == 4 and s[0].upper() == b"HRANDFIELD" and s[3].upper() == b"WITHVALUES"
                       and bool(re.fullmatch(rb"-?[0-9]+", s[2])), "what matters is the content of argument 2")}
    for name, (harmful, why) in answers.items():
        got, _ = await search(harmful, HRANDFIELD, keep={1})
        assert isinstance(got, str) and why in got, (name, got)
    return f"{len(answers)} kinds of answer that one range cannot say, no rule for any"


async def test_a_number_rule_is_narrow():
    rule = Rule(BUILD, "HRANDFIELD", 4, 2, lowest=-1000, keywords=[[3, "WITHVALUES"]])
    assert rule.refuses([b"hrandfield", b"any", b"-1001", b"withValues"])
    for said in ([b"HRANDFIELD", b"k", b"-1000", b"WITHVALUES"], [b"HRANDFIELD", b"k", b"-01001", b"WITHVALUES"],
                 [b"HRANDFIELD", b"k", b"-1001"], [b"HRANDFIELD", b"k", b"-1001", b"WITHSCORES"],
                 [b"HRANDFIELD", b"k", b"-9" * 30, b"WITHVALUES"], [b"ZRANDMEMBER", b"k", b"-1001", b"WITHSCORES"],
                 [b"HRANDFIELD", b"k", b"+1001", b"WITHVALUES"], [b"HRANDFIELD", b"k", b"10000", b"WITHVALUES"]):
        assert not rule.refuses(said), said
    with tempfile.TemporaryDirectory() as shared:
        Shelf(shared).put(rule)
        assert [r for _, r, _ in Shelf(shared).new()] == [rule]
    for wrong in ({"lowest": 5, "highest": 1}, {}, {"lowest": 1, "keywords": [[2, "X"]]}, {"lowest": "1"}):
        try:
            Rule(BUILD, "HRANDFIELD", 4, 2, **wrong)
        except ValueError:
            continue
        raise AssertionError(f"taken: {wrong}")
    return "a number as Redis reads it, the fixed word in any case, nothing else; it comes over the shelf the same"


async def test_the_shelf():
    with tempfile.TemporaryDirectory() as shared:
        one, other, rule = Shelf(shared), Shelf(shared), Rule(BUILD, "NOTE", 3, 2, FITS)
        one.put(rule)
        for n, text in enumerate(("{", "[1]", '{"build": "b"}', '{"build": "%s", "command": "SET", "words": 3, '
                                  '"argument": 9, "longest": 1}' % BUILD)):
            with open(os.path.join(shared, f"bad{n}.json"), "w") as file:
                file.write(text)
        got = [rule for _, rule, _ in other.new()]
        assert got.count(rule) == 1 and got.count(None) == 4 and not list(other.new())
    return "a rule comes over once, and four files that hold none are passed over"


async def test_rules_over_the_network():
    """A proxy takes signed rules from another one's shelf over HTTP, and none that is not signed with the shared key."""
    key, rule = b"k" * 32, Rule(BUILD, "NOTE", 3, 2, FITS)
    with tempfile.TemporaryDirectory() as shared:
        served = Shelf(shared, key)
        server = await share.serve(served, 0, "127.0.0.1")
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        try:
            reader, wrong_key = share.Remote(url, key), share.Remote(url, b"w" * 32)
            served.put(rule)
            assert [(r, why) for _, r, why in await reader.look()] == [(rule, None)]
            other = Rule(BUILD, "SET", 3, 2, 1)
            forged = {"unsigned.json": json.dumps(asdict(other)),
                      "signed_with_another_key.json": json.dumps({"rule": asdict(other),
                                                                  "signature": sign(b"x" * 32, asdict(other))}),
                      "changed_after_signing.json": json.dumps({"rule": {**asdict(rule), "longest": 0},
                                                                "signature": sign(key, asdict(rule))})}
            for name, text in forged.items():
                with open(os.path.join(shared, name), "w") as file:
                    file.write(text)
            got = {name: (r, why) for name, r, why in await reader.look()}
            assert set(got) == set(forged) and all(r is None for r, _ in got.values()), got
            assert all(why for _, why in got.values())
            assert all(r is None for _, r, _ in await wrong_key.look()), "a reader with another key took a rule"
            assert [r for _, r, _ in Shelf(shared, key).new()].count(None) == 3, "the directory is checked as well"
            missing = await share.Remote("http://127.0.0.1:1", key).look()
            assert missing[0][0] is None and "could not be read" in missing[0][2]
        finally:
            server.close()
        # Two proxies: one serves its shelf, the other takes the rule from it, and refuses what the rule says.
        with open(NOTES, "rb") as program:
            rule = Rule(hashlib.file_digest(program, "sha256").hexdigest(), "NOTE", 3, 2, FITS)
        served.put(rule)
        rig = Rig(snapshots=processes(), rules=share.Remote(url, key))
        server = await share.serve(served, int(url.rsplit(":", 1)[1]), "127.0.0.1")
        try:
            async with rig:
                async with asyncio.timeout(10):
                    while not rig.count("rule taken"):
                        await asyncio.sleep(0.05)
                assert rig.count("not a rule") == 3 and rig.antibody.rules == [rule], rig.antibody.events
                assert rig.count("rule for another build") == 1
                client = await rig.client()
                assert b"is refused" in await client.ask("NOTE", "k", "x" * 25)
                assert await client.ask("NOTE", "k", "x" * 24) == b"+OK\r\n"
        finally:
            server.close()
    return (f"1 signed rule taken over HTTP, {len(forged)} forged ones refused: {sorted(w for _, w in got.values())}; "
            "a reader with another key takes none")


# What a right `notes` would answer. The server is never asked for it.

class Right:
    def __init__(self):
        self.values, self.notes = {}, {}

    @staticmethod
    def total(text):
        """As strtok and atol read it: up to a zero byte, split at spaces, each part from its start."""
        found = (re.match(rb"[\t-\r ]*([+-]?[0-9]+)", part) for part in text.split(b"\0")[0].split(b" "))
        return sum(int(m[1]) for m in found if m)

    def answer(self, name, *said):
        key = said[0]
        if name == "SET":
            self.notes.pop(key, None)
            self.values[key] = said[1]
        elif name == "NOTE":
            self.notes[key] = said[1]
        elif name == "INCR":
            self.values[key] = b"%d" % (int(self.values.get(key, b"0")) + 1)
            return b":%s\r\n" % self.values[key]
        elif name == "SUM":
            return b":%d\r\n" % sum(self.total(self.notes[k]) for k in said if k in self.notes)
        elif name == "GET":
            got = self.notes.get(key, self.values.get(key))
            return b"$-1\r\n" if got is None else b"$%d\r\n%s\r\n" % (len(got), got)
        return b"+OK\r\n"


def attacks(rng, count=100):
    """Notes that are too long, each with a name of its own, in any case, with any content."""
    for n in range(count):
        size = [rng.randrange(25, 33), rng.randrange(33, 200), rng.randrange(200, 5000), rng.choice((4096, 65536))][n % 4]
        text = rng.choice((lambda: " ".join(str(rng.randrange(100)) for _ in range(size)).encode()[:size],
                           lambda: bytes(rng.choices(range(97, 123), k=size)), lambda: rng.randbytes(size)))()
        yield bytes(rng.choice((c, c ^ 32)) for c in b"NOTE"), b"attack%d" % n + b"x" * rng.choice((0, 0, 50, 3000)), text


def normal(rng, count=1000):
    """Harmless requests, and how many there are of each kind that a clumsy rule would refuse."""
    keys, out = [f"k{n}" for n in range(12)] + ["long" * 500, "longer" * 2000], []
    for n in range(count):
        said = traffic(rng, keys)
        if n % 20 == 0:
            said = "SET", f"s{rng.randrange(20)}", "y" * rng.choice((25, 1000, 65536))
        elif n % 20 == 10:
            said = "NOTE", rng.choice(keys[-2:]), ("%d " % rng.randrange(100) * 12)[:24]
        out.append((said[0], *(w.encode() for w in said[1:])))
    return out, {"notes_of_24_bytes": sum(s[0] == "NOTE" and len(s[2]) == 24 for s in out),
                 "sets_over_24_bytes": sum(s[0] == "SET" and len(s[2]) > 24 for s in out),
                 "keys_over_24_bytes": sum(len(s[1]) > 24 for s in out)}


async def identity(rig):
    """The process that serves: another one, or one started anew, has another."""
    server = rig.antibody.server
    if hasattr(server, "process"):
        return server.process.pid, server.process.returncode
    code, said = await rig.antibody.snapshots.run(
        server.machine, "sh", "-c", 'for each in /proc/[0-9]*; do case "$(readlink $each/exe)" in /notes*) '
        "cut -d' ' -f1,22 $each/stat;; esac; done; true")
    assert code == 0 and said.strip(), said
    return server.machine.id, said.strip()


async def first_crash(rig, seed, seconds=240):
    """200 harmless requests with a bad note among them, then the crash. What the search for a rule ended in."""
    rng, keys = random.Random(seed), [f"k{n}" for n in range(12)]
    client, bad_at = await rig.client(), rng.randrange(20, 180)
    assert await client.ask("NOTE", "witness", "1 2") == b"+OK\r\n"
    for n in range(200):
        if n == bad_at:
            text = bytes(rng.choices(b"abcdefgh 0123456789", k=rng.randrange(29, 41))).decode()
            assert await client.ask("NOTE", "bad", text) == b"+OK\r\n"
        else:
            await client.ask(*traffic(rng, keys))
        if n == 100:
            await rig.antibody.take()
    assert await client.ask("SUM", "witness") == b":3\r\n"
    assert await client.ask("SUM", "k1", "bad") == BLOCKED
    await traced(rig)
    async with asyncio.timeout(seconds):
        while not (ended := [e for e in rig.antibody.events if e["what"] in ("rule made", "no rule")]):
            await asyncio.sleep(0.02)
    return ended[-1]


def check_the_rule(said):
    assert said["what"] == "rule made", said
    tried = said["tried"]
    for t in tried:
        assert t["harmful"] == (t["bytes"][2] > FITS), t
    return {**{k: v for k, v in said.items() if k != "at"},
            "crashes_among_the_harmful": sum(t["trigger_crashes"] for t in tried),
            "harmful_without_a_crash": sum(t["harmful"] and not t["trigger_crashes"] for t in tried)}


async def one_server(rig, seed):
    """100 attacks among 1,000 normal requests. Every answer has to be the right one, from the same process."""
    rng, right = random.Random(seed), Right()
    before, client = await identity(rig), await rig.client()
    (requests, kinds), bad = normal(rng), list(attacks(rng))
    after = sorted(rng.choices(range(1000), k=100))         # which normal request each attack follows
    refused = sums = 0
    for n, said in enumerate(requests):
        assert await ask(client, said) == right.answer(*said), said
        sums += said[0] == "SUM"
        while bad and after[len(after) - len(bad)] == n:
            attack = bad.pop(0)
            got = await ask(client, attack)
            assert got.startswith(b"-ERR antibody: NOTE with more than 24 bytes in argument 2"), got[:200]
            refused += 1
            assert await ask(client, (b"SUM", attack[1])) == b":0\r\n"
    for key in right.notes:
        assert await ask(client, (b"SUM", key)) == right.answer("SUM", key)
        sums += 1
    assert refused == 100 and await identity(rig) == before and rig.count("died") == 0
    return {"attacks_refused": refused, "normal_requests_right": len(requests), **kinds, "sums_right": sums + 100,
            "same_process": True, "crashes": 0}


async def ask(client, said):
    client.writer.write(say(*(w.encode() if isinstance(w, str) else w for w in said)))
    return await asyncio.wait_for(read_frame(client.reader), 30)


async def without_the_rule(rig, seed, at_once=3):
    """The control: the same attacks with no proxy in front, each on a fresh server from the clean first point."""
    rng, gate = random.Random(seed), asyncio.Semaphore(at_once)
    normal(rng)
    point, out = rig.antibody.points[0], {"crashed": 0, "wrong_answer_but_alive": 0, "no_harm_seen": 0}

    async def one(attack):
        right, more = Right(), [("NOTE", b"k1", b"1 2 3"), ("NOTE", *attack[1:]), ("SUM", attack[1]),
                                ("NOTE", b"k2", b"4 5"), ("SUM", b"k1", b"k2"), ("SUM", attack[1])]
        async with gate:
            server = await rig.antibody.snapshots.fork(point.snapshot)
            try:
                wrong = False
                for n, said in enumerate(more):
                    name = attack[0] if n == 1 else said[0].encode()
                    async with asyncio.timeout(20):
                        wrong |= await server.ask(say(name, *said[1:])) != right.answer(*said)
                return "wrong_answer_but_alive" if wrong else "no_harm_seen"
            except Died:
                return "crashed"
            finally:
                await server.end()

    for end in await asyncio.gather(*map(one, attacks(rng))):
        out[end] += 1
    # Most have to do harm, or the attacks would prove nothing about the rule.
    assert sum(out.values()) == 100 and out["crashed"] > 50 and out["crashed"] + out["wrong_answer_but_alive"] >= 95, out
    return out


async def whole(make_rig, seed):
    """`make_rig(kind, rules)` gives a rig for "first", "other" or "fixed". One server crashes; three others of its
    build, which never did, and one of a fixed build are running already."""
    with tempfile.TemporaryDirectory() as shared:
        first, *others, fixed = [make_rig(kind, shared) for kind in ("first", "other", "other", "other", "fixed")]
        async with first, others[0], others[1], others[2], fixed:
            made = await first_crash(first, seed)
            out = {"rule": check_the_rule(made)}
            crash = next(e["at"] for e in first.antibody.events if e["what"] == "died")
            cause = next(e["at"] for e in first.antibody.events if e["what"] == "cause found")
            async with asyncio.timeout(10):
                while not all(o.count("rule taken") for o in others) or not fixed.count("rule for another build"):
                    await asyncio.sleep(0.01)
            protected = max(e["at"] for o in others for e in o.antibody.events if e["what"] == "rule taken")
            out["seconds_from_the_first_crash"] = {
                "to_the_cause": round(cause - crash, 2), "to_the_rule": round(made["at"] - crash, 2),
                "to_all_three_others_protected": round(protected - crash, 2)}
            out["others"] = await asyncio.gather(*[one_server(o, f"{seed}-{n}") for n, o in enumerate(others)])
            out["the_same_attacks_without_the_rule"] = await without_the_rule(others[0], f"{seed}-0")
            # The fixed build answers for itself, and no rule stands in front of it.
            assert not fixed.antibody.rules and fixed.antibody.build != others[0].antibody.build
            client = await fixed.client()
            for attack in attacks(random.Random(seed), 20):
                assert await ask(client, attack) == b"-ERR the text is too long\r\n"
            assert fixed.count("died") == 0
            out["fixed_build"] = {"took_the_rule": False, "attacks_it_refused_itself": 20}
            return out


async def refuses_a_harmless_one(rig):
    """The control for the look through the log: a rule that is too strict must not get past it."""
    async with rig:
        made = await first_crash(rig, 5)
        check_the_rule(made)
        trace = rig.antibody.traced[-1]
        strict = Rule(rig.antibody.build, "NOTE", 3, 2, FITS - 1)
        async with Variations(rig.antibody.snapshots, trace.case, same_reply, words, say) as variations:
            try:
                await rig.antibody.fits_the_log(strict, variations, trace.case.suspect)
            except NoRule as why:
                said = str(why)
            else:
                raise AssertionError("a rule that refuses a harmless request got through")
            # A request that only changes what another one is answered is harmful too. A rename would prevent it here.
            names, variations.names = variations.names, set()
            quiet = await variations.judge([b"NOTE", b"witness", b"5"])
            variations.names = names
            assert quiet["why"] == ["wrong later reply"] and len(quiet["replies_changed"]) == 1, quiet
            # And what a search would find that calls only crashes harmful.
            async def crashes_only(several):
                return [{**v, "harmful": v["trigger_crashes"]} for v in await variations.judge_all(several)]
            try:
                alone = str(await Search(words(trace.case.suspect.frame), crashes_only, rig.antibody.build).rule())
            except NoRule as why:
                alone = f"no rule: {why}"
        # The trace names a line that the forks never see writing there, as happened with the source lines of libc.
        site, made = trace.case.site, rig.count("no rule")
        rig.antibody.rules, trace.case.site = [], {"function": "memcpy", "file": "memmove.S", "line": 345}
        await rig.antibody.immunise(trace, [trace.case.suspect.id])
        trace.case.site = site
        assert not rig.antibody.rules and rig.count("no rule") == made + 1, rig.antibody.events[-1]
        unseen = rig.antibody.events[-1]
        assert "is not seen at memmove.S:345" in unseen["why"] and not unseen["tried"], unseen
        number = int(re.search(r"refuse request (\d+)", said)[1])
        assert len(words(rig.antibody.entries[number].frame)[2]) == FITS, said
        return {"too_strict": said, "harmful_only_by_a_later_reply": quiet,
                "a_wrong_line_from_the_trace": unseen["why"], "with_crashes_as_the_only_harm": alone}


async def no_case_no_rule(rig):
    """A request that kills a clean server by itself is a cause, but there is no write to look for."""
    async with rig:
        client = await rig.client()
        await client.ask("SET", "k", 1)
        assert await client.ask("DEBUG", "SEGFAULT") == BLOCKED
        await traced(rig)
        while not rig.count("no rule"):
            await asyncio.sleep(0.01)
        assert not rig.antibody.rules and await client.ask("GET", "k") == bulk(1)
        return [e["why"] for e in rig.antibody.events if e["what"] == "no rule"][0]


# Here, on processes.

def here(kind, shared):
    source = processes(NOTES + "-fixed" if kind == "fixed" else NOTES)
    return Rig(snapshots=source, rules=shared, trace={} if kind == "first" else None)


async def test_three_others_become_immune():
    if not GDB:
        return "not tested here: needs gdb on x86-64 Linux"
    said = await whole(here, "here")
    return (f"{said['rule']['rule']}: {said['rule']['variations']} variations, {said['rule']['harmful']} harmful, "
            f"{said['rule']['harmful_without_a_crash']} of them without a crash, {said['rule']['forks']} forks; "
            f"{said['seconds_from_the_first_crash']}; without the rule {said['the_same_attacks_without_the_rule']}")


async def test_a_rule_that_refuses_a_harmless_request():
    if not GDB:
        return "not tested here: needs gdb on x86-64 Linux"
    with tempfile.TemporaryDirectory() as shared:
        return str(await refuses_a_harmless_one(here("first", shared)))


async def test_no_case_no_rule():
    with tempfile.TemporaryDirectory() as shared:
        return await no_case_no_rule(Rig(snapshots=processes(REDIS, redis_arguments), trace={}, rules=shared))


async def test_what_is_right():
    """Is the tests' own idea of a right answer that of a real, fixed `notes`?"""
    server = await Processes(NOTES + "-fixed", Rig.port + 50, notes_arguments).start()
    rng, right = random.Random(3), Right()
    try:
        requests = normal(rng)[0] + [("NOTE", b"any", rng.randbytes(24)) if n % 2 else ("SUM", b"any")
                                     for n in range(400)]
        for said in requests:
            got = await server.ask(say(said[0].encode(), *said[1:]))
            assert got == right.answer(*said), (said, got)
    finally:
        await server.end()
    return f"{len(requests)} answers agree"


async def main():
    Rig.port = int(os.environ.get("PORT", 7900))
    for path, more in (NOTES, []), (NOTES + "-fixed", ["-DFIXED"]):
        subprocess.run([os.environ.get("CC", "cc"), "-g", "-O0", "-U_FORTIFY_SOURCE", "-Wall", "-Werror", *more,
                        os.path.join(HERE, "notes.c"), "-o", path], check=True)
    failed = await test_points.run_all(globals(), sys.argv[1:])
    os.unlink(NOTES)
    os.unlink(NOTES + "-fixed")
    sys.exit(bool(failed))


if __name__ == "__main__":
    asyncio.run(main())
