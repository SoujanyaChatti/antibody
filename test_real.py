"""Checks on a real bug: CVE-2023-22458, in the official image of Redis 7.0.7, unchanged. Needs a cluster: the functions
here are run by test_machines.py, in machines without a way out.

The attack is the request of Redis's own regression test for it, "HRANDFIELD count overflow" in
tests/unit/type/hash.tcl of 7.0.8: HRANDFIELD on a hash with one field, with a count of -9223372036854770000 and
WITHVALUES. 7.0.7 stops on a failed assertion; 7.0.8 answers that the value is out of range. Nothing here tells
Antibody what the request is or where a limit lies; the checks only look at what it found.
"""
import asyncio
import math
import random

from alone import Alone
from test_immunise import ask
from test_points import BLOCKED

ATTACK = b"HRANDFIELD", b"myhash", b"-9223372036854770000", b"WITHVALUES"
HASHES = [f"h{n}".encode() for n in range(10)]


class Right:
    """What Redis answers to `normal` requests. HRANDFIELD picks at random, so its answer is checked for its shape."""

    def __init__(self):
        self.values, self.hashes = {}, {}

    def check(self, said, got):
        name, key = said[0].upper(), said[1]
        if name == b"SET":
            self.values[key] = said[2]
            return got == b"+OK\r\n"
        if name == b"GET":
            value = self.values.get(key)
            return got == (b"$-1\r\n" if value is None else b"$%d\r\n%s\r\n" % (len(value), value))
        if name == b"INCR":
            self.values[key] = b"%d" % (int(self.values.get(key, b"0")) + 1)
            return got == b":%s\r\n" % self.values[key]
        if name == b"HSET":
            fields = self.hashes.setdefault(key, {})
            new = said[2] not in fields
            fields[said[2]] = said[3]
            return got == b":%d\r\n" % new
        if name == b"HGET":
            value = self.hashes.get(key, {}).get(said[2])
            return got == (b"$-1\r\n" if value is None else b"$%d\r\n%s\r\n" % (len(value), value))
        if name == b"HRANDFIELD":
            fields, count, pairs = self.hashes.get(key, {}), int(said[2]), len(said) == 4
            parts = bulks(got)
            if parts is None:
                return False
            wanted = (abs(count) if count < 0 else min(count, len(fields))) if fields else 0
            if len(parts) != wanted * (1 + pairs):
                return False
            names = parts[::2] if pairs else parts
            return all(n in fields for n in names) and (not pairs or all(fields[n] == v for n, v in
                                                                         zip(parts[::2], parts[1::2])))
        raise ValueError(said)


def bulks(frame):
    """The strings of a flat array, or None."""
    if not frame.startswith(b"*"):
        return None
    out, at = [], frame.index(b"\r\n") + 2
    for _ in range(int(frame[1:at - 2])):
        end = frame.index(b"\r\n", at)
        size = int(frame[at + 1:end])
        out.append(frame[end + 2:end + 2 + size])
        at = end + 2 + size + 2
    return out


def normal(rng, count=1000):
    """Harmless requests, HRANDFIELD among them as it is normally used, with small counts of either sign, with and
    without WITHVALUES, and with large positive ones, which Redis cuts to the size of the hash."""
    out = []
    for n in range(count):
        key, kind = rng.choice(HASHES), n % 10
        if kind < 3:
            count = rng.choice((rng.randrange(-1000, 1001), rng.randrange(-5, 6), 10**6, 2**63 - 1))
            out.append((b"HRANDFIELD", key, b"%d" % count, *[b"WITHVALUES"][:rng.randrange(2)]))
        elif kind < 5:
            out.append((b"HSET", key, b"f%d" % rng.randrange(30), b"%d" % rng.randrange(10**6)))
        elif kind == 5:
            out.append((b"HGET", key, b"f%d" % rng.randrange(30)))
        elif kind == 6:
            out.append((b"SET", b"s%d" % rng.randrange(20), b"y" * rng.choice((1, 25, 1000, 65536))))
        elif kind == 7:
            out.append((b"GET", b"s%d" % rng.randrange(20)))
        else:
            out.append((b"INCR", b"c%d" % rng.randrange(20)))
    return out


def spelled(rng, word):
    return bytes(rng.choice((c, c ^ 32)) if chr(c).isalpha() else c for c in word)


def attacks(rng, lowest, count=100):
    """HRANDFIELD with counts below the limit that was found, on hashes that exist, in any case. A third of them below
    -2**62, where the count times two no longer fits 64 bits: the fault that the CVE is about."""
    for n in range(count):
        if n % 3 == 0:
            value = -rng.randrange(2**62 + 1, 2**63 + 1)
        else:
            value = -round(10 ** rng.uniform(math.log10(-lowest + 1), math.log10(2**63)))
        value = max(min(value, lowest - 1), -2**63)
        yield spelled(rng, b"HRANDFIELD"), rng.choice(HASHES), b"%d" % value, spelled(rng, b"WITHVALUES")


async def fill(client, right, rng):
    """Each hash gets fields before anything else happens."""
    for key in HASHES:
        for field in range(rng.randrange(1, 8)):
            said = b"HSET", key, b"f%d" % field, b"%d" % rng.randrange(10**6)
            assert right.check(said, await ask(client, said)), said


async def first_stop(rig, seed, seconds=420):
    """Normal traffic, a point, more traffic, and Redis's own attack. What the search for a rule ended in."""
    rng, right, client = random.Random(seed), Right(), await rig.client()
    await fill(client, right, rng)
    assert await ask(client, (b"HMSET", b"myhash", b"a", b"1")) == b"+OK\r\n"       # as the regression test has it
    for n, said in enumerate(normal(rng, 200)):
        assert right.check(said, await ask(client, said)), said
        if n == 100:
            await rig.antibody.take()
    assert await ask(client, ATTACK) == BLOCKED
    assert await ask(client, (b"HRANDFIELD", b"myhash", b"-1", b"WITHVALUES")) == b"*2\r\n$1\r\na\r\n$1\r\n1\r\n"
    async with asyncio.timeout(seconds):
        while not (ended := [e for e in rig.antibody.events if e["what"] in ("rule made", "no rule")]):
            await asyncio.sleep(0.05)
    cause = [e for e in rig.antibody.events if e["what"] in ("cause found", "cause narrowed down", "no cause found")]
    return cause[-1] if cause else None, ended[-1]


async def identity(rig):
    """Redis's own id for its process: another process, or one started anew, has another."""
    got = await ask(await rig.client(), (b"INFO", b"server"))
    return next(line for line in got.decode().split("\r\n") if line.startswith("run_id:"))


async def one_server(rig, seed, rule):
    """100 attacks among 1,000 normal requests. Every answer has to be right, from the same process."""
    rng, right = random.Random(seed), Right()
    before, client = await identity(rig), await rig.client()
    await fill(client, right, rng)
    requests, bad = normal(rng), list(attacks(rng, rule.lowest))
    after = sorted(rng.choices(range(1000), k=100))
    refused, kinds = 0, {"hrandfield_normal": sum(s[0] == b"HRANDFIELD" for s in requests),
                         "of_them_negative": sum(s[0] == b"HRANDFIELD" and s[2][:1] == b"-" for s in requests)}
    for n, said in enumerate(requests):
        got = await ask(client, said)
        assert right.check(said, got), (said, got[:200])
        while bad and after[len(after) - len(bad)] == n:
            attack = bad.pop(0)
            got = await ask(client, attack)
            assert got.startswith(f"-ERR antibody: {rule}".encode()), (attack, got[:200])
            refused += 1
    assert refused == 100 and await identity(rig) == before and rig.count("died") == 0
    return {"attacks_refused": refused, "normal_requests_right": len(requests), **kinds, "same_process": True,
            "stops": 0}


async def fresh(rig, requests, at_once=6):
    """Each request on a fresh server from a point of this one, with no proxy in front: what does it do?"""
    point = await rig.antibody.take()
    alone = Alone(rig.antibody.snapshots, point, [], ATTACK, set())
    alone.gate = asyncio.Semaphore(at_once)
    return await alone.judge_all([tuple(r) for r in requests])


async def without_the_rule(rig, seed, rule):
    """The control: the same attacks, each on a fresh server of the same build."""
    rng = random.Random(seed)
    await fill(await rig.client(), Right(), rng)
    normal(rng)
    verdicts = await fresh(rig, list(attacks(rng, rule.lowest)))
    out = {"stopped": sum(v["harmful"] for v in verdicts), "of_them_by_a_crash": sum(v["why"] == ["crash"] for v in verdicts),
           "answered": sum(not v["harmful"] for v in verdicts)}
    assert out["stopped"] >= 95, out
    return out


async def not_covered(rig, rule):
    """What the rule does not refuse, and what those requests do to a fresh server of this build."""
    client = await rig.client()
    assert await ask(client, (b"ZADD", b"myzset", b"1", b"a")) == b":1\r\n"
    assert right_fields(await ask(client, (b"HSET", b"myhash", b"a", b"1")))
    forms = {
        "without WITHVALUES, below the limit": (b"HRANDFIELD", b"myhash", ATTACK[2]),
        "without WITHVALUES, at -2**63": (b"HRANDFIELD", b"myhash", b"-9223372036854775808"),
        "ZRANDMEMBER with WITHSCORES": (b"ZRANDMEMBER", b"myzset", ATTACK[2], b"WITHSCORES"),
        "ZRANDMEMBER without WITHSCORES, at -2**63": (b"ZRANDMEMBER", b"myzset", b"-9223372036854775808")}
    verdicts = await fresh(rig, forms.values())
    return {name: {"refused_by_the_rule": rule.refuses(list(said)), "stops_the_server": v["harmful"], "why": v["why"],
                   "answer": v["answer"]} for (name, said), v in zip(forms.items(), verdicts)}


def right_fields(got):
    return got in (b":0\r\n", b":1\r\n")


def check_the_rule(made):
    assert made["what"] == "rule made", made
    assert made["rule"].startswith("HRANDFIELD with argument 2 below -"), made["rule"]
    tried = made["tried"]
    return {**{k: v for k, v in made.items() if k not in ("at", "tried")},
            "stops_by_a_crash": sum(t["why"] == ["crash"] for t in tried),
            "stops_without_a_whole_answer": sum(bool(t["why"]) and t["why"] != ["crash"] for t in tried),
            "tried": [{k: t[k] for k in ("varied", "numbers", "harmful", "why", "seconds", "answer") if k in t}
                      for t in tried]}


async def whole(make_rig, seed, out):
    """`make_rig(kind, rules)` gives a rig for "first", "other" or "fixed": Redis 7.0.7 that is traced, 7.0.7, and
    7.0.8. One stops; three others of its build, which never did, and one of 7.0.8 are running already. What is seen
    goes into `out`, also when a check fails; the rule is returned."""
    import tempfile
    from rules import Rule
    with tempfile.TemporaryDirectory() as shared:
        first, *others, fixed = [make_rig(kind, shared) for kind in ("first", "other", "other", "other", "fixed")]
        async with first, others[0], others[1], others[2], fixed:
            try:
                cause, made = await first_stop(first, seed)
            finally:
                out["events"] = [{k: v for k, v in e.items() if k not in ("tried", "replays")} for e in first.antibody.events]
            out["cause"] = {k: v for k, v in (cause or {}).items() if k != "replays"}
            out["rule"] = check_the_rule(made)
            assert cause and cause["what"] == "cause found" and cause["trigger_is_the_cause"], cause
            rule = first.antibody.rules[0]
            assert isinstance(rule, Rule) and rule.lowest is not None and rule.highest is None, rule
            events = first.antibody.events
            stop = next(e["at"] for e in events if e["what"] == "died")
            async with asyncio.timeout(10):
                while not all(o.count("rule taken") for o in others) or not fixed.count("rule for another build"):
                    await asyncio.sleep(0.01)
            protected = max(e["at"] for o in others for e in o.antibody.events if e["what"] == "rule taken")
            out["seconds_from_the_stop"] = {
                "to_recovery": round(next(e["at"] for e in events if e["what"] == "recovered") - stop, 2),
                "to_the_cause": round(cause["at"] - stop, 2), "to_the_rule": round(made["at"] - stop, 2),
                "to_all_three_others_protected": round(protected - stop, 2)}
            out["others"] = await asyncio.gather(*[one_server(o, f"{seed}-{n}", rule) for n, o in enumerate(others)])
            # 7.0.8 answers Redis's test itself, and takes no rule of another build.
            assert not fixed.antibody.rules and fixed.antibody.build != others[0].antibody.build
            client = await fixed.client()
            assert await ask(client, (b"HMSET", b"myhash", b"a", b"1")) == b"+OK\r\n"
            assert await ask(client, ATTACK) == b"-ERR value is out of range\r\n"
            assert fixed.count("died") == 0
            out["redis_7_0_8"] = {"took_the_rule": False, "answer_to_the_regression_test": "-ERR value is out of range"}
            return rule


async def controls(make_rig, seed, rule):
    """The attacks without the rule, on 7.0.7 and on 7.0.8, and what the rule leaves out."""
    import tempfile
    with tempfile.TemporaryDirectory() as shared:
        old, new = make_rig("other", shared), make_rig("fixed", shared)
        async with old, new:
            out = {"redis_7_0_7_without_the_rule": await without_the_rule(old, seed, rule),
                   "not_covered_on_7_0_7": await not_covered(old, rule)}
            rng = random.Random(seed)
            await fill(await new.client(), Right(), rng)
            verdicts = await fresh(new, list(attacks(rng, rule.lowest, 30)))
            out["redis_7_0_8_the_same_kind_of_attack_30"] = {
                "stopped": sum(v["harmful"] for v in verdicts), "of_them_by_a_crash": sum(v["why"] == ["crash"] for v in verdicts),
                "answered_out_of_range": sum(v["answer"].startswith("-ERR value is out of range") for v in verdicts)}
            out["not_covered_on_7_0_8"] = await not_covered(new, rule)
            return out
