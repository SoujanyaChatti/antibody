"""From one harmful request to a rule about its shape.

One thing is varied at a time: the case of the command, and the length and the content of each argument. `judge` says
of each variation whether it is harmful. Nothing here knows what should matter, or where a limit should be. Only one
kind of rule can come out, the most bytes that one argument may have, and only when every variation tried fits it.
"""
import random

from rules import Rule

LONG = 200, 4096, 65536


class NoRule(Exception):
    """The forks gave no rule, and why."""


def resized(word, size):
    return ((word or b"A") * (size // len(word or b"A") + 1))[:size]


def contents(size):
    """Three of the same length that have little in common: numbers, one letter, and any bytes at all."""
    numbers = b" ".join(b"%d" % (n % 100) for n in range(1, size + 2))[:size]
    return {"numbers": numbers, "one letter": b"A" * size, "any bytes": random.Random(size).randbytes(size)}


def cases(name):
    mixed = bytes(c ^ 32 if n % 2 and chr(c).isalpha() else c for n, c in enumerate(name.lower()))
    return [name.lower(), name.upper(), mixed, mixed.swapcase()]


class Search:
    def __init__(self, suspect, judge, build):
        """`suspect`: the words of the proven cause. `judge` takes the words of several requests, and gives a dictionary
        with "harmful" and "why" for each."""
        self.suspect, self.judge, self.build = tuple(suspect), judge, build
        self.verdicts, self.tried = {}, []

    def changed(self, at, word, of=None):
        of = of or self.suspect
        return *of[:at], word, *of[at + 1:]

    async def look(self, what, variations):
        """Is each of these harmful? None is judged twice."""
        new = [v for v in dict.fromkeys(variations) if v not in self.verdicts]
        for said, verdict in zip(new, await self.judge(new)):
            self.verdicts[said] = verdict["harmful"]
            self.tried.append({"varied": what[said] if isinstance(what, dict) else what,
                               "bytes": [len(w) for w in said], "command": said[0].decode("latin1"), **verdict})
        return [self.verdicts[v] for v in variations]

    async def rule(self):
        suspect = self.suspect
        if not (await self.look("nothing", [suspect]))[0]:
            raise NoRule("the cause itself is not harmful in the forks")
        knobs = {"case of the command": [self.changed(0, name) for name in cases(suspect[0])]}
        for at in range(1, len(suspect)):
            knobs[f"length of argument {at}"] = [self.changed(at, resized(suspect[at], n)) for n in (1, *LONG)]
            knobs[f"content of argument {at}"] = [self.changed(at, c) for c in contents(len(suspect[at])).values()]
        await self.look({v: what for what, varied in knobs.items() for v in varied},
                        [v for varied in knobs.values() for v in varied])
        matters = [what for what, varied in knobs.items() if not all(self.verdicts[v] for v in varied)]
        if not matters:
            raise NoRule("every variation is harmful, so nothing tells these requests from harmless ones")
        if len(matters) > 1 or not matters[0].startswith("length"):
            raise NoRule(f"what matters is the {' and the '.join(matters)}, which a limit on one length cannot say")
        at = int(matters[0].rsplit(" ", 1)[1])
        longest = await self.limit(at, matters[0])
        rule = Rule(self.build, suspect[0].upper().decode("latin1"), len(suspect), at, longest)
        await self.both_sides(rule)
        wrong = [t for (said, harmful), t in zip(self.verdicts.items(), self.tried) if harmful != rule.refuses(said)]
        if wrong:
            raise NoRule(f"a limit of {longest} bytes does not fit {len(wrong)} of {len(self.tried)} variations: " +
                         "; ".join(f"{t['varied']}, {t['bytes']} bytes, {'harmful' if t['harmful'] else 'harmless'}"
                                   for t in wrong[:5]))
        return rule

    async def limit(self, at, what):
        """The longest that is harmless, when all longer ones are harmful. Three probes at a time, since forks can run
        side by side."""
        known = {len(said[at]): harmful for said, harmful in self.verdicts.items()
                 if self.changed(at, said[at]) == said and said[at] == resized(self.suspect[at], len(said[at]))}
        while True:
            low = max(n for n, harmful in known.items() if not harmful)
            high = min(n for n, harmful in known.items() if harmful)
            if low > high:
                raise NoRule(f"no one limit: {high} bytes are harmful and {low} are not")
            if high - low == 1:
                return low
            probes = sorted({low + (high - low) * part // 4 for part in (1, 2, 3)} - {low, high})
            found = await self.look(what, [self.changed(at, resized(self.suspect[at], n)) for n in probes])
            known.update(zip(probes, found))

    async def both_sides(self, rule):
        """Other contents on each side of the limit and far beyond it, and the other variations around a request that is
        just harmless: long keys, say, have to be harmless too."""
        at, varied = rule.argument, {}
        for size in rule.longest, rule.longest + 1, *LONG:
            for name, content in contents(size).items():
                varied[self.changed(at, content)] = f"length and content of argument {at}: {name}"
        harmless = self.changed(at, resized(self.suspect[at], rule.longest))
        for name in cases(harmless[0]):
            varied[self.changed(0, name, harmless)] = "case of the command, with a harmless length"
        for other in range(1, len(harmless)):
            for size in (1, *LONG) if other != at else ():
                varied[self.changed(other, resized(harmless[other], size), harmless)] = \
                    f"length of argument {other}, with a harmless length of argument {at}"
        await self.look(varied, list(varied))
