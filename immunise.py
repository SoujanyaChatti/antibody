"""From one harmful request to a rule about its shape.

One thing is varied at a time: the case of the command, and the length and the content of each argument, the value of
one that is a number, and the case of one that is a word. `judge` says of each variation whether it is harmful. Nothing
here knows what should matter, or where a limit should be. A rule can say how long one argument may be, or how low or
high a number in it may be, and that other arguments have to be certain words. It is made only when every variation
tried fits it.
"""
import random

from rules import Rule, number

LONG = 200, 4096, 65536
NUMBERS = 0, 1, -1, 10**3, -10**3, 10**6, -10**6, 10**9, -10**9, 10**12, -10**12, 10**18, -10**18, 2**63 - 1, -2**63
CLOSE = 100         # a limit on a number is found to within one part in this many
AGAIN = 3           # times the last harmless number is tried once more: harmful once is harmful
MARGIN = 10         # per cent: a number this close to a harmful one is refused, though harmless every time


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


def name(knob):
    kind, at = knob
    return f"{kind} of {f'argument {at}' if at else 'the command'}"


class Search:
    def __init__(self, suspect, judge, build, keep=()):
        """`suspect`: the words of the proven cause. `judge` takes the words of several requests, and gives a dictionary
        with "harmful" and "why" for each. `keep`: arguments that name data the request needs, which stay as they are."""
        self.suspect, self.judge, self.build, self.keep = tuple(suspect), judge, build, set(keep)
        self.verdicts, self.tried = {}, []
        self.margin = set()         # harmless every time, and refused all the same: close to a harmful number

    def changed(self, at, word, of=None):
        of = of or self.suspect
        return *of[:at], word, *of[at + 1:]

    async def look(self, what, variations):
        """Is each of these harmful? None is judged twice."""
        new = [v for v in dict.fromkeys(variations) if v not in self.verdicts]
        for said, verdict in zip(new, await self.judge(new)):
            self.verdicts[said] = verdict["harmful"]
            self.note(what[said] if isinstance(what, dict) else what, said, verdict)
        return [self.verdicts[v] for v in variations]

    def note(self, what, said, verdict):
        value = [number(w) for w in said[1:]]
        self.tried.append({"varied": what, "bytes": [len(w) for w in said], "command": said[0].decode("latin1"),
                           **({"numbers": value} if any(v is not None for v in value) else {}), **verdict})

    async def rule(self):
        suspect = self.suspect
        if not (await self.look("nothing", [suspect]))[0]:
            raise NoRule("the cause itself is not harmful in the forks")
        knobs = {("case", 0): [self.changed(0, n) for n in cases(suspect[0])]}
        for at in range(1, len(suspect)):
            if at in self.keep:
                continue
            word = suspect[at]
            knobs["length", at] = [self.changed(at, resized(word, n)) for n in (1, *LONG)]
            knobs["content", at] = [self.changed(at, c) for c in contents(len(word)).values()]
            if number(word) is not None:
                knobs["value", at] = [self.changed(at, b"%d" % n) for n in NUMBERS if b"%d" % n != word]
            elif word.isalpha():
                knobs["case", at] = [self.changed(at, c) for c in cases(word) if c != word]
        await self.look({v: name(knob) for knob, varied in knobs.items() for v in varied},
                        [v for varied in knobs.values() for v in varied])
        matters = {knob for knob, varied in knobs.items() if not all(self.verdicts[v] for v in varied)}
        if not matters:
            raise NoRule("every variation is harmful, so nothing tells these requests from harmless ones")
        # A word that has to be itself: in another case it is as harmful, and any other change takes the harm away.
        fixed = {at for kind, at in knobs if kind == "case" and at and ("case", at) not in matters
                 and not any(self.verdicts[v] for knob in (("length", at), ("content", at)) for v in knobs[knob])}
        rest = {(kind, at) for kind, at in matters if at not in fixed}
        keywords = tuple((at, suspect[at].upper().decode("latin1")) for at in sorted(fixed))
        values = {at for kind, at in rest if kind == "value"}
        if len(values) == 1 and not rest - {(kind, *values) for kind in ("value", "length", "content")}:
            # A number's length and content matter as far as they change the number: the check at the end says so.
            at = values.pop()
            lowest, highest = await self.range(at)
            rule = Rule(self.build, suspect[0].upper().decode("latin1"), len(suspect), at, lowest=lowest,
                        highest=highest, keywords=keywords)
        elif len(rest) == 1 and next(iter(rest))[0] == "length":
            at = next(iter(rest))[1]
            rule = Rule(self.build, suspect[0].upper().decode("latin1"), len(suspect), at,
                        await self.limit(at, name(("length", at))), keywords=keywords)
        elif not rest:
            raise NoRule(f"only words that have to be as they are matter ({', '.join(w for _, w in keywords)}), "
                         "which gives no limit")
        else:
            raise NoRule(f"what matters is the {' and the '.join(map(name, sorted(rest)))}, which one limit cannot say")
        await self.both_sides(rule)
        wrong = [(said, harmful) for said, harmful in self.verdicts.items()
                 if harmful != rule.refuses(said) and said not in self.margin]
        if wrong:
            raise NoRule(f"{rule} does not fit {len(wrong)} of {len(self.verdicts)} variations: " + "; ".join(
                f"{[len(w) for w in said]} bytes, {[number(w) for w in said[1:]]}, "
                f"{'harmful' if harmful else 'harmless'}" for said, harmful in wrong[:5]))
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

    def numbers(self, at):
        return {number(said[at]): harmful for said, harmful in self.verdicts.items()
                if self.changed(at, said[at]) == said and number(said[at]) is not None}

    async def range(self, at):
        """The lowest and the highest harmless number, when all beyond are harmful; None on a side where none is."""
        known = self.numbers(at)
        harmless = [n for n, harmful in known.items() if not harmful]
        if not harmless:
            raise NoRule(f"no number in argument {at} is harmless")
        low, high = min(harmless), max(harmless)
        inside = [n for n, harmful in known.items() if harmful and low < n < high]
        if inside:
            raise NoRule(f"no one range: {inside[0]} is harmful, between {low} and {high}, which are not")
        below = any(harmful and n < low for n, harmful in known.items())
        above = any(harmful and n > high for n, harmful in known.items())
        return (-await self.edge(at, -1) if below else None), (await self.edge(at, 1) if above else None)

    async def edge(self, at, side):
        """Bisection outwards on one side, with numbers turned around for the low one: the farthest harmless number,
        within one part in CLOSE of the nearest harmful one beyond it.

        Near a limit that depends on the machine's state, such as its free memory, a number may stop the server in one
        fork and not in another. Once is enough to call it harmful. So a harmless number beyond a harmful one is tried
        again, and so is the last harmless one at the end; only what is harmless every time stays harmless."""
        what = f"value of argument {at}"
        while True:
            values = {side * n: harmful for n, harmful in self.numbers(at).items()}
            center = min(n for n, harmful in values.items() if not harmful)
            near = min((n for n, harmful in values.items() if harmful and n > center), default=None)
            if near is None:
                raise NoRule(f"no one range: harmless numbers lie beyond the harmful ones in argument {at}")
            beyond = [n for n, harmful in values.items() if not harmful and n > near]
            if beyond and not await self.again(at, side, beyond):
                close = [n for n in beyond if (n - near) * 100 <= MARGIN * abs(near)]
                if len(close) < len(beyond):
                    raise NoRule(f"no one range: {side * max(beyond)} is harmless in every try, beyond {side * near}")
                for n in close:         # within the margin of a harmful number: refused, and the report says so
                    said = self.changed(at, b"%d" % (side * n))
                    self.margin.add(said)
                    self.verdicts[said] = True
            if beyond:
                continue
            far = max(n for n, harmful in values.items() if not harmful)
            if near - far <= max(1, abs(far) // CLOSE):
                if await self.again(at, side, [far]):
                    continue
                return far
            if far >= 1 and near > 4 * far:         # far apart: in steps of the same ratio
                probes = {round(far * (near / far) ** (part / 4)) for part in (1, 2, 3)}
            else:
                probes = {far + (near - far) * part // 4 for part in (1, 2, 3)}
            probes = sorted(p for p in probes if far < p < near and -2**63 <= side * p < 2**63)
            if not probes:
                return far
            await self.look(what, [self.changed(at, b"%d" % (side * p)) for p in probes])

    async def again(self, at, side, numbers):
        """Tries each of these harmless numbers AGAIN times more. Those that are harmful once become harmful. Whether
        any did."""
        said = [self.changed(at, b"%d" % (side * n)) for n in numbers]
        verdicts = await self.judge([one for one in said for _ in range(AGAIN)])
        changed = False
        for n, one in enumerate(said):
            mine = verdicts[n * AGAIN:(n + 1) * AGAIN]
            for verdict in mine:
                self.note(f"value of argument {at}, once more", one, verdict)
            if any(v["harmful"] for v in mine):
                self.verdicts[one], changed = True, True
        return changed

    async def both_sides(self, rule):
        """Other contents on each side of the limit and far beyond it, and the other variations around a request that is
        just harmless: long keys, say, have to be harmless too."""
        at, varied = rule.argument, {}
        if rule.longest is None:
            return await self.both_sides_of_a_number(rule)
        for size in rule.longest, rule.longest + 1, *LONG:
            for label, content in contents(size).items():
                varied[self.changed(at, content)] = f"length and content of argument {at}: {label}"
        harmless = self.changed(at, resized(self.suspect[at], rule.longest))
        for each in cases(harmless[0]):
            varied[self.changed(0, each, harmless)] = "case of the command, with a harmless length"
        for other in range(1, len(harmless)):
            for size in (1, *LONG) if other != at and other not in self.keep else ():
                varied[self.changed(other, resized(harmless[other], size), harmless)] = \
                    f"length of argument {other}, with a harmless length of argument {at}"
        await self.look(varied, list(varied))

    async def both_sides_of_a_number(self, rule):
        """The case of the command and of the fixed words, on both sides of each limit."""
        at, varied, known = rule.argument, {}, self.numbers(rule.argument)
        sides = []
        for limit, side in (rule.lowest, -1), (rule.highest, 1):
            if limit is not None:
                # Well clear of the limit on each side, where the verdicts do not vary: the harmless number farthest
                # from it, and the harmful one farthest out.
                sides += [min((n for n, harmful in known.items() if not harmful), key=lambda n: side * n),
                          max((n for n, harmful in known.items() if harmful and side * n > side * limit),
                              key=lambda n: side * n)]
        for n in sides:
            for each in cases(self.suspect[0]):
                varied[self.changed(0, each, self.changed(at, b"%d" % n))] = f"case of the command, with {n}"
            for other, word in rule.keywords:
                for each in cases(word.encode("latin1")):
                    varied[self.changed(other, each, self.changed(at, b"%d" % n))] = f"case of argument {other}, with {n}"
        await self.look(varied, list(varied))
