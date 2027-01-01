"""Rules that a proxy refuses requests by, and the shelf on which proxies leave them for each other.

A rule belongs to one build of a server, known by the hash of its program: what corrupts one build may be right in
another. The shelf is a directory that all proxies can read.
"""
import hashlib
import hmac
import json
import os
import re
from dataclasses import asdict, dataclass


def number(word):
    """A whole number as a server reads it: digits, a minus at most, no leading zero, and 64 bits. Other spellings are
    words like any other."""
    if len(word) <= 20 and re.fullmatch(rb"0|-?[1-9][0-9]*", word) and -2**63 <= (value := int(word)) < 2**63:
        return value
    return None


@dataclass(frozen=True)
class Rule:
    build: str          # SHA-256 of the server's program
    command: str        # in capitals; a request may write it in any case
    words: int          # how many words the request has, the command among them
    argument: int       # the one that matters, counted from 1
    longest: int | None = None      # the most bytes it may have
    lowest: int | None = None       # if it is a number, the least it may be
    highest: int | None = None      # and the most
    keywords: tuple = ()            # pairs of an argument and a word: the rule is only for requests with these, in any case

    def __post_init__(self):
        # A rule may come from a file, and a wrong one would refuse what it should not.
        try:
            keywords = tuple((at, word) for at, word in self.keywords)
        except (TypeError, ValueError):
            raise ValueError(f"not a rule: {self}")
        object.__setattr__(self, "keywords", keywords)
        limits = self.longest, self.lowest, self.highest
        if not (isinstance(self.build, str) and len(self.build) == 64 and isinstance(self.command, str)
                and all(type(n) is int for n in (self.words, self.argument)) and 0 < self.argument < self.words
                and all(n is None or type(n) is int for n in limits) and any(n is not None for n in limits)
                and (self.longest is None or self.longest >= 0)
                and (self.lowest is None or self.highest is None or self.lowest <= self.highest)
                and all(type(at) is int and 0 < at < self.words and at != self.argument and isinstance(word, str)
                        for at, word in keywords)):
            raise ValueError(f"not a rule: {self}")

    def refuses(self, said):
        """`said`: the words of a request."""
        if len(said) != self.words or said[0].upper() != self.command.encode("latin1") or \
                any(said[at].upper() != word.encode("latin1") for at, word in self.keywords):
            return False
        word = said[self.argument]
        if self.longest is not None and len(word) > self.longest:
            return True
        value = None if self.lowest is None and self.highest is None else number(word)
        return value is not None and (self.lowest is not None and value < self.lowest
                                      or self.highest is not None and value > self.highest)

    def __str__(self):
        a, parts = self.argument, []
        if self.longest is not None:
            parts.append(f"more than {self.longest} bytes in argument {a}")
        if self.lowest is not None and self.highest is not None:
            parts.append(f"argument {a} outside {self.lowest} to {self.highest}")
        elif self.lowest is not None:
            parts.append(f"argument {a} below {self.lowest}")
        elif self.highest is not None:
            parts.append(f"argument {a} above {self.highest}")
        return f"{self.command} with {' or '.join(parts)}" + "".join(
            f", when argument {at} is {word}" for at, word in self.keywords)


def sign(key, fields):
    """HMAC-SHA256 of a rule's fields under the shared key."""
    return hmac.new(key, json.dumps(fields, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def read(text, key):
    """A rule from the text of its file, or ValueError with why not. With a key, only a rule signed with it."""
    data = json.loads(text)
    if key is None:
        data = data.get("rule", data) if isinstance(data, dict) else data
    elif not (isinstance(data, dict) and isinstance(data.get("rule"), dict) and isinstance(data.get("signature"), str)):
        raise ValueError("it is not signed")
    elif not hmac.compare_digest(sign(key, data["rule"]), data["signature"]):
        raise ValueError("its signature is not that of the shared key")
    else:
        data = data["rule"]
    if not isinstance(data, dict):
        raise ValueError("it holds no rule")
    try:
        return Rule(**data)
    except TypeError as why:
        raise ValueError(str(why))


class Shelf:
    """A directory of rules. With a key, each is signed, and one that is not signed with it is not taken."""

    def __init__(self, directory, key=None):
        self.directory, self.key, self.seen = directory, key, set()
        os.makedirs(directory, exist_ok=True)

    def put(self, rule):
        fields = asdict(rule)
        text = json.dumps({"rule": fields, "signature": sign(self.key, fields)} if self.key else fields, indent=1)
        path = os.path.join(self.directory, hashlib.sha256(text.encode()).hexdigest()[:16] + ".json")
        with open(f"{path}.{os.getpid()}", "w") as file:
            file.write(text)
        os.replace(file.name, path)     # so that nobody reads half a rule

    def files(self):
        out = {}
        for name in sorted(n for n in os.listdir(self.directory) if n.endswith(".json")):
            try:
                with open(os.path.join(self.directory, name)) as file:
                    out[name] = file.read()
            except OSError:
                pass
        return out

    def taken(self, files):
        """Of these files, what is new since the last look: a file's name, its rule or None, and why not."""
        for name in sorted(set(files) - self.seen):
            self.seen.add(name)
            try:
                yield name, read(files[name], self.key), None
            except ValueError as why:
                yield name, None, str(why)

    def new(self):
        return self.taken(self.files())

    async def look(self):
        return list(self.new())
