"""Rules that a proxy refuses requests by, and the shelf on which proxies leave them for each other.

A rule belongs to one build of a server, known by the hash of its program: what corrupts one build may be right in
another. The shelf is a directory that all proxies can read.
"""
import hashlib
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


class Shelf:
    def __init__(self, directory):
        self.directory, self.seen = directory, set()
        os.makedirs(directory, exist_ok=True)

    def put(self, rule):
        text = json.dumps(asdict(rule), indent=1)
        path = os.path.join(self.directory, hashlib.sha256(text.encode()).hexdigest()[:16] + ".json")
        with open(f"{path}.{os.getpid()}", "w") as file:
            file.write(text)
        os.replace(file.name, path)     # so that nobody reads half a rule

    def new(self):
        """What has come since the last look: pairs of a file's name and its rule, or None if it holds none."""
        names = {n for n in os.listdir(self.directory) if n.endswith(".json")} - self.seen
        self.seen |= names
        for name in sorted(names):
            try:
                with open(os.path.join(self.directory, name)) as file:
                    yield name, Rule(**json.load(file))
            except (ValueError, TypeError, OSError):
                yield name, None
