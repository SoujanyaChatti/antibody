"""Rules that a proxy refuses requests by, and the shelf on which proxies leave them for each other.

A rule belongs to one build of a server, known by the hash of its program: what corrupts one build may be right in
another. The shelf is a directory that all proxies can read.
"""
import hashlib
import json
import os
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Rule:
    build: str          # SHA-256 of the server's program
    command: str        # in capitals; a request may write it in any case
    words: int          # how many words the request has, the command among them
    argument: int       # the one that matters, counted from 1
    longest: int        # the most bytes it may have

    def __post_init__(self):
        # A rule may come from a file, and a wrong one would refuse what it should not.
        numbers = self.words, self.argument, self.longest
        if not (isinstance(self.build, str) and len(self.build) == 64 and isinstance(self.command, str)
                and all(type(n) is int for n in numbers) and 0 < self.argument < self.words and self.longest >= 0):
            raise ValueError(f"not a rule: {self}")

    def refuses(self, said):
        """`said`: the words of a request."""
        return len(said) == self.words and len(said[self.argument]) > self.longest \
            and said[0].upper() == self.command.encode("latin1")

    def __str__(self):
        return f"{self.command} with more than {self.longest} bytes in argument {self.argument}"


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
