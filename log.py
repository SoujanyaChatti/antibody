"""The requests that a proxy has seen, numbered from 0, of which the oldest may be forgotten.

Recovery, Trace and Cleanse only ever go back to a point, so what came before the oldest point still kept or held is of
no use, and at thousands of requests a second it would fill the memory within the hour. Numbers stay as they were:
asking for a forgotten entry is an error, and a slice that reaches back into them gives what is left.
"""


class Forgotten(LookupError):
    pass


class Log:
    def __init__(self):
        self.start, self.kept = 0, []

    def __len__(self):
        return self.start + len(self.kept)

    def __iter__(self):
        return iter(self.kept)

    def append(self, entry):
        self.kept.append(entry)

    def __getitem__(self, at):
        if isinstance(at, slice):
            first, last, step = at.indices(len(self))
            return self.kept[max(first, self.start) - self.start:max(last, self.start) - self.start:step]
        if at < 0:
            at += len(self)
        if at < self.start:
            raise Forgotten(f"request {at} is forgotten: the log starts at {self.start}")
        return self.kept[at - self.start]

    def forget_before(self, at):
        """Forgets what comes before `at`. How many it forgot."""
        gone = max(0, min(at, len(self)) - self.start)
        if gone:
            del self.kept[:gone]
            self.start += gone
        return gone
