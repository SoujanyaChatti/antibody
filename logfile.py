"""The log on disk: one record per request and per reply, of which a forgotten beginning is cut off.

Nothing reads back what the log has forgotten, but the file kept it: a soak of an hour left 5.9 GiB. A file has no cheap
way to lose its beginning that works everywhere, so the rest is copied to a new file that takes the old one's place.
That copy is only made once the part to cut is as long as the part to keep, so each byte is copied about once.
"""
import asyncio
import os
import shutil

LEAST = 16 << 20    # bytes: a shorter beginning is not worth a copy


def copy(source, target, start, end):
    with open(source, "rb") as old, open(target, "wb") as new:
        old.seek(start)
        left = end - start
        while left:
            chunk = old.read(min(left, 1 << 20))
            if not chunk:
                raise EOFError(f"{source} ends {left} bytes early")
            new.write(chunk)
            left -= len(chunk)


class LogFile:
    def __init__(self, path):
        self.path = path
        self.file = open(path, "wb", buffering=0)  # unbuffered: a record is with the kernel before anything goes on
        self.written = 0        # bytes since the start, the cut ones too
        self.cut_at = 0         # where in those the file now starts
        self.cutting = None

    def write(self, record):
        self.file.write(record)
        self.written += len(record)

    def close(self):
        self.file.close()

    def cut_before(self, at, least=None):
        """Starts cutting off what comes before byte `at` of all that was written, if that is worth it. A cut runs on
        its own, while records are still written; a second is not started while one runs."""
        gone, kept = at - self.cut_at, self.written - at
        if gone >= max(LEAST if least is None else least, kept) and (self.cutting is None or self.cutting.done()):
            self.cutting = asyncio.create_task(self.cut(at))
        return self.cutting

    async def cut(self, at):
        new, upto = self.path + ".cut", self.written
        try:
            await asyncio.to_thread(copy, self.path, new, at - self.cut_at, upto - self.cut_at)
            # From here to the swap there is no await, so no record can be written in between and lost.
            with open(self.path, "rb") as old, open(new, "ab") as tail:
                old.seek(upto - self.cut_at)
                shutil.copyfileobj(old, tail)
            os.replace(new, self.path)
            self.file.close()
            self.file = open(self.path, "ab", buffering=0)
            self.cut_at = at
        finally:
            if os.path.exists(new):
                os.unlink(new)
