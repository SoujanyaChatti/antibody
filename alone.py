"""Tries other versions of a request that stops the server by itself, each in a fork of a point just before it.

That point holds the data the request needs, such as the key it reads, and arguments that name such data stay as they
are. Harmful is that the server stops: it dies, or does not finish its answer in PATIENCE seconds, as when an answer
grows until the machine has no memory left.
"""
import asyncio
import time

from points import Point
from replay import Fork, batches
from snapshots import Died

AT_ONCE = 3         # forks at one time, beside the server that clients use
PATIENCE = 10       # seconds for a whole answer
END = b"*1\r\n$4\r\nPING\r\n"


class Alone:
    """Use it in `async with`. `before`: the requests after `point` and before the one to vary. `taken`: every word of
    the requests in the log before it."""

    def __init__(self, snapshots, point, before, suspect, taken):
        self.snapshots, self.point, self.before, self.made = snapshots, point, before, None
        self.names = {n for n, word in enumerate(suspect) if n and word in taken}
        self.gate, self.forks, self.spent = asyncio.Semaphore(AT_ONCE), 0, {"starting": 0.0, "all": 0.0}
        self.moved = []

    async def __aenter__(self):
        if self.before:
            try:
                async with Fork(self.snapshots, self.point) as fork:
                    for batch in batches(self.before):
                        await fork.give(batch)
                    self.made = await self.snapshots.capture(
                        fork.server, lambda: [*self.point.snapshot, *(r.frame for r in self.before)])
                    await self.snapshots.ready(self.made)
            except BaseException:
                await self.__aexit__()
                raise
            self.point = Point(self.made, None, 0)
        return self

    async def __aexit__(self, *_):
        if self.made:
            await self.snapshots.remove(self.made)
            self.made = None

    async def judge(self, said, fully=False):
        """`fully` is for the same calls as `Variations.judge`, and changes nothing here."""
        async with self.gate:
            self.forks += 1
            began = time.monotonic()
            server = await self.snapshots.fork(self.point.snapshot)
            self.spent["starting"] += time.monotonic() - began
            asked, answer, why = time.monotonic(), b"", []
            try:
                # The answer may be hundreds of megabytes: it ends where the PING after it is answered.
                server.writer.write(b"*%d\r\n" % len(said) + b"".join(b"$%d\r\n%s\r\n" % (len(w), w) for w in said) + END)
                await server.writer.drain()
                tail = b""
                async with asyncio.timeout(PATIENCE):
                    while not tail.endswith(b"+PONG\r\n"):
                        data = await server.reader.read(1 << 20)
                        if not data:
                            raise Died()
                        answer = answer or data[:80]
                        tail = (tail + data)[-16:]
            except (Died, OSError, asyncio.IncompleteReadError):
                why = ["crash"]
            except TimeoutError:
                why = [f"no whole answer in {PATIENCE} s"]
            finally:
                took = time.monotonic() - asked
                await server.end()
                self.spent["all"] += time.monotonic() - began
        return {"harmful": bool(why), "why": why, "seconds": round(took, 3),
                "answer": answer.decode("latin1").split("\r\n")[0][:60], "trigger_crashes": why == ["crash"]}

    async def judge_all(self, several):
        try:
            async with asyncio.TaskGroup() as group:
                tasks = [group.create_task(self.judge(said)) for said in several]
        except ExceptionGroup as failed:
            raise failed.exceptions[0]
        return [t.result() for t in tasks]
