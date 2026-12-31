"""Gives a fork of a point the same requests again, in batches, with or without gdb beside the server.

Addresses repeat between two forks only when both are given the same bytes in the same portions over the same number of
connections, since a server's buffers grow with what it reads at once. So a plan, the list of batches, is made once and
used for both, every batch is answered before the next one goes out, and a fork whose first connection failed is not
used.
"""
import asyncio

from snapshots import Died, NoDebugger, Stopped, read_frame

MOST, BYTES = 256, 8192     # in one batch; few enough bytes to arrive in one piece
PATIENCE = 60               # seconds for one batch


def batches(requests, single=()):
    """`single` are requests that get a batch of their own."""
    plan, size, single = [], 0, set(single)
    for request in requests:
        alone = request in single
        if not plan or alone or plan[-1][-1] in single or len(plan[-1]) == MOST or size + len(request.frame) > BYTES:
            plan.append([])
            size = 0
        plan[-1].append(request)
        size += len(request.frame)
    return plan


class Fork:
    """One server from a point. `seen` is what gdb reported, each with the batch it happened in as "during"; `crash`
    is its last report, or {} when the server died without gdb."""

    def __init__(self, snapshots, point):
        self.snapshots, self.point = snapshots, point
        self.server = self.gdb = self.listening = self.now = self.crash = None
        self.seen = []

    async def __aenter__(self):
        for _ in range(3):
            self.server = await self.snapshots.fork(self.point.snapshot)
            if self.server.tries == 1:
                return self
            await self.server.end()
        raise Stopped("three forks in a row did not answer at once")

    async def __aexit__(self, *_):
        if self.listening:
            self.listening.cancel()
            await asyncio.gather(self.listening, return_exceptions=True)
        if self.gdb:
            await self.gdb.end()
        await self.server.end()

    async def attach(self, *orders):
        """gdb stops the server, takes the orders, and lets it go on."""
        self.gdb = await self.snapshots.debug(self.server)
        async with asyncio.timeout(PATIENCE):
            await self.gdb.next()
            await self.gdb.order(*orders, "go")
        self.listening = asyncio.create_task(self.listen())

    async def listen(self):
        while (report := await self.gdb.next())["at"] == "stop":
            # The server stands still until told to go on, so `now` is the batch that did this.
            self.seen.append({**report, "during": self.now})
            await self.gdb.order("go")
        return report

    async def give(self, batch):
        """The replies. Died when the server dies of it, with or without gdb."""
        self.now = batch

        async def replies():
            self.server.writer.write(b"".join(r.frame for r in batch))
            await self.server.writer.drain()
            return [await read_frame(self.server.reader) for _ in batch]

        asking = asyncio.create_task(replies())
        try:
            await asyncio.wait({asking, self.listening} - {None}, timeout=PATIENCE,
                               return_when=asyncio.FIRST_COMPLETED)
            if self.listening and self.listening.done():
                self.crash = self.listening.result()        # raises what went wrong with gdb
                raise Died()
            if not asking.done():
                raise NoDebugger(f"no answer to a batch in {PATIENCE} s")
            return asking.result()
        except (asyncio.IncompleteReadError, OSError):
            self.crash = {}
            raise Died()
        finally:
            asking.cancel()
            await asyncio.gather(asking, return_exceptions=True)

    def during(self, batch, what):
        return [s[what] for s in self.seen if s["during"] is batch and what in s]


async def crashes(snapshots, point, requests):
    """Does a fork of the point die of these requests? One that answers nonsense has not died."""
    async with Fork(snapshots, point) as fork:
        try:
            for batch in batches(requests):
                await fork.give(batch)
        except Died:
            return True
        except ValueError:
            pass
        return False
