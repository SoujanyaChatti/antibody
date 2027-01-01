"""Tries other requests in the place of a proven cause, in forks, and says which are harmful.

Harmful is any of three: the faulty line touches the address that the bad pointer was read from, the server crashes, or
a later request gets another reply than it should. A crash alone would not do: a pointer with one wrong byte may lead
to memory that can be read, and then the server gives a wrong answer and lives.
"""
import asyncio
import contextlib
import random
import time

from points import Point
from replay import Fork, batches
from snapshots import Died
from trace import Cold, Request

AT_ONCE = 3         # forks at one time. Six are no faster on 4 CPUs
WATCHED = 4         # addresses at once: a processor has room for no more
BETWEEN = 200       # of the requests between the cause and the crash, how many each fork is given


class Variations:
    """Use it in `async with`. `words` and `say` take a request apart and put it together."""

    def __init__(self, snapshots, case, same_reply, words, say):
        self.snapshots, self.case, self.same_reply, self.words, self.say = snapshots, case, same_reply, words, say
        self.gate, self.point, self.made, self.forks = asyncio.Semaphore(AT_ONCE), case.point, None, 0
        self.moved, self.spent = [], {"starting": 0.0, "attaching gdb": 0.0, "all": 0.0}
        at = case.requests.index(case.suspect)
        self.before, self.between = case.requests[:at], case.requests[at + 1:-1][:BETWEEN]
        self.suspect, self.trigger = words(case.suspect.frame), words(case.trigger.frame)
        # An argument that the trigger repeats is a name: the trigger finds the damage by it, so it has to follow.
        self.names = {n for n, word in enumerate(self.suspect) if n and word in self.trigger}
        self.taken = {word for r in case.requests for word in words(r.frame)}
        self.turn = None

    async def __aenter__(self):
        try:
            if self.before:
                # Every fork would replay these, so they are put into a point of their own.
                async with Fork(self.snapshots, self.point) as fork:
                    for batch in batches(self.before):
                        await fork.give(batch)
                    self.made = await self.snapshots.capture(
                        fork.server, lambda: [*self.point.snapshot, *(r.frame for r in self.before)])
                    await self.snapshots.ready(self.made)
                self.point = Point(self.made, None, 0)
            async with self.fork() as fork:
                replies = [r for b in batches(self.between) for r in await fork.give(b)]
                await fork.give([self.case.trigger])        # Died would mean that the cause is not the cause
            # Requests that are answered the same with the cause and without it have nothing to do with it, so no
            # variation of it may change their replies either.
            self.apart = {r.id: r.reply for r, now in zip(self.between, replies)
                          if self.same_reply(r.frame, r.reply, now)}
            _, loads, died, _ = await self.to_the_trigger(self.plan(self.suspect))
            if not died or not loads:
                raise Cold("the cause does not lead to the same crash from the point before it")
            self.turn = len(loads) - 1
            return self
        except Died:
            await self.__aexit__()
            raise Cold("the server dies without the cause")
        except BaseException:
            await self.__aexit__()
            raise

    async def __aexit__(self, *_):
        if self.made:
            await self.snapshots.remove(self.made)
            self.made = None

    @contextlib.asynccontextmanager
    async def fork(self):
        self.forks += 1
        began = time.monotonic()
        async with Fork(self.snapshots, self.point) as fork:
            self.spent["starting"] += time.monotonic() - began
            yield fork
        self.spent["all"] += time.monotonic() - began

    async def attach(self, fork, order):
        began = time.monotonic()
        await fork.attach(order)
        self.spent["attaching gdb"] += time.monotonic() - began

    def renamed(self, said):
        """The same with names of the same length that nothing else uses. Otherwise a variation could change other
        requests' replies by rights."""
        said = list(said)
        for n in self.names:
            if said[n] != self.suspect[n]:
                for turn in range(1000):
                    if said[n] not in self.taken:
                        break
                    said[n] = bytes(random.Random(turn).choices(range(33, 127), k=len(said[n])))
                else:
                    raise Cold(f"no free name of {len(said[n])} bytes")
        return said

    def plan(self, said):
        swap = {self.suspect[n]: said[n] for n in self.names}
        ends = Request(-1, self.say(*said)), Request(-2, self.say(*[swap.get(w, w) for w in self.trigger]))
        return batches([ends[0], *self.between, ends[1]], ends)

    async def to_the_trigger(self, plan):
        """Fork A: the replies, what the trigger loaded, whether the server died, and the trigger's reply. gdb comes only
        for the trigger, since other requests may run the same instruction."""
        replies, loads = [], []
        async with self.fork() as fork:
            try:
                for batch in plan[:-1]:
                    replies += await fork.give(batch)
                await self.attach(fork, {"load": self.case.load})
                try:
                    return replies, loads, False, (await fork.give(plan[-1]))[0]
                finally:
                    loads += fork.during(plan[-1], "load")
            except Died:
                return replies, loads, True, None

    async def touches(self, plan, address):
        """Fork B: the places in the source that touched the address while the server did the first request.

        It may be another address than in fork A: a batch that reaches the server in two pieces grows its buffers
        otherwise, and so moves what it allocates next (spikes/forks_same.py, condition D). We think it happens here
        since this fork runs under gdb for the whole plan, but have not shown that. So this fork also says where its own trigger read, and if nobody watched
        there, that address is watched as well in the next.
        """
        watched = [address]
        while len(watched) <= WATCHED:
            async with self.fork() as fork:
                await self.attach(fork, {"touch": watched, "load": self.case.load})
                try:
                    for batch in plan:
                        await fork.give(batch)
                except Died:
                    pass
                loads = fork.during(plan[-1], "load")
                touched = fork.during(plan[0], "touch")
            if len(loads) <= self.turn:
                raise Cold("the trigger reads the pointer in one fork and not in another")
            if (own := loads[self.turn]["address"]) in watched:
                return [{k: t[k] for k in ("function", "file", "line")} for t in touched if own in t["addresses"]]
            watched.append(own)
            self.moved.append([len(w) for w in self.words(plan[0][0].frame)])
        raise Cold(f"the address was another one in each of {WATCHED + 1} forks")

    async def judge(self, said, fully=False):
        """`fully`: look for the write also when the crash has settled it."""
        plan = self.plan(self.renamed(said))
        async with self.gate:
            replies, loads, died, last = await self.to_the_trigger(plan)
            places = await self.touches(plan, loads[self.turn]["address"]) \
                if len(loads) > self.turn and (fully or not died) else []
        other = [r.id for r, now in zip(self.between, replies[1:])
                 if r.id in self.apart and not self.same_reply(r.frame, self.apart[r.id], now)]
        why = [*["writes to the address"] * (self.case.site in places), *["crash"] * died,
               *["wrong later reply"] * bool(other)]
        return {"harmful": bool(why), "why": why, "touched_by": places, "trigger_crashes": died,
                "trigger_reply": last and last[:80].decode("latin1").strip(), "replies_changed": other}

    async def judge_all(self, several):
        try:
            async with asyncio.TaskGroup() as group:        # one that fails stops the others
                tasks = [group.create_task(self.judge(said)) for said in several]
        except ExceptionGroup as failed:
            raise failed.exceptions[0]
        return [t.result() for t in tasks]
