"""From a crash back to the request that caused it, in forks of points taken before the crash.

A bad pointer is followed back once: which instruction loaded it, from which address (fork A), and which request wrote
there last before the crash (fork B, with a hardware watchpoint). When that trail goes cold, requests are left out
until the smallest set that still crashes is left. The answer says which of the two gave it. Either way it counts only
once `prove` agrees.
"""
import time
from dataclasses import dataclass

from prove import prove
from replay import Fork, batches, crashes
from snapshots import Died, NoDebugger

ONE_BY_ONE = 256        # replays up to this long are given one request at a time from the start


class Cold(Exception):
    """The trail is lost, and why."""


@dataclass(eq=False)
class Request:
    """One that was never sent, to try in a fork."""
    id: int
    frame: bytes
    reply: bytes | None = None


@dataclass
class Case:
    """A proven cause, with what is needed to try other requests in its place."""
    point: object
    requests: list      # after the point, the trigger last
    suspect: object
    trigger: object
    site: dict          # where in the source the bad write was
    load: int           # the instruction that loads the pointer
    turn: int           # how many times it runs in the trigger before the time that matters


async def smallest(requests, crashes):
    """Delta debugging (Zeller and Hildebrandt's ddmin): the smallest part of `requests` that still crashes."""
    parts = 2
    while len(requests) > 1:
        size = -(-len(requests) // parts)
        chunks = [requests[at:at + size] for at in range(0, len(requests), size)]
        for chunk in chunks:
            if await crashes(chunk):
                requests, parts = chunk, 2
                break
        else:
            for at in range(0, len(requests), size) if parts > 2 else ():
                rest = requests[:at] + requests[at + size:]
                if await crashes(rest):
                    requests, parts = rest, max(parts - 1, 2)
                    break
            else:
                if parts >= len(requests):
                    break
                parts = min(len(requests), 2 * parts)
    return requests


class Trace:
    def __init__(self, snapshots, points, requests, trigger, same_reply, watch=True, one_by_one=ONE_BY_ONE):
        """`points`: latest first. `requests`: all that the server had been given, in order, the trigger last and
        without triggers of earlier crashes. `watch=False` goes straight to leaving requests out."""
        self.snapshots, self.points, self.requests, self.trigger = snapshots, points, requests, trigger
        self.same_reply, self.watch, self.one_by_one = same_reply, watch, one_by_one
        self.replays, self.case, self.load, self.single = [], None, None, [trigger]

    def plan(self, requests):
        """The batches for a replay. Whether damage kills can depend on how much a server reads at once, so all the
        forks of one trace are given their requests in the same way."""
        return batches(requests, requests if len(requests) <= self.one_by_one else self.single)

    async def dies(self, what, point, requests):
        began = time.monotonic()
        died = await crashes(self.snapshots, point, self.plan(requests))
        self.replays.append({"what": what, "point": point.position, "requests": len(requests), "crashed": died,
                             "seconds": round(time.monotonic() - began, 3)})
        return died

    def after(self, point):
        return [r for r in self.requests if r.id >= point.position]

    async def find(self):
        """What to report. `found` is true only for a proven cause."""
        began = time.monotonic()
        said = {"found": False, "trigger": self.trigger.id}
        try:
            clean = self.points[-1]
            if clean.position == 0 and await self.dies("the trigger alone", clean, [self.trigger]):
                # It needs nothing before it, so there is no earlier cause to look for.
                point = self.points[0]
                return self.report(said, [self.trigger], "the crashing request alone, on a clean server", point,
                                   await self.proof(point, [self.trigger]))
            trigger = await self.where(self.points[0])
            if not trigger:
                said["why"] = "the same requests do not crash the server again"
                return said
            self.single = [trigger]
            if trigger is not self.trigger:         # an earlier one, that did no harm the first time
                self.requests = self.requests[:self.requests.index(trigger) + 1]
                self.trigger, said["trigger"] = trigger, trigger.id
            if self.watch:
                try:
                    point, request, site, turn, loaded_by = await self.follow()
                    proof = await self.proof(point, [request])
                    if not proof["proven"]:
                        said["unproven_suspect"] = {"request": request.id, **site, "prove": proof}  # for a person
                        raise Cold(f"request {request.id} wrote last, but it is not proven")
                    if request is not self.trigger:
                        self.case = Case(point, self.after(point), request, self.trigger, site, self.load, turn)
                    return self.report(said, [request], "watchpoint", point, proof, **site, loaded_by=loaded_by)
                except (Cold, NoDebugger) as why:
                    said["trail_went_cold"] = str(why)
            point, requests = await self.leave_out()
            proof = await self.proof(point, requests)
            return self.report(said, requests, "leaving requests out", point, proof)
        except Cold as why:
            said["why"] = str(why)
            return said
        finally:
            said.update(seconds=round(time.monotonic() - began, 2), replays=self.replays)

    async def where(self, point):
        """The request that a fork dies of, or None. A short replay goes one by one, as from a client that waits, and
        if nothing comes of that, in batches. A long one goes in batches, then one by one in the batch that kills."""
        requests = self.after(point)
        for _ in range(6):
            began, plan, died_in = time.monotonic(), self.plan(requests), None
            async with Fork(self.snapshots, point) as fork:
                try:
                    for batch in plan:
                        await fork.give(batch)
                except Died:
                    died_in = batch
                except ValueError as why:
                    raise Cold(f"the server does not speak RESP any more: {why}")
            self.replays.append({"what": "does it crash again", "point": point.position, "requests": len(requests),
                                 "batches": len(plan), "crashed": bool(died_in),
                                 "seconds": round(time.monotonic() - began, 3)})
            if died_in and len(died_in) == 1:
                return died_in[0]
            if died_in:
                self.single = [*died_in, self.trigger]
            elif 2 < len(requests) <= self.one_by_one:
                self.one_by_one = 0
            else:
                break
        return None

    async def proof(self, point, suspects):
        return await prove(self.snapshots, point, self.after(point), suspects, self.trigger, self.plan)

    def report(self, said, requests, method, point, proof, **more):
        said.update(found=proof["proven"], method=method, requests=[r.id for r in requests],
                    trigger_is_the_cause=requests == [self.trigger], point=point.position,
                    after_the_point=len(self.after(point)), prove=proof, **more)
        if not proof["proven"]:
            said["why"] = "the suspect is not proven"
        return said

    async def follow(self):
        """The last request that wrote where the bad pointer was read, and its place in the source."""
        for point in self.points:
            requests = self.after(point)
            self.single = [self.trigger]
            for _ in range(4):      # batches, then one by one inside one of them; more only if the last write moves
                plan = self.plan(requests)
                address, turn, crash = await self.address(point, plan)
                hit = await self.last_write(point, plan, address, crash)
                if not hit or len(hit[0]) == 1:
                    break
                self.single = [*hit[0], self.trigger]
            else:
                raise Cold("the last write is in another batch each time")
            if hit:
                (request,), site = hit
                if not site["line"]:
                    raise Cold(f"request {request.id} wrote last, in code without lines")
                return point, request, site, turn, self.loaded_by
        raise Cold("the address is not written after any of the points")

    async def play(self, fork, plan, what):
        """Gives the plan up to the trigger. Every reply has to be the one of the first time, or this is another run
        than the one that crashed."""
        began, count = time.monotonic(), 0
        for batch in plan[:-1]:
            try:
                replies = await fork.give(batch)
            except Died:
                raise Cold(f"the server died before the trigger, in the batch of request {batch[0].id}")
            except ValueError as why:
                raise Cold(f"the server does not speak RESP any more: {why}")
            for request, reply in zip(batch, replies):
                if request.reply is not None and not self.same_reply(request.frame, request.reply, reply):
                    raise Cold(f"request {request.id} is answered differently")
            count += len(batch)
        self.replays.append({"what": what, "point": fork.point.position, "requests": count, "batches": len(plan) - 1,
                             "seconds": round(time.monotonic() - began, 3)})

    async def trigger_in(self, fork, plan):
        try:
            await fork.give(plan[-1])
        except Died:
            if fork.crash.get("at") != "crash":
                raise Cold(f"gdb did not see the crash: {fork.crash}")
            return fork.crash
        raise Cold("the server survives the trigger under gdb")

    async def address(self, point, plan):
        """Fork A: where this fork reads the bad pointer from. Addresses hold only for forks of the same point that are
        given the same plan. The loading instruction, once known, holds for all: the program is not started anew."""
        if not self.load:
            async with Fork(self.snapshots, point) as fork:
                await self.play(fork, plan, "find the instruction")
                await fork.attach()
                crash = await self.trigger_in(fork, plan)
                if "load" not in crash:
                    raise Cold(crash["why"])
                self.load, self.loaded_by = crash["load"], crash["loaded_by"]
        async with Fork(self.snapshots, point) as fork:
            await self.play(fork, plan, "find the address")
            await fork.attach({"load": self.load})
            crash = await self.trigger_in(fork, plan)
            loads = fork.during(plan[-1], "load")
        if not loads or loads[-1]["value"] != crash["pointer"]:
            raise Cold("the pointer that crashed is not the one that was loaded")
        return loads[-1]["address"], len(loads) - 1, crash

    async def last_write(self, point, plan, address, crash):
        """Fork B: the batch that wrote to the address last, and where in the source. None: it was not written."""
        async with Fork(self.snapshots, point) as fork:
            await fork.attach({"watch": address})
            await self.play(fork, plan, "watch the address")
            again = await self.trigger_in(fork, plan)
        writes = [s for s in fork.seen if "write" in s]
        self.replays[-1].update(address=hex(address), writes=len(writes))
        if again["watched_value"] != crash["pointer"]:
            raise Cold("the watched address does not hold the bad pointer: addresses did not repeat")
        if not writes:
            return None
        last = writes[-1]["write"]
        if last["value"] != crash["pointer"]:
            raise Cold("the bad pointer got there in a way that the watchpoint does not see")
        if not last["hardware"]:
            raise Cold("the watchpoint is not a hardware one")
        return writes[-1]["during"], {k: last[k] for k in ("function", "file", "line")}

    async def leave_out(self):
        """Request removal, from the latest point that the trigger alone does not crash."""
        for point in self.points:
            if await self.dies("the trigger alone", point, [self.trigger]):
                continue        # the damage is inside this point
            before = self.after(point)[:-1]

            async def still(part):
                return await self.dies("leave requests out", point, [*part, self.trigger])

            if not await still(before):
                raise Cold(f"no crash from the point at {point.position}")
            found = await smallest(before, still)
            if len(found) > 1:
                # Some may only have put the memory in a certain order, which among all the requests others do as well.
                # The one without which all the others together do no harm is the cause; if that is not one, it is all.
                needed = [r for r in found if not await still([b for b in before if b is not r])]
                found = needed if len(needed) == 1 else found
            return point, found
        raise Cold("the damage is inside every point")

    async def writes(self, case, request):
        """Does this request, in the place of the suspect, write to the address that the pointer is read from?

        The address is found anew, since another request may move it. A correct request may write there too, when it
        sets the pointer up, so `corrupts` asks for a write from the place in the source that the trace named. A write
        that leaves the same bytes there is not seen.
        """
        requests = [request if r is case.suspect else r for r in case.requests]
        plan = batches(requests, requests if len(requests) <= self.one_by_one else [request, case.trigger])

        async def run(*orders):
            async with Fork(self.snapshots, case.point) as fork:
                await fork.attach({"load": case.load}, *orders)
                reply = None
                try:
                    for batch in plan:
                        reply = await fork.give(batch)
                except Died:
                    if batch is not plan[-1]:
                        raise Cold("the server died before the trigger")
                    reply = None
                loads = fork.during(plan[-1], "load")
                if len(loads) <= case.turn:
                    raise Cold("the trigger does not load the pointer any more")
                own = next(b for b in plan if request in b)
                return loads[case.turn]["address"], fork.during(own, "write"), reply and reply[0]

        address, _, _ = await run()
        again, writes, reply = await run({"watch": address})
        if again != address:
            raise Cold("addresses did not repeat")
        places = [{k: w[k] for k in ("function", "file", "line")} for w in writes]
        return {"corrupts": case.site in places, "writes": places, "address": hex(address),
                "trigger_crashes": reply is None, "trigger_reply": reply and reply.decode("latin1").strip()}
