"""Takes a proven cause out of the server that clients use.

A fork of the last point before the cause is given every confirmed request but that one. It catches up with the live
server, clients are held for the last few requests, and the fork takes over. If any other confirmed reply comes out
differently, it does not: what a client was told would no longer be true, and that is for a person to decide.
"""
import asyncio
import time

from snapshots import Died, read_frame

CLOSE = 500         # requests behind at which clients are held for the rest
PATIENCE = 120      # seconds to get that close
LISTED = 100        # replies that differ, in a report; it counts them all


class NotCleansed(Exception):
    """The server stays as it is, and why. `differ` are the requests that would have been answered differently."""

    def __init__(self, why, differ=()):
        super().__init__(why)
        self.differ = differ


class Copy:
    """The server without the cause, and how far it is in the log."""

    def __init__(self, antibody, cause, point, same_reply):
        self.antibody, self.cause, self.point, self.same_reply = antibody, cause, point, same_reply
        self.at, self.replayed, self.differ = point.position, 0, []

    async def follow(self, upto):
        """Gives it the confirmed requests before `upto`. All replies are compared, also after one that differs."""
        while self.at < upto:
            part = self.antibody.entries[self.at:min(upto, self.at + 512)]
            self.at += len(part)
            part = [e for e in part if not e.skipped and e is not self.cause]
            try:
                self.server.writer.write(b"".join(e.frame for e in part))
                await self.server.writer.drain()
                for entry in part:
                    now = await read_frame(self.server.reader)
                    if not self.same_reply(entry.frame, entry.reply, now):
                        self.differ.append((entry, now))
            except (asyncio.IncompleteReadError, OSError):
                raise NotCleansed("the server dies in the replay without the cause as well")
            except ValueError as why:
                raise NotCleansed(f"the server does not speak RESP any more: {why}")
            self.replayed += len(part)
            await asyncio.sleep(0)      # clients come first

    def check(self):
        if self.differ:
            raise NotCleansed(f"{len(self.differ)} other confirmed replies would be different", self.differ)
        if self.antibody.stopped:
            raise NotCleansed("Antibody has stopped")


async def cleanse(antibody, cause, points, same_reply):
    """Switches to a server without `cause`, an entry of the log. `points` are held, so they can be used. What was
    done, or NotCleansed."""
    began = time.monotonic()
    point = max((p for p in points if p.position <= cause.id), key=lambda p: p.position)
    copy, switched = Copy(antibody, cause, point, same_reply), False
    try:
        copy.server = await antibody.snapshots.fork(point.snapshot)
    except Died:
        raise NotCleansed("no server from the point before the cause")
    try:
        async with asyncio.timeout(PATIENCE):
            while (upto := antibody.first_unanswered()) - copy.at > CLOSE:
                await copy.follow(upto)
        copy.check()
        async with antibody.taking:         # no point is taken meanwhile
            held, antibody.held = time.monotonic(), True
            try:
                await antibody.idle.wait()
                quiet, last = time.monotonic(), len(antibody.entries) - copy.at
                await copy.follow(len(antibody.entries))
                copy.check()
                # From here to the release nothing is awaited: for everyone else it happens at once.
                old, antibody.server, switched = antibody.server, copy.server, True
                antibody.record(b"X", cause.id, b"")
                cause.skipped = True        # no replay will bring it back
                spoiled = [p for p in antibody.points if p.position > cause.id]
            finally:
                pause = antibody.release() - held
            await old.end()
            for each in spoiled:
                await antibody.forget(each)
        return {"point": point.position, "replayed": copy.replayed, "pause": round(pause, 4),
                "of_it_until_quiet": round(quiet - held, 4), "replayed_in_the_pause": last,
                "points_dropped": len(spoiled), "clock": quiet, "seconds": round(time.monotonic() - began, 2)}
    except TimeoutError:
        raise NotCleansed(f"the copy did not catch up with the clients in {PATIENCE} s")
    finally:
        if not switched:
            await copy.server.end()
