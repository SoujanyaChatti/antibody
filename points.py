"""Which snapshots there are, where in the log each was taken, and which to keep."""
from dataclasses import dataclass

MOST = 8            # points kept
STEPS_BACK = 3      # how many older points recovery tries after the latest


@dataclass(eq=False)
class Point:
    snapshot: object
    position: int | None    # the requests before this one are in the snapshot, the others are not
    taken: float
    ready: bool = False
    holders: int = 0        # traces that still need the snapshot
    dropped: bool = False   # no longer among the points kept: the snapshot goes when nobody holds it
    offset: int = 0         # bytes of the log file written before it

    def usable(self, upto):
        """Recovery replays from `position`, so without one, or before it is ready, a point is no use."""
        return self.ready and self.position is not None and self.position <= upto


def to_try(points, upto):
    """The points for one recovery, latest first."""
    return sorted((p for p in points if p.usable(upto)), key=lambda p: p.position)[::-1][:1 + STEPS_BACK]


def thin(points, now, most=MOST, longest=None):
    """The points to drop, so that at most `most` are left, further apart the older they are.

    The oldest stays: it is the clean start that a search for the cause needs. So does the newest. With `longest`, a
    point older than that many seconds goes all the same, as long as one is left: the log back to the oldest point is
    kept in memory, and without an end to it that grows as long as the server runs.
    """
    kept, dropped = sorted(points, key=lambda p: p.taken), []
    while longest is not None and len(kept) > 1 and now - kept[0].taken > longest:
        dropped.append(kept.pop(0))
    while len(kept) > most:
        at = min(range(1, len(kept) - 1),
                 key=lambda n: (kept[n + 1].taken - kept[n - 1].taken) / (now - kept[n].taken + 1e-9))
        dropped.append(kept.pop(at))
    return dropped
