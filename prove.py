"""Shows in forks that a request is the cause: with it the server always dies, without it never, and leaving out some
other request instead changes nothing."""
import asyncio
import random

from replay import batches, crashes

TIMES, AT_ONCE = 5, 3       # forks each, and forks running at one time beside the server that clients use


async def prove(snapshots, point, requests, suspects, trigger, plan=batches, instead=None):
    """`requests` are those after the point, the trigger last. `plan` puts them into batches. `instead`: a request
    that takes the place of the one suspect in the forks without it, for a suspect that is the trigger itself."""
    innocent = [r for r in requests if r not in suspects and r is not trigger]
    left_out = random.sample(innocent, min(TIMES, len(innocent)))
    gate = asyncio.Semaphore(AT_ONCE)

    async def without(out):
        async with gate:
            swap = {s: instead for s in suspects} if instead and out == suspects else {}
            return await crashes(snapshots, point, plan([swap.get(r, r) for r in requests if r not in out or r in swap]))

    results = await asyncio.gather(*[without([]) for _ in range(TIMES)], *[without(suspects) for _ in range(TIMES)],
                                   *[without([r]) for r in left_out])
    said = {"forks_each": TIMES, "crashes_with_it": sum(results[:TIMES]),
            "crashes_without_it": sum(results[TIMES:2 * TIMES]),
            "crashes_without_another_request": sum(results[2 * TIMES:]), "others_left_out": [r.id for r in left_out]}
    # With nothing else after the point there is no other request to leave out.
    said["proven"] = (said["crashes_with_it"], said["crashes_without_it"],
                      said["crashes_without_another_request"]) == (TIMES, 0, len(left_out)) \
        and len(left_out) == min(TIMES, len(innocent))
    return said
