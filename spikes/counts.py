#!/usr/bin/env python3
"""What HRANDFIELD with a large negative count does to a real Redis, for CVE-2023-22458: python3 counts.py RESULT.json

The first value is the one of Redis's own regression test, tests/unit/type/hash.tcl. Each request goes to a fork of its
own, in a machine without a way out. Needs a cluster.
"""
import asyncio
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from machines import Machines
from snapshots import Died
from test_antibody import say

COUNTS = [-9223372036854770000, -2**63, -2**62 - 1, -2**62, -2**62 + 1, -2**61, -2**40, -10**9, -10**8, -3 * 10**7, -10**7,
          -3 * 10**6, -10**6, -10**5, -1000, -1, 0, 1, 1000, 2**62, 2**63 - 1]


async def one(redis, point, *said):
    server = await redis.fork(point)
    began, size, first, end = time.monotonic(), 0, None, "answers"
    try:
        server.writer.write(say(*said))
        async with asyncio.timeout(15):
            # The reply ends where a second request is answered; parsing so many parts would take longer than making them.
            server.writer.write(say("ECHO", "the end"))
            tail = b""
            while b"the end" not in tail:
                data = await server.reader.read(1 << 20)
                if not data:
                    raise Died()
                first = first or [round(time.monotonic() - began, 3), data[:60].decode("latin1")]
                size, tail = size + len(data), (tail + data)[-40:]
    except TimeoutError:
        end = "no end in 15 s"
    except (Died, OSError):
        end = "died"
    took = round(time.monotonic() - began, 3)
    _, kernel = await redis.run(server.machine, "sh", "-c", "grep oom_kill /proc/vmstat; cat /proc/[0-9]*/comm | grep -c redis")
    await server.end()
    return {"said": " ".join(map(str, said)), "end": end, "seconds": took, "bytes": size, "first": first,
            "kernel": kernel.split()}


async def main(path):
    out = {}
    for version in "7.0.7", "7.0.8":
        redis, rows = Machines.redis(version), []
        out[version] = {"rows": rows}
        try:
            server = await redis.start()
            out[version]["build"] = await redis.build(server)
            await server.ask(say("HSET", "myhash", "a", "1"))
            await server.ask(say("ZADD", "myset", "1", "a"))
            point = await redis.capture(server, None)
            await redis.ready(point)
            for name, key, word in ("HRANDFIELD", "myhash", "WITHVALUES"), ("ZRANDMEMBER", "myset", "WITHSCORES"):
                for count in COUNTS if name == "HRANDFIELD" else COUNTS[:4]:
                    for more in (word,), ():
                        rows.append(await one(redis, point, name, key, count, *more))
                        print(version, rows[-1], flush=True)
        finally:
            await redis.close()
            with open(path, "w") as file:
                json.dump(out, file, indent=1)


asyncio.run(main(sys.argv[1]))
