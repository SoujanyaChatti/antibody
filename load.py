#!/usr/bin/env python3
"""Clients that write without a pause, each waiting for its answer: python3 load.py HOST PORT CLIENTS SECONDS

A process of its own, so that it costs a server with a proxy and one without it the same. Prints one line of JSON.
"""
import asyncio
import json
import sys
import time
import uuid

from snapshots import read_frame


def say(*said):
    said = [str(w).encode() for w in said]
    return b"*%d\r\n" % len(said) + b"".join(b"$%d\r\n%s\r\n" % (len(w), w) for w in said)


async def main(host, port, clients, seconds):
    took, wrong, run = [], 0, uuid.uuid4().hex[:8]        # keys of its own: a server may be asked twice
    connections = await asyncio.wait_for(
        asyncio.gather(*[asyncio.open_connection(host, port) for _ in range(clients)]), 10)
    began = time.monotonic()

    async def one(name, reader, writer):
        nonlocal wrong
        step = 0
        while time.monotonic() < began + seconds:
            step += 1
            for said, right in ((say("INCR", f"n:{run}:{name}"), b":%d\r\n" % step),
                                (say("SET", f"v:{run}:{name}", step), b"+OK\r\n")):
                sent = time.monotonic()
                writer.write(said)
                wrong += await asyncio.wait_for(read_frame(reader), 30) != right
                took.append(time.monotonic() - sent)

    await asyncio.gather(*[one(n, *c) for n, c in enumerate(connections)])
    spent = time.monotonic() - began
    took.sort()
    print(json.dumps({"clients": clients, "seconds": round(spent, 2), "requests": len(took), "wrong": wrong,
                      "requests_per_second": round(len(took) / spent),
                      "median_ms": round(1000 * took[len(took) // 2], 2),
                      "p99_ms": round(1000 * took[len(took) * 99 // 100], 2), "slowest_ms": round(1000 * took[-1], 1)}))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])))
