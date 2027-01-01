"""Do forks of one point hold the same bytes, given the same requests in the same way?

    python3 forks_same.py NOTES RESULT.json        NOTES is notes.c built with -static-pie -g -O0

notes is started in a machine and given 300 requests, and a point is taken. Then:

- C: twenty forks, no connection made to them yet, against the source at the point: every writable mapping of notes,
  byte for byte. Left out: [vvar] and [vdso], which the kernel keeps (the clock), and nothing else.
- A: ten of them given the same 2,000 requests, in the batches Trace uses (up to 256 requests or 8 KiB, each answered
  before the next goes), compared with each other.
- B, the control for A: the same requests one at a time.
- D: ten more forks given A's batches, each batch written in two pieces 20 ms apart, against A and each other.
- E: ten more given A's batches the same way as A, five forks at a time, against A (is it load?).

For each dump it also reads notes' clients[] (symbol from the binary): how big each connection's buffers grew, which
says how its input arrived. It writes down what it saw, also when that is a difference.
"""
import asyncio
import faulthandler
import json
import os
import random
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import virtax  # noqa: E402

from test_antibody import say  # noqa: E402
from machines import Machines  # noqa: E402
from outside import read  # noqa: E402
from replay import MOST, batches  # noqa: E402
from snapshots import read_frame  # noqa: E402
from test_trace import traffic  # noqa: E402
from trace import Request  # noqa: E402

FORKS = 20      # ten given the requests in batches, ten one at a time; all twenty against the source
DUMP = r'''pid=$0
grep -v -e '\[vvar\]' -e '\[vdso\]' -e '\[vsyscall\]' /proc/$pid/maps | while read range perms rest; do
  case $perms in rw*) ;; *) continue ;; esac
  s=${range%-*}; e=${range#*-}
  dd if=/proc/$pid/mem of=/tmp/dump.$s bs=4096 skip=$((0x$s / 4096)) count=$(((0x$e - 0x$s) / 4096)) status=none
  echo $s $e $rest
done'''


def symbol(binary, name):
    for line in subprocess.run(["nm", binary], capture_output=True, text=True, check=True).stdout.splitlines():
        words = line.split()
        if len(words) == 3 and words[2] == name:
            return int(words[0], 16)
    raise LookupError(name)


async def pid_of(shop, machine):
    code, said = await shop.run(machine, "sh", "-c", 'for p in /proc/[0-9]*; do [ "$(readlink $p/exe)" = /notes ] '
                                '&& echo ${p#/proc/}; done; true')
    return int(said.split()[0])


async def dump(shop, machine):
    """Every writable mapping of notes but the kernel's clock pages: {start: (end, name, bytes)}."""
    pid = await pid_of(shop, machine)
    code, said = await shop.run(machine, "sh", "-c", DUMP, str(pid), seconds=60)
    assert code == 0, said
    regions = {}
    for line in said.splitlines():
        start, end, *rest = line.split()
        data = await read(shop.client, machine, f"/tmp/dump.{start}")
        regions[int(start, 16)] = (int(end, 16), rest[-1] if len(rest) == 4 else "(anonymous)", data)
    await shop.run(machine, "sh", "-c", "rm -f /tmp/dump.*")
    return regions


def clients(regions, at, base):
    """notes' clients[]: for each connection in use, its buffers' sizes (in room, had, out ready, out room)."""
    address = base + at
    for start, (end, _, data) in regions.items():
        if start <= address < end:
            table, found = data[address - start:address - start + 64 * 48], []
            for n in range(64):
                words = [int.from_bytes(table[n * 48 + 8 * k:n * 48 + 8 * k + 8], "little") for k in range(6)]
                if words[0]:
                    found.append({"slot": n, "in_room": words[3], "in_had": words[2], "out_ready": words[4],
                                  "out_room": words[5]})
            return found
    raise LookupError("clients[] is in no dumped mapping")


def differ(one, other):
    """Where two dumps differ: the mappings that are not alike, and the bytes and pages that differ in each."""
    said = []
    for start in sorted(set(one) | set(other)):
        if start not in one or start not in other or one[start][0] != other[start][0]:
            said.append({"mapping": hex(start), "only_in_one_or_other_size": True})
            continue
        a, b = one[start][2], other[start][2]
        bytes_differ = sum(x != y for x, y in zip(a, b))
        if bytes_differ:
            pages = sorted({i // 4096 for i, (x, y) in enumerate(zip(a, b)) if x != y})
            said.append({"mapping": hex(start), "name": one[start][1], "bytes": bytes_differ, "pages": len(pages),
                         "first_offsets": [hex(p * 4096) for p in pages[:5]]})
    return said


async def give(server, plan, split=False):
    """Each batch in one write; with `split`, in two, 20 ms apart, so that notes reads it in two pieces."""
    for batch in plan:
        data = b"".join(r.frame for r in batch)
        for part in ((data[:len(data) // 2], data[len(data) // 2:]) if split else (data,)):
            server.writer.write(part)
            await server.writer.drain()
            if split:
                await asyncio.sleep(0.02)
        for _ in batch:
            await read_frame(server.reader)


async def fork_of(shop, point):
    """A machine from the point, with no connection to notes yet."""
    return await shop.machine(await shop.client.image.point(point))


async def measure(binary, result, save):
    rng = random.Random(8)
    keys = [f"k{n}" for n in range(12)]
    warm = [say(*traffic(rng, keys)) for _ in range(300)]
    later = [Request(n, say(*traffic(rng, keys))) for n in range(2000)]
    plans = {"A_batched_as_trace_does": batches(later), "B_one_at_a_time": batches(later, later)}
    result["requests"] = {"before_the_point": len(warm), "after": len(later),
                          "batches": {k: len(v) for k, v in plans.items()}, "most_in_a_batch": MOST}
    at, base = symbol(binary, "clients"), None
    shop = Machines.notes(binary)
    try:
        server = await shop.start()
        for frame in warm:
            await server.ask(frame)
        point = await shop.client.machine.capture(server.machine, name=shop.tag, tags=[shop.tag], wait=True)
        assert not point.failed, point.failed
        source = await dump(shop, server.machine)
        code, maps = await shop.run(server.machine, "cat", f"/proc/{await pid_of(shop, server.machine)}/maps")
        base = int(next(l for l in maps.splitlines() if l.rstrip().endswith("/notes")).split("-")[0], 16)
        result["source"] = {"mappings": {hex(s): [hex(e), n, len(d)] for s, (e, n, d) in source.items()},
                            "clients": clients(source, at, base)}
        result["C_fork_at_start_against_the_source"] = []
        forks = {name: [] for name in plans}
        for n in range(FORKS):
            machine = await fork_of(shop, point)
            began = await dump(shop, machine)
            result["C_fork_at_start_against_the_source"].append(differ(source, began))
            server = await shop.connect(machine, 5)
            name = list(plans)[n % 2]
            await give(server, plans[name])
            after = await dump(shop, machine)
            forks[name].append(after)
            result.setdefault(name, []).append({"tries_to_connect": server.tries, "clients": clients(after, at, base)})
            await server.end()
            save()
        for name, dumps in forks.items():
            for n, each in enumerate(dumps[1:], 1):
                result[name][n]["against_the_first"] = differ(dumps[0], each)
        # D: the batches of A, each reaching notes in two pieces. E: A again, five forks at a time.
        async def one(name, split):
            machine = await fork_of(shop, point)
            server = await shop.connect(machine, 5)
            await give(server, plans["A_batched_as_trace_does"], split)
            after = await dump(shop, machine)
            result.setdefault(name, []).append({"tries_to_connect": server.tries, "clients": clients(after, at, base),
                                                "against_A": differ(forks["A_batched_as_trace_does"][0], after)})
            await server.end()
            return after

        forks["D_each_batch_in_two_pieces"] = [await one("D_each_batch_in_two_pieces", True) for _ in range(10)]
        forks["E_five_forks_at_once"] = []
        for _ in range(2):
            forks["E_five_forks_at_once"] += await asyncio.gather(*[one("E_five_forks_at_once", False)
                                                                   for _ in range(5)])
        save()
        for name in "D_each_batch_in_two_pieces", "E_five_forks_at_once":
            dumps = forks[name]
            for n, each in enumerate(dumps[1:], 1):
                result[name][n]["against_the_first"] = differ(dumps[0], each)
        result["summary"] = {
            "D_identical_to_A": sum(not r["against_A"] for r in result["D_each_batch_in_two_pieces"]),
            "D_identical_to_the_first_D": sum(not r["against_the_first"] for r in result["D_each_batch_in_two_pieces"][1:]),
            "E_identical_to_A": sum(not r["against_A"] for r in result["E_five_forks_at_once"]),
            "C_forks_identical_to_the_source": sum(not d for d in result["C_fork_at_start_against_the_source"]),
            **{f"{name}_identical_to_the_first": sum(not r["against_the_first"] for r in result[name][1:])
               for name in plans},
            **{f"{name}_forks": len(result[name]) for name in plans}}
    finally:
        await shop.close()


def main():
    faulthandler.dump_traceback_later(1500, exit=True)
    binary, path = sys.argv[1:]
    run = os.environ.get("GITHUB_RUN_ID")
    result = {"what": "forks-same", "commit": os.environ.get("GITHUB_SHA"), "client": virtax.__version__,
              "run": f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run}" if run else None}

    def save():
        with open(path, "w") as file:
            json.dump(result, file, indent=1)
            file.write("\n")

    began = time.monotonic()
    try:
        asyncio.run(measure(binary, result, save))
    except Exception as error:
        result["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        result["seconds"] = round(time.monotonic() - began, 1)
        save()
        print(json.dumps(result.get("summary"), indent=1))


if __name__ == "__main__":
    main()
