"""Gate 1: the VMM's own Watch order, one machine at a time, with no file and no debugger in the machine.

    sudo -E python3 watch_vmm.py WATCHEE RESULT.json     WATCHEE is watchee.c, built -static -no-pie -g -O0

It needs the cluster's virtax-vmm built with virtax/patches (the Watch order), and the VMM's messages made into
Python in $VMM_PROTO. It talks to each machine's VMM on its socket on this host, as the worker does; Gate 2 puts the
same order behind the control API. It writes down what it saw, also when that is a no.
"""
import faulthandler
import stat
import json
import os
import platform
import queue
import subprocess
import sys
import threading
import time

import grpc
import virtax

sys.path.insert(0, os.environ["VMM_PROTO"])
from vx.vmm import vmm_pb2, vmm_pb2_grpc  # noqa: E402  (made as vx/, not to be taken for the SDK)

from m1 import IMAGE, MEMORY, clean, describe, must, reach, start  # noqa: E402

SOCKETS = "/run/virtax"
WRITE, EXECUTE = vmm_pb2.WatchPoint.KIND_WRITE, vmm_pb2.WatchPoint.KIND_EXECUTE


def orders(machine):
    """The VMM of `machine`: the socket whose VMM says it holds it."""
    seen = {}
    found = [os.path.join(d, f) for d, _, files in os.walk(SOCKETS) for f in files
             if f.startswith("vmm.") and stat.S_ISSOCK(os.lstat(os.path.join(d, f)).st_mode)]
    for socket in found:
        stub = vmm_pb2_grpc.VmmStub(grpc.insecure_channel(f"unix://{socket}", options=[("grpc.default_authority", "localhost")]))
        try:
            held = stub.Holding(vmm_pb2.HoldingRequest(), timeout=5)
        except grpc.RpcError as error:
            seen[socket] = f"{error.code().name}: {error.details()}"
            continue
        seen[socket] = held.busy.holding.id if held.HasField("busy") else "spare"
        if held.HasField("busy") and held.busy.holding.id == machine.id:
            return stub
    listed = subprocess.run(["sh", "-c", "ls -laR /run/virtax | head -60; "
                             "ps -eo pid,args | grep -E 'virtax-(vmm|worker)' | grep -v grep | head"],
                            capture_output=True, text=True).stdout
    raise RuntimeError(f"no VMM here holds {machine.name} ({machine.id}): {seen}; {listed}")


class Watch:
    """One caller's watch: its events read as they come, until it is closed."""

    def __init__(self, stub, points, space=None):
        request = vmm_pb2.WatchRequest(points=[vmm_pb2.WatchPoint(address=a, length=n, kind=k) for a, n, k in points])
        if space is not None:
            request.address_space = space
        self.call, self.events = stub.Watch(request), queue.Queue()
        first = next(self.call)
        if not first.HasField("armed"):
            raise RuntimeError(f"the first answer is not armed: {first}")
        self.armed = {"processors": first.armed.processors, "running": first.armed.running}
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        try:
            for event in self.call:
                self.events.put(event.hit)
        except grpc.RpcError as error:
            self.events.put(error)

    def hits(self, settle=0.3):
        """The hits so far, once none came for `settle` seconds."""
        got = []
        while True:
            try:
                hit = self.events.get(timeout=settle)
            except queue.Empty:
                return got
            if isinstance(hit, grpc.RpcError):
                raise RuntimeError(f"the watch ended: {hit.code()} {hit.details()}")
            got.append(hit)

    def close(self):
        self.call.cancel()
        time.sleep(0.5)          # the VMM lets the watch go when it sees the caller has gone


def refused(stub, points):
    try:
        Watch(stub, points).close()
        return "armed"
    except grpc.RpcError as error:
        return f"{error.code().name}: {error.details()}"


def within(line, said, seconds=10):
    """The answer to `said`, or a no: a guest that never got its own single-step trap would step on for ever."""
    got = queue.Queue()
    threading.Thread(target=lambda: got.put(line.ask(said)), daemon=True).start()
    try:
        return got.get(timeout=seconds)
    except queue.Empty:
        return f"no answer in {seconds} s"


def where(binary, rip):
    """The function of the instruction before `rip`: a data breakpoint stops after the write."""
    return subprocess.run(["addr2line", "-f", "-e", binary, hex(rip - 1)], capture_output=True,
                          text=True).stdout.split("\n")[0]


def space(cr3):
    return cr3 & 0x000F_FFFF_FFFF_E000


def machine_with(client, binary, name, network, cpus, ports=(7000,)):
    made = start(client, client.image.oci(IMAGE), name, network, False, memory=MEMORY, cpus=cpus,
                 args=["sleep", "infinity"])
    client.fs.write(made, "/watchee", open(binary, "rb").read(), mode=0o755)
    for port in ports:
        must(client, made, "sh", "-c", f"PORT={port} setsid /watchee </dev/null >/dev/null 2>&1 &")
    lines = [reach(client, made, port) for port in ports]
    pid, cell, held, marked = lines[0].ask("I").split()
    return made, lines, {"pid": int(pid), "cell": int(cell, 16), "bytes": int(held, 16), "marked": int(marked, 16),
                         "nproc": int(must(client, made, "nproc").strip())}


def measure(client, binary, result, save):
    network = client.network.create(name="watch-vmm")
    four, (line, second), at = machine_with(client, binary, "wv-four", network, 4, ports=(7000, 7001))
    stub = orders(four)
    cell, held, marked = at["cell"], at["bytes"], at["marked"]
    result["guest"] = {"image": IMAGE, "nproc": at["nproc"], "cell": hex(cell), "bytes": hex(held),
                       "marked": hex(marked), "gdb_inside": must(client, four, "sh", "-c", "command -v gdb || true").strip()}
    v = result["verdict"] = {}

    # Armed while it runs: exact count, the right instruction, the right values, and no hit on reads or neighbours.
    w = Watch(stub, [(cell, 8, WRITE)])
    result["armed_live"] = w.armed
    v["armed_while_running"] = w.armed["running"]
    for n in range(1, 6):
        line.ask(f"W {n}")
    writes = w.hits()
    for _ in range(3):
        line.ask("R")
    line.ask("N 9")
    quiet = w.hits()
    result["five_writes"] = [{"rip": hex(h.rip), "function": where(binary, h.rip), "processor": h.processor,
                              "before": h.before if h.HasField("before") else None,
                              "after": h.after if h.HasField("after") else None, "cr3": hex(h.cr3),
                              "stack_words": len(h.stack), "unread": h.unread} for h in writes]
    v["exact_count_5_of_5"] = len(writes) == 5
    v["right_instruction"] = all(h["function"] == "write_cell" for h in result["five_writes"])
    v["right_values"] = [h["after"] for h in result["five_writes"]] == [1, 2, 3, 4, 5] and \
        [h["before"] for h in result["five_writes"][1:]] == [1, 2, 3, 4]
    v["no_hit_on_reads_or_neighbour"] = quiet == []
    # One caller at a time.
    v["second_caller_refused"] = refused(stub, [(cell, 8, WRITE)]).startswith("ALREADY_EXISTS")

    # Each processor.
    on = {}
    for k in range(at["nproc"]):
        moved = line.ask(f"C {k}")
        line.ask(f"W {100 + k}")
        on[k] = {"moved": moved, "hits_on": [h.processor for h in w.hits()]}
    result["processors"] = on
    v["hit_on_each_processor"] = all(o["hits_on"] == [k] for k, o in on.items())

    # A hot loop: the machine is never held up; what the caller did not take is counted as dropped.
    began = time.monotonic()
    line.ask("L 200000")
    looped = time.monotonic() - began
    time.sleep(2)                    # the caller takes what was kept, so that the next hit is not dropped too
    line.ask("W 7")
    hot = w.hits(settle=1.0)
    dropped = sum(h.dropped for h in hot)
    result["hot_loop"] = {"writes": 200001, "given": len(hot), "dropped": dropped, "seconds": round(looped, 2),
                          "answers_after": line.ask("P")}
    v["hot_loop_all_counted"] = len(hot) + dropped == 200001
    v["hot_loop_machine_goes_on"] = result["hot_loop"]["answers_after"] == "pong"
    w.close()

    # Let go when the caller goes: a new watch elsewhere, and the old address no longer stops anything.
    w = Watch(stub, [(held, 1, WRITE), (held + 2, 2, WRITE), (held + 4, 4, WRITE), (held + 8, 8, WRITE)])
    line.ask("W 1")
    v["let_go_when_the_caller_went"] = w.hits() == []
    sizes = {}
    # Byte 3 is the second byte of the 2-byte point at 2, so it is a hit; byte 1 is the one byte of the 16 in no point.
    for said in ("B 0 7", "B 1 7", "H 2 513", "B 3 7", "F 4 65537", "B 8 7", "B 15 7"):
        line.ask(said)
        sizes[said] = [list(h.points) for h in w.hits()]
    result["sizes"] = sizes
    v["sizes_1_2_4_8"] = sizes == {"B 0 7": [[0]], "B 1 7": [], "H 2 513": [[1]], "B 3 7": [[1]],
                                   "F 4 65537": [[2]], "B 8 7": [[3]], "B 15 7": [[3]]}
    w.close()

    # Execution: stops before marked() runs, and the machine goes on past it.
    w = Watch(stub, [(marked, 0, EXECUTE)])
    line.ask("X")
    line.ask("X")
    calls = w.hits()
    result["execute"] = [{"rip": hex(h.rip), "points": list(h.points)} for h in calls]
    v["execution_twice"] = len(calls) == 2 and all(h.rip == marked for h in calls) and line.ask("P") == "pong"
    w.close()

    # The address space: two processes of one program, the same address.
    w = Watch(stub, [(cell, 8, WRITE)])
    line.ask("W 1")
    second.ask("W 2")
    spaces = [h.cr3 for h in w.hits()]
    w.close()
    result["two_processes_cr3"] = [hex(c) for c in spaces]
    v["two_processes_two_spaces"] = len(spaces) == 2 and space(spaces[0]) != space(spaces[1])
    if len(spaces) == 2:
        w = Watch(stub, [(cell, 8, WRITE)], space=spaces[0])
        for n in range(3):
            second.ask(f"W {n}")
        line.ask("W 10")
        line.ask("W 11")
        mine = w.hits()
        w.close()
        result["filtered"] = {"given": [hex(h.cr3) for h in mine], "filtered": sum(h.filtered for h in mine),
                              "before_first": mine[0].before if mine and mine[0].HasField("before") else None}
        v["filter_only_its_space"] = len(mine) == 2 and all(space(h.cr3) == space(spaces[0]) for h in mine)
        v["filter_counts_the_others"] = result["filtered"]["filtered"] == 3

        # "before" is kept for each address space: with no filter, one process's value is never the other's before.
        w = Watch(stub, [(cell, 8, WRITE)])
        for said_by, value in ((line, 21), (second, 31), (line, 22), (second, 32)):
            said_by.ask(f"W {value}")
        both = w.hits()
        w.close()
        befores = [h.before if h.HasField("before") else None for h in both]
        result["before_per_space"] = {"afters": [h.after for h in both], "befores": befores,
                                      "spaces": [hex(space(h.cr3)) for h in both]}
        v["before_is_per_address_space"] = [h.after for h in both] == [21, 31, 22, 32] and befores[1:] == [None, 21, 31]
    save()

    # One write that hits two points: the next "before" of the point whose value was not in the record is right too.
    for at_byte in (0, 4, 8, 12):
        line.ask(f"F {at_byte} 0")
    w = Watch(stub, [(held, 1, WRITE), (held, 8, WRITE)])
    line.ask("B 0 7")      # in both points
    line.ask("B 1 9")      # only in the 8-byte one
    two_points = w.hits()
    w.close()
    result["one_write_two_points"] = [{"points": list(h.points), "before": h.before if h.HasField("before") else None,
                                       "after": h.after} for h in two_points]
    v["every_point_hit_is_read"] = [list(h.points) for h in two_points] == [[0, 1], [1]] and \
        result["one_write_two_points"][1]["before"] == 7 and result["one_write_two_points"][1]["after"] == 7 + 9 * 256

    # The guest's own debug exception (the trap flag, as a debugger single-steps) is handed back to it, not reported.
    result["single_step"] = {"unwatched": within(line, "T")}
    w = Watch(stub, [(cell, 8, WRITE)])
    result["single_step"]["watched"] = within(line, "T")
    stepped = w.hits()
    w.close()
    result["single_step"]["hits"] = len(stepped)
    v["guest_single_step_handed_back"] = result["single_step"] == {"unwatched": "traps 1", "watched": "traps 1",
                                                                   "hits": 0}
    save()

    # Refusals.
    result["refused"] = {
        "five_addresses": refused(stub, [(cell, 8, WRITE)] * 5),
        "length_3": refused(stub, [(cell, 3, WRITE)]),
        "unaligned": refused(stub, [(cell + 4, 8, WRITE)]),
        "not_canonical": refused(stub, [(0x0000_8000_0000_0000, 8, WRITE)]),
        "no_kind": refused(stub, [(cell, 8, 0)]),
    }
    v["bad_asks_refused"] = all(r.startswith("INVALID_ARGUMENT") for r in result["refused"].values())

    # Two machines at once, and machines of one and two processors.
    one, (line1,), at1 = machine_with(client, binary, "wv-one", network, 1)
    two, (line2,), at2 = machine_with(client, binary, "wv-two", network, 2)
    w1, w2 = Watch(orders(one), [(at1["cell"], 8, WRITE)]), Watch(orders(two), [(at2["cell"], 8, WRITE)])
    for n in range(3):
        line1.ask(f"W {n}")
    for k in range(2):
        line2.ask(f"C {k}")
        line2.ask(f"W {k}")
    h1, h2 = w1.hits(), w2.hits()
    w1.close()
    w2.close()
    result["two_machines"] = {"one": {"nproc": at1["nproc"], "hits": len(h1), "processors": [h.processor for h in h1]},
                              "two": {"nproc": at2["nproc"], "hits": len(h2), "processors": [h.processor for h in h2]}}
    v["two_machines_no_mixing"] = len(h1) == 3 and len(h2) == 2
    v["one_and_two_processors"] = (at1["nproc"], at2["nproc"]) == (1, 2) and \
        [h.processor for h in h2] == [0, 1] and set(h.processor for h in h1) == {0}
    save()

    # A capture while watched: the point does not carry the watch into the guest's own debug registers, so a fork
    # from it can be watched afresh (a guest with its own on is refused).
    w = Watch(stub, [(cell, 8, WRITE)])
    point = client.machine.capture(four, name="wv-point", wait=True)
    w.close()
    fork = start(client, client.image.point(point), "wv-fork", network, False)
    fline = reach(client, fork)
    fw = Watch(orders(fork), [(cell, 8, WRITE)])
    fline.ask("W 3")
    forked = fw.hits()
    fw.close()
    result["capture"] = {"point_failed": point.failed or None, "fork_armed": fw.armed, "fork_hits": len(forked)}
    v["fork_of_a_watched_point_watched_afresh"] = not point.failed and len(forked) == 1
    result["caught"] = all(v.values())


def main():
    faulthandler.dump_traceback_later(900, exit=True)
    binary, path = sys.argv[1:]
    run_id = os.environ.get("GITHUB_RUN_ID")
    result = {"what": "watch-vmm", "commit": os.environ.get("GITHUB_SHA"),
              "run": f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run_id}" if run_id else None}

    def save():
        with open(path, "w") as file:
            json.dump(result, file, indent=2)
            file.write("\n")

    with virtax.Client() as client:
        result["host"] = {"client": virtax.__version__, "kernel": platform.release(), "cpus": os.cpu_count()}
        began = time.monotonic()
        try:
            measure(client, binary, result, save)
        except Exception as error:
            result["error"] = f"{type(error).__name__}: {error}"
            describe(client)
            raise
        finally:
            result["seconds"] = round(time.monotonic() - began, 1)
            clean(client)
            result["left_behind"] = {"machines": len(client.machine.list()), "points": len(client.point.list())}
            save()
    print(json.dumps(result, indent=2))
    sys.exit(0 if result.get("caught") else 1)


if __name__ == "__main__":
    main()
