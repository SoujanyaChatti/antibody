"""Gate 2: the watch through the whole path, control API, worker and VMM, from a client that has only the API's address
and key: the Python SDK and vx. No socket on the host, no sudo.

    python3 watch_api.py WATCHEE RESULT.json      WATCHEE is watchee.c, built -static -no-pie -g -O0

It needs a cluster built from Virtax with virtax/patches applied, and that SDK and vx. It writes down what it saw, also
when that is a no.
"""
import faulthandler
import json
import os
import platform
import queue
import subprocess
import sys
import threading
import time

import virtax

from m1 import IMAGE, MEMORY, clean, describe, must, reach, start

HERE = os.path.dirname(os.path.abspath(__file__))


class Watched:
    """A watch through the SDK, read as it comes."""

    def __init__(self, client, machine, *points, **more):
        self.stream, self.events = client.machine.watchpoint(machine, *points, **more), queue.Queue()
        first = next(self.stream)
        if not isinstance(first, virtax.WatchArmed):
            raise RuntimeError(f"the first answer is not WatchArmed: {first}")
        self.armed = first
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        try:
            for event in self.stream:
                self.events.put(event)
        except Exception as error:     # its end, when it is closed, as well as a failure
            self.events.put(error)

    def hits(self, settle=0.5):
        got = []
        while True:
            try:
                event = self.events.get(timeout=settle)
            except queue.Empty:
                return got
            if isinstance(event, Exception):
                return got
            got.append(event)

    def close(self):
        self.stream.close()
        time.sleep(0.5)


def refused(client, machine, *points, **more):
    try:
        Watched(client, machine, *points, **more).close()
        return "armed"
    except virtax.VirtaxError as error:
        return f"{type(error).__name__}: {error}"


def where(binary, rip):
    return subprocess.run(["addr2line", "-f", "-e", binary, hex(rip - 1)], capture_output=True,
                          text=True).stdout.split("\n")[0]


def measure(client, binary, result, save):
    network = client.network.create(name="watch-api")
    made = start(client, client.image.oci(IMAGE), "wa-one", network, False, memory=MEMORY, cpus=2,
                 args=["sleep", "infinity"])
    client.fs.write(made, "/watchee", open(binary, "rb").read(), mode=0o755)
    must(client, made, "sh", "-c", "PORT=7000 setsid /watchee </dev/null >/dev/null 2>&1 &")
    line = reach(client, made)
    pid, cell, held, marked = line.ask("I").split()
    cell = int(cell, 16)
    v = result["verdict"] = {}
    result["machine"] = {"id": made.id, "name": made.name, "cell": hex(cell)}

    # The Python SDK.
    w = Watched(client, made, virtax.WatchPoint(address=cell, length=8))
    for n in range(1, 4):
        line.ask(f"W {n}")
    line.ask("R")
    hits = w.hits()
    w.close()
    result["sdk"] = {"armed": {"processors": w.armed.processors, "running": w.armed.running},
                     "hits": [{"function": where(binary, h.rip), "before": h.before, "after": h.after,
                               "processor": h.processor, "cr3": hex(h.cr3), "rsp": hex(h.registers["rsp"]),
                               "stack": [hex(s) for s in h.stack[:2]]} for h in hits]}
    v["sdk_three_writes"] = [h.after for h in hits] == [1, 2, 3] and all(
        h["function"] == "write_cell" for h in result["sdk"]["hits"])

    # Refusals, as the SDK raises them.
    result["refused"] = {
        "unaligned": refused(client, made, virtax.WatchPoint(address=cell + 4, length=8)),
        "five_addresses": refused(client, made, *[virtax.WatchPoint(address=cell)] * 5),
        "unknown_machine": refused(client, "no-such-machine-here", virtax.WatchPoint(address=cell)),
    }
    v["unaligned_refused"] = result["refused"]["unaligned"].startswith("Invalid")
    v["too_many_refused"] = result["refused"]["five_addresses"].startswith("Invalid")
    v["unknown_machine_refused"] = result["refused"]["unknown_machine"].startswith("Missing")
    result["refused"]["arm64"] = "not tested: no arm64 worker here; the VMM answers UNIMPLEMENTED on arm64"
    save()

    # vx, as a user types it.
    vx = subprocess.Popen(["vx", "machine", "watch", made.id, "--write", hex(cell)], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)
    lines = queue.Queue()
    threading.Thread(target=lambda: [lines.put(l.rstrip()) for l in vx.stdout], daemon=True).start()
    said = [lines.get(timeout=30)]
    line.ask("W 41")
    line.ask("W 42")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and len(said) < 3:
        try:
            said.append(lines.get(timeout=1))
        except queue.Empty:
            pass
    vx.terminate()
    vx.wait(timeout=10)
    result["vx"] = {"lines": said, "errors": vx.stderr.read()[-500:]}
    v["vx_armed_then_two_hits"] = said[0].startswith("armed") and len(said) == 3 and \
        "after=0x29" in said[1] and "after=0x2a" in said[2]
    # Once vx is gone, the machine can be watched again: the VMM let its watch go.
    time.sleep(1)
    v["vx_gone_watch_let_go"] = refused(client, made, virtax.WatchPoint(address=cell)) == "armed"
    # The control for the name: Virtax's own machine.watch, a machine's placement, is still there and still answers.
    with client.machine.watch(made) as changes:
        now = next(iter(changes))
    result["stock_machine_watch"] = f"{type(now).__name__} phase={now.phase}"
    v["stock_machine_watch_unchanged"] = now.phase == "running"
    result["caught"] = all(v.values())


def main():
    faulthandler.dump_traceback_later(900, exit=True)
    binary, path = sys.argv[1:]
    run_id = os.environ.get("GITHUB_RUN_ID")
    result = {"what": "watch-api", "commit": os.environ.get("GITHUB_SHA"),
              "run": f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run_id}" if run_id else None,
              "caller": {"uid": os.getuid(), "has": sorted(k for k in os.environ if k.startswith("VIRTAX"))}}

    def save():
        with open(path, "w") as file:
            json.dump(result, file, indent=2)
            file.write("\n")

    with virtax.Client() as client:
        result["host"] = {"client": virtax.__version__, "kernel": platform.release()}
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
            save()
    print(json.dumps(result, indent=2))
    sys.exit(0 if result.get("caught") else 1)


if __name__ == "__main__":
    main()
