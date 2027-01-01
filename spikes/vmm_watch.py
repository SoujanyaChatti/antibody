"""Stage 4 spike: can a write watchpoint be set on a fork from outside the machine, with no debugger inside it?

    python3 vmm_watch.py PROBE RESULT.json        PROBE is probe.c, built with -static-pie -g -O0

It needs the cluster's virtax-vmm built with the spike's patch, which reads a guest address from /run/virtax-watch
when a machine's processors start, sets it as hardware breakpoint 0 (writes, 8 bytes) through KVM_SET_GUEST_DEBUG,
and appends each debug exit to /run/virtax-watch.hits. The patch is not in this repository.

The probe says where its cell is. A point is taken of it, and two machines are started from the point: one while
/run/virtax-watch names the cell, one after it is gone (the control). Both are asked to write another cell first, then
the watched one. It writes down what it saw, also when that is a no.
"""
import faulthandler
import json
import os
import platform
import re
import subprocess
import sys
import time

import virtax

from m1 import IMAGE, MEMORY, clean, describe, look, must, reach, run, start

WATCH, HITS = "/run/virtax-watch", "/run/virtax-watch.hits"


def hits():
    """The lines of the hits file, each `VMM-PID what...`."""
    out = subprocess.run(["sudo", "cat", HITS], capture_output=True, text=True)
    return out.stdout.splitlines() if out.returncode == 0 else []


def new_since(before, pid=None):
    lines = hits()[len(before):]
    return [line for line in lines if pid is None or line.split()[0] == pid]


def where(probe, base, rip):
    """The function and line of the instruction before `rip`: a data breakpoint stops after the write."""
    out = subprocess.run(["addr2line", "-f", "-e", probe, hex(rip - base - 1)], capture_output=True, text=True).stdout
    function, line = out.split("\n")[:2]
    return function, line.rsplit("/", 1)[-1]


def base_of(maps):
    return int(next(line for line in maps.splitlines() if line.rstrip().endswith("/probe")).split("-")[0], 16)


def steps(line, pid):
    """Writes the other cell, then the watched one twice, and reads it back: the hits after each."""
    seen = {}
    for said in ("N 5", "W 7", "I", "W 8"):
        mark = hits()
        answer = line.ask(said)
        time.sleep(0.2)
        seen[said] = {"answer": answer[:40], "hits": [h for h in new_since(mark, pid) if " hit " in h]}
    return seen


def measure(client, probe, result, save):
    network = client.network.create(name="vmm-watch")
    source = start(client, client.image.oci(IMAGE), "vw-source", network, False, memory=MEMORY, cpus=1,
                   args=["sleep", "infinity"])
    client.fs.write(source, "/probe", open(probe, "rb").read(), mode=0o755)
    must(client, source, "sh", "-c", "PORT=7000 setsid /probe </dev/null >/probe.log 2>&1 &")
    line = reach(client, source)
    seen = look(line)
    base = base_of(must(client, source, "cat", f"/proc/{seen['pid']}/maps"))
    result["guest"] = {"image": IMAGE, "kernel": must(client, source, "uname", "-r").strip(),
                       "gdb_inside": run(client, source, "sh", "-c", "command -v gdb")[0] == 0,
                       "probe_pid": seen["pid"], "cell": seen["address"], "probe_base": hex(base)}
    point = client.machine.capture(source, name="vw-point", wait=True)
    if point.failed:
        raise RuntimeError(f"the capture failed: {point.failed}")

    before = hits()
    subprocess.run(["sudo", "sh", "-c", f"echo {seen['address']} > {WATCH}"], check=True)
    try:
        watched = start(client, client.image.point(point), "vw-watched", network, False)
    finally:
        subprocess.run(["sudo", "rm", "-f", WATCH], check=True)
    armed = [h for h in new_since(before) if " armed " in h or " not armed" in h]
    result["armed"] = armed
    pid = armed[0].split()[0] if armed else None
    wline = reach(client, watched)
    result["watched"] = steps(wline, pid)
    for said, what in result["watched"].items():
        what["where"] = [where(probe, base, int(re.search(r"rip (0x[0-9a-f]+)", h).group(1), 16))
                         for h in what["hits"]]
    save()

    before = hits()
    control = start(client, client.image.point(point), "vw-control", network, False)
    cline = reach(client, control)
    result["control"] = {"armed": [h for h in new_since(before) if "armed" in h], **steps(cline, None)}
    result["source_after"] = steps(line, None)      # started before any watch: it must see nothing either
    result["all_hits_lines"] = len(hits())

    source_line = next(n for n, text in enumerate(open(os.path.join(os.path.dirname(probe) or ".", "probe.c")), 1)
                       if "cell[0] = value" in text)
    w = result["watched"]
    result["verdict"] = {
        "armed_from_outside": bool(armed) and all(" armed " in a for a in armed),
        "no_gdb_inside": not result["guest"]["gdb_inside"],
        "other_cell_no_hit": w["N 5"]["hits"] == [],
        "one_hit_per_write": len(w["W 7"]["hits"]) == 1 and len(w["W 8"]["hits"]) == 1,
        "read_no_hit": w["I"]["hits"] == [],
        "hit_is_the_writing_line": all(f == "write_cell" and l.startswith(f"probe.c:{source_line}")
                                       for f, l in w["W 7"]["where"] + w["W 8"]["where"]),
        "machine_ran_on": w["W 8"]["answer"] == "ok" and w["I"]["answer"].split()[0] == str(seen["pid"]),
        "control_no_hit": not result["control"]["armed"] and all(
            not v["hits"] for k, v in result["control"].items() if k != "armed"),
        "source_no_hit": all(not v["hits"] for v in result["source_after"].values()),
    }
    result["caught"] = all(result["verdict"].values())


def main():
    faulthandler.dump_traceback_later(600, exit=True)
    probe, path = sys.argv[1:]
    run_id = os.environ.get("GITHUB_RUN_ID")
    result = {"what": "vmm-watch", "commit": os.environ.get("GITHUB_SHA"),
              "run": f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run_id}" if run_id else None,
              "vmm_sha256": os.environ.get("VMM_SHA256"), "vmm_base": os.environ.get("VMM_BASE")}

    def save():
        with open(path, "w") as file:
            json.dump(result, file, indent=2)
            file.write("\n")

    with virtax.Client() as client:
        result["host"] = {"client": virtax.__version__, "cluster_build": client.cluster.version().build,
                          "kernel": platform.release(), "cpus": os.cpu_count()}
        began = time.monotonic()
        try:
            measure(client, probe, result, save)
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
