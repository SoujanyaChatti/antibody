"""Milestone 1: the four questions that decide whether machines and points can carry Antibody.

    python3 m1.py PROBE RESULT.json        PROBE is probe.c, built with -static-pie -g -O0

It writes down what it saw, also when that is a no. It fails only when it could not look.
"""
import faulthandler
import json
import os
import platform
import shutil
import statistics
import sys
import threading
import time
from contextlib import contextmanager
from datetime import timedelta

import virtax

IMAGE = "docker.io/library/debian:13"
MEMORY = 512 * virtax.MiB
HERE = os.path.dirname(os.path.abspath(__file__))
MIB = virtax.MiB


class Line:
    """A connection to the probe in a machine, through the machine's own channel."""

    def __init__(self, client, machine, port=7000):
        self.tunnel, self.rest = client.inside.tunnel(machine, port=port), b""

    def send(self, said):
        self.tunnel.send(virtax.Chunk(bytes=said.encode() + b"\n"))

    def read(self):
        while b"\n" not in self.rest:
            self.rest += next(self.tunnel).bytes
        line, self.rest = self.rest.split(b"\n", 1)
        return line.decode()

    def ask(self, said):
        self.send(said)
        return self.read()


def run(client, machine, *command, env=None, seconds=120):
    out, code = b"", None
    with client.inside.exec(machine, command, env=env, timeout=timedelta(seconds=seconds)) as running:
        running.end()
        for said in running:
            if isinstance(said, (virtax.Output, virtax.Errors)):
                out += said.bytes
            elif isinstance(said, virtax.Exited):
                code = said.code
    return code, out.decode(errors="replace")


def must(client, machine, *command, **more):
    code, out = run(client, machine, *command, **more)
    if code != 0:
        raise RuntimeError(f"{command} ended with {code}: {out[-1500:]}")
    return out


def reach(client, machine, port=7000, tries=200):
    """Connected once the probe answers: a tunnel can open before anything listens behind it."""
    for _ in range(tries):
        try:
            line = Line(client, machine, port)
            if line.ask("P") == "pong":
                return line
        except (virtax.VirtaxError, StopIteration):
            time.sleep(0.05)
    raise RuntimeError("the probe does not answer")


def start(client, made_from, name, network, egress, **more):
    arrival = client.machine.create(made_from, name=name, wait=True, **more,
                                    devices=[virtax.NetDevice(name="eth0", network=network.id, egress=egress)])
    if not isinstance(arrival, virtax.Arrived):
        raise RuntimeError(f"{name} did not start: {arrival}")
    return arrival.machine


def gone(client, machine):
    client.machine.stop(machine, force=True, wait=True)
    client.machine.remove(machine, disks="all")


def describe(client):
    """What the cluster says about every machine, for a run that went wrong."""
    for machine in client.machine.list():
        print("machine", machine.name, "phase", machine.phase, "wanted", machine.wanted, "on", machine.on,
              "waiting", machine.waiting, "ended", machine.ended, "called off", machine.called_off)
        for _ in range(2):
            try:
                print("  exec:", run(client, machine, "uname", "-a", seconds=5))
                break
            except virtax.VirtaxError as error:
                print(f"  {time.monotonic():.2f} exec refused: {error}; phase {client.machine.get(machine).phase}")
                time.sleep(0.5)


def used(client):
    return sum(v.used for v in client.cluster.pool().volumes)


def look(line):
    pid, address, held = line.ask("I").split()
    return {"pid": int(pid), "address": address, "bytes": held}


def peek(client, machine, seen):
    """The same bytes read by the kernel, not by the program that is asked about them."""
    return "".join(must(client, machine, "sh", "-c", f"dd if=/proc/{seen['pid']}/mem bs=1 count=64 status=none "
                        f"skip=$(({seen['address']})) | od -An -v -tx1").split())


def sockets(client, machine, pid):
    return int(must(client, machine, "sh", "-c", f"ls -l /proc/{pid}/fd | grep -c socket:"))


def goes_out(client, machine):
    return run(client, machine, "timeout", "5", "bash", "-c", "exec 3<>/dev/tcp/1.1.1.1/443")[0] == 0


def spread(values):
    return {"median": round(statistics.median(values), 3), "min": round(min(values), 3),
            "max": round(max(values), 3), "all": [round(v, 3) for v in values]}


@contextmanager
def heartbeat(machine):
    """Asks the probe again and again on its own connection, and yields the times of its answers."""
    beats, stop = [], threading.Event()

    def beat():
        with virtax.Client() as client:
            line = reach(client, machine)
            while not stop.is_set():
                line.ask("P")
                beats.append(time.monotonic())
                time.sleep(0.001)

    thread = threading.Thread(target=beat, daemon=True)
    thread.start()
    try:
        yield beats
    finally:
        stop.set()
        thread.join(10)


def longest_gap(beats, since, until):
    inside = [b for b in beats if since - 0.05 <= b <= until + 0.05]
    return max((b - a for a, b in zip(inside, inside[1:])), default=float("nan"))


def measure(client, probe, result, save):
    network = client.network.create(name="m1")
    source = start(client, client.image.oci(IMAGE), "m1-source", network, True, memory=MEMORY, cpus=1,
                   args=["sleep", "infinity"])     # `command` would keep the image's own argument after it
    must(client, source, "sh", "-c", "apt-get update -qq && apt-get install -y -qq --no-install-recommends gdb",
         env={"DEBIAN_FRONTEND": "noninteractive"}, seconds=200)
    client.fs.write(source, "/probe", open(probe, "rb").read(), mode=0o755)
    client.fs.write(source, "/watch.py", open(os.path.join(HERE, "watch.py"), "rb").read())
    for port in 7000, 7001:
        must(client, source, "sh", "-c", f"PORT={port} setsid /probe </dev/null >/probe.{port}.log 2>&1 &")
    line = reach(client, source)
    result["guest"] = {"image": IMAGE, "memory_mib": MEMORY // MIB,
                       "kernel": must(client, source, "uname", "-r").strip(),
                       "gdb": must(client, source, "gdb", "--version").splitlines()[0]}
    before = look(line)
    second = look(reach(client, source, 7001))      # the control: another start of the same program

    # 1. Two machines from one point, both running at once, while `line` stays open in the source.
    point = client.machine.capture(source, name="m1-first", wait=True)
    if point.failed:
        raise RuntimeError(f"the capture failed: {point.failed}")
    forks = [start(client, client.image.point(point), f"m1-fork-{n}", network, False) for n in "ab"]
    held = [sockets(client, fork, before["pid"]) for fork in forks]     # the listener, and what the point had open
    lines = [reach(client, fork) for fork in forks]
    then = [sockets(client, fork, before["pid"]) for fork in forks]
    result["1_runs_captured_started_twice"] = {
        "answer": all(client.machine.get(m).phase == "running" for m in (source, *forks)) and line.ask("P") == "pong",
        "forks_accept_a_new_connection_while_the_old_one_is_open": all(1 < h < t for h, t in zip(held, then)),
        "sockets_of_the_server_in_each_fork_before_and_after": [held, then],
        "source_reaches_outside": goes_out(client, source),
        "forks_reach_outside": [goes_out(client, fork) for fork in forks]}
    save()

    # 2. The same address with the same random bytes, and the same requests given the same memory.
    seen = [look(each) for each in lines]
    peeked = [peek(client, fork, s) for fork, s in zip(forks, seen)]
    asked = ["A 24", "A 100", "A 5000", "A 200000", "A 24"]
    given = [[each.ask(said) for said in asked] for each in lines]
    result["2_same_memory"] = {
        "answer": seen[0] == seen[1] == before and peeked == [before["bytes"]] * 2,
        "source": before, "forks": seen, "read_through_proc_mem": peeked,
        "same_requests_allocate_the_same_addresses": given[0] == given[1], "allocated": given,
        "control_second_start_has_the_same_address": second["address"] == before["address"],
        "control_second_start_has_the_same_bytes": second["bytes"] == before["bytes"]}
    save()

    # 3. One write elsewhere, which must pass unseen, then one to the watched address.
    saw = None
    command = ["gdb", "-q", "-batch", "-p", str(seen[0]["pid"]), "-x", "/watch.py"]
    with client.inside.exec(forks[0], command, env={"ADDRESS": seen[0]["address"]},
                            timeout=timedelta(seconds=40)) as gdb:
        gdb.end()
        out, sent = b"", False
        for said in gdb:
            out += getattr(said, "bytes", b"")
            if b"armed" in out and not sent:
                lines[0].send("N 7")
                lines[0].send("W 42")
                sent = True
    for text in out.decode(errors="replace").splitlines():
        if text.startswith("saw "):
            saw = json.loads(text[4:])
    result["3_hardware_watchpoint"] = {
        "answer": bool(saw and saw["hardware"] and saw["function"] == "write_cell" and saw["value"] == 42),
        "saw": saw, "gdb_said": out.decode(errors="replace")[-1500:] if not saw else None}
    if saw:
        result["3_hardware_watchpoint"]["probe_answers_after_gdb_left"] = [lines[0].read(), lines[0].read()]
    save()
    for fork in forks:
        gone(client, fork)

    # 4. Ten captures and ten starts, one after another. The heartbeat shows how long the source stood still.
    client.point.remove(point)
    time.sleep(3)
    asks, readies, starts, answers, stills, costs, disks = [], [], [], [], [], [], []
    pool_before = used(client)
    points = []
    with heartbeat(source) as beats:
        time.sleep(2)
        quiet = longest_gap(beats, beats[0], beats[-1])
        for n in range(10):
            pool, disk, began = used(client), shutil.disk_usage("/").used, time.monotonic()
            taken = client.machine.capture(source, name=f"m1-{n}")
            asks.append(time.monotonic() - began)
            taken = client.point.ready(taken)
            ended = time.monotonic()
            if taken.failed:
                raise RuntimeError(f"capture {n} failed: {taken.failed}")
            points.append(taken)
            readies.append(ended - began)
            stills.append(longest_gap(beats, began, ended))
            time.sleep(1)                           # the figures for the pool come from the workers' reports
            costs.append((used(client) - pool) / MIB)
            disks.append((shutil.disk_usage("/").used - disk) / MIB)
            began = time.monotonic()
            fork = start(client, client.image.point(taken), f"m1-timed-{n}", network, False)
            starts.append(time.monotonic() - began)
            if look(reach(client, fork))["bytes"] != before["bytes"]:
                raise RuntimeError("a timed fork is not a fork")
            answers.append(time.monotonic() - began)
            gone(client, fork)
    written = []
    for n in range(3):
        line.ask("D 64")
        pool = used(client)
        points.append(client.machine.capture(source, name=f"m1-dirty-{n}", wait=True))
        time.sleep(1)
        written.append((used(client) - pool) / MIB)
    pool_full = used(client)
    for taken in points:
        client.point.remove(taken)
    back = []
    for _ in range(4):
        time.sleep(5)
        back.append(round((pool_full - used(client)) / MIB, 1))
    result["4_cost"] = {
        "capture_call_seconds": spread(asks), "capture_until_ready_seconds": spread(readies),
        "start_from_point_seconds": spread(starts), "start_until_the_server_answers_seconds": spread(answers),
        "longest_silence_during_a_capture_seconds": spread(stills),
        "control_longest_silence_without_a_capture_seconds": round(quiet, 3),
        "pool_mib_per_capture_of_a_nearly_idle_machine": spread(costs),
        "host_disk_mib_per_capture_of_a_nearly_idle_machine": spread(disks),
        "pool_mib_per_capture_after_writing_64_mib": spread(written),
        "pool_mib_grown_by_all_captures": round((pool_full - pool_before) / MIB, 1),
        "pool_mib_given_back_5_10_15_20_seconds_after_removing_all_points": back}
    save()


def clean(client):
    """Everything, whoever made it: this cluster lives only for this run."""
    for machine in client.machine.list():
        try:
            gone(client, machine)
        except virtax.VirtaxError as error:
            print("not removed:", machine.name, error)
    for remove, things in ((client.point.remove, client.point.list()), (client.disk.remove, client.disk.list()),
                           (client.network.remove, client.network.list())):
        for thing in things:
            try:
                remove(thing)
            except virtax.VirtaxError as error:
                print("not removed:", thing.id, error)


def main():
    faulthandler.dump_traceback_later(420, exit=True)       # says where it hangs, if it hangs
    probe, path = sys.argv[1:]
    run_id = os.environ.get("GITHUB_RUN_ID")
    result = {"run": f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run_id}" if run_id else None,
              "commit": os.environ.get("GITHUB_SHA")}

    def save():
        with open(path, "w") as file:
            json.dump(result, file, indent=2)
            file.write("\n")

    with virtax.Client() as client:
        cpu = next(line for line in open("/proc/cpuinfo") if line.startswith("model name")).split(":")[1].strip()
        result["host"] = {"client": virtax.__version__, "cluster_build": client.cluster.version().build,
                          "release": os.environ.get("RELEASE"), "kernel": platform.release(), "cpu": cpu,
                          "cpus": os.cpu_count()}
        began = time.monotonic()
        try:
            measure(client, probe, result, save)
        except Exception:
            describe(client)
            raise
        finally:
            result["seconds"] = round(time.monotonic() - began, 1)
            clean(client)
            result["left_behind"] = {"machines": len(client.machine.list()), "points": len(client.point.list()),
                                     "disks": len(client.disk.list())}
            save()
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
