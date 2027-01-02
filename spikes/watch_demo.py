"""`vx machine watch` on a program that is not ours: the official Redis image, unchanged, with no debugger or agent in the
machine. The watch is an instruction breakpoint at processCommand in redis-server, found from the binary's own symbol
table and the process's map, so each command Redis handles stops the machine once, from outside.

    python3 watch_demo.py RESULT.json OUTPUT.txt

It needs a cluster built from Virtax with virtax/patches, and vx. It writes down what it saw, also when that is a no.
"""
import faulthandler
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time

import virtax

from m1 import clean, describe, must, run, start

IMAGE = "docker.io/library/redis:7.0.7"


def measure(client, result, output):
    network = client.network.create(name="watch-demo")
    # Its own command, with nothing saved to disk: a machine that only answers.
    machine = start(client, client.image.oci(IMAGE), "wd-redis", network, False, memory=512 * virtax.MiB, cpus=2,
                    args=["redis-server", "--save", "", "--appendonly", "no"])
    for _ in range(300):
        if run(client, machine, "redis-cli", "ping")[1].strip() == "PONG":
            break
        time.sleep(0.1)
    pid = int(must(client, machine, "pidof", "redis-server").split()[0])
    maps = must(client, machine, "cat", f"/proc/{pid}/maps").splitlines()
    result["maps"] = maps[:60]
    # A PIE: symbol values count from the binary's first mapping (file offset 0).
    own = next(l.split() for l in maps if l.split()[-1:] == ["/usr/local/bin/redis-server"] and int(l.split()[2], 16) == 0)
    server = os.path.join(tempfile.mkdtemp(), "redis-server")
    with open(server, "wb") as file:
        for said in client.fs.read(machine, own[-1]):
            if isinstance(said, virtax.Chunk):
                file.write(said.bytes)
    named = subprocess.run(["nm", "--defined-only", server], capture_output=True, text=True).stdout
    offset = next(int(l.split()[0], 16) for l in named.splitlines() if l.split()[-1:] == ["processCommand"])
    address = int(own[0].split("-")[0], 16) + offset
    result["found"] = {"redis_pid": pid, "binary": own[-1], "base": own[0].split("-")[0], "offset": hex(offset),
                       "processCommand_at": hex(address), "gdb_in_the_machine": must(client, machine, "sh", "-c",
                                                                                 "command -v gdb || echo none").strip()}

    command = ["vx", "machine", "watch", machine.id, "--execute", hex(address)]
    result["command"] = " ".join(command)
    vx = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    lines = queue.Queue()
    threading.Thread(target=lambda: [lines.put(l.rstrip()) for l in vx.stdout], daemon=True).start()
    said = [lines.get(timeout=30)]
    asked = ["SET visits 1", "INCR visits", "GET visits"]
    answers = [must(client, machine, "redis-cli", *a.split()).strip() for a in asked]
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            said.append(lines.get(timeout=1))
        except queue.Empty:
            pass
    vx.terminate()
    vx.wait(timeout=10)
    with open(output, "w") as file:
        file.write(f"$ {result['command']}\n" + "\n".join(said) + "\n")
    hits = [l for l in said if l.startswith("hit ") and f"rip={hex(address)}" in l]
    result.update(asked=asked, answers=answers, lines=said, errors=vx.stderr.read()[-500:])
    result["verdict"] = {
        "armed": said[0].startswith("armed"),
        "no_debugger_inside": result["found"]["gdb_in_the_machine"] == "none",
        "one_hit_per_command": len(hits) == len(asked) == len([l for l in said if l.startswith("hit ")]),
        "redis_answered": answers == ["OK", "2", "2"],
    }
    result["caught"] = all(result["verdict"].values())
    result["write_in_libraries"] = why_not_write(client, machine, maps)


def fetch(client, machine, path):
    local = os.path.join(tempfile.mkdtemp(), os.path.basename(path))
    with open(local, "wb") as file:
        for said in client.fs.read(machine, path):
            if isinstance(said, virtax.Chunk):
                file.write(said.bytes)
    return local


def watched_once(machine, address, ask):
    """Hits at `address` while Redis answers `ask` once, through vx."""
    vx = subprocess.Popen(["vx", "machine", "watch", machine.id, "--execute", hex(address)], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)
    lines = queue.Queue()
    threading.Thread(target=lambda: [lines.put(l.rstrip()) for l in vx.stdout], daemon=True).start()
    said = [lines.get(timeout=30)]
    ask()
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        try:
            said.append(lines.get(timeout=1))
        except queue.Empty:
            pass
    vx.terminate()
    vx.wait(timeout=10)
    return sum(l.startswith("hit ") for l in said)


def why_not_write(client, machine, maps):
    """An earlier watch at the C library's write() saw no reply. Each library in Redis's map that exports write() is
    watched once, for one command: which one Redis's replies go through."""
    found = {}
    for path in sorted({l.split()[-1] for l in maps if len(l.split()) >= 6 and ".so" in l.split()[-1]}):
        first = [l.split() for l in maps if l.split()[-1:] == [path] and int(l.split()[2], 16) == 0]
        symbols = subprocess.run(["nm", "-D", "--defined-only", fetch(client, machine, path)], capture_output=True,
                                 text=True).stdout
        offsets = [int(l.split()[0], 16) for l in symbols.splitlines()
                   if l.split()[-1:] and l.split()[-1].split("@")[0] == "write"]
        if first and offsets:
            address = int(first[0][0].split("-")[0], 16) + offsets[0]
            found[path] = {"write_at": hex(address), "hits_for_one_SET": watched_once(
                machine, address, lambda: must(client, machine, "redis-cli", "SET", "once", "1"))}
    return found


def main():
    faulthandler.dump_traceback_later(600, exit=True)
    path, output = sys.argv[1:]
    run_id = os.environ.get("GITHUB_RUN_ID")
    result = {"what": "watch-demo", "commit": os.environ.get("GITHUB_SHA"),
              "run": f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run_id}" if run_id else None}
    with virtax.Client() as client:
        try:
            measure(client, result, output)
        except Exception as error:
            result["error"] = f"{type(error).__name__}: {error}"
            describe(client)
            raise
        finally:
            clean(client)
            with open(path, "w") as file:
                json.dump(result, file, indent=2)
                file.write("\n")
    print(json.dumps(result, indent=2))
    sys.exit(0 if result.get("caught") else 1)


if __name__ == "__main__":
    main()
