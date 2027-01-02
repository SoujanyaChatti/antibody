"""`vx machine watch` on a program that is not ours: the official Redis image, unchanged, with no debugger or agent in the
machine. The watch is an instruction breakpoint at the C library's write() in redis-server, found from the library's
own exported symbols and the process's map, so each reply Redis writes stops the machine once, from outside.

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
    # Its own command, with nothing saved to disk, so that Redis writes only its replies.
    machine = start(client, client.image.oci(IMAGE), "wd-redis", network, False, memory=512 * virtax.MiB, cpus=2,
                    args=["redis-server", "--save", "", "--appendonly", "no"])
    for _ in range(300):
        if run(client, machine, "redis-cli", "ping")[1].strip() == "PONG":
            break
        time.sleep(0.1)
    pid = int(must(client, machine, "pidof", "redis-server").split()[0])
    maps = must(client, machine, "cat", f"/proc/{pid}/maps").splitlines()
    result["maps"] = maps[:60]
    # The library's first mapping (file offset 0) is where its symbol offsets count from.
    mapped = [l.split() for l in maps if len(l.split()) >= 6 and os.path.basename(l.split()[-1]).startswith("libc")]
    first = [m for m in mapped if int(m[2], 16) == 0]
    if not first:
        raise RuntimeError(f"no C library in the map of {pid}")
    base, path = int(first[0][0].split("-")[0], 16), first[0][-1]
    local = os.path.join(tempfile.mkdtemp(), "libc.so.6")
    with open(local, "wb") as file:
        for said in client.fs.read(machine, path):
            if isinstance(said, virtax.Chunk):
                file.write(said.bytes)
    symbols = subprocess.run(["nm", "-D", "--defined-only", local], capture_output=True, text=True).stdout
    offset = next(int(l.split()[0], 16) for l in symbols.splitlines() if l.split()[-1:] and l.split()[-1].split("@")[0] == "write")
    address = base + offset
    # A second point in redis-server's own code, where each command is handled: it tells a wrong address in the C
    # library apart from a watch that does not stop this machine at all.
    own = next(l.split() for l in maps if l.split()[-1:] == ["/usr/local/bin/redis-server"] and int(l.split()[2], 16) == 0)
    server = os.path.join(os.path.dirname(local), "redis-server")
    with open(server, "wb") as file:
        for said in client.fs.read(machine, own[-1]):
            if isinstance(said, virtax.Chunk):
                file.write(said.bytes)
    named = subprocess.run(["nm", "--defined-only", server], capture_output=True, text=True).stdout
    handled = [int(l.split()[0], 16) for l in named.splitlines() if l.split()[-1:] == ["processCommand"]]
    command_at = int(own[0].split("-")[0], 16) + handled[0] if handled else None
    result["found"] = {"redis_pid": pid, "libc": path, "libc_base": hex(base), "write_offset": hex(offset),
                       "write_at": hex(address), "processCommand_at": command_at and hex(command_at),
                       "gdb_in_the_machine": must(client, machine, "sh", "-c",
                                                                            "command -v gdb || echo none").strip()}

    command = ["vx", "machine", "watch", machine.id, "--execute", hex(address)]
    if command_at:
        command += ["--execute", hex(command_at)]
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
    result["processCommand_hits"] = sum(1 for l in said if command_at and f"rip={hex(command_at)}" in l)
    result.update(asked=asked, answers=answers, lines=said, errors=vx.stderr.read()[-500:])
    result["verdict"] = {
        "armed": said[0].startswith("armed"),
        "no_debugger_inside": result["found"]["gdb_in_the_machine"] == "none",
        # redis-cli's own writes are at another address (its libc is mapped elsewhere): each hit is Redis replying.
        "one_hit_per_reply": len(hits) == len(asked),
        "redis_answered": answers == ["OK", "2", "2"],
    }
    result["caught"] = all(result["verdict"].values())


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
