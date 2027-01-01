"""Trace with no debugger in the machine: an optional backend, for servers in machines on a cluster whose virtax-vmm has
Antibody's patch (Stage 4), and Antibody on that cluster's host. gdb inside the machine stays the default.

The crash is read on this computer from a core file that the fork's kernel writes (fork A). The last write to the place
the bad pointer was read from is caught by a hardware watchpoint that the patched VMM sets on the fork from outside,
through KVM_SET_GUEST_DEBUG, before the fork's processors run (fork B). The VMM reads the address from WATCH when a
machine's processors start, and appends each debug exit to HITS: its own process id, the instruction after the write,
and the eight words on top of the guest's stack. The patch is virtax/patches/vmm-watch.patch, under Virtax's licence.

What it cannot see: which process wrote (the watch is on a guest linear address, in whatever runs on the processor, the
guest's kernel too), the value written (only the value at the crash, from the core), writes by devices, and a write
whose instruction has no source line and whose caller's return address is not on top of the stack.
"""
import asyncio
import contextlib
import json
import os
import re
import subprocess
import tempfile
import time

import virtax

from replay import Fork
from snapshots import Died, HERE, NoDebugger
from trace import Cold, Trace

WATCH, HITS = "/run/virtax-watch", "/run/virtax-watch.hits"
PATIENCE = 30       # seconds for a core file to be written


class Gate:
    """While the watch file names an address, every machine that starts gets the watchpoint: so none other may start
    then. Machines start together as they like otherwise."""

    def __init__(self):
        self.starting, self.changed, self.arming = 0, asyncio.Condition(), None

    @contextlib.asynccontextmanager
    async def start(self):
        async with self.changed:
            # The machine that is to be watched is started by the task that set the watch.
            await self.changed.wait_for(lambda: self.arming in (None, asyncio.current_task()))
            self.starting += 1
        try:
            yield
        finally:
            async with self.changed:
                self.starting -= 1
                self.changed.notify_all()

    @contextlib.asynccontextmanager
    async def armed(self, watch):
        """`watch`: what the VMM reads, as "w ADDRESS" and "x ADDRESS"."""
        async with self.changed:
            await self.changed.wait_for(lambda: self.arming is None and not self.starting)
            self.arming = asyncio.current_task()
        try:
            await sudo("sh", "-c", f'echo {watch} > "$0"', WATCH)
            yield
        finally:
            await sudo("rm", "-f", WATCH)
            async with self.changed:
                self.arming = None
                self.changed.notify_all()


async def sudo(*command):
    done = await asyncio.create_subprocess_exec("sudo", "-n", *command, stderr=asyncio.subprocess.PIPE)
    _, said = await done.communicate()
    if done.returncode:
        raise NoDebugger(f"{command[0]} as root: {said.decode(errors='replace').strip()}")


def hits():
    """The VMM makes the file as root, and may keep it to itself."""
    try:
        with open(HITS) as file:
            return file.read().splitlines()
    except FileNotFoundError:
        return []
    except PermissionError:
        said = subprocess.run(["sudo", "-n", "cat", HITS], capture_output=True, text=True)
        if said.returncode:
            raise NoDebugger(f"the VMM's hits cannot be read: {said.stderr.strip()}")
        return said.stdout.splitlines()


class Core:
    """The server's program on this computer, and where it is loaded in forks of one point."""

    def __init__(self, machines, program):
        self.machines, self.program, self.local, self.text = machines, program, None, None

    async def fetch(self, machine):
        if not self.local:
            self.local = os.path.join(tempfile.mkdtemp(prefix="antibody-outside-"), os.path.basename(self.program))
            with open(self.local, "wb") as file:
                file.write(await read(self.machines.client, machine, self.program))
        return self.local

    async def pid(self, machine):
        code, said = await self.machines.run(machine, "sh", "-c", 'for p in /proc/[0-9]*; do '
                                             '[ "$(readlink $p/exe)" = "$0" ] && echo ${p#/proc/}; done; true', self.program)
        if code or not said.split():
            raise NoDebugger(f"{self.program} does not run in the fork")
        return int(said.split()[0])

    async def keep_core(self, machine, pid):
        """A crash of `pid` leaves /antibody-core: the server was started with no core at all."""
        code, said = await self.machines.run(machine, "sh", "-c", 'echo /antibody-core > /proc/sys/kernel/core_pattern'
                                             ' && prlimit --pid "$0" --core=unlimited', str(pid))
        if code:
            raise NoDebugger(f"no core file in the fork: {said.strip()}")

    async def base(self, machine, pid):
        code, said = await self.machines.run(machine, "cat", f"/proc/{pid}/maps")
        if code:
            raise NoDebugger(f"the fork's map is not there: {said}")
        spans = [line.split()[0].split("-") for line in said.splitlines() if line.rstrip().endswith(self.program)]
        self.text = int(spans[0][0], 16), int(spans[-1][1], 16)
        return self.text[0]

    async def crash(self, machine, pid, watched=None):
        """What postmortem.py says of the core of `pid`, once the kernel has written it."""
        began = time.monotonic()
        while time.monotonic() - began < PATIENCE:
            code, _ = await self.machines.run(machine, "sh", "-c", '[ -s /antibody-core ] && '
                                              '! grep -qs "^State:.*[RSD]" /proc/"$0"/status', str(pid))
            if not code:
                break
            await asyncio.sleep(0.1)
        else:
            _, said = await self.machines.run(machine, "sh", "-c", 'cat /proc/sys/kernel/core_pattern '
                                              '/proc/sys/fs/suid_dumpable; grep -s "^State" /proc/"$0"/status; '
                                              'grep -s core /proc/"$0"/limits; ls -la /antibody-core; mount | head -3; '
                                              'dmesg 2>&1 | tail -5', str(pid))
            raise Cold(f"the crashed server left no core file: {' | '.join(said.split(chr(10)))}")
        folder = tempfile.mkdtemp(prefix="antibody-core-")
        core = os.path.join(folder, "core")
        with open(core, "wb") as file:
            file.write(await read(self.machines.client, machine, "/antibody-core"))
        try:
            done = await asyncio.create_subprocess_exec(
                "gdb", "-q", "-nx", "-batch", "-x", os.path.join(HERE, "postmortem.py"), self.local, core,
                env={**os.environ, **({"WATCHED": str(watched)} if watched is not None else {})},
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            out, _ = await done.communicate()
        finally:
            os.unlink(core)
            os.rmdir(folder)
        said = [json.loads(line[9:]) for line in out.decode(errors="replace").splitlines() if line.startswith("antibody ")]
        if not said or said[-1]["at"] != "crash":
            raise Cold(f"the core could not be read: {said[-1] if said else out[-300:]!r}")
        return said[-1]

    def where(self, rip, stack):
        """The function, file and line of the write. A data breakpoint stops after the writing instruction. When that
        has no source line, as in the C library's memcpy, its caller's is taken, from the first word on top of the stack
        that returns into the program where there is a line."""
        base = self.text[0]
        for at in [rip, *(w for w in stack if self.text[0] <= w < self.text[1])]:
            out = subprocess.run(["addr2line", "-f", "-e", self.local, hex(at - base - 1)],
                                 capture_output=True, text=True).stdout.split("\n")
            function, place = out[0], out[1] if len(out) > 1 else "??:0"
            file, _, line = place.partition(":")
            line = line.split()[0] if line else "0"
            if file != "??" and line.isdigit() and int(line):
                return {"function": function, "file": os.path.basename(file), "line": int(line),
                        "from_the_stack": at != rip}
        return {"function": None, "file": None, "line": None}


async def read(client, machine, path):
    data = b""
    async for said in await client.fs.read(machine, path):
        if isinstance(said, virtax.Chunk):
            data += said.bytes
    return data


class Watched(Fork):
    """A fork whose processors have, from their start, hardware breakpoints set by the VMM: on writes to `address`,
    and before the instruction at `load` runs."""

    def __init__(self, snapshots, point, core, address=None, load=None):
        super().__init__(snapshots, point)
        self.core, self.vmm, self.mark, self.pid = core, None, 0, None
        self.watch = " ".join([*([f"w {address:#x}"] if address is not None else []),
                               *([f"x {load:#x}"] if load is not None else [])])

    async def __aenter__(self):
        if not self.watch:
            await super().__aenter__()
        else:
            self.mark = len(hits())
            async with self.snapshots.gate.armed(self.watch):
                await super().__aenter__()
            # One line for each processor the VMM armed, each with the VMM's process id.
            armed = {h.split()[0] for h in hits()[self.mark:] if " armed " in h}
            if len(armed) != 1:
                await super().__aexit__()
                raise NoDebugger(f"the watch was set by {len(armed)} machines, not one: is the VMM the patched one?")
            self.vmm = armed.pop()
        machine = self.server.machine
        await self.core.fetch(machine)
        self.pid = await self.core.pid(machine)
        await self.core.keep_core(machine, self.pid)
        await self.core.base(machine, self.pid)
        self.mark = len(hits())
        return self

    def heard(self, batch):
        """The hits of this fork's VMM since the last batch: all of them are this batch's, since every batch is
        answered before the next goes out, and the VMM writes a hit down before the processor runs on."""
        lines = hits()
        new, self.mark = lines[self.mark:], len(lines)
        for line in new:
            words = line.split()
            if words[0] != self.vmm or words[1] != "hit":
                continue
            said = dict(zip(words[2::2], words[3::2]))
            dr6 = int(said["dr6"], 16)
            if dr6 & 0b10:      # before the loading instruction: its registers
                registers = {k: int(v, 16) for k, v in said.items() if re.fullmatch(r"r(\w\w|\d+)", k)}
                self.seen.append({"at": "stop", "during": batch, "load": {"registers": registers}})
            if dr6 & 0b1:
                stack = [int(w, 16) for w in said["stack"].split(",") if w != "-"]
                site = self.core.where(int(said["rip"], 16), stack)
                self.seen.append({"at": "stop", "during": batch,
                                  "write": {"hardware": True, "value": None, "rip": said["rip"], "cpu": said["cpu"],
                                            "stack": said["stack"], "unread": said.get("unread"), **site}})

    async def give(self, batch):
        try:
            return await super().give(batch)
        finally:
            if self.vmm:
                self.heard(batch)


class Outside(Trace):
    """Trace, with fork A read from a core file and fork B watched by the VMM. The rest is Trace's own."""

    def __init__(self, *args, **more):
        super().__init__(*args, **more)
        self.core, self.loaded_by, self.how = Core(self.snapshots, self.snapshots.command[0]), None, None

    async def crashed(self, fork, plan, watched=None):
        try:
            await fork.give(plan[-1])
        except Died:
            return await self.core.crash(fork.server.machine, fork.pid, watched)
        raise Cold("the server survives the trigger")

    async def address(self, point, plan):
        """Fork A, as Trace's: the loading instruction from the crash, here read from a core file; then, in a fork
        that the VMM stops before that instruction, the address from the registers at its last run in the trigger."""
        if not self.load:
            async with Watched(self.snapshots, point, self.core) as fork:
                await self.play(fork, plan, "find the instruction, from a core file")
                crash = await self.crashed(fork, plan)
            if "load" not in crash:
                raise Cold(crash["why"])
            self.load, self.loaded_by, self.how = crash["load"], crash["loaded_by"], crash
        async with Watched(self.snapshots, point, self.core, load=self.load) as fork:
            await self.play(fork, plan, "find the address, stopped at the load from outside the machine")
            try:
                await fork.give(plan[-1])
                raise Cold("the server survives the trigger")
            except Died:
                pass
            loads = fork.during(plan[-1], "load")
            if not loads:
                raise Cold("the loading instruction did not run in the trigger")
            base, offset = self.how["load_base"], self.how["load_offset"]
            at = self.load + self.how["load_length"] if base == "rip" else loads[-1]["registers"].get(base)
            if at is None:
                raise Cold(f"the VMM does not say what {base} held")
            address = (at + offset) & (1 << 64) - 1
            crash = await self.core.crash(fork.server.machine, fork.pid, address)
        if crash["watched_value"] != crash["pointer"]:
            raise Cold("the pointer that crashed is not the one at the address it was loaded from")
        return address, crash

    async def last_write(self, point, plan, address, crash):
        async with Watched(self.snapshots, point, self.core, address) as fork:
            await self.play(fork, plan, "watch the address, from outside the machine")
            again = await self.crashed(fork, plan, address)
        writes = [s for s in fork.seen if "write" in s]
        self.replays[-1].update(address=hex(address), writes=len(writes), by="the VMM")
        if again["watched_value"] != crash["pointer"]:
            raise Cold("the watched address does not hold the bad pointer: addresses did not repeat")
        if not writes:
            return None
        last = writes[-1]["write"]
        self.replays[-1].update(last_write={"rip": last["rip"], "cpu": last["cpu"], "stack": last["stack"],
                                            "unread": last["unread"],
                                            "program": [hex(at) for at in self.core.text]})
        return writes[-1]["during"], {k: last[k] for k in ("function", "file", "line")}
