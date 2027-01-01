"""Runs in gdb, beside a server in a fork. It reports each write to a watched address, each run of one loading
instruction, and the crash, and after each report it waits to be told to go on. The server stands still meanwhile, so
whoever sent it a request knows which one the report belongs to.

A report is a line of JSON after "antibody ". Orders are lines of JSON on descriptor 3: {"watch": ADDRESS},
{"touch": [ADDRESS, ...]},
{"load": ADDRESS OF THE INSTRUCTION} and "go". x86-64 Linux only.
"""
import json
import os
import re

import gdb

FATAL = {"SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGABRT", "SIGSYS"}
IN_MEMORY = r"(-?0x[0-9a-f]+)?\((%\w+)\)"       # OFFSET(%register)


def tell(at, **more):
    print("antibody " + json.dumps({"at": at, **more}), flush=True)


def quiet(command):
    return gdb.execute(command, to_string=True)


def find(program):
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            if os.readlink(f"/proc/{pid}/exe") == program:
                return pid
        except OSError:
            pass
    raise RuntimeError(f"{program} does not run here")


def family(register):
    """%rax, %eax, %ax and %al are parts of one register."""
    name = register.lstrip("%")
    if numbered := re.match(r"r\d+", name):
        return numbered[0]
    name = name[1:] if len(name) == 3 and name[0] in "re" else name
    return name[0] if name[0] in "abcd" and name[1:] in ("x", "l", "h") else name[:2]


def value(address):
    try:
        return int.from_bytes(gdb.selected_inferior().read_memory(address, 8).tobytes(), "little")
    except gdb.MemoryError:
        return None


def site():
    """Where the program is, in its own source. For a library its caller stands, also when the library's source lines are
    known: every memcpy is the same line there, so it would say nothing about which one went wrong."""
    frame, newest = gdb.selected_frame(), True
    while frame:
        # A watchpoint stops after the write, which may be on the next line already.
        line = gdb.find_pc_line(frame.pc() - 1) if newest and stops and isinstance(stops[-1], gdb.BreakpointEvent) \
            else frame.find_sal()
        if frame.function() and line.symtab and line.line and not gdb.solib_name(frame.pc()):
            return {"function": frame.name(), "file": os.path.basename(line.symtab.filename), "line": line.line}
        frame, newest = frame.older(), False
    return {"function": gdb.selected_frame().name(), "file": None, "line": None}


def loader():
    """For a crash on a bad pointer: the pointer, and the instruction that plainly loaded it from memory. `why` says
    why there is none; then this tracer does not know where the pointer came from."""
    frame = gdb.selected_frame()
    if not frame.function():
        return {"why": "the crash is in code without symbols"}
    start = int(frame.function().value().address)
    code = frame.architecture().disassemble(start, frame.pc())
    crashed = code.pop()["asm"]
    bad = re.search(r"(?<![\w):])" + IN_MEMORY, crashed)
    if not bad:
        return {"why": f"no plain pointer in `{crashed}`"}
    pointer = int(frame.read_register(bad[2][1:])) & (1 << 64) - 1
    for each in reversed(code):
        name, _, rest = each["asm"].partition(" ")
        rest = re.sub(r"\s*[#<].*", "", rest).strip()
        if name.startswith("call"):
            return {"pointer": pointer, "why": "the pointer came out of a function"}
        if name.startswith(("cmp", "test", "push", "j")) or family(rest.rsplit(",", 1)[-1]) != family(bad[2]) \
                or not rest.rsplit(",", 1)[-1].startswith("%"):
            continue
        if name.startswith("mov") and re.fullmatch(IN_MEMORY + "," + bad[2], rest):
            return {"pointer": pointer, "load": int(each["addr"]), "loaded_by": each["asm"]}
        return {"pointer": pointer, "why": f"the pointer was made by `{each['asm']}`"}
    return {"pointer": pointer, "why": "nothing before the crash sets the pointer"}


class Load(gdb.Breakpoint):
    """Stops at the loading instruction, before it runs."""

    def __init__(self, at):
        super().__init__(f"*{at}")
        self.code = gdb.selected_inferior().architecture().disassemble(at)[0]
        self.offset, self.base = re.search(IN_MEMORY, self.code["asm"]).groups()

    def address(self):
        base = self.code["addr"] + self.code["length"] if self.base == "%rip" \
            else int(gdb.selected_frame().read_register(self.base[1:]))
        return (base + int(self.offset or "0", 16)) & (1 << 64) - 1


stops = []


def main():
    for setting in ("pagination off", "confirm off", "disassembly-flavor att", "debuginfod enabled off"):
        quiet("set " + setting)
    pid = os.environ.get("PID") or find(os.environ["PROGRAM"])
    quiet(f"attach {pid}")
    quiet("handle SIGPIPE nostop noprint pass")
    gdb.events.stop.connect(stops.append)
    gdb.events.exited.connect(stops.append)
    orders, watch, watched, load, touch = os.fdopen(3), None, None, None, {}
    tell("ready", pid=int(pid))
    while True:
        for line in orders:
            order = json.loads(line)
            if order == "go":
                break
            if "watch" in order:
                watched = order["watch"]
                watch = gdb.Breakpoint(f"*(long*){watched}", gdb.BP_WATCHPOINT, gdb.WP_WRITE)
            if "touch" in order:    # reads too, and writes that change nothing, which a watch does not see
                touch = {at: gdb.Breakpoint(f"*(long*){at}", gdb.BP_WATCHPOINT, gdb.WP_ACCESS) for at in order["touch"]}
            if "load" in order:
                load = Load(order["load"])
        else:
            return
        quiet("continue")
        stop = stops[-1]
        if isinstance(stop, gdb.ExitedEvent):
            return tell("exit")
        if isinstance(stop, gdb.SignalEvent):
            if stop.stop_signal not in FATAL:
                tell("stop", signal=stop.stop_signal)
                continue
            found = loader() if stop.stop_signal in ("SIGSEGV", "SIGBUS") else \
                {"why": f"{stop.stop_signal} is not a bad pointer"}
            frame = gdb.selected_frame()
            code = frame.architecture().disassemble(frame.pc())[0]["asm"]
            return tell("crash", signal=stop.stop_signal, instruction=code, **site(), **found,
                        watched_value=value(watched) if watched else None)
        report = {}     # one for each stop, though both may have caused it
        # A stop that is neither a breakpoint nor a signal comes as a plain StopEvent, which names no breakpoints.
        hit = getattr(stop, "breakpoints", ())
        if load in hit:
            report["load"] = {"address": load.address(), "value": value(load.address())}
        if watch in hit:
            report["write"] = {"hardware": watch.type == gdb.BP_HARDWARE_WATCHPOINT, "value": value(watched), **site()}
        if touched := [at for at, each in touch.items() if each in hit]:
            report["touch"] = {"addresses": touched, **site()}
        tell("stop", **report)


if __name__ == "__main__":         # postmortem.py imports it, for the same reading of a crash
    try:
        main()
    except Exception as error:      # said, so that nobody waits for a report that will not come
        tell("error", why=f"{type(error).__name__}: {error}")
