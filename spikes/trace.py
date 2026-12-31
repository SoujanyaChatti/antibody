"""Spike: from a crash back to the request that corrupted the memory. x86-64 Linux only.

    gcc -g -O0 victim.c -o victim && gdb -batch -x trace.py ./victim

Three runs of one program at fixed addresses. In a virtual machine each run is a fork of one snapshot instead.
It handles one shape of crash: a bad pointer loaded from memory by the instruction `mov OFF(%reg),%reg`.
"""
import re
import gdb

quiet = lambda command: gdb.execute(command, to_string=True)
quiet("set pagination off")
quiet("set disassembly-flavor att")

# Run 1: crash, and find the instruction that loaded the bad pointer.
quiet("run")
frame = gdb.selected_frame()
code = frame.architecture().disassemble(int(frame.function().value().address), frame.pc())
bad = re.search(r"\((%\w+)\)", code[-1]["asm"]).group(1)
load = next(m for i in reversed(code[:-1])
            if (m := re.match(r"(\d+) mov\s+(-?0x[0-9a-f]+)?\((%\w+)\)," + bad + "$", f"{i['addr']} {i['asm'].strip()}")))
print(f"crashed at line {frame.find_sal().line}: {code[-1]['asm']}")

# Run 2: stop at that load, and read which address the pointer came from.
quiet(f"break *{load[1]}")
quiet("run")
address = int(gdb.parse_and_eval("$" + load[3][1:])) + int(load[2] or "0", 16)
quiet("delete")
print(f"the bad pointer was read from {address:#x}")

# Run 3: watch that address from the start of the requests, and keep the last write.
quiet("break loop")
quiet("run")
watch = gdb.Breakpoint(f"*(long*){address}", gdb.BP_WATCHPOINT, gdb.WP_WRITE)
print("watchpoint:", "hardware" if watch.type == gdb.BP_HARDWARE_WATCHPOINT else "software")
last, stops = None, []
gdb.events.stop.connect(stops.append)
while True:
    quiet("continue")
    if isinstance(stops[-1], gdb.SignalEvent):
        break
    frame = gdb.selected_frame()
    while frame and frame.name() != "handle":
        frame = frame.older()
    if frame:
        last = int(frame.read_var("n")), frame.find_sal().line
print(f"LAST WRITER: request {last[0]}, line {last[1]}" if last else "the trail is cold")
