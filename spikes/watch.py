"""Runs in gdb, inside a fork: waits for one write to an address and says which kind of watchpoint saw it."""
import json
import os
import gdb

gdb.execute("set pagination off")
watch = gdb.Breakpoint(f"*(long*){os.environ['ADDRESS']}", gdb.BP_WATCHPOINT, gdb.WP_WRITE)
print("armed", flush=True)
gdb.execute("continue", to_string=True)
frame = gdb.selected_frame()
print("saw " + json.dumps({
    "hardware": watch.type == gdb.BP_HARDWARE_WATCHPOINT, "hits": watch.hit_count, "function": frame.name(),
    "line": frame.find_sal().line, "value": int(gdb.parse_and_eval(f"*(long*){os.environ['ADDRESS']}")),
}), flush=True)
watch.delete()
