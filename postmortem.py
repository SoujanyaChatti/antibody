"""Runs in gdb on this computer, over a core file of a server that crashed in a fork: what watcher.py tells of a crash,
with no debugger in the machine.

    gdb -q -nx -batch -x postmortem.py PROGRAM CORE        WATCHED=ADDRESS, if one is watched

One report, a line of JSON after "antibody ". Beyond watcher.py's: how the loading instruction finds its address
(`load_base`, `load_offset`, `load_length`), so that the registers at that instruction tell the address.
"""
import os
import re
import signal
import sys

import gdb

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from watcher import IN_MEMORY, loader, quiet, site, tell, value     # noqa: E402 (gdb's path first)


def how(found):
    """The loading instruction's base register, offset and length: with the registers at it, its address."""
    code = gdb.selected_frame().architecture().disassemble(found["load"])[0]
    offset, base = re.search(IN_MEMORY, code["asm"]).groups()
    return {"load_base": base.lstrip("%"), "load_offset": int(offset or "0", 16), "load_length": code["length"]}


def main():
    for setting in ("pagination off", "confirm off", "disassembly-flavor att", "debuginfod enabled off"):
        quiet("set " + setting)
    number = int(gdb.parse_and_eval("$_siginfo.si_signo"))
    name = signal.Signals(number).name
    found = loader() if name in ("SIGSEGV", "SIGBUS") else {"why": f"{name} is not a bad pointer"}
    if "load" in found:
        found.update(how(found))
    frame = gdb.selected_frame()
    code = frame.architecture().disassemble(frame.pc())[0]["asm"]
    watched = os.environ.get("WATCHED")
    tell("crash", signal=name, instruction=code, **site(), **found,
         watched_value=value(int(watched)) if watched else None)


try:
    main()
except Exception as error:
    tell("error", why=f"{type(error).__name__}: {error}")
