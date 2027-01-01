"""Runs in gdb on this computer, over a core file of a server that crashed in a fork: what watcher.py tells of a crash,
with no debugger in the machine.

    gdb -q -nx -batch -x postmortem.py PROGRAM CORE        WATCHED=ADDRESS, if one is watched

One report, a line of JSON after "antibody ". Beyond watcher.py's: `address`, where the bad pointer was read from,
when the register it was read through still holds what it held then, and the value there now.
"""
import os
import re
import signal
import sys

import gdb

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from watcher import IN_MEMORY, family, loader, quiet, site, tell, value     # noqa: E402 (gdb's path first)

STACK = {"sp", "bp"}


def clobbered(register, between):
    """Whether any of these instructions may change `register`: then its value in the core is not the one the load
    used."""
    for each in between:
        name, _, rest = each["asm"].partition(" ")
        rest = re.sub(r"\s*[#<].*", "", rest).strip()
        if name.startswith(("call", "ret", "leave", "push", "pop", "xchg", "cmpxchg", "rep")) and \
                (family(register) in STACK or not name.startswith(("push", "pop", "leave"))):
            return True
        if rest and family(rest.rsplit(",", 1)[-1]) == family(register):
            return True
    return False


def address(found):
    """Where the pointer was read from, or why that cannot be known from the core."""
    frame = gdb.selected_frame()
    code = frame.architecture().disassemble(found["load"], frame.pc())
    offset, base = re.search(IN_MEMORY, code[0]["asm"]).groups()
    offset = int(offset or "0", 16)
    if base == "%rip":
        return (code[0]["addr"] + code[0]["length"] + offset) & (1 << 64) - 1, None
    if clobbered(base, code[1:-1]):
        return None, f"{base} may have changed between the load and the crash"
    return (int(frame.read_register(base[1:])) + offset) & (1 << 64) - 1, None


def main():
    for setting in ("pagination off", "confirm off", "disassembly-flavor att", "debuginfod enabled off"):
        quiet("set " + setting)
    number = int(gdb.parse_and_eval("$_siginfo.si_signo"))
    name = signal.Signals(number).name
    found = loader() if name in ("SIGSEGV", "SIGBUS") else {"why": f"{name} is not a bad pointer"}
    if "load" in found:
        at, why = address(found)
        if at is None:
            found = {"pointer": found["pointer"], "why": why}
        else:
            found.update(address=at, value_at_address=value(at))
    frame = gdb.selected_frame()
    code = frame.architecture().disassemble(frame.pc())[0]["asm"]
    watched = os.environ.get("WATCHED")
    tell("crash", signal=name, instruction=code, **site(), **found,
         watched_value=value(int(watched)) if watched else None)


try:
    main()
except Exception as error:
    tell("error", why=f"{type(error).__name__}: {error}")
