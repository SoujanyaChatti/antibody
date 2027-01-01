"""The log file loses its forgotten beginning and nothing else, though records go on being written while it is cut."""
import asyncio
import os
import shutil
import sys
import tempfile
import time

import logfile
from logfile import LogFile


def records(start, count):
    return [b"Q %d %d\n%s\n" % (n, n % 97, b"x" * (n % 97)) for n in range(start, start + count)]


async def cut_while_writing(slow=0.3):
    """Writes 20,000 records, cuts before the 12,000th, and writes 5,000 more while the copy runs. What the file
    holds, what it should hold, and how many records came while the copy ran."""
    path = tempfile.mktemp(prefix="antibody-logfile-")
    log, everything = LogFile(path), b""
    try:
        for record in records(0, 20_000):
            if len(everything) == 0 or record.startswith(b"Q 12000 "):
                at = len(everything)
            log.write(record)
            everything += record
        copy = logfile.copy
        logfile.copy = lambda *a: (time.sleep(slow), copy(*a))    # a slow disk, so that writes surely come meanwhile
        try:
            cutting = log.cut_before(at, least=0)
            assert cutting is not None
            meanwhile = 0
            for record in records(20_000, 5_000):
                log.write(record)
                everything += record
                meanwhile += not cutting.done()
                await asyncio.sleep(0)
            await cutting
        finally:
            logfile.copy = copy
        for record in records(25_000, 100):
            log.write(record)
            everything += record
        log.close()
        return open(path, "rb").read(), everything[at:], meanwhile, log
    finally:
        os.unlink(path)


async def test_cut_keeps_what_is_written_meanwhile():
    """The control: without copying what came while the bulk was copied, those records are lost."""
    held, wanted, meanwhile, log = await cut_while_writing()
    assert meanwhile > 100, meanwhile
    assert held == wanted and log.cut_at == log.written - len(held), (len(held), len(wanted))
    assert held.startswith(b"Q 12000 ")
    copyfileobj, shutil.copyfileobj = shutil.copyfileobj, lambda *a: None
    try:
        lost, wanted_too, _, _ = await cut_while_writing()
    finally:
        shutil.copyfileobj = copyfileobj
    assert lost != wanted_too and len(lost) < len(wanted_too)
    return (f"{len(wanted)} bytes kept of {log.written}, {meanwhile} records written during the cut all there; "
            f"without the last copy {len(wanted_too) - len(lost)} bytes lost")


async def test_short_beginning_is_not_cut():
    """A cut copies the rest of the file, so it waits until there is at least as much to cut as to keep."""
    path = tempfile.mktemp(prefix="antibody-logfile-")
    try:
        log = LogFile(path)
        for record in records(0, 1000):
            log.write(record)
        assert log.cut_before(log.written // 3, least=0) is None
        assert log.cut_before(log.written // 3) is None        # and under LEAST bytes, not even then
        await log.cut_before(log.written * 2 // 3, least=0)
        log.close()
        assert os.path.getsize(path) == log.written - log.cut_at > 0
        return "a third not cut, two thirds cut"
    finally:
        os.unlink(path)


async def main():
    only, failed = sys.argv[1:], 0
    for name, test in list(globals().items()):
        if name.startswith("test_") and (not only or name in only):
            try:
                print(f"PASS  {name[5:].replace('_', ' ')}: {await asyncio.wait_for(test(), 60)}", flush=True)
            except Exception as error:
                failed += 1
                print(f"FAIL  {name[5:].replace('_', ' ')}: {type(error).__name__}: {error}", flush=True)
    sys.exit(bool(failed))


if __name__ == "__main__":
    asyncio.run(main())
