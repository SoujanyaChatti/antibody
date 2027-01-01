"""Where servers come from: started fresh, or started from a snapshot of a running one.

`Processes` is the version for any computer. Its snapshot is the list of requests so far, and starting from it means
replaying them, so it costs time but behaves alike. `machines.Machines` has the same calls and takes real ones.
"""
import asyncio
import hashlib
import itertools
import json
import os
import shutil
import socket

HERE = os.path.dirname(os.path.abspath(__file__))


class Died(Exception):
    """The server went away."""


class Stopped(Exception):
    """Antibody will not guess, and hands over to a person."""


class NoPoint(Exception):
    """A snapshot could not be taken."""


class NoDebugger(Exception):
    """There is no gdb beside the server, or it failed."""


async def read_frame(reader):
    """Reads one RESP value and returns its raw bytes."""
    line = await reader.readuntil(b"\r\n")
    kind, rest = line[:1], line[1:-2]
    if kind == b"$":
        size = int(rest)
        return line if size < 0 else line + await reader.readexactly(size + 2)
    if kind in b"*~>" or kind == b"%":
        count = int(rest) * (2 if kind == b"%" else 1)
        parts = [line]
        for _ in range(max(count, 0)):
            parts.append(await read_frame(reader))
        return b"".join(parts)
    if kind in b"+-:_#,(":
        return line
    raise ValueError(f"not RESP: {line[:40]!r}")


def redis_arguments(port, bind="127.0.0.1"):
    """A Redis that writes nothing to disk, also when it crashes."""
    return ["--port", str(port), "--bind", bind, "--save", "", "--appendonly", "no", "--logfile", "",
            "--enable-debug-command", "yes", "--crash-memcheck-enabled", "no"]


def notes_arguments(port):
    return [str(port)]


def gdb_command(watcher):
    """Orders come on descriptor 3, so that gdb itself does not read them."""
    return ["sh", "-c", 'exec gdb -q -nx -batch -x "$0" 3<&0 </dev/null 2>&1', watcher]


class Debugger:
    """watcher.py in gdb beside a server: reports come out of `next`, orders go in with `order`."""

    def __init__(self, write, end):
        self.write, self.end, self.rest, self.noise, self.reports = write, end, b"", [], asyncio.Queue()

    def heard(self, data):
        *lines, self.rest = (self.rest + data).split(b"\n")
        for line in lines:
            if line.startswith(b"antibody "):
                self.reports.put_nowait(json.loads(line[9:]))
            else:
                self.noise.append(line.decode(errors="replace"))

    def closed(self):
        self.reports.put_nowait({"at": "error", "why": "gdb ended: " + " ".join(self.noise + [str(self.rest)])[-500:]})

    async def next(self):
        report = await self.reports.get()
        if report["at"] == "error":
            raise NoDebugger(report["why"])
        return report

    async def order(self, *orders):
        await self.write(b"".join(json.dumps(o).encode() + b"\n" for o in orders))


class Connected:
    """A server that a request can be sent to, wherever it runs. It has a `reader` and a `writer`, and `tries` is how
    many connections it has seen before this one was good, with this one."""

    tries = 1

    async def ask(self, frame):
        try:
            self.writer.write(frame)
            await self.writer.drain()
            return await read_frame(self.reader)
        except (asyncio.IncompleteReadError, OSError):
            raise Died()
        except ValueError as why:
            raise Stopped(f"the server does not speak RESP any more: {why}")


class Server(Connected):
    """A server as a process on this computer. It keeps nothing on disk."""

    def __init__(self, binary, port, arguments=redis_arguments, before=()):
        self.binary, self.port, self.arguments, self.before, self.process = binary, port, arguments, before, None

    async def start(self):
        """Or nothing: a start that is called off leaves no server behind, which would answer whoever comes next."""
        with socket.socket() as other:
            if not other.connect_ex(("127.0.0.1", self.port)):
                raise Stopped(f"port {self.port} is in use, and requests would go to another server")
        try:
            return await self.launch()
        except BaseException:
            await self.end()
            raise

    async def launch(self):
        making = asyncio.ensure_future(asyncio.create_subprocess_exec(
            *self.before, self.binary, *self.arguments(self.port), stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL))
        try:
            self.process = await asyncio.shield(making)
        except asyncio.CancelledError:
            self.process = await making     # it exists by now, or will, and `start` has to be able to end it
            raise
        for _ in range(500):
            try:
                self.reader, self.writer = await asyncio.open_connection("127.0.0.1", self.port, limit=1 << 26)
                return self
            except OSError:
                if self.process.returncode is not None:
                    raise Stopped("the server does not start")
                await asyncio.sleep(0.01)
        raise Stopped("the server does not listen")

    async def end(self):
        if self.process and self.process.returncode is None:
            self.process.kill()
        if self.process:
            await self.process.wait()


class Processes:
    # Ports for servers beside the first, 100 for each Antibody on this computer. "Any free port" would not do: two that
    # start at once may be offered the same, and one would get the other's requests.
    spare = itertools.cycle(range(20000 + os.getpid() % 120 * 100, 20000 + os.getpid() % 120 * 100 + 100))

    def __init__(self, binary, port, arguments=redis_arguments, before=()):
        """`before` goes in front of the command, as `setarch -R` does to give each start the same addresses."""
        self.binary, self.port, self.arguments, self.before, self.first = binary, port, arguments, before, None

    async def start(self):
        """On the given port, or on a free one while a server of ours is there."""
        port, taken = self.port, self.first and not (self.first.process and self.first.process.returncode is not None)
        while taken:
            port = next(self.spare)
            with socket.socket() as free:
                if free.connect_ex(("127.0.0.1", port)):
                    break
        server = Server(self.binary, port, self.arguments, self.before)
        if not taken:
            self.first = server
        return await server.start()

    async def build(self, server):
        """Which build of the server this is: the hash of its program."""
        with open(shutil.which(self.binary), "rb") as file:
            return hashlib.file_digest(file, "sha256").hexdigest()

    async def rehearse(self, server):
        """Makes gdb start faster in forks of a snapshot that is taken next. Here it would change nothing."""

    async def debug(self, server):
        gdb = await asyncio.create_subprocess_exec(
            *gdb_command(os.path.join(HERE, "watcher.py")), env={**os.environ, "PID": str(server.process.pid)},
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)

        async def write(data):
            gdb.stdin.write(data)
            await gdb.stdin.drain()

        async def listen():
            while data := await gdb.stdout.read(65536):
                debugger.heard(data)
            debugger.closed()

        async def end():
            listening.cancel()
            if gdb.returncode is None:
                gdb.kill()
            await gdb.wait()

        debugger = Debugger(write, end)
        listening = asyncio.create_task(listen())
        return debugger

    async def capture(self, server, history):
        """A snapshot of `server`, which has done the requests `history()` gives. It may not be usable yet: see
        `ready`."""
        return tuple(history())

    async def ready(self, snapshot):
        """Returns once the snapshot can be used. NoPoint when it never will be."""

    async def fork(self, snapshot):
        """A server that goes on from the snapshot. Died when it does not live."""
        server = await self.start()
        try:
            for frame in snapshot:
                await server.ask(frame)
        except BaseException:
            await server.end()
            raise
        return server

    async def remove(self, snapshot):
        pass

    async def close(self):
        """Removes whatever is left."""
