"""Where servers come from: started fresh, or started from a snapshot of a running one.

`Processes` is the version for any computer. Its snapshot is the list of requests so far, and starting from it means
replaying them, so it costs time but behaves alike. `machines.Machines` has the same calls and takes real ones.
"""
import asyncio


class Died(Exception):
    """The server went away."""


class Stopped(Exception):
    """Antibody will not guess, and hands over to a person."""


class NoPoint(Exception):
    """A snapshot could not be taken."""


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


class Connected:
    """A server that a request can be sent to, wherever it runs. It has a `reader` and a `writer`."""

    async def ask(self, frame):
        try:
            self.writer.write(frame)
            await self.writer.drain()
            return await read_frame(self.reader)
        except (asyncio.IncompleteReadError, OSError):
            raise Died()


class Server(Connected):
    """A server as a process on this computer. It keeps nothing on disk."""

    def __init__(self, binary, port, arguments=redis_arguments):
        self.binary, self.port, self.arguments, self.process = binary, port, arguments, None

    async def start(self):
        self.process = await asyncio.create_subprocess_exec(
            self.binary, *self.arguments(self.port), stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL)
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
    def __init__(self, binary, port, arguments=redis_arguments):
        self.binary, self.port, self.arguments = binary, port, arguments

    async def start(self):
        return await Server(self.binary, self.port, self.arguments).start()

    async def capture(self, server, history):
        """A snapshot of `server`, which has done the requests `history()` gives. It may not be usable yet: see
        `ready`."""
        return tuple(history())

    async def ready(self, snapshot):
        """Returns once the snapshot can be used. NoPoint when it never will be."""

    async def fork(self, snapshot):
        """A server that goes on from the snapshot. Died when it does not live."""
        server = await self.start()
        for frame in snapshot:
            try:
                await server.ask(frame)
            except Died:
                await server.end()
                raise
        return server

    async def remove(self, snapshot):
        pass

    async def close(self):
        """Removes whatever is left."""
