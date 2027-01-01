"""The snapshots that count: points of a running virtual machine, taken and started by the cluster's API.

It has the calls of `snapshots.Processes`. The server is reached through the machine's own channel, a tunnel, so a
machine needs no way out, and gets none: every net is made with its egress shut, also in a machine from a point. The
one exception is the workshop, a machine that never serves anyone: it fetches gdb, and a compiler when it has to build
`notes`, and is gone once a point of it is ready.
"""
import asyncio
import os
import uuid
from datetime import timedelta

import virtax

from outside import Gate
from snapshots import (HERE, Connected, Debugger, Died, NoDebugger, NoPoint, Stopped, gdb_command, notes_arguments,
                       redis_arguments)

PORT = 7000
PING = b"*1\r\n$4\r\nPING\r\n"


class TunnelWriter:
    """What asyncio's StreamWriter does, over a tunnel. Bytes written while a chunk is on its way go together next."""

    def __init__(self, tunnel, broke):
        self.tunnel, self.broke, self.broken = tunnel, broke, False
        self.buffer, self.wake, self.sent = bytearray(), asyncio.Event(), asyncio.Event()
        self.sending = asyncio.create_task(self.flush())

    def write(self, data):
        if self.broken:
            raise ConnectionResetError("the tunnel is gone")
        self.buffer += data
        self.wake.set()

    async def drain(self):
        while len(self.buffer) > 1 << 20 and not self.broken:
            self.sent.clear()
            await self.sent.wait()
        if self.broken:
            raise ConnectionResetError("the tunnel is gone")

    async def flush(self):
        try:
            while True:
                await self.wake.wait()
                self.wake.clear()
                data = bytes(self.buffer)
                self.buffer.clear()
                self.sent.set()
                if data:
                    await self.tunnel.send(virtax.Chunk(bytes=data))
        except Exception:       # whatever broke it, the server cannot be asked any more
            self.broke()


class Machine(Connected):
    """A server in a machine, and one connection to it."""

    def __init__(self, machines, machine):
        self.machines, self.machine, self.reader, self.over = machines, machine, asyncio.StreamReader(1 << 26), False

    async def open(self):
        self.tunnel = await self.machines.client.inside.tunnel(self.machine, port=PORT)
        self.writer = TunnelWriter(self.tunnel, self.broke)
        self.reading = asyncio.create_task(self.pump())
        return self

    def broke(self):
        self.writer.broken = True
        self.writer.sent.set()
        if not self.over:
            self.over = True
            self.reader.feed_eof()

    async def pump(self):
        try:
            async for chunk in self.tunnel:
                if self.over:
                    return
                self.reader.feed_data(chunk.bytes)
        except virtax.VirtaxError:
            pass
        finally:
            self.broke()

    async def hang_up(self):
        for task in (self.reading, self.writer.sending):
            task.cancel()
        await asyncio.gather(self.reading, self.writer.sending, return_exceptions=True)
        await self.tunnel.aclose()

    async def end(self):
        """The machine goes in the background: whoever waits for the next server does not wait for that."""
        await self.hang_up()
        self.machines.later(self.machines.gone(self.machine))


class Machines:
    def __init__(self, client, image, command, files=(), memory=512 * virtax.MiB, packages=(), base=None,
                 build=(), cpus=1):
        """`files` are (path in the machine, bytes); `command` starts the server on PORT. `packages` are installed
        first, or are in `base`, a point that `prepare` of another one has made. `build` is a command that makes the
        server in the workshop, from `files`."""
        self.client, self.image, self.command, self.files, self.memory = client, image, command, files, memory
        self.cpus = cpus        # of a machine made from the image; one from a point has its point's
        self.packages, self.base, self.build_command = packages, base, build
        self.tag, self.network, self.tasks = f"antibody-{uuid.uuid4().hex[:8]}", None, set()
        self.gate = Gate()      # for Trace from outside the machine: no machine starts while a watch is set

    @classmethod
    def notes(cls, binary, gdb=False, base=None, cpus=1):
        """`binary` is notes, built with -static-pie: the image has nothing it could be linked to. Without one it is
        built in the workshop, so that this computer needs neither a compiler nor the cluster's kind of processor."""
        files, packages, build = [], ("gdb",) if gdb else (), ()
        if not binary:
            packages = *packages, "gcc", "libc6-dev"
            build = ("gcc", "-static-pie", "-g", "-O0", "-U_FORTIFY_SOURCE", "/notes.c", "-o", "/notes")
        for at, path in (("/notes", binary) if binary else ("/notes.c", os.path.join(HERE, "notes.c")),
                         ("/watcher.py", os.path.join(HERE, "watcher.py"))):
            with open(path, "rb") as file:
                files.append((at, file.read()))
        return cls(virtax.AsyncClient(), "docker.io/library/debian:13", ["/notes", *notes_arguments(PORT)], files,
                   packages=packages, base=base, build=build, cpus=cpus)

    @classmethod
    def redis(cls, version="8.0"):
        """The official image, as it is."""
        return cls(virtax.AsyncClient(), f"docker.io/library/redis:{version}",
                   ["redis-server", *redis_arguments(PORT, "0.0.0.0"), "--protected-mode", "no"])

    async def run(self, machine, *command, seconds=30):
        """A command in the machine: its exit code and what it wrote."""
        out, code = b"", None
        async with await self.client.inside.exec(machine, command, timeout=timedelta(seconds=seconds)) as running:
            await running.end()
            async for said in running:
                if isinstance(said, (virtax.Output, virtax.Errors)):
                    out += said.bytes
                elif isinstance(said, virtax.Exited):
                    code = said.code
        return code, out.decode(errors="replace")

    async def machine(self, made_from, egress=False, **more):
        net = virtax.NetDevice(name="eth0", network=self.network.id, egress=egress)
        async with self.gate.start():
            arrival = await self.client.machine.create(made_from, name=self.tag, tags=[self.tag], devices=[net],
                                                       wait=True, **more)
        if not isinstance(arrival, virtax.Arrived):
            raise Stopped(f"the machine did not start: {arrival}")
        return arrival.machine

    async def connect(self, machine, tries):
        """Died when the server in the machine does not answer: a tunnel may open where nothing listens."""
        for turn in range(tries):
            server = Machine(self, machine)
            server.tries = turn + 1
            try:
                await server.open()
            except virtax.VirtaxError:
                await asyncio.sleep(0.05)
                continue
            try:
                async with asyncio.timeout(5):
                    if await server.ask(PING) == b"+PONG\r\n":
                        return server
            except (Died, TimeoutError):
                pass
            await server.hang_up()
            await asyncio.sleep(0.05)
        self.later(self.gone(machine))
        raise Died()

    async def bare(self, **more):
        """A machine of the image that only sleeps. `args` and not `command`, which would keep the image's own
        arguments behind it."""
        image = await self.client.image.oci(self.image, tags=[self.tag])
        return await self.machine(image, args=["sleep", "infinity"], memory=self.memory, cpus=self.cpus, **more)

    async def join_network(self):
        self.network = self.network or await self.client.network.create(name=self.tag, tags=[self.tag])

    async def prepare(self):
        """A point of a machine with the packages in it."""
        await self.join_network()
        workshop = await self.bare(egress=True)
        code, said = await self.run(
            workshop, "sh", "-c", "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && "
            'apt-get install -y -qq --no-install-recommends "$@" && apt-get clean && sync', "sh", *self.packages,
            seconds=200)
        if code:
            raise Stopped(f"{self.packages} could not be installed: {said[-500:]}")
        if self.build_command:
            for path, data in self.files:
                await self.client.fs.write(workshop, path, data, mode=0o755)
            code, said = await self.run(workshop, *self.build_command, seconds=60)
            if code:
                raise Stopped(f"the server could not be built: {said[-500:]}")
        point = await self.client.machine.capture(workshop, name=self.tag, tags=[self.tag])
        await self.ready(point)
        self.later(self.gone(workshop))
        return point

    async def start(self):
        try:
            await self.join_network()
            if self.packages and not self.base:
                self.base = await self.prepare()
            machine = await (self.machine(await self.client.image.point(self.base)) if self.base else self.bare())
            for path, data in self.files:
                await self.client.fs.write(machine, path, data, mode=0o755)
            # No core file and no log file: a server here writes nothing to its disk.
            code, said = await self.run(
                machine, "sh", "-c", 'ulimit -c 0; setsid "$@" </dev/null >/dev/null 2>&1 &', "sh", *self.command)
            if code:
                raise Stopped(f"the server does not start: {said}")
            return await self.connect(machine, 100)
        except (virtax.VirtaxError, NoPoint) as why:
            raise Stopped(f"no first machine: {why}")
        except Died:
            raise Stopped("the server does not answer in its first machine")

    async def capture(self, server, history):
        try:
            return await self.client.machine.capture(server.machine, name=self.tag, tags=[self.tag])
        except virtax.VirtaxError as why:
            raise NoPoint(str(why))

    async def ready(self, snapshot):
        try:
            point = await self.client.point.ready(snapshot)
        except virtax.VirtaxError as why:
            raise NoPoint(str(why))
        if point.failed:
            raise NoPoint(point.failed)

    async def fork(self, snapshot):
        try:
            machine = await self.machine(await self.client.image.point(snapshot))
        except virtax.VirtaxError as why:
            raise Stopped(f"no machine from the point: {why}")      # the cluster's trouble, not the server's
        return await self.connect(machine, 5)

    async def build(self, server):
        code, said = await self.run(server.machine, "sh", "-c", 'sha256sum "$(command -v "$0")"', self.command[0])
        if code:
            raise Stopped(f"the server's program cannot be hashed: {said}")
        return said.split()[0]

    async def debug(self, server):
        if not self.base:
            raise NoDebugger("there is no gdb in this machine")
        try:
            gdb = await self.client.inside.exec(server.machine, gdb_command("/watcher.py"),
                                                env={"PROGRAM": self.command[0]}, timeout=timedelta(minutes=10))
        except virtax.VirtaxError as why:
            raise NoDebugger(str(why))

        async def write(data):
            try:
                await gdb.send(virtax.Chunk(bytes=data))
            except virtax.VirtaxError as why:
                raise NoDebugger(str(why))

        async def listen():
            try:
                async for said in gdb:
                    if isinstance(said, (virtax.Output, virtax.Errors)):
                        debugger.heard(said.bytes)
            except virtax.VirtaxError as why:
                debugger.noise.append(str(why))
            debugger.closed()

        async def end():
            listening.cancel()
            await asyncio.gather(listening, return_exceptions=True)
            await gdb.aclose()

        debugger = Debugger(write, end)
        listening = asyncio.create_task(listen())
        return debugger

    async def remove(self, snapshot):
        self.later(self.client.point.remove(snapshot))

    async def gone(self, machine):
        await self.client.machine.stop(machine, force=True, wait=True)
        await self.client.machine.remove(machine, disks="all")

    def later(self, work):
        async def quietly():
            try:
                await work
            except virtax.VirtaxError:
                pass        # `close` tries again, and says so if it still cannot
        task = asyncio.create_task(quietly())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def close(self):
        """Removes all that carries this run's tag, also what a cancelled call left half made."""
        await asyncio.gather(*self.tasks)
        client, tags, left = self.client, [self.tag], []

        async def remove(what, thing):
            try:
                await what(thing)
            except virtax.VirtaxError as why:
                left.append(f"{thing.id}: {why}")
        await asyncio.gather(*[remove(self.gone, m) for m in await client.machine.list(tags=tags)])
        await asyncio.gather(*[remove(client.point.remove, p) for p in await client.point.list(tags=tags)])
        for disk in await client.disk.list(tags=tags):
            await remove(client.disk.remove, disk)
        for network in await client.network.list(tags=tags):
            await remove(client.network.remove, network)
        await client.aclose()
        if left:
            print("not removed:", *left, sep="\n  ", flush=True)
