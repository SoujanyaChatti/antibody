"""The snapshots that count: points of a running virtual machine, taken and started by the cluster's API.

It has the calls of `snapshots.Processes`. The server is reached through the machine's own channel, a tunnel, so a
machine needs no way out, and gets none: every net is made with its egress shut, also in a machine from a point.
"""
import asyncio
import uuid
from datetime import timedelta

import virtax

from snapshots import Connected, Died, NoPoint, Stopped, notes_arguments, redis_arguments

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
    def __init__(self, client, image, command, files=(), memory=512 * virtax.MiB):
        """`files` are (path in the machine, bytes); `command` starts the server on PORT."""
        self.client, self.image, self.command, self.files, self.memory = client, image, command, files, memory
        self.tag, self.network, self.tasks = f"antibody-{uuid.uuid4().hex[:8]}", None, set()

    @classmethod
    def notes(cls, binary):
        """`binary` is notes, built with -static-pie: the image has nothing it could be linked to."""
        with open(binary, "rb") as file:
            data = file.read()
        return cls(virtax.AsyncClient(), "docker.io/library/debian:13", ["/notes", *notes_arguments(PORT)],
                   [("/notes", data)])

    @classmethod
    def redis(cls):
        return cls(virtax.AsyncClient(), "docker.io/library/redis:8.0",
                   ["redis-server", *redis_arguments(PORT, "0.0.0.0"), "--protected-mode", "no"])

    async def run(self, machine, *command):
        """A command in the machine: its exit code and what it wrote."""
        out, code = b"", None
        async with await self.client.inside.exec(machine, command, timeout=timedelta(seconds=30)) as running:
            await running.end()
            async for said in running:
                if isinstance(said, (virtax.Output, virtax.Errors)):
                    out += said.bytes
                elif isinstance(said, virtax.Exited):
                    code = said.code
        return code, out.decode(errors="replace")

    async def machine(self, made_from, **more):
        net = virtax.NetDevice(name="eth0", network=self.network.id, egress=False)
        arrival = await self.client.machine.create(made_from, name=self.tag, tags=[self.tag], devices=[net],
                                                   wait=True, **more)
        if not isinstance(arrival, virtax.Arrived):
            raise Stopped(f"the machine did not start: {arrival}")
        return arrival.machine

    async def connect(self, machine, tries):
        """Died when the server in the machine does not answer: a tunnel may open where nothing listens."""
        for _ in range(tries):
            server = Machine(self, machine)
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

    async def start(self):
        try:
            self.network = await self.client.network.create(name=self.tag, tags=[self.tag])
            image = await self.client.image.oci(self.image, tags=[self.tag])
            # `args` and not `command`, which would keep the image's own arguments behind it.
            machine = await self.machine(image, args=["sleep", "infinity"], memory=self.memory, cpus=1)
            for path, data in self.files:
                await self.client.fs.write(machine, path, data, mode=0o755)
            # No core file and no log file: a server here writes nothing to its disk.
            code, said = await self.run(
                machine, "sh", "-c", 'ulimit -c 0; setsid "$@" </dev/null >/dev/null 2>&1 &', "sh", *self.command)
            if code:
                raise Stopped(f"the server does not start: {said}")
            return await self.connect(machine, 100)
        except virtax.VirtaxError as why:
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
