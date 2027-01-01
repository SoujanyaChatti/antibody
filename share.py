"""Rules from one computer to others over the network, signed with a key that all of them know.

A proxy serves its shelf with `serve`, and others read it with `Remote`. Each rule carries an HMAC-SHA256 of its fields
under the shared key, and a reader takes none whose signature does not match. So whoever can reach the port, or stands
between the computers, cannot make a proxy refuse requests. The key itself is never sent.
"""
import asyncio
import json
import os
from urllib.parse import urlsplit

from rules import Shelf

KEY = "ANTIBODY_RULES_KEY"
PATH = "/rules"


def key_from_environment():
    key = os.environ.get(KEY, "")
    if len(key) < 16:
        raise SystemExit(f"{KEY} has to hold a key of 16 characters or more, the same on every computer")
    return key.encode()


async def serve(shelf, port, host="0.0.0.0"):
    """Answers GET /rules with every file on the shelf, as they are: signed where they are signed."""
    async def answer(reader, writer):
        try:
            request = (await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)).split(b"\r\n")[0].split()
            if request[:2] == [b"GET", PATH.encode()]:
                status, body = b"200 OK", json.dumps(shelf.files()).encode()
            else:
                status, body = b"404 Not Found", b"{}"
            writer.write(b"HTTP/1.0 %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s"
                         % (status, len(body), body))
            await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, OSError, IndexError):
            pass
        finally:
            writer.close()

    return await asyncio.start_server(answer, host, port)


class Remote(Shelf):
    """The shelf of a proxy on another computer, read over HTTP. Rules made here are not sent there."""

    def __init__(self, url, key):
        parts = urlsplit(url)
        if parts.scheme != "http" or not parts.hostname:
            raise SystemExit(f"not a shelf to read: {url}")
        self.host, self.port, self.key, self.seen, self.url = parts.hostname, parts.port or 80, key, set(), url

    def put(self, rule):
        raise ValueError(f"{self.url} is another computer's shelf, and this one only reads it")

    async def fetch(self):
        reader, writer = await asyncio.wait_for(asyncio.open_connection(self.host, self.port), 5)
        try:
            writer.write(b"GET %s HTTP/1.0\r\nHost: %s\r\n\r\n" % (PATH.encode(), self.host.encode()))
            await writer.drain()
            said = await asyncio.wait_for(reader.read(), 10)
        finally:
            writer.close()
        head, _, body = said.partition(b"\r\n\r\n")
        if not head.startswith(b"HTTP/1.0 200") and not head.startswith(b"HTTP/1.1 200"):
            raise OSError(f"{self.url} answered {head[:40]!r}")
        files = json.loads(body)
        if not isinstance(files, dict) or not all(isinstance(v, str) for v in files.values()):
            raise OSError(f"{self.url} gave no files")
        return files

    async def look(self):
        try:
            return list(self.taken(await self.fetch()))
        except (OSError, TimeoutError, ValueError) as why:
            return [(None, None, f"{self.url} could not be read: {why}")]
