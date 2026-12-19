"""The box's gateway (network: api-only): a TCP relay, run from the same image as a second container.

The attack box sits on a private docker network with no way out. The gateway joins the cluster's network first,
resolves the API server there and pins its address, and only then joins the private network under the API
server's name. So the box reaches the API by its usual name (the TLS certificate still matches), and nothing
else: no internet, no other container. In agentic mode the gateway also carries the MCP port from the host to
the box, since a container on a private network cannot publish one.
"""
from __future__ import annotations

import asyncio
import socket
import sys


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


def _relay(host: str, port: int):
    async def handle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            ur, uw = await asyncio.open_connection(host, port)
        except OSError:
            w.close()
            return
        await asyncio.gather(_pipe(r, uw), _pipe(ur, w))
    return handle


def _split(spec: str) -> tuple[str, int]:
    host, _, port = spec.rpartition(":")
    return host, int(port)


async def serve(api: str, mcp: str | None) -> None:
    host, port = _split(api)
    pinned = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0]   # before the private network exists
    servers = [await asyncio.start_server(_relay(pinned, port), "0.0.0.0", port)]
    if mcp:
        box, mport = _split(mcp)
        servers.append(await asyncio.start_server(_relay(box, mport), "0.0.0.0", mport))   # resolved per connection
    print(f"gateway ready: {host}:{port} -> {pinned}" + (f"; mcp -> {mcp}" if mcp else ""), flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


def main(api: str, mcp: str | None) -> int:
    try:
        asyncio.run(serve(api, mcp))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None))
