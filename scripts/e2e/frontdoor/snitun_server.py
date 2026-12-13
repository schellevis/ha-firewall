"""Prototype snitun server for the front-door e2e (internal Docker network only)."""
import asyncio, logging, os
from snitun.server.run import SniTunServerSingle

async def main() -> None:
    logging.basicConfig(level=logging.INFO)
    server = SniTunServerSingle([os.environ["HAFW_PROTO_FERNET"]], host="0.0.0.0", port=8443, proxy_protocol=True)
    await server.start()
    await asyncio.Event().wait()

asyncio.run(main())
