
from __future__ import annotations
import asyncio
import logging
import shutil
import socket
import ssl
from typing import Optional

LOG = logging.getLogger(__name__)


async def tlsReachable(domain: str, timeout: float = 8.0) -> bool:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    async def _connect() -> bool:
        try:
            reader, writer = await asyncio.open_connection(
                host=domain, port=443, ssl=ctx, server_hostname=domain
            )
        except (ssl.SSLError, socket.gaierror, OSError, ConnectionError):
            return False
        try:
            writer.close()
            try:
                await writer.wait_closed()
            except (ssl.SSLError, ConnectionError, OSError):
                pass
        except Exception:
            pass
        return True

    try:
        return await asyncio.wait_for(_connect(), timeout=timeout)
    except asyncio.TimeoutError:
        return False


_opensslEchSupport: Optional[bool] = None


async def _opensslSupportsEch() -> bool:
    global _opensslEchSupport
    if _opensslEchSupport is not None:
        return _opensslEchSupport
    if shutil.which("openssl") is None:
        _opensslEchSupport = False
        return False
    proc = await asyncio.create_subprocess_exec(
        "openssl", "s_client", "-help",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await proc.communicate()
    blob = (out or b"") + (err or b"")
    _opensslEchSupport = b"-ech_config_list" in blob
    return _opensslEchSupport


async def echHandshakeProbe(
    domain: str,
    echConfigB64: str,
    timeout: float = 15.0,
) -> Optional[bool]:
    if not await _opensslSupportsEch():
        return None

    proc = await asyncio.create_subprocess_exec(
        "openssl", "s_client",
        "-connect", f"{domain}:443",
        "-servername", domain,
        "-ech_config_list", echConfigB64,
        "-brief",
        "-tls1_3",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(b"Q\n"), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return False

    blob = (out or b"") + (err or b"")
    return b"ECH accepted" in blob or b"ECH: accepted" in blob
