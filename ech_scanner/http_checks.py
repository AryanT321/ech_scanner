from __future__ import annotations
from typing import Tuple

import httpx


async def hstsCheck(
    client: httpx.AsyncClient, domain: str, timeout: float = 10.0
) -> Tuple[bool, int, bool, bool]:

    try:
        r = await client.get(
            f"https://{domain}/",
            timeout=timeout,
            follow_redirects=False,
            headers={"User-Agent": "ech-privacy-chain-analyzer/0.1"},
        )
    except (httpx.HTTPError, OSError):
        return False, 0, False, False

    raw = r.headers.get("strict-transport-security", "")
    if not raw:
        return False, 0, False, False

    maxAge = 0
    includeSub = False
    preload = False
    for piece in raw.split(";"):
        token = piece.strip().lower()
        if not token:
            continue
        if token.startswith("max-age"):
            _, _, val = token.partition("=")
            val = val.strip().strip('"')
            try:
                maxAge = int(val)
            except ValueError:
                pass
        elif token == "includesubdomains":
            includeSub = True
        elif token == "preload":
            preload = True

    return True, maxAge, includeSub, preload
