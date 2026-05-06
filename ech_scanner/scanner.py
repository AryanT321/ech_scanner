from __future__ import annotations
import asyncio
import base64
import logging
import time
from typing import Optional

import httpx

from .dns_checks import queryHttpsRr
from .ech_config import parseEchConfigList, ECHConfigParseError
from .grader import grade as gradeFn
from .http_checks import hstsCheck
from .models import ScanResult
from .tls_checks import tlsReachable, echHandshakeProbe

LOG = logging.getLogger(__name__)


async def scanDomain(
    domain: str,
    httpClient: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    *,
    dohUrl: str,
    probeEchHandshake: bool = False,
) -> ScanResult:
   
    async with semaphore:
        return await _scan(domain, httpClient, dohUrl, probeEchHandshake)


async def _scan(
    domain: str,
    httpClient: httpx.AsyncClient,
    dohUrl: str,
    probeEchHandshake: bool,
) -> ScanResult:
    started = time.monotonic()
    r = ScanResult(domain=domain)

    try:
        ad, hasHttps, echBytes = await queryHttpsRr(domain, dohUrl=dohUrl)
        r.dnssecAd = ad
        r.httpsRrPresent = hasHttps
        if echBytes:
            r.echInDns = True
            r.echConfigB64 = base64.b64encode(echBytes).decode("ascii")
            try:
                configs = parseEchConfigList(echBytes)
                if configs:
                    r.echConfigValid = True
                    r.echPublicName = configs[0].publicName
                else:
                    r.notes.append("ECHConfigList parsed but no known versions")
            except ECHConfigParseError as e:
                r.notes.append(f"ech parse: {e}")
    except Exception as e:
        r.notes.append(f"dns: {type(e).__name__}: {e}")

    try:
        r.tlsReachable = await tlsReachable(domain)
    except Exception as e:
        r.notes.append(f"tls: {type(e).__name__}")

    if probeEchHandshake and r.echConfigValid and r.echConfigB64:
        try:
            r.echHandshakeOk = await echHandshakeProbe(domain, r.echConfigB64)
        except Exception as e:
            r.notes.append(f"ech-probe: {type(e).__name__}")

    try:
        present, maxAge, isd, preload = await hstsCheck(httpClient, domain)
        r.hstsPresent = present
        r.hstsMaxAge = maxAge
        r.hstsIncludesubdomains = isd
        r.hstsPreload = preload
    except Exception as e:
        r.notes.append(f"hsts: {type(e).__name__}")

    try:
        r.grade = gradeFn(r)
    except Exception as e:
        r.error = f"{type(e).__name__}: {e}"

    r.elapsedMs = (time.monotonic() - started) * 1000.0
    return r
