
from __future__ import annotations
import logging
from typing import Optional, Tuple

import dns.asyncquery
import dns.flags
import dns.message
import dns.rdatatype

LOG = logging.getLogger(__name__)

defaultDohUrl = "https://cloudflare-dns.com/dns-query"

_echParamKey = 5


async def queryHttpsRr(
    domain: str,
    dohUrl: str = defaultDohUrl,
    timeout: float = 10.0,
) -> Tuple[bool, bool, Optional[bytes]]:
    
    q = dns.message.make_query(
        domain,
        dns.rdatatype.HTTPS,
        want_dnssec=True,
    )
    r = await dns.asyncquery.https(q, dohUrl, timeout=timeout)

    ad = bool(r.flags & dns.flags.AD)

    httpsRrPresent = False
    echBytes: Optional[bytes] = None

    for rrset in r.answer:
        if rrset.rdtype != dns.rdatatype.HTTPS:
            continue
        httpsRrPresent = True
        for rdata in rrset:
            params = getattr(rdata, "params", None) or {}
            for key, val in params.items():
                try:
                    keyInt = int(key)
                except (TypeError, ValueError):
                    continue
                if keyInt != _echParamKey:
                    continue
                for attr in ("ech", "data", "value"):
                    candidate = getattr(val, attr, None)
                    if isinstance(candidate, (bytes, bytearray)):
                        echBytes = bytes(candidate)
                        break
                if echBytes is not None:
                    break
            if echBytes is not None:
                break
        if echBytes is not None:
            break

    return ad, httpsRrPresent, echBytes
