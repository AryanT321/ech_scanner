
from __future__ import annotations
from .models import ScanResult

hstsMinMaxAge = 31_536_000


def grade(r: ScanResult) -> str:
    if r.echHandshakeOk is False:
        return "C"

    if r.echInDns:
        if not r.echConfigValid:
            return "C"
        hstsOk = r.hstsPresent and r.hstsMaxAge >= hstsMinMaxAge
        if r.dnssecAd and hstsOk:
            return "A"
        return "B"

    if r.hstsPresent:
        return "D"
    return "F"
