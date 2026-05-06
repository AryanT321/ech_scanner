from __future__ import annotations
from dataclasses import dataclass, asdict, field
from typing import Optional, List, Dict, Any


@dataclass
class ScanResult:
    domain: str

    httpsRrPresent: bool = False
    echInDns: bool = False
    echConfigB64: Optional[str] = None
    echPublicName: Optional[str] = None
    echConfigValid: bool = False
    dnssecAd: bool = False

    tlsReachable: bool = False
    echHandshakeOk: Optional[bool] = None

    hstsPresent: bool = False
    hstsMaxAge: int = 0
    hstsIncludesubdomains: bool = False
    hstsPreload: bool = False

    grade: str = "F"
    notes: List[str] = field(default_factory=list)
    error: Optional[str] = None
    elapsedMs: float = 0.0

    def toRow(self) -> Dict[str, Any]:
        d = asdict(self)
        d["notes"] = " | ".join(self.notes) if self.notes else ""
        for k, v in list(d.items()):
            if isinstance(v, bool):
                d[k] = int(v)
        return d
