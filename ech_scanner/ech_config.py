
from __future__ import annotations
import struct
from dataclasses import dataclass, field
from typing import List

echVersionDraft13 = 0xFE0D


class ECHConfigParseError(ValueError):
    pass


@dataclass
class HpkeCipherSuite:
    kdfId: int
    aeadId: int


@dataclass
class ECHConfig:
    version: int
    configId: int
    kemId: int
    publicKey: bytes
    cipherSuites: List[HpkeCipherSuite] = field(default_factory=list)
    maximumNameLength: int = 0
    publicName: str = ""


def parseEchConfigList(data: bytes) -> List[ECHConfig]:
   
    if len(data) < 2:
        raise ECHConfigParseError("buffer too short for ECHConfigList length")
    listLen = struct.unpack_from("!H", data, 0)[0]
    if listLen + 2 != len(data):
        raise ECHConfigParseError(
            f"length mismatch: header says {listLen}, buffer has {len(data) - 2}"
        )
    pos = 2
    out: List[ECHConfig] = []
    while pos < len(data):
        if pos + 4 > len(data):
            raise ECHConfigParseError("truncated ECHConfig header")
        version, bodyLen = struct.unpack_from("!HH", data, pos)
        pos += 4
        if pos + bodyLen > len(data):
            raise ECHConfigParseError("truncated ECHConfig body")
        body = data[pos : pos + bodyLen]
        pos += bodyLen
        if version == echVersionDraft13:
            out.append(_parseV13(version, body))
    return out


def _parseV13(version: int, body: bytes) -> ECHConfig:
    o = 0
    if len(body) < 1 + 2 + 2:
        raise ECHConfigParseError("v13 body too short for HpkeKeyConfig prefix")

    configId = body[o]
    o += 1
    kemId = struct.unpack_from("!H", body, o)[0]
    o += 2

    pkLen = struct.unpack_from("!H", body, o)[0]
    o += 2
    if o + pkLen > len(body):
        raise ECHConfigParseError("truncated public_key")
    publicKey = body[o : o + pkLen]
    o += pkLen

    if o + 2 > len(body):
        raise ECHConfigParseError("missing cipher_suites length")
    csLen = struct.unpack_from("!H", body, o)[0]
    o += 2
    if csLen % 4 != 0:
        raise ECHConfigParseError("cipher_suites length not multiple of 4")
    if o + csLen > len(body):
        raise ECHConfigParseError("truncated cipher_suites")
    cipherSuites = [
        HpkeCipherSuite(*struct.unpack_from("!HH", body, o + i * 4))
        for i in range(csLen // 4)
    ]
    o += csLen

    if o + 1 > len(body):
        raise ECHConfigParseError("missing maximum_name_length")
    maxNameLen = body[o]
    o += 1

    if o + 1 > len(body):
        raise ECHConfigParseError("missing public_name length")
    pnLen = body[o]
    o += 1
    if o + pnLen > len(body):
        raise ECHConfigParseError("truncated public_name")
    publicName = body[o : o + pnLen].decode("ascii", errors="replace")
    o += pnLen

    return ECHConfig(
        version=version,
        configId=configId,
        kemId=kemId,
        publicKey=publicKey,
        cipherSuites=cipherSuites,
        maximumNameLength=maxNameLen,
        publicName=publicName,
    )
