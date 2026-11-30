"""SNMP reads (pysnmp): walk a few table columns on many devices at once.

Read-only GETBULK walks, SNMP v2c (community) or v3 (authPriv: SHA-2 + AES, or authNoPriv: one password). One asyncio loop polls the
whole inventory with a bounded number of devices in flight, so 1,000 devices do not need 1,000 threads.
"""
import asyncio
from dataclasses import dataclass

from pysnmp.hlapi.v3arch.asyncio import (CommunityData, ContextData, ObjectIdentity, ObjectType, SnmpEngine,
                                         UdpTransportTarget, UsmUserData, bulk_walk_cmd,
                                         usmAesCfb128Protocol, usmAesCfb256Protocol, usmHMAC192SHA256AuthProtocol,
                                         usmHMAC384SHA512AuthProtocol, usmHMACSHAAuthProtocol)

AUTH = {"SHA": usmHMACSHAAuthProtocol, "SHA256": usmHMAC192SHA256AuthProtocol,
        "SHA512": usmHMAC384SHA512AuthProtocol}
PRIV = {"AES": usmAesCfb128Protocol, "AES256": usmAesCfb256Protocol}
MAX_ROWS = 2000          # safety stop for one column (a chassis has far fewer parts)


class SnmpError(Exception):
    """The device did not answer, or answered with an SNMP error. The message is shown to the user."""


@dataclass(frozen=True)
class Credentials:
    version: str            # "2c" or "3"
    port: int = 161
    community: str = ""
    user: str = ""
    auth_proto: str = "SHA256"
    auth_pass: str = ""
    priv_proto: str = "AES"
    priv_pass: str = ""
    timeout: float = 2.0
    retries: int = 1

    def auth_data(self):
        if self.version == "2c":
            return CommunityData(self.community, mpModel=1)
        if self.priv_proto == "NONE":          # authNoPriv: signed with the password, not encrypted
            return UsmUserData(self.user, authKey=self.auth_pass, authProtocol=AUTH[self.auth_proto])
        return UsmUserData(self.user, authKey=self.auth_pass, privKey=self.priv_pass,
                           authProtocol=AUTH[self.auth_proto], privProtocol=PRIV[self.priv_proto])


def _value(val):
    """Integer types -> int, everything else -> text."""
    try:
        return int(val)
    except (TypeError, ValueError):
        return val.prettyPrint() if hasattr(val, "prettyPrint") else str(val)


async def walk_columns(engine, creds, host, columns):
    """{numeric OID: value} for every row under the given column OIDs of one device."""
    target = await UdpTransportTarget.create((host, creds.port), timeout=creds.timeout, retries=creds.retries)
    out = {}
    for base in columns:
        rows = 0
        async for err_ind, err_status, _err_index, var_binds in bulk_walk_cmd(
                engine, creds.auth_data(), target, ContextData(), 0, 25,
                ObjectType(ObjectIdentity(base)), lexicographicMode=False):
            if err_ind:
                raise SnmpError(_explain(str(err_ind)))
            if err_status:
                raise SnmpError(f"SNMP error: {err_status.prettyPrint()}")
            for oid, val in var_binds:
                name = str(oid.getOid() if hasattr(oid, "getOid") else oid)
                if not name.startswith(base + "."):
                    break
                if val.__class__.__name__ in ("NoSuchObject", "NoSuchInstance", "EndOfMibView"):
                    continue
                out[name] = _value(val)
                rows += 1
            if rows >= MAX_ROWS:
                break
    return out


def _explain(text):
    low = text.lower()
    if "timeout" in low or "no snmp response" in low:
        return "No SNMP answer (check SNMP on the device, the credentials and that this server can reach its SNMP port)"
    if "digest" in low or "authentication" in low or "unknown user" in low or "decrypt" in low:
        return "SNMPv3 login rejected (check the user, passwords and protocols)"
    return text[:180]


def run_many(jobs, worker, parallel=40):
    """Run worker(engine, job) for every job with at most `parallel` at once; returns results in order.
    worker is an async function; an exception becomes the result for that job (the caller decides)."""
    async def main():
        engine = SnmpEngine()
        gate = asyncio.Semaphore(parallel)

        async def one(job):
            async with gate:
                try:
                    return await worker(engine, job)
                except Exception as exc:                 # one device must not stop the sweep
                    return exc
        try:
            return await asyncio.gather(*(one(j) for j in jobs))
        finally:
            engine.close_dispatcher()
    return asyncio.run(main())
