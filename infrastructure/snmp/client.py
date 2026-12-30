"""Read-only UDP SNMPv2c & SNMPv3 USM client implementing GetRequest, GetNextRequest and GetBulkRequest.

Every target is checked and pinned with core.netguard.resolve_allowed_host() before any UDP packet leaves
the server. Never sends SetRequest packets.
"""
from dataclasses import replace
import ipaddress
import secrets
import socket
import threading
import time

from core.netguard import resolve_allowed_host
from domain.shared.errors import OperationFailed, ValidationError
from domain.snmp import codec, ip_inventory as ips, mib
from domain.snmp.entities import SnmpSnapshot
from domain.snmp.live_pages import physical_counts
from infrastructure.snmp import v3_crypto

MAX_UDP_PACKET = 65507
MAX_WALK_ROWS = 5000
_CPU_OID_LOCK = threading.Lock()
_CPU_OID_CACHE = {}          # (vendor, pinned_ip, port) -> (mono_ts, oid, mode, is_idle)
_CPU_OID_CACHE_TTL = 21600   # 6 hours
_CPU_OID_CACHE_MAX = 512

_V3_ENGINE_LOCK = threading.Lock()
_V3_ENGINE_CACHE = {}        # (pinned_ip, port) -> (engine_id, engine_boots, engine_time, mono_ts)
_V3_ENGINE_TTL = 3600        # 1 hour
_V3_ENGINE_MAX = 512


def _oid_tuple(oid: str) -> tuple:
    return tuple(int(p) for p in oid.split("."))


def _complete_interfaces(types, opers, names, descriptions):
    indexes = types.keys()
    return (bool(indexes) and indexes == opers.keys() and indexes == (names.keys() | descriptions.keys())
            and all(i.isdecimal() and 0 < int(i) <= 2147483647 for i in indexes))


class _OptionalTableSocket:
    """Limit actual outbound datagrams, including retries and SNMPv3 discovery."""
    def __init__(self, sock, limit, *, deadline=None, minimum_interval=0):
        self._sock = sock
        self.remaining = limit
        self.deadline = deadline
        self.allow_v3_resync = True
        self.minimum_interval = minimum_interval
        self.last_send = None

    def sendto(self, *args, **kwargs):
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise OperationFailed("SNMP optional table deadline reached")
        if self.remaining is not None:
            if self.remaining <= 0:
                raise OperationFailed("SNMP optional table datagram budget exhausted")
            self.remaining -= 1
        if self.minimum_interval and self.last_send is not None:
            pause = self.minimum_interval - (time.monotonic() - self.last_send)
            if pause > 0:
                time.sleep(pause)
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise OperationFailed("SNMP optional table deadline reached")
        self.last_send = time.monotonic()
        return self._sock.sendto(*args, **kwargs)

    def recvfrom(self, *args, **kwargs):
        if self.deadline is None:
            return self._sock.recvfrom(*args, **kwargs)
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("SNMP optional table deadline reached")
        # _exchange restores the original timeout after each request.
        self._sock.settimeout(min(self._sock.gettimeout(), remaining))
        return self._sock.recvfrom(*args, **kwargs)

    def __getattr__(self, name):
        return getattr(self._sock, name)


class UdpSnmpClient:
    """Synchronous UDP SNMPv2c client (pure stdlib socket + domain.snmp.codec)."""

    def __init__(self, *, policy=None):
        self.policy = policy
        self._batch_lock = threading.Lock()
        self._batch_fallback_until = {}

    def _resolve_pinned(self, host: str) -> str:
        pinned = resolve_allowed_host(host, policy=self.policy)
        if pinned is None:
            raise ValidationError("Target address is invalid or disallowed by network policy", field="ip")
        return pinned

    def _exchange(self, sock, addr, pinned_ip: str, packet: bytes, req_id: int, retries: int):
        expected_ip = ipaddress.ip_address(pinned_ip)
        timeout_s = float(sock.gettimeout() or 3.0)
        last_err = None
        try:
            for _ in range(retries + 1):
                deadline = time.monotonic() + timeout_s
                ignored = 0
                try:
                    sock.settimeout(timeout_s)
                    sock.sendto(packet, addr)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise socket.timeout("SNMP attempt timed out")
                        sock.settimeout(remaining)
                        raw, src = sock.recvfrom(MAX_UDP_PACKET)
                        try:
                            src_ip = ipaddress.ip_address(src[0].split("%", 1)[0])
                        except ValueError:
                            ignored += 1
                            if ignored >= 64:
                                raise socket.timeout("SNMP stray packet limit exceeded")
                            continue
                        if src_ip != expected_ip:
                            ignored += 1
                            if ignored >= 64:
                                raise socket.timeout("SNMP stray packet limit exceeded")
                            continue
                        try:
                            resp = codec.parse_response(raw)
                        except codec.SnmpCodecError:
                            ignored += 1
                            if ignored >= 64:
                                raise socket.timeout("SNMP malformed packet limit exceeded")
                            continue
                        if resp.request_id == req_id:
                            return resp
                        ignored += 1
                        if ignored >= 64:
                            raise socket.timeout("SNMP mismatched request id limit exceeded")
                except socket.timeout as exc:
                    last_err = exc
                except OSError as exc:
                    raise OperationFailed(f"SNMP network error: {exc}") from exc
        finally:
            try:
                sock.settimeout(timeout_s)
            except OSError:
                pass
        raise OperationFailed(f"SNMP timeout ({pinned_ip}:{addr[1]})") from last_err

    def _open_socket(self, pinned_ip: str, port: int, timeout_s: int):
        ip_obj = ipaddress.ip_address(pinned_ip)
        family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(float(max(1, timeout_s)))
        addr = (pinned_ip, port, 0, 0) if family == socket.AF_INET6 else (pinned_ip, port)
        return sock, addr

    @staticmethod
    def _get_cached_engine(pinned_ip: str, port: int):
        now = time.monotonic()
        with _V3_ENGINE_LOCK:
            item = _V3_ENGINE_CACHE.get((pinned_ip, port))
            if not item:
                return None
            eng_id, boots, eng_time, learned_at = item
            if (now - learned_at) >= _V3_ENGINE_TTL:
                _V3_ENGINE_CACHE.pop((pinned_ip, port), None)
                return None
            est_time = min(0x7FFFFFFF, max(0, eng_time + int(now - learned_at)))
            return eng_id, boots, est_time

    @staticmethod
    def _store_cached_engine(pinned_ip: str, port: int, engine_id: bytes, boots: int, eng_time: int):
        if not engine_id:
            return
        now = time.monotonic()
        key = (pinned_ip, port)
        with _V3_ENGINE_LOCK:
            if len(_V3_ENGINE_CACHE) >= _V3_ENGINE_MAX and key not in _V3_ENGINE_CACHE:
                expired = [k for k, v in _V3_ENGINE_CACHE.items() if (now - v[3]) >= _V3_ENGINE_TTL]
                for k in expired:
                    _V3_ENGINE_CACHE.pop(k, None)
                while len(_V3_ENGINE_CACHE) >= _V3_ENGINE_MAX:
                    oldest = min(_V3_ENGINE_CACHE, key=lambda k: _V3_ENGINE_CACHE[k][3])
                    _V3_ENGINE_CACHE.pop(oldest, None)
            _V3_ENGINE_CACHE[key] = (bytes(engine_id), max(0, int(boots)), max(0, int(eng_time)), now)

    def _exchange_v3(
        self,
        sock,
        addr,
        pinned_ip: str,
        packet: bytes,
        msg_id: int,
        retries: int,
        *,
        auth_protocol: str = "SHA-256",
        auth_key: bytes = b"",
        decrypt_fn=None,
    ):
        expected_ip = ipaddress.ip_address(pinned_ip)
        timeout_s = float(sock.gettimeout() or 3.0)
        last_err = None
        try:
            for _ in range(retries + 1):
                deadline = time.monotonic() + timeout_s
                ignored = 0
                try:
                    sock.settimeout(timeout_s)
                    sock.sendto(packet, addr)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise socket.timeout("SNMPv3 attempt timed out")
                        sock.settimeout(remaining)
                        raw, src = sock.recvfrom(MAX_UDP_PACKET)
                        try:
                            src_ip = ipaddress.ip_address(src[0].split("%", 1)[0])
                        except ValueError:
                            ignored += 1
                            if ignored >= 64:
                                raise socket.timeout("SNMPv3 stray packet limit exceeded")
                            continue
                        if src_ip != expected_ip:
                            ignored += 1
                            if ignored >= 64:
                                raise socket.timeout("SNMPv3 stray packet limit exceeded")
                            continue
                        try:
                            resp = codec.parse_v3_response(
                                raw,
                                auth_protocol=auth_protocol,
                                auth_key=auth_key,
                                decrypt_fn=decrypt_fn,
                                expected_msg_id=msg_id,
                            )
                        except codec.SnmpAuthError as exc:
                            raise OperationFailed(
                                "SNMPv3 authentication failed: wrong auth password or protocol"
                            ) from exc
                        except codec.SnmpPrivError as exc:
                            raise OperationFailed(
                                "SNMPv3 decryption failed: wrong privacy password or protocol"
                            ) from exc
                        except codec.SnmpCodecError:
                            ignored += 1
                            if ignored >= 64:
                                raise socket.timeout("SNMPv3 malformed packet limit exceeded")
                            continue
                        if resp is not None:
                            return resp
                        ignored += 1
                        if ignored >= 64:
                            raise socket.timeout("SNMPv3 mismatched message id limit exceeded")
                except socket.timeout as exc:
                    last_err = exc
                except OSError as exc:
                    raise OperationFailed(f"SNMP network error: {exc}") from exc
        finally:
            try:
                sock.settimeout(timeout_s)
            except OSError:
                pass
        raise OperationFailed(f"SNMP timeout ({pinned_ip}:{addr[1]})") from last_err

    def _discover_v3_engine(self, sock, addr, pinned_ip: str, target):
        port = getattr(target, "port", 161)
        msg_id = secrets.randbelow(0x7FFFFFFF) + 1
        req_id = secrets.randbelow(0x7FFFFFFF) + 1
        pkt = codec.build_v3_discovery_request(msg_id, req_id)
        resp = self._exchange_v3(sock, addr, pinned_ip, pkt, msg_id, target.retries)
        if not resp.engine_id:
            raise OperationFailed("SNMPv3 engine discovery failed: device returned an empty engine ID")
        self._store_cached_engine(pinned_ip, port, resp.engine_id, resp.engine_boots, resp.engine_time)
        return resp.engine_id, resp.engine_boots, resp.engine_time

    def _request_v3(self, sock, addr, pinned_ip: str, target, pdu_tag: int, oids, field1: int = 0, field2: int = 0):
        port = getattr(target, "port", 161)
        sec_level = getattr(target, "sec_level", "noAuthNoPriv") or "noAuthNoPriv"
        use_auth = sec_level in ("authNoPriv", "authPriv")
        use_priv = sec_level == "authPriv"
        auth_proto = getattr(target, "auth_protocol", "SHA-256") or "SHA-256"
        priv_proto = getattr(target, "priv_protocol", "AES") or "AES"
        ctx_name = getattr(target, "context_name", "") or ""

        cached = self._get_cached_engine(pinned_ip, port)
        if cached is None:
            eng_id, boots, eng_time = self._discover_v3_engine(sock, addr, pinned_ip, target)
        else:
            eng_id, boots, eng_time = cached

        max_attempts = 1 if getattr(sock, "allow_v3_resync", True) is False else 3
        for attempt in range(max_attempts):
            auth_key = codec.derive_auth_key(target.auth_password, eng_id, auth_proto) if use_auth else b""
            priv_key = (
                codec.derive_priv_key(target.priv_password, eng_id, auth_proto, priv_proto) if use_priv else b""
            )
            enc_fn = (
                (lambda spdu, b=boots, t=eng_time, pk=priv_key: v3_crypto.encrypt_scoped_pdu(
                    spdu, priv_protocol=priv_proto, priv_key=pk, engine_boots=b, engine_time=t
                ))
                if use_priv
                else None
            )
            dec_fn = (
                (lambda data, salt, b, t, pk=priv_key: v3_crypto.decrypt_scoped_pdu(
                    data, salt, priv_protocol=priv_proto, priv_key=pk, engine_boots=b, engine_time=t
                ))
                if use_priv
                else None
            )
            msg_id = secrets.randbelow(0x7FFFFFFF) + 1
            req_id = secrets.randbelow(0x7FFFFFFF) + 1
            pkt = codec.build_v3_request(
                pdu_tag,
                msg_id=msg_id,
                request_id=req_id,
                oids=oids,
                engine_id=eng_id,
                engine_boots=boots,
                engine_time=eng_time,
                sec_level=sec_level,
                username=target.username,
                auth_protocol=auth_proto,
                auth_key=auth_key,
                encrypt_fn=enc_fn,
                context_name=ctx_name,
                field1=field1,
                field2=field2,
            )
            resp = self._exchange_v3(
                sock,
                addr,
                pinned_ip,
                pkt,
                msg_id,
                target.retries,
                auth_protocol=auth_proto,
                auth_key=auth_key,
                decrypt_fn=dec_fn,
            )
            if resp.pdu_tag == codec.TAG_REPORT:
                rep_oid = resp.varbinds[0][0] if resp.varbinds else ""
                if rep_oid == codec.OID_USM_UNKNOWN_ENGINE_IDS and resp.engine_id and attempt < max_attempts - 1:
                    eng_id, boots, eng_time = resp.engine_id, resp.engine_boots, resp.engine_time
                    self._store_cached_engine(pinned_ip, port, eng_id, boots, eng_time)
                    continue
                if rep_oid == codec.OID_USM_NOT_IN_TIME_WINDOWS and attempt < max_attempts - 1:
                    # Reject unauthenticated time-window reports when authentication is enabled unless
                    # our initial discovery returned boots=0,time=0 (two-stage Cisco engine discovery).
                    if use_auth and not (resp.msg_flags & codec.MSG_FLAG_AUTH) and not (boots == 0 and eng_time == 0):
                        raise OperationFailed("SNMPv3 rejected unauthenticated time-window report")
                    if resp.engine_id:
                        eng_id = resp.engine_id
                    boots, eng_time = resp.engine_boots, resp.engine_time
                    self._store_cached_engine(pinned_ip, port, eng_id, boots, eng_time)
                    continue
                msg = codec.USM_REPORT_MESSAGES.get(rep_oid) or (
                    f"SNMPv3 agent returned report ({rep_oid})" if rep_oid else "SNMPv3 agent returned a Report-PDU"
                )
                raise OperationFailed(msg)

            if use_auth and not (resp.msg_flags & codec.MSG_FLAG_AUTH):
                raise OperationFailed("SNMPv3 response missing required authentication flag")
            if use_priv and not (resp.msg_flags & codec.MSG_FLAG_PRIV):
                raise OperationFailed("SNMPv3 response missing required encryption flag")
            if resp.request_id != req_id:
                raise OperationFailed("SNMPv3 response request ID mismatch")
            if resp.engine_id:
                self._store_cached_engine(pinned_ip, port, resp.engine_id, resp.engine_boots, resp.engine_time)
            return resp
        raise OperationFailed("SNMPv3 engine/time synchronization did not converge")

    def _pdu_request(self, sock, addr, pinned_ip: str, target, pdu_tag: int, oids, field1: int = 0, field2: int = 0):
        if getattr(target, "version", "v2c") == "v3":
            return self._request_v3(sock, addr, pinned_ip, target, pdu_tag, oids, field1=field1, field2=field2)
        req_id = secrets.randbelow(0x7FFFFFFF) + 1
        if pdu_tag == codec.TAG_GET_REQUEST:
            pkt = codec.build_get_request(target.community, req_id, oids)
        elif pdu_tag == codec.TAG_GETNEXT_REQUEST:
            pkt = codec.build_getnext_request(target.community, req_id, oids)
        else:
            pkt = codec.build_getbulk_request(
                target.community, req_id, oids, non_repeaters=field1, max_repetitions=field2
            )
        return self._exchange(sock, addr, pinned_ip, pkt, req_id, target.retries)

    def _get(self, sock, addr, pinned_ip: str, target, oids) -> dict:
        resp = self._pdu_request(sock, addr, pinned_ip, target, codec.TAG_GET_REQUEST, oids)
        if resp.error_status != 0:
            err_name = codec.ERROR_NAMES.get(resp.error_status, f"error {resp.error_status}")
            raise OperationFailed(f"SNMP agent returned {err_name}")
        return dict(resp.varbinds)

    def _walk(self, sock, addr, pinned_ip: str, target, root_oid: str, max_rows: int = MAX_WALK_ROWS, *, strict=False, allow_getnext_fallback=True) -> dict:
        """Walk `root_oid` using GETBULK with automatic fallback to GETNEXT -> {suffix: value}."""
        prefix = root_oid + "."
        current = root_oid
        out = {}
        use_bulk = True

        while len(out) < max_rows:
            if use_bulk:
                resp = self._pdu_request(
                    sock, addr, pinned_ip, target, codec.TAG_GETBULK_REQUEST, [current], field1=0, field2=20
                )
            else:
                resp = self._pdu_request(sock, addr, pinned_ip, target, codec.TAG_GETNEXT_REQUEST, [current])
            if resp.error_status != 0:
                if use_bulk and allow_getnext_fallback:
                    use_bulk = False
                    continue
                if strict:
                    raise OperationFailed("SNMP table walk returned an error")
                break
            if not resp.varbinds:
                if strict:
                    raise OperationFailed("SNMP table walk returned no varbinds")
                break

            progressed = False
            stop = False
            cur_tuple = _oid_tuple(current)
            for oid, val in resp.varbinds:
                if val is codec.END_OF_MIB or val is codec.NO_SUCH:
                    if strict and val is codec.NO_SUCH and out:
                        raise OperationFailed("SNMP table walk ended with noSuch after data")
                    stop = True
                    break
                if not oid.startswith(prefix):
                    if strict and _oid_tuple(oid) <= cur_tuple:
                        raise OperationFailed("SNMP table walk ended before its cursor")
                    stop = True
                    break
                oid_t = _oid_tuple(oid)
                if oid_t <= cur_tuple:
                    if strict:
                        raise OperationFailed("SNMP table walk did not progress")
                    stop = True
                    break
                suffix = oid[len(prefix):]
                out[suffix] = val
                current = oid
                cur_tuple = oid_t
                progressed = True
                if len(out) >= max_rows:
                    if strict:
                        raise OperationFailed("SNMP table walk reached its safety limit")
                    stop = True
                    break
            if stop or not progressed:
                break
        return out

    def _walk_columns(self, sock, addr, pinned_ip, target, roots, repetitions=12, *, fallback_repetitions=None, page_sink=None, max_rows=MAX_WALK_ROWS, row_ceiling=None):
        """Read independent scalar table columns with one bounded GETBULK cursor per root.

        SNMP GETBULK returns repetition-major varbinds. Validate each cursor
        independently; a malformed/truncated walk is never accepted as a complete
        column. Ended columns are omitted from the next request.
        """
        cursors = {root: root for root in roots}
        tables = {root: {} for root in roots}
        counts = {root: 0 for root in roots}
        # A failed batch should fall back promptly, not exhaust the normal retry
        # allowance for every cursor. Individual fallback walks keep that allowance.
        batch_target = replace(target, retries=0)
        while cursors:
            active = list(cursors)
            width = len(active)
            resp = self._pdu_request(
                sock, addr, pinned_ip, batch_target, codec.TAG_GETBULK_REQUEST,
                [cursors[root] for root in active], field1=0, field2=repetitions,
            )
            if resp.error_status == 1 and fallback_repetitions:  # tooBig, retry the same cursors once
                repetitions, fallback_repetitions = fallback_repetitions, None
                continue
            if resp.error_status or len(resp.varbinds) < width or len(resp.varbinds) > width * repetitions:
                raise OperationFailed("SNMP multi-column walk returned an incomplete or invalid response")
            for i, (oid, val) in enumerate(resp.varbinds):
                root = active[i % width]
                if root not in cursors:
                    # Agents continue returning lexicographic successors after
                    # a column ended. Ignore these, never mix columns together.
                    continue
                current = cursors[root]
                if val is codec.END_OF_MIB or val is codec.NO_SUCH:
                    if val is codec.NO_SUCH and counts[root]:
                        raise OperationFailed("SNMP multi-column walk ended with noSuch after data")
                    del cursors[root]
                    continue
                if _oid_tuple(oid) <= _oid_tuple(current):
                    raise OperationFailed("SNMP multi-column walk did not progress")
                prefix = root + "."
                if not oid.startswith(prefix):
                    del cursors[root]
                    continue
                suffix = oid[len(prefix):]
                tables[root][suffix] = val
                counts[root] += 1
                cursors[root] = oid
                if max_rows is not None and counts[root] >= max_rows:
                    raise OperationFailed("SNMP multi-column walk reached its safety limit")
                if row_ceiling is not None and counts[root] > row_ceiling:
                    raise OperationFailed("SNMP table grew beyond its reported count")
            if page_sink is not None:
                page_sink(tables)
                tables = {root: {} for root in roots}
        return counts if page_sink is not None else tables

    def _safe_walk_columns(self, sock, addr, pinned_ip, target, roots, repetitions=12):
        """Batch when supported; fall back to the original strict per-column reader."""
        # A non-conforming or temporarily unresponsive device must not incur
        # another multi-column timeout for every group on the same refresh.
        # This short compatibility cooldown affects only the transport, not
        # data coverage: original per-column reads remain the fallback.
        key = (pinned_ip, target.port, getattr(target, "version", "v2c"), isinstance(sock, _OptionalTableSocket))
        now = time.monotonic()
        with self._batch_lock:
            fallback = self._batch_fallback_until.get(key, 0) > now
        if len(roots) > 1 and not fallback:
            try:
                return self._walk_columns(sock, addr, pinned_ip, target, roots, repetitions)
            except OperationFailed:
                with self._batch_lock:
                    self._batch_fallback_until = {k:v for k,v in self._batch_fallback_until.items() if v > now}
                    if len(self._batch_fallback_until) >= 512:
                        self._batch_fallback_until.pop(min(self._batch_fallback_until, key=self._batch_fallback_until.get))
                    self._batch_fallback_until[key] = now + 300
        return {root: self._safe_walk(sock, addr, pinned_ip, target, root) for root in roots}

    def _safe_walk(self, sock, addr, pinned_ip: str, target, root_oid: str) -> dict:
        try:
            # Never pass a partial column to a parser as a completed table.
            return self._walk(sock, addr, pinned_ip, target, root_oid, strict=True)
        except OperationFailed:
            return {}

    def _safe_get(self, sock, addr, pinned_ip: str, target, oids) -> dict:
        try:
            return self._get(sock, addr, pinned_ip, target, oids)
        except OperationFailed:
            return {}

    def _getnext(self, sock, addr, pinned_ip: str, target, oids) -> list:
        if not oids or addr is None:
            return []
        resp = self._pdu_request(sock, addr, pinned_ip, target, codec.TAG_GETNEXT_REQUEST, oids)
        if resp.error_status != 0:
            err_name = codec.ERROR_NAMES.get(resp.error_status, f"error {resp.error_status}")
            raise OperationFailed(f"SNMP agent returned {err_name}")
        return list(resp.varbinds)

    def _safe_getnext(self, sock, addr, pinned_ip: str, target, oids) -> list:
        try:
            return self._getnext(sock, addr, pinned_ip, target, oids)
        except OperationFailed:
            return []

    def _poll_psu(
        self,
        sock,
        addr,
        pinned_ip: str,
        target,
        vendor: str,
        ent_classes: dict,
        ent_descrs: dict,
        ent_names: dict = None,
        ent_names_getter=None,
        psu_hw_getter=None,
        ios_xr=False,
    ) -> tuple:
        def _names():
            nonlocal ent_names
            if ent_names is None:
                ent_names = ent_names_getter() if ent_names_getter is not None else self._safe_walk(
                    sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_NAME
                )
            return ent_names

        psu_hw_box = [None]

        def _psu_hw():
            if psu_hw_box[0] is None:
                psu_hw_box[0] = psu_hw_getter() if psu_hw_getter is not None else ({}, {})
            return psu_hw_box[0]

        total, on_cnt, detail = 0, 0, ""
        fru_inventory_read = False
        modules = {}
        ent_models, ent_serials = {}, {}
        has_psu_class = any(mib._int_val(v, 0) == 6 for v in ent_classes.values())
        if vendor == "cisco":
            states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_PSU_STATE)
            if states:
                descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_PSU_DESCR)
                total, on_cnt, detail = mib.parse_cisco_envmon_psu(descrs, states)
            if total == 0:
                fru_oper = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_FRU_PSU_OPER)
                if fru_oper or has_psu_class or ios_xr:
                    ent_models, ent_serials = _psu_hw()
                    # The normal inventory skips these columns if the class table is
                    # missing. Cisco can still identify supplies by name or part number.
                    if not ent_classes:
                        ent_descrs = ent_descrs or self._safe_walk(
                            sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_DESCR)
                        if ent_names is None:
                            ent_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_NAME)
                    if not has_psu_class and not ent_models:
                        ent_models = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_MODEL)
                    if ios_xr and not has_psu_class and not ent_serials:
                        ent_serials = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_SERIAL)
                    names = _names()
                    # A classified FRU inventory can replace a previous bogus count.
                    # A failed walk or missing PSU telemetry must not clear a real fault.
                    fru_inventory_read = not has_psu_class and any(
                        mib._int_val(state, 0) > 0 and (ent_classes.get(idx) or ent_descrs.get(idx)
                                                       or names.get(idx) or ent_models.get(idx))
                        for idx, state in fru_oper.items()
                    )
                    total, on_cnt, detail = mib.parse_cisco_fru_psu(
                        fru_oper,
                        ent_descrs,
                        ent_classes,
                        ent_models=ent_models,
                        ent_serials=ent_serials,
                        ent_names=names,
                    )
                    if not total:
                        # IOS XR can expose the inventory and supply ratings separately
                        # from the power status table. Join by entPhysicalIndex only.
                        currents = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_FRU_CURRENT)
                        modules = mib.cisco_power_modules(
                            ent_classes, ent_descrs, names, ent_models, ent_serials, currents
                        )
                        if modules and not has_psu_class:
                            ent_classes = dict.fromkeys(modules, 6)
                            has_psu_class = True
                            total, on_cnt, detail = mib.parse_cisco_fru_psu(
                                fru_oper, ent_descrs, ent_classes, ent_models, ent_serials, names
                            )
        elif vendor == "huawei":
            pwr_states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_PWR_STATE)
            if pwr_states:
                pwr_present = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_PWR_PRESENT)
                pwr_descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_PWR_DESC)
                total, on_cnt, detail = mib.parse_huawei_psu(
                    pwr_states=pwr_states, pwr_present=pwr_present, pwr_descrs=pwr_descrs
                )
            if not detail and has_psu_class:
                ent_oper = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_ENT_OPER_STATUS)
                if ent_oper:
                    ent_models, ent_serials = _psu_hw()
                    total, on_cnt, detail = mib.parse_huawei_psu(
                        ent_classes=ent_classes,
                        ent_oper=ent_oper,
                        ent_descrs=ent_descrs,
                        ent_names=_names(),
                        ent_models=ent_models,
                        ent_serials=ent_serials,
                    )
            if not detail:
                dev_states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_DEV_PSU_STATUS)
                if dev_states:
                    total, on_cnt, detail = mib.parse_huawei_psu(dev_states=dev_states)
        elif vendor == "juniper":
            states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_JNX_OP_STATE)
            if states:
                descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_JNX_OP_DESCR)
                fru_states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_JNX_FRU_STATE)
                total, on_cnt, detail = mib.parse_juniper_psu(descrs, states, fru_states=fru_states)
        elif vendor == "mikrotik":
            vb = self._safe_get(sock, addr, pinned_ip, target, (mib.OID_MT_PSU1, mib.OID_MT_PSU2))
            g_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_MT_GAUGE_NAME)
            g_vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_MT_GAUGE_VAL) if g_names else {}
            g_types = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_MT_GAUGE_TYPE) if g_names else {}
            total, on_cnt, detail = mib.parse_mikrotik_psu(
                vb.get(mib.OID_MT_PSU1), vb.get(mib.OID_MT_PSU2), g_names, g_vals, g_types
            )
        elif vendor == "fortinet":
            names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_FG_SENSOR_NAME)
            if names:
                alarms = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_FG_SENSOR_ALARM)
                vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_FG_SENSOR_VAL)
                total, on_cnt, detail = mib.parse_fortinet_psu(names, alarms, sensor_vals=vals)
        elif vendor == "hpe":
            if ent_classes:
                errs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HH3C_ENT_ERR)
                if errs:
                    ent_models, ent_serials = _psu_hw()
                    total, on_cnt, detail = mib.parse_hpe_psu(
                        ent_classes, errs, ent_descrs, _names(), ent_models=ent_models, ent_serials=ent_serials
                    )
            if total == 0:
                hp_psu = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HP_PSU_STATE)
                if hp_psu:
                    total, on_cnt, detail = mib.parse_hp_procurve_psu(hp_psu)
        elif vendor == "dell":
            states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_DELL_PSU_STATE)
            total, on_cnt, detail = mib.parse_dell_psu(states)
        elif vendor == "bdcom":
            vb = self._safe_get(sock, addr, pinned_ip, target, (mib.OID_BDCOM_PSU_STATUS,))
            total, on_cnt, detail = mib.parse_bdcom_psu(vb.get(mib.OID_BDCOM_PSU_STATUS))

        # BDCOM "other" and FortiGate alarm-only readings are indeterminate.
        # Keep explicit vendor states such as sleep and ready.
        if not total and has_psu_class and (not detail or vendor in ("bdcom", "fortinet")):
            ent_state_oper = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_STATE_OPER)
            if ent_state_oper:
                hw_models, hw_serials = _psu_hw()
                ent_models = ent_models or hw_models
                ent_serials = ent_serials or hw_serials
                fallback = mib.parse_entity_state_psu(
                    ent_classes, ent_state_oper, ent_descrs, _names(), ent_models=ent_models, ent_serials=ent_serials
                )
                if fallback[0]:
                    total, on_cnt, detail = fallback
        if not total and not detail and has_psu_class and not modules and vendor != "cisco":
            # Standard inventory is also useful on OLTs with no PSU state OID.
            models, serials = _psu_hw()
            names = _names()
            for idx in mib._sorted_idx(ent_classes):
                if mib._int_val(ent_classes[idx]) != 6 or not mib._entity_slot_has_hw(idx, models, serials):
                    continue
                label = mib.decode_text(names.get(idx), 48) or mib.decode_text(ent_descrs.get(idx), 48)
                if not mib._is_absent_psu_text(label):
                    modules[idx] = label or f"PSU-{idx}"
        if total == 0 and modules:
            detail = mib.present_psu_detail(modules)
        return total, on_cnt, detail, fru_inventory_read

    def _probe_cpu_oid(self, sock, addr, pinned_ip: str, target, oid: str, mode: str, is_idle: bool):
        if is_idle:
            idle_vb = self._safe_get(sock, addr, pinned_ip, target, (oid,))
            return mib.parse_cpu_idle(idle_vb.get(oid))
        if oid.endswith(".0"):
            vals = self._safe_get(sock, addr, pinned_ip, target, (oid,)).get(oid)
        else:
            vals = self._safe_walk(sock, addr, pinned_ip, target, oid)
        return mib.parse_cpu_percent(vals, mode=mode)

    def _poll_cpu_list(self, sock, addr, pinned_ip: str, target, oids, mode: str = "max"):
        for oid in oids:
            cpu = self._probe_cpu_oid(sock, addr, pinned_ip, target, oid, mode, False)
            if cpu is not None:
                return cpu, oid
        return None, None

    def _poll_cpu(self, sock, addr, pinned_ip: str, target, vendor: str):
        cache_key = (vendor, pinned_ip, getattr(target, "port", 161)) if sock is not None else None
        if cache_key is not None:
            now_mono = time.monotonic()
            with _CPU_OID_LOCK:
                cached = _CPU_OID_CACHE.get(cache_key)
                if cached and (now_mono - cached[0]) >= _CPU_OID_CACHE_TTL:
                    _CPU_OID_CACHE.pop(cache_key, None)
                    cached = None
            if cached:
                _, cached_oid, cached_mode, cached_idle = cached
                val = self._probe_cpu_oid(sock, addr, pinned_ip, target, cached_oid, cached_mode, cached_idle)
                if val is not None and not (cached_oid == mib.OID_JNX_OP_CPU and val == 0):
                    return val
                with _CPU_OID_LOCK:
                    _CPU_OID_CACHE.pop(cache_key, None)

        cpu = None
        winning = None
        zero_seen = None

        def _try_list(oids, mode="max"):
            nonlocal winning
            val, oid = self._poll_cpu_list(sock, addr, pinned_ip, target, oids, mode=mode)
            if val is not None:
                winning = (oid, mode, False)
            return val

        def _try_entity_table(oid: str):
            nonlocal zero_seen, winning
            val, hit_oid = self._poll_cpu_list(sock, addr, pinned_ip, target, (oid,), mode="max")
            if val is not None and val > 0:
                winning = (hit_oid, "max", False)
                return val
            if val == 0:
                zero_seen = 0
            return None

        if vendor == "cisco":
            cpu = _try_list(
                (
                    mib.OID_CISCO_CPU_5M_REV,
                    mib.OID_CISCO_CPU_1M_REV,
                    mib.OID_CISCO_CPU_5S_REV,
                    mib.OID_CISCO_CPU_5M,
                    mib.OID_CISCO_CPU_1M,
                    mib.OID_CISCO_NXOS_CPU,
                    mib.OID_CISCO_SMB_CPU_5M,
                    mib.OID_CISCO_SMB_CPU_1M,
                ),
                mode="max",
            )
        elif vendor == "huawei":
            cpu = _try_entity_table(mib.OID_HW_ENT_CPU)
            if cpu is None:
                cpu = _try_list(
                    (
                        mib.OID_HW_CPU_5M,
                        mib.OID_HW_CPU_1M,
                        mib.OID_HW_CPU_5S,
                        mib.OID_HW_CPU_MULTI,
                        mib.OID_HW_LSW_CPU,
                    ),
                    mode="max",
                )
        elif vendor == "juniper":
            cpu = _try_entity_table(mib.OID_JNX_OP_CPU)
            # JUNIPER-MIB specifies zero for unavailable/inapplicable.
            zero_seen = None
        elif vendor == "fortinet":
            cpu = _try_list((mib.OID_FG_CPU,), mode="max")
            if cpu is None:
                cpu = _try_list((mib.OID_FG_PROC_CPU,), mode="avg")
        elif vendor == "hpe":
            cpu = _try_entity_table(mib.OID_HH3C_ENT_CPU)
            if cpu is None:
                cpu = _try_list((mib.OID_HP_SWITCH_CPU,), mode="max")
        elif vendor == "bdcom":
            cpu = _try_list(
                (mib.OID_BDCOM_CPU_5M, mib.OID_BDCOM_CPU_1M, mib.OID_BDCOM_CPU_5S),
                mode="max",
            )
        elif vendor == "dell":
            cpu = _try_list((mib.OID_DELL_CPU_5M,))
        elif vendor == "tplink":
            cpu = _try_list(
                (mib.OID_TPLINK_CPU_5M, mib.OID_TPLINK_CPU_1M, mib.OID_TPLINK_CPU_5S),
                mode="max",
            )

        if cpu is None:
            cpu = _try_list((mib.OID_HR_CPU_LOAD,), mode="avg")
        if cpu is None:
            idle_vb = self._safe_get(sock, addr, pinned_ip, target, (mib.OID_UCD_CPU_IDLE,))
            cpu = mib.parse_cpu_idle(idle_vb.get(mib.OID_UCD_CPU_IDLE))
            if cpu is not None:
                winning = (mib.OID_UCD_CPU_IDLE, "max", True)
        if cpu is None:
            cpu = zero_seen

        if cache_key is not None and winning is not None:
            now_store = time.monotonic()
            with _CPU_OID_LOCK:
                if len(_CPU_OID_CACHE) >= _CPU_OID_CACHE_MAX and cache_key not in _CPU_OID_CACHE:
                    expired = [k for k, v in _CPU_OID_CACHE.items() if (now_store - v[0]) >= _CPU_OID_CACHE_TTL]
                    for k in expired:
                        _CPU_OID_CACHE.pop(k, None)
                    while len(_CPU_OID_CACHE) >= _CPU_OID_CACHE_MAX:
                        oldest_k = min(_CPU_OID_CACHE, key=lambda k: _CPU_OID_CACHE[k][0])
                        _CPU_OID_CACHE.pop(oldest_k, None)
                _CPU_OID_CACHE[cache_key] = (now_store, winning[0], winning[1], winning[2])
        return cpu

    def _poll_temperature(
        self,
        sock,
        addr,
        pinned_ip: str,
        target,
        vendor: str,
        ent_descrs: dict,
        ent_names: dict = None,
        ent_names_getter=None,
    ) -> tuple:
        def _names():
            nonlocal ent_names
            if ent_names is None:
                ent_names = ent_names_getter() if ent_names_getter is not None else {}
                if not ent_names:
                    ent_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_NAME)
            return ent_names or {}

        def _descrs():
            nonlocal ent_descrs
            if not ent_descrs:
                ent_descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_DESCR)
            return ent_descrs or {}

        temp_c, detail, temp_alert = None, "", None
        if vendor == "cisco":
            vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_TEMP_VAL)
            if vals:
                descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_TEMP_DESCR)
                states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_TEMP_STATE)
                thresholds = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_TEMP_THRESHOLD)
                temp_c, detail, temp_alert = mib.parse_cisco_envmon_temp(
                    descrs, vals, states, thresholds, include_alert=True
                )
            if temp_c is None:
                c_types = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_TYPE)
                if c_types and any(mib._int_val(v, 0) == 8 for v in c_types.values()):
                    c_scales = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_SCALE)
                    c_precs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_PREC)
                    c_vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_VAL)
                    c_stats = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_STATUS)
                    c_t_sevs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_THRESH_SEV)
                    c_t_rels = (
                        self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_THRESH_REL)
                        if c_t_sevs
                        else {}
                    )
                    c_t_vals = (
                        self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_THRESH_VAL)
                        if c_t_sevs
                        else {}
                    )
                    c_t_evals = (
                        self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_THRESH_EVAL)
                        if c_t_sevs
                        else {}
                    )
                    temp_c, detail, temp_alert = mib.parse_entity_sensor_temp(
                        c_types,
                        c_scales,
                        c_precs,
                        c_vals,
                        c_stats,
                        _descrs(),
                        c_t_sevs,
                        c_t_rels,
                        c_t_vals,
                        c_t_evals,
                        include_alert=True,
                        ent_names=_names(),
                    )
        elif vendor == "huawei":
            vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_ENT_TEMP)
            if vals:
                thresholds = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_ENT_TEMP_THRESH)
                temp_c, detail, temp_alert = mib.parse_huawei_temp(
                    vals, ent_descrs, thresholds, include_alert=True, ent_names=_names()
                )
        elif vendor == "juniper":
            vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_JNX_OP_TEMP)
            if vals:
                descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_JNX_OP_DESCR)
                temp_c, detail, temp_alert = mib.parse_juniper_temp(descrs, vals, include_alert=True)
        elif vendor == "mikrotik":
            vb = self._safe_get(sock, addr, pinned_ip, target, (mib.OID_MT_TEMP, mib.OID_MT_CPU_TEMP))
            g_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_MT_GAUGE_NAME)
            g_vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_MT_GAUGE_VAL) if g_names else {}
            g_types = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_MT_GAUGE_TYPE) if g_names else {}
            temp_c, detail, temp_alert = mib.parse_mikrotik_temp(
                vb.get(mib.OID_MT_TEMP), vb.get(mib.OID_MT_CPU_TEMP), g_names, g_vals, g_types, include_alert=True
            )
        elif vendor == "fortinet":
            names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_FG_SENSOR_NAME)
            if names:
                vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_FG_SENSOR_VAL)
                alarms = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_FG_SENSOR_ALARM)
                temp_c, detail, temp_alert = mib.parse_fortinet_temp(names, vals, alarms, include_alert=True)
        elif vendor == "hpe":
            vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HH3C_ENT_TEMP)
            if vals:
                temp_c, detail, temp_alert = mib.parse_hpe_temp(
                    vals, ent_descrs, include_alert=True, ent_names=_names()
                )
        elif vendor == "bdcom":
            card_t = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_BDCOM_CARD_TEMP)
            sys_t = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_BDCOM_SYS_TEMP) if not card_t else {}
            box_vb = (
                self._safe_get(sock, addr, pinned_ip, target, (mib.OID_BDCOM_BOX_TEMP,))
                if (not card_t and not sys_t)
                else {}
            )
            temp_c, detail, temp_alert = mib.parse_bdcom_temp(
                card_t, sys_t, box_vb.get(mib.OID_BDCOM_BOX_TEMP), include_alert=True
            )

        if temp_c is None:
            e_types = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_SENSOR_TYPE)
            if e_types and any(mib._int_val(v, 0) == 8 for v in e_types.values()):
                e_scales = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_SENSOR_SCALE)
                e_precs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_SENSOR_PREC)
                e_vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_SENSOR_VAL)
                e_stats = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_SENSOR_STATUS)
                temp_c, detail, temp_alert = mib.parse_entity_sensor_temp(
                    e_types, e_scales, e_precs, e_vals, e_stats, _descrs(), include_alert=True, ent_names=_names()
                )
        return temp_c, detail, temp_alert

    def _poll_slots(
        self,
        sock,
        addr,
        pinned_ip: str,
        target,
        vendor: str,
        ent_classes: dict,
        ent_descrs: dict,
        ent_models: dict,
        ent_serials: dict,
        ent_names_getter=None,
        sys_descr: str = "",
        chassis_model: str = "",
        ios_xr: bool = False,
    ) -> tuple:
        has_mod_class = any(mib._int_val(v, 0) == 9 for v in ent_classes.values())

        def _names():
            return ent_names_getter() if ent_names_getter is not None else {}

        slot_models_box = [None]

        def _models(names: dict) -> dict:
            if ent_models:
                return ent_models
            if slot_models_box[0] is not None:
                return slot_models_box[0]
            cand_idxs = [
                idx for idx, v in ent_classes.items()
                if mib._int_val(v, 0) == 9 and mib._is_slot_module_candidate(
                    9, mib.decode_text(names.get(idx), 64), mib.decode_text(ent_descrs.get(idx), 96), ""
                )
            ][:32]
            if not cand_idxs:
                slot_models_box[0] = {}
                return {}
            oids = [f"{mib.OID_ENT_PHYSICAL_MODEL}.{i}" for i in cand_idxs]
            vb = self._safe_get(sock, addr, pinned_ip, target, oids)
            prefix = mib.OID_ENT_PHYSICAL_MODEL + "."
            m_map = {k[len(prefix):]: val for k, val in vb.items() if k.startswith(prefix) and mib.is_valid_val(val)}
            if not m_map:
                m_map = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_MODEL)
            slot_models_box[0] = m_map
            return m_map

        if vendor == "cisco":
            if not has_mod_class and not ios_xr:
                return 0, 0, ""
            names = _names()
            mod_oper = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_MODULE_OPER)
            models = _models(names) if (mod_oper or has_mod_class) else {}
            rf_status = self._safe_get(sock, addr, pinned_ip, target, mib.CISCO_RF_OIDS)
            rf_u_st = mib._int_val(rf_status.get(mib.OID_CISCO_RF_UNIT_STATE), 0)
            rf_u_id = mib._int_val(rf_status.get(mib.OID_CISCO_RF_UNIT_ID), -1)
            rf_p_id = mib._int_val(rf_status.get(mib.OID_CISCO_RF_PEER_ID), -1)
            rf_p_st = mib._int_val(rf_status.get(mib.OID_CISCO_RF_PEER_STATE), 0)
            rf_usable = (10 <= rf_u_st <= 16) and (
                (rf_p_st in mib._RF_STANDBY_STATES and rf_u_id >= 0 and rf_p_id >= 0 and rf_u_id != rf_p_id)
                or str(rf_u_id) in ent_classes
                or str(rf_u_id) in names
            )
            ent_standby = (
                self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_STATE_STANDBY)
                if (has_mod_class and not rf_usable)
                else {}
            )
            has_standby = any(mib._int_val(v, 0) in (2, 3, 4) for v in ent_standby.values())

            contained_box = [None]

            def _contained() -> dict:
                if contained_box[0] is None:
                    contained_box[0] = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_CONTAINED_IN)
                return contained_box[0]

            ce_redun = {}
            if not rf_usable and not has_standby:
                redun_phys = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_REDUN_MBR_PHYS_IDX)
                if redun_phys:
                    mbr_status = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_REDUN_MBR_STATUS)
                    mbr_prot = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_REDUN_MBR_PROTECTING)
                    mbr_state = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_REDUN_MBR_STATE)
                    state_descr = (
                        self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_REDUN_STATE_DESCR)
                        if mbr_state
                        else {}
                    )
                    ce_redun = {
                        "phys_idx": redun_phys,
                        "mbr_status": mbr_status,
                        "mbr_protecting": mbr_prot,
                        "mbr_state": mbr_state,
                        "state_descr": state_descr,
                    }
                    _contained()

            def _probe_xr_rp_procs(cpu_phys_map: dict, contained_map: dict):
                if not ios_xr or rf_usable or has_standby or ce_redun or not cpu_phys_map:
                    return None
                rp_cpu_rows = []
                for cpu_row in mib._sorted_idx(cpu_phys_map):
                    cur = str(mib._int_val(cpu_phys_map.get(cpu_row), 0))
                    visited = set()
                    while cur and cur != "0" and cur not in visited and len(visited) < 8:
                        visited.add(cur)
                        n_txt = mib.decode_text(names.get(cur), 64)
                        d_txt = mib.decode_text(ent_descrs.get(cur), 64)
                        m_txt = mib.decode_text(models.get(cur), 64)
                        if (
                            mib._CONTROL_PROC_RE.search(mib._clean_slot_name(n_txt))
                            or mib._CONTROL_PROC_RE.search(d_txt)
                            or mib._CONTROL_PROC_RE.search(m_txt)
                        ):
                            rp_cpu_rows.append(str(cpu_row))
                            break
                        parent = mib._int_val(contained_map.get(cur), 0)
                        cur = str(parent) if parent > 0 else ""
                if len(rp_cpu_rows) < 2:
                    return None
                probe_rows = rp_cpu_rows[:8]
                oids = [f"{mib.OID_CISCO_PROC_NAME}.{cr}" for cr in probe_rows]
                vbs = self._safe_getnext(sock, addr, pinned_ip, target, oids)
                if len(vbs) != len(probe_rows):
                    return None
                active_rows = set()
                for cr, (ret_oid, ret_val) in zip(probe_rows, vbs):
                    if mib.is_valid_val(ret_val) and str(ret_oid).startswith(f"{mib.OID_CISCO_PROC_NAME}.{cr}."):
                        active_rows.add(cr)
                return active_rows

            need_xr_rp_cpu = bool(ios_xr and not rf_usable and not has_standby and not ce_redun)

            if mod_oper:
                cpu_phys = {}
                contained = contained_box[0] or {}
                proc_active_cpus = None
                module_states = {}
                if ios_xr and has_mod_class:
                    # Walk cpmCPUTotalPhysicalIndex when any 0/<slot>/CPU0 card is omitted from cefcModuleTable
                    # OR when IOS XR RSP Active/Standby roles were not exposed by RF/Entity-State/Redundancy MIBs.
                    uncovered = any(
                        mib._int_val(cls_v, 0) == 9
                        and idx not in mod_oper
                        and "/CPU" in mib.decode_text(names.get(idx), 64).upper()
                        for idx, cls_v in ent_classes.items()
                    )
                    if uncovered or any(mib._int_val(v) == 1 for v in mod_oper.values()):
                        module_states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_STATE_OPER)
                    if uncovered or need_xr_rp_cpu:
                        cpu_phys = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_CPU_PHYS_IDX)
                        if cpu_phys:
                            contained = _contained()
                            proc_active_cpus = _probe_xr_rp_procs(cpu_phys, contained)
                tot, ok_cnt, det = mib.parse_cisco_slots(
                    mod_oper=mod_oper,
                    ent_state_oper=module_states,
                    ent_classes=ent_classes,
                    ent_names=names,
                    ent_descrs=ent_descrs,
                    ent_models=models,
                    ent_serials=ent_serials,
                    ent_contained_in=contained,
                    cpu_phys_indices=cpu_phys,
                    ent_standby=ent_standby,
                    rf_status=rf_status,
                    ce_redun=ce_redun,
                    proc_active_cpus=proc_active_cpus,
                    chassis_model=chassis_model,
                )
                if det:
                    return tot, ok_cnt, det
            if has_mod_class:
                ent_state = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_STATE_OPER)
                fru_oper = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_FRU_PSU_OPER) if not ent_state else {}
                cpu_phys = {}
                contained = contained_box[0] or {}
                proc_active_cpus = None
                if ios_xr and ((not ent_state and not fru_oper) or need_xr_rp_cpu):
                    cpu_phys = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_CPU_PHYS_IDX)
                    if cpu_phys:
                        contained = _contained()
                        proc_active_cpus = _probe_xr_rp_procs(cpu_phys, contained)
                return mib.parse_cisco_slots(
                    ent_classes=ent_classes,
                    ent_names=names,
                    ent_descrs=ent_descrs,
                    ent_models=models,
                    ent_serials=ent_serials,
                    ent_contained_in=contained,
                    ent_state_oper=ent_state,
                    fru_oper=fru_oper,
                    cpu_phys_indices=cpu_phys,
                    ent_standby=ent_standby,
                    rf_status=rf_status,
                    ce_redun=ce_redun,
                    proc_active_cpus=proc_active_cpus,
                    chassis_model=chassis_model,
                )
            return 0, 0, ""

        if vendor == "huawei":
            if not has_mod_class:
                return 0, 0, ""
            ent_oper = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_ENT_OPER_STATUS)
            if ent_oper:
                names = _names()
                standby = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_ENT_STANDBY)
                return mib.parse_huawei_slots(
                    ent_classes, ent_oper, names, ent_descrs, _models(names), ent_serials,
                    chassis_model=chassis_model, ent_standby=standby,
                )

        if vendor == "juniper":
            states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_JNX_OP_STATE)
            if states:
                descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_JNX_OP_DESCR)
                fru_states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_JNX_FRU_STATE)
                return mib.parse_juniper_slots(descrs, states, fru_states=fru_states, sys_descr=sys_descr)

        if vendor == "hpe" and has_mod_class:
            errs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HH3C_ENT_ERR)
            if errs:
                names = _names()
                tot, ok_cnt, det = mib.parse_hpe_slots(
                    ent_classes, errs, names, ent_descrs, _models(names), ent_serials, chassis_model=chassis_model
                )
                if tot > 0:
                    return tot, ok_cnt, det

        if has_mod_class:
            ent_state = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_STATE_OPER)
            if ent_state:
                names = _names()
                standby = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_STATE_STANDBY)
                return mib.parse_entity_state_slots(
                    ent_classes, ent_state, names, ent_descrs, _models(names), ent_serials,
                    ent_standby=standby, chassis_model=chassis_model
                )
        return 0, 0, ""

    def _poll_huawei_css_presence(self, sock, addr, pinned_ip, target):
        """Bounded current frame inventory only; never use configuration or role guesses."""
        try:
            frame_ids = self._walk(sock, addr, pinned_ip, target, mib.OID_HW_CSS_FRAME_ID,
                                   max_rows=mib.MAX_STACK_MEMBERS + 1, strict=True)
        except OperationFailed:
            return None, ""
        members = mib.parse_huawei_css_frame_ids(frame_ids)
        return (members, "css-presence") if members else (None, "")

    def _poll_huawei_stack(self, sock, addr, pinned_ip, target):
        """Discover a reliable table, then pin that source for learned member IDs.

        Some firmware exposes one stack table without the companion columns.
        A failed discovery attempt must not prevent trying the other documented
        table, but a learned baseline must never infer loss from a different table.
        """
        tables = [
            ("modern", mib.OID_HW_STACK_ROLE),
            ("legacy", mib.OID_HW_STACK_LEGACY_ROLE),
        ]
        hint = getattr(target, "stack_table", "")
        if hint == "css-presence":
            return self._poll_huawei_css_presence(sock, addr, pinned_ip, target)
        pinned = hint in ("modern", "legacy")
        if pinned:
            tables = [item for item in tables if item[0] == hint]

        singleton = None
        for table, oid in tables:
            try:
                roles = self._walk(sock, addr, pinned_ip, target, oid,
                                   max_rows=mib.MAX_STACK_MEMBERS + 1, strict=True)
                if not roles:
                    continue
                ids = (self._walk(sock, addr, pinned_ip, target, mib.OID_HW_STACK_ID,
                                  max_rows=mib.MAX_STACK_MEMBERS + 1, strict=True)
                       if table == "modern" else None)
                members = mib.parse_huawei_stack_members(roles, ids)
            except OperationFailed:
                continue
            if not members:
                continue
            if pinned:
                return members, table

            if singleton is not None:
                # Discovery only: a second table may expose more members than a
                # singleton. Adopt it only if the shared ID and role agree.
                # Contradictory snapshots must not establish a baseline.
                previous, _ = singleton
                if any(members.get(key) != role for key, role in previous.items()):
                    return None, ""
                return (members, table) if len(members) > 1 else singleton
            if len(members) > 1:
                return members, table
            singleton = members, table
        if singleton is not None:
            return singleton
        if pinned:
            return None, ""
        # Only discover member visibility via CSS after neither role table
        # returned valid data. Do not override a trustworthy role source or
        # infer state from an alternative when the learned source fails.
        return self._poll_huawei_css_presence(sock, addr, pinned_ip, target)

    def _poll_addresses(self, sock, addr, pinned_ip, target, ports, uptime, *, extended=False):
        """Best-effort extension to the same inventory poll. No per-port requests."""
        if not ports or uptime is None:
            return None
        bounded = _OptionalTableSocket(
            sock, None if extended else 96,
            deadline=time.monotonic() + (1200 if extended else 3),
            minimum_interval=0.05 if extended else 0,
        )
        def exhausted():
            return bounded.remaining == 0 or time.monotonic() >= bounded.deadline
        def retry_extended():
            return self._poll_addresses(sock, addr, pinned_ip, target, ports, uptime, extended=True)

        bounded.allow_v3_resync = False
        target = replace(target, retries=0)
        args = (bounded, addr, pinned_ip, target)
        try:
            modern = (ips.IP_INDEX, ips.IP_TYPE, ips.IP_STATUS, ips.IP_ROW, ips.IP_PREFIX)
            # Leave room for the final uptime check on large tables without
            # increasing the deadline, retries or per-device packet budget.
            tables = self._walk_columns(*args, modern, repetitions=16 if extended else 8, fallback_repetitions=5, max_rows=None)
            source = "ipAddressTable"
            # A partial modern table must never be bypassed via the legacy one.
            if not any(tables.values()):
                tables = self._walk_columns(*args, (ips.V4_INDEX, ips.V4_ADDR, ips.V4_MASK), max_rows=None)
                source = "ipAddrTable"
            addresses = ips.assignments(ports, tables)
            diagnostics = ips.address_diagnostics(ports, tables)
            states = {key: value[1] for key, value in diagnostics.items()}
            addresses.update({key:value[0] for key,value in diagnostics.items()})
            # Confirm that ifIndexes were not joined across a device restart.
            end = self._get(*args, [mib.OID_SYS_UPTIME]).get(mib.OID_SYS_UPTIME)
            if type(end) is not int or end < uptime:
                return None
        except (OperationFailed, OSError, ValueError, TypeError):
            if not extended and exhausted():
                return retry_extended()
            return None
        legacy_v6 = {}
        if not any(key.startswith("2.16.") for key in tables.get(ips.IP_INDEX, {})):
            try:
                v6 = self._walk_columns(*args, (ips.V6_LOWER, ips.V6_PREFIX, ips.V6_ANYCAST, ips.V6_STATUS),
                                        repetitions=6, max_rows=None)
                extra = ips.legacy_ipv6(ports, v6)
                if extra:
                    after_v6 = self._get(*args, [mib.OID_SYS_UPTIME]).get(mib.OID_SYS_UPTIME)
                    if type(after_v6) is not int or after_v6 < end:
                        return None
                    end = after_v6
                    legacy_v6 = {key: value for key, value in extra.items() if key not in addresses}
                    addresses.update(legacy_v6)
            except (OperationFailed, OSError, ValueError, TypeError):
                if not extended and exhausted():
                    return retry_extended()
                # An unavailable legacy IPv6 table does not invalidate IPv4.
                pass
        if not addresses:
            return None
        stack, lag = {}, {}
        if any(port.if_type == 161 for port in ports):
            try:
                lag = self._walk_columns(*args, (mib.OID_LAG_ATTACHED_AGG_ID, ips.ACTOR, ips.PARTNER))
                stack = self._walk(*args, mib.OID_IF_STACK_STATUS, strict=True, allow_getnext_fallback=False)
                if lag or stack:
                    after_lag = self._get(*args, [mib.OID_SYS_UPTIME]).get(mib.OID_SYS_UPTIME)
                    if type(after_lag) is not int or after_lag < end:
                        return None
            except (OperationFailed, OSError, ValueError, TypeError):
                # An incomplete hierarchy must not erase verified IP assignments
                # or leave partially validated membership attached to them.
                stack, lag = {}, {}
        return ips.inventory(ports, addresses, pinned_ip, target.context_name, source, stack, lag,
                             legacy_v6, states)

    def poll_routes(self, target, descriptions=None):
        """Read complete route tables in paced GETBULK pages; stage to disk.

        No route-count cutoff. The advertised count and uptime must remain
        consistent. Never publish a partly collected table as complete.
        """
        from domain.snmp import route_inventory as ri
        from infrastructure.snmp.route_spool import RouteSpool
        pinned = self._resolve_pinned(target.ip)
        sock, addr = self._open_socket(pinned, target.port, target.timeout_s)
        staged = None
        handed_off = False
        try:
            staged = RouteSpool()
            # Keep independent background collection conservative even for
            # full tables; the per-packet socket timeout remains enforced.
            bounded = _OptionalTableSocket(sock, None, deadline=time.monotonic() + 6 * 3600,
                                           minimum_interval=0.1)
            target = replace(target, retries=0)
            args = (bounded, addr, pinned, target)
            scalars = self._get(*args, [ri.MODERN_COUNT, ri.LEGACY_COUNT, mib.OID_SYS_UPTIME])
            before = scalars.get(mib.OID_SYS_UPTIME)
            if type(before) is not int:
                return "failed", ()
            modern = scalars.get(ri.MODERN_COUNT)
            legacy = scalars.get(ri.LEGACY_COUNT)
            if type(modern) is int and modern > 0:
                roots, count_oid, count = ri.MODERN, ri.MODERN_COUNT, modern
            elif type(legacy) is int and legacy > 0:
                roots, count_oid, count = ri.LEGACY, ri.LEGACY_COUNT, legacy
            elif type(modern) is int and modern == 0:
                return "empty", ()
            elif type(legacy) is int and legacy == 0:
                return "empty", ()
            else:
                roots, count_oid, count = ri.MODERN, ri.MODERN_COUNT, None

            def collect(columns, expected):
                def page(tables):
                    for row in ri.parse_routes(tables, columns, target.context_name, descriptions):
                        staged.append(row)
                return self._walk_columns(*args, columns, repetitions=32,
                                          fallback_repetitions=8, page_sink=page,
                                          max_rows=None, row_ceiling=expected)

            counts = collect(roots, count)
            if not any(counts.values()) and roots == ri.MODERN and count is None:
                roots, count_oid = ri.LEGACY, ri.LEGACY_COUNT
                count = legacy if type(legacy) is int and legacy >= 0 else None
                counts = collect(roots, count)
            if not any(counts.values()):
                return "unsupported" if count is None else "incomplete", ()
            if len(set(counts.values())) != 1 or (count is not None and counts[roots[1]] != count):
                return "incomplete", ()
            after = self._get(*args, [count_oid, mib.OID_SYS_UPTIME])
            end = after.get(mib.OID_SYS_UPTIME)
            end_count = after.get(count_oid)
            if type(end) is not int or end < before or (count is not None and end_count != count):
                return "incomplete", ()
            status = "ready" if roots == ri.MODERN else "ipv4-only"
            # Preserve the existing small-table tuple interface; large tables
            # stay on disk until the worker publishes the snapshot in batches.
            if len(staged) <= 500:
                return status, tuple(staged)
            handed_off = True
            return status, staged
        except (OperationFailed, OSError, ValueError, TypeError, IndexError):
            return "incomplete", ()
        finally:
            if staged is not None and not handed_off:
                staged.close()
            sock.close()

    def poll_inventory(self, target, include_static: bool = True) -> SnmpSnapshot:
        pinned_ip = self._resolve_pinned(target.ip)
        sock, addr = self._open_socket(pinned_ip, target.port, target.timeout_s)
        try:
            sys_vb = self._get(sock, addr, pinned_ip, target, mib.SYSTEM_OIDS)
            if not any(mib.is_valid_val(v) for v in sys_vb.values()):
                raise OperationFailed("Device did not return SNMPv2-MIB system objects")

            sys_descr = mib.decode_text(sys_vb.get(mib.OID_SYS_DESCR), 512)
            sys_object_id = mib.decode_text(sys_vb.get(mib.OID_SYS_OBJECT_ID), 128)
            raw_uptime = sys_vb.get(mib.OID_SYS_UPTIME)
            uptime_cs = int(raw_uptime) if mib.is_valid_val(raw_uptime) and isinstance(raw_uptime, int) else None
            sys_contact = mib.decode_text(sys_vb.get(mib.OID_SYS_CONTACT), 255)
            sys_name = mib.decode_text(sys_vb.get(mib.OID_SYS_NAME), 255)
            sys_location = mib.decode_text(sys_vb.get(mib.OID_SYS_LOCATION), 255)

            ent_classes = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_CLASS)
            ent_models = (
                self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_MODEL)
                if (include_static and ent_classes)
                else {}
            )
            ent_serials = (
                self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_SERIAL)
                if (include_static and ent_classes)
                else {}
            )
            ent_soft = (
                self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_SOFT_REV)
                if (include_static and ent_classes)
                else {}
            )
            ent_descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_DESCR) if ent_classes else {}
            ent_names_box = [None]

            def _get_ent_names():
                if ent_names_box[0] is None:
                    ent_names_box[0] = (
                        self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_NAME)
                        if ent_classes
                        else {}
                    )
                return ent_names_box[0]

            if_types = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_TYPE)
            if_opers = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_OPER_STATUS) if if_types else {}
            if_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_NAME) if if_types else {}
            if_descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_DESCR) if if_types.keys() - if_names.keys() else {}

            # Reuse the existing inventory walks. Only live requests read optical sensors.
            aliases = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_ALIAS) if if_types else {}
            admins = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_ADMIN_STATUS) if if_types else {}
            ports = mib.parse_interfaces({"type": if_types, "name": if_names, "descr": if_descrs,
                                          "alias": aliases, "admin": admins, "oper": if_opers})

            port_count, ports_up, ports_other = physical_counts(ports)
            # A partial walk must not delete port directory rows. We can still
            # show an unknown state for a port whose type was returned.
            if not _complete_interfaces(if_types, if_opers, if_names, if_descrs):
                ports = []
            psu_hw_cache = [None]

            def _get_psu_hw_info():
                if psu_hw_cache[0] is not None:
                    return psu_hw_cache[0]
                if include_static:
                    psu_hw_cache[0] = (ent_models, ent_serials)
                    return psu_hw_cache[0]
                psu_idxs = [idx for idx, v in ent_classes.items() if mib._int_val(v, 0) == 6][:16]
                if not psu_idxs:
                    psu_hw_cache[0] = ({}, {})
                    return psu_hw_cache[0]
                m_oids = [f"{mib.OID_ENT_PHYSICAL_MODEL}.{i}" for i in psu_idxs]
                s_oids = [f"{mib.OID_ENT_PHYSICAL_SERIAL}.{i}" for i in psu_idxs]
                vb = self._safe_get(sock, addr, pinned_ip, target, m_oids + s_oids)
                m_prefix = mib.OID_ENT_PHYSICAL_MODEL + "."
                s_prefix = mib.OID_ENT_PHYSICAL_SERIAL + "."
                m_map = {k[len(m_prefix):]: v for k, v in vb.items() if k.startswith(m_prefix) and mib.is_valid_val(v)}
                s_map = {k[len(s_prefix):]: v for k, v in vb.items() if k.startswith(s_prefix) and mib.is_valid_val(v)}
                psu_hw_cache[0] = (m_map, s_map)
                return psu_hw_cache[0]

            vendor = mib.vendor_from_sysoid(sys_object_id)
            ios_xr = (
                "IOS XR" in sys_descr.upper()
                or any(mib.decode_text(m, 32).upper().startswith(("ASR-9", "ASR9", "NCS-5", "NC55")) for m in ent_models.values())
                or any(
                    mib.decode_text(d, 48).upper().startswith(("ASR 9", "ASR-9", "ASR9K", "NCS 5", "NCS-5"))
                    for d in ent_descrs.values()
                )
            )
            if ios_xr and vendor == "generic":
                vendor = "cisco"
            psu_total, psu_on, psu_detail, fru_inventory_read = self._poll_psu(
                sock,
                addr,
                pinned_ip,
                target,
                vendor,
                ent_classes,
                ent_descrs,
                ent_names_getter=_get_ent_names,
                psu_hw_getter=_get_psu_hw_info,
                ios_xr=ios_xr,
            )
            cpu_percent = self._poll_cpu(sock, addr, pinned_ip, target, vendor)
            temperature_c, temperature_detail, temp_alert = self._poll_temperature(
                sock, addr, pinned_ip, target, vendor, ent_descrs, ent_names_getter=_get_ent_names
            )

            if include_static:
                chassis = mib.extract_entity_chassis(ent_classes, ent_models, ent_serials, ent_soft, ent_descrs)
                os_version = chassis["os_version"] or mib.parse_os_from_sysdescr(sys_descr)
                model_name = chassis["model_name"]
                if mib.is_generic_model_name(model_name):
                    model_name = mib.parse_model_from_sysdescr(sys_descr) or model_name
            else:
                model_name = ""
                os_version = ""

            # A removable module serial must never stand in for a chassis serial.
            chassis_ids = [k for k, cls in ent_classes.items() if cls == 3]
            serial_number = ""
            chassis_model = model_name
            if len(chassis_ids) == 1:
                idx = chassis_ids[0]
                if not include_static:
                    s_oid = f"{mib.OID_ENT_PHYSICAL_SERIAL}.{idx}"
                    m_oid = f"{mib.OID_ENT_PHYSICAL_MODEL}.{idx}"
                    c_vb = self._safe_get(sock, addr, pinned_ip, target, [s_oid, m_oid])
                    ent_serials = {idx: c_vb.get(s_oid)}
                    chassis_model = mib.decode_text(c_vb.get(m_oid), 120)
                serial_number = mib.decode_text(ent_serials.get(idx), 120)

            slot_total, slot_on, slot_detail = self._poll_slots(
                sock,
                addr,
                pinned_ip,
                target,
                vendor,
                ent_classes,
                ent_descrs,
                ent_models,
                ent_serials,
                ent_names_getter=_get_ent_names,
                sys_descr=sys_descr,
                chassis_model=chassis_model,
                ios_xr=ios_xr,
            )
            stack_checked = vendor == "huawei" and (
                getattr(target, "stack_hint", False)
                or mib.is_huawei_s5735(sys_descr, model_name, chassis_model)
                or any(mib.is_huawei_s5735(mib.decode_text(value, 120)) for value in ent_descrs.values())
            )
            stack_members, stack_table = (self._poll_huawei_stack(sock, addr, pinned_ip, target)
                                           if stack_checked else (None, ""))
            return SnmpSnapshot(
                ip_inventory=self._poll_addresses(sock, addr, pinned_ip, target, ports, uptime_cs),
                stack_checked=stack_checked,
                stack_members=stack_members,
                stack_table=stack_table,
                interfaces=tuple(ports),
                sys_name=sys_name,
                sys_descr=sys_descr,
                sys_object_id=sys_object_id,
                sys_location=sys_location,
                sys_contact=sys_contact,
                model_name=model_name,
                serial_number=serial_number,
                os_version=os_version,
                uptime_cs=uptime_cs,
                port_count=port_count,
                ports_up=ports_up,
                ports_other=ports_other,
                psu_total=psu_total,
                psu_on=psu_on,
                psu_detail=psu_detail,
                slot_total=slot_total,
                slot_on=slot_on,
                slot_detail=slot_detail,
                fru_inventory_read=fru_inventory_read,
                cpu_percent=cpu_percent,
                temperature_c=temperature_c,
                temperature_detail=temperature_detail,
                temp_alert=temp_alert,
            )
        finally:
            sock.close()

    def _poll_optical_power(self, sock, addr, pinned_ip: str, target, vendor: str, interfaces: list) -> dict:
        optical = {}
        ent_meta = None

        def batch(*oids, repetitions=10):
            values = self._safe_walk_columns(sock, addr, pinned_ip, target, oids, repetitions)
            return tuple(values[oid] for oid in oids)

        def _walk_entity_map():
            nonlocal ent_meta
            if ent_meta is None:
                ent_meta = batch(mib.OID_ENT_PHYSICAL_DESCR, mib.OID_ENT_PHYSICAL_NAME,
                                 mib.OID_ENT_PHYSICAL_CONTAINED_IN, mib.OID_ENT_ALIAS_MAPPING, repetitions=6)
            return ent_meta

        if vendor == "cisco":
            c_types = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_TYPE)
            if c_types and any(mib._int_val(v, 0) in (14, 6) for v in c_types.values()):
                c_scales, c_precs, c_vals, c_stats = batch(mib.OID_CISCO_SENSOR_SCALE, mib.OID_CISCO_SENSOR_PREC,
                                                          mib.OID_CISCO_SENSOR_VAL, mib.OID_CISCO_SENSOR_STATUS)
                descrs, names, contained, aliases = _walk_entity_map()
                optical = mib.parse_entity_sensor_optical(
                    c_types, c_scales, c_precs, c_vals, c_stats, descrs, names, contained, aliases, interfaces
                )
        elif vendor == "huawei":
            hw_rx, hw_tx = batch(mib.OID_HW_OPTICAL_RX, mib.OID_HW_OPTICAL_TX)
            if hw_rx or hw_tx:
                descrs, names, contained, aliases = _walk_entity_map()
                optical = mib.parse_huawei_optical(
                    hw_rx, hw_tx, descrs, names, contained, aliases, interfaces
                )
        elif vendor == "juniper":
            j_rx, j_tx = batch(mib.OID_JNX_DOM_RX, mib.OID_JNX_DOM_TX)
            if j_rx or j_tx:
                optical = mib.parse_juniper_optical(j_rx, j_tx, interfaces)
        elif vendor == "mikrotik":
            mt_tx, mt_rx = batch(mib.OID_MT_OPTICAL_TX, mib.OID_MT_OPTICAL_RX)
            if mt_tx or mt_rx:
                mt_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_MT_OPTICAL_NAME)
                optical = mib.parse_mikrotik_optical(mt_names, mt_tx, mt_rx, interfaces)
        elif vendor == "hpe":
            h_tx, h_rx = batch(mib.OID_HH3C_OPTICAL_TX, mib.OID_HH3C_OPTICAL_RX)
            if h_tx or h_rx:
                optical = mib.parse_hpe_optical(h_tx, h_rx, interfaces)

        if not optical:
            e_types = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_SENSOR_TYPE)
            if e_types and any(mib._int_val(v, 0) in (14, 6) for v in e_types.values()):
                e_scales, e_precs, e_vals, e_stats = batch(mib.OID_ENT_SENSOR_SCALE, mib.OID_ENT_SENSOR_PREC,
                                                          mib.OID_ENT_SENSOR_VAL, mib.OID_ENT_SENSOR_STATUS)
                descrs, names, contained, aliases = _walk_entity_map()
                optical = mib.parse_entity_sensor_optical(
                    e_types, e_scales, e_precs, e_vals, e_stats, descrs, names, contained, aliases, interfaces
                )
        return optical

    def poll_live(self, target) -> tuple:
        pinned_ip = self._resolve_pinned(target.ip)
        sock, addr = self._open_socket(pinned_ip, target.port, target.timeout_s)
        try:
            # Verify reachability + community first via sysUpTime + sysObjectID
            sys_vb = self._get(sock, addr, pinned_ip, target, (mib.OID_SYS_UPTIME, mib.OID_SYS_OBJECT_ID))
            vendor = mib.vendor_from_sysoid(mib.decode_text(sys_vb.get(mib.OID_SYS_OBJECT_ID), 128))

            # Standard columns are independent. Moderate packet sizes keep
            # requests efficient while strict fallback supports older agents,
            # SNMPv3, and vendors with limited GETBULK implementations.
            fields = (("descr", mib.OID_IF_DESCR), ("name", mib.OID_IF_NAME), ("alias", mib.OID_IF_ALIAS),
                      ("type", mib.OID_IF_TYPE), ("admin", mib.OID_IF_ADMIN_STATUS), ("oper", mib.OID_IF_OPER_STATUS),
                      ("mtu", mib.OID_IF_MTU), ("speed", mib.OID_IF_SPEED),
                      ("high_speed", mib.OID_IF_HIGH_SPEED), ("mac", mib.OID_IF_PHYS_ADDR))
            columns = {}
            for group, repetitions in ((fields[:3], 8), (fields[3:6], 12), (fields[6:], 10)):
                values = self._safe_walk_columns(sock, addr, pinned_ip, target,
                                                  [oid for _, oid in group], repetitions)
                columns.update({key: values[oid] for key, oid in group})
            if_descr, if_name, if_type, if_oper = (columns[key] for key in ("descr", "name", "type", "oper"))
            if not _complete_interfaces(if_type, if_oper, if_name, if_descr):
                raise OperationFailed("Incomplete IF-MIB interface inventory. Previous readings retained.")

            # Live Port Status needs only interface state, speed, hierarchy
            # and optics. Do not poll error/discard counters, bridge/VLAN
            # membership or LLDP/CDP discovery for this view.
            interfaces = mib.parse_interfaces(columns)
            # One bounded, strict read only in on-demand live inventory. Do not
            # add this table to scheduled health polling. A partial or timed-out
            # response yields flat rows; no second attempt beyond existing SNMP
            # protocol retry budget and no GETNEXT fallback or per-interface requests.
            if any(not r.is_physical for r in interfaces) and any(
                r.is_physical or r.if_type == 161 for r in interfaces
            ):
                try:
                    row_budget = min(MAX_WALK_ROWS, max(64, len(interfaces) * 4 + 32))
                    packet_budget = min(64, max(8, (row_budget + 19) // 20 + 4))
                    shared = _OptionalTableSocket(sock, packet_budget)
                    stack = self._walk(
                        shared, addr, pinned_ip, target, mib.OID_IF_STACK_STATUS,
                        max_rows=row_budget, strict=True, allow_getnext_fallback=False,
                    )
                except OperationFailed:
                    stack = None
                interfaces = mib.attach_interface_hierarchy(interfaces, stack)
                # Only Huawei and only when an existing aggregate has no observed
                # member. A failed stack walk must not trigger a second timeout.
                # One strict column walk shares the original budget; no retry or
                # v3 re-sync attempt, no additional periodic work or GETNEXT.
                if (vendor == "huawei" and stack is not None and shared.remaining > 0
                        and mib.memberless_aggregate_indices(interfaces)):
                    try:
                        shared.allow_v3_resync = False
                        attached = self._walk(
                            shared, addr, pinned_ip, replace(target, retries=0), mib.OID_LAG_ATTACHED_AGG_ID,
                            max_rows=row_budget, strict=True, allow_getnext_fallback=False,
                        )
                    except OperationFailed:
                        attached = None
                    interfaces = mib.attach_ieee_lag_members(interfaces, stack, attached)
            if interfaces:
                optical = self._poll_optical_power(sock, addr, pinned_ip, target, vendor, interfaces)
                if optical:
                    interfaces = mib.attach_optical_power(interfaces, optical)
            return interfaces, []
        finally:
            sock.close()
