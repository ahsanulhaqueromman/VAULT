"""Read-only UDP SNMPv2c client implementing GetRequest, GetNextRequest and GetBulkRequest.

Every target is checked and pinned with core.netguard.resolve_allowed_host() before any UDP packet leaves
the server. Never sends SetRequest packets.
"""
import ipaddress
import secrets
import socket
import time

from core.netguard import resolve_allowed_host
from domain.shared.errors import OperationFailed, ValidationError
from domain.snmp import codec, mib
from domain.snmp.entities import SnmpSnapshot

MAX_UDP_PACKET = 65507
MAX_WALK_ROWS = 5000


def _oid_tuple(oid: str) -> tuple:
    return tuple(int(p) for p in oid.split("."))


class UdpSnmpClient:
    """Synchronous UDP SNMPv2c client (pure stdlib socket + domain.snmp.codec)."""

    def _resolve_pinned(self, host: str) -> str:
        pinned = resolve_allowed_host(host)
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

    def _get(self, sock, addr, pinned_ip: str, target, oids) -> dict:
        req_id = secrets.randbelow(0x7FFFFFFF) + 1
        pkt = codec.build_get_request(target.community, req_id, oids)
        resp = self._exchange(sock, addr, pinned_ip, pkt, req_id, target.retries)
        if resp.error_status != 0:
            err_name = codec.ERROR_NAMES.get(resp.error_status, f"error {resp.error_status}")
            raise OperationFailed(f"SNMP agent returned {err_name}")
        return dict(resp.varbinds)

    def _walk(self, sock, addr, pinned_ip: str, target, root_oid: str, max_rows: int = MAX_WALK_ROWS) -> dict:
        """Walk `root_oid` using GETBULK with automatic fallback to GETNEXT -> {suffix: value}."""
        prefix = root_oid + "."
        current = root_oid
        out = {}
        use_bulk = True

        while len(out) < max_rows:
            req_id = secrets.randbelow(0x7FFFFFFF) + 1
            if use_bulk:
                pkt = codec.build_getbulk_request(target.community, req_id, [current], non_repeaters=0, max_repetitions=20)
            else:
                pkt = codec.build_getnext_request(target.community, req_id, [current])
            resp = self._exchange(sock, addr, pinned_ip, pkt, req_id, target.retries)
            if resp.error_status != 0:
                if use_bulk:
                    use_bulk = False
                    continue
                break
            if not resp.varbinds:
                break

            progressed = False
            stop = False
            cur_tuple = _oid_tuple(current)
            for oid, val in resp.varbinds:
                if val is codec.END_OF_MIB or val is codec.NO_SUCH:
                    stop = True
                    break
                if not oid.startswith(prefix):
                    stop = True
                    break
                oid_t = _oid_tuple(oid)
                if oid_t <= cur_tuple:
                    stop = True
                    break
                suffix = oid[len(prefix):]
                out[suffix] = val
                current = oid
                cur_tuple = oid_t
                progressed = True
                if len(out) >= max_rows:
                    stop = True
                    break
            if stop or not progressed:
                break
        return out

    def _safe_walk(self, sock, addr, pinned_ip: str, target, root_oid: str) -> dict:
        try:
            return self._walk(sock, addr, pinned_ip, target, root_oid)
        except OperationFailed:
            return {}

    def _safe_get(self, sock, addr, pinned_ip: str, target, oids) -> dict:
        try:
            return self._get(sock, addr, pinned_ip, target, oids)
        except OperationFailed:
            return {}

    def _poll_psu(
        self, sock, addr, pinned_ip: str, target, vendor: str, ent_classes: dict, ent_descrs: dict, ent_names: dict = None
    ) -> tuple:
        total, on_cnt, detail = 0, 0, ""
        if vendor == "cisco":
            states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_PSU_STATE)
            if states:
                descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_PSU_DESCR)
                total, on_cnt, detail = mib.parse_cisco_envmon_psu(descrs, states)
            if total == 0:
                fru_oper = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_FRU_PSU_OPER)
                if fru_oper:
                    total, on_cnt, detail = mib.parse_cisco_fru_psu(fru_oper, ent_descrs)
        elif vendor == "huawei":
            pwr_states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_PWR_STATE)
            if pwr_states:
                pwr_present = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_PWR_PRESENT)
                pwr_descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_PWR_DESC)
                total, on_cnt, detail = mib.parse_huawei_psu(
                    pwr_states=pwr_states, pwr_present=pwr_present, pwr_descrs=pwr_descrs
                )
            if total == 0 and ent_classes and any(mib._int_val(v, 0) == 6 for v in ent_classes.values()):
                ent_oper = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_ENT_OPER_STATUS)
                if ent_oper:
                    ent_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_NAME)
                    total, on_cnt, detail = mib.parse_huawei_psu(
                        ent_classes=ent_classes, ent_oper=ent_oper, ent_descrs=ent_descrs, ent_names=ent_names
                    )
            if total == 0:
                dev_states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_DEV_PSU_STATUS)
                if dev_states:
                    total, on_cnt, detail = mib.parse_huawei_psu(dev_states=dev_states)
        elif vendor == "juniper":
            states = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_JNX_OP_STATE)
            if states:
                descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_JNX_OP_DESCR)
                total, on_cnt, detail = mib.parse_juniper_psu(descrs, states)
        elif vendor == "mikrotik":
            vb = self._safe_get(sock, addr, pinned_ip, target, (mib.OID_MT_PSU1, mib.OID_MT_PSU2))
            g_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_MT_GAUGE_NAME)
            g_vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_MT_GAUGE_VAL) if g_names else {}
            total, on_cnt, detail = mib.parse_mikrotik_psu(
                vb.get(mib.OID_MT_PSU1), vb.get(mib.OID_MT_PSU2), g_names, g_vals
            )
        elif vendor == "fortinet":
            names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_FG_SENSOR_NAME)
            if names:
                alarms = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_FG_SENSOR_ALARM)
                total, on_cnt, detail = mib.parse_fortinet_psu(names, alarms)
        elif vendor == "hpe":
            if ent_classes:
                errs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HH3C_ENT_ERR)
                if errs:
                    if ent_names is None:
                        ent_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_NAME)
                    total, on_cnt, detail = mib.parse_hpe_psu(ent_classes, errs, ent_descrs, ent_names)
            if total == 0:
                hp_psu = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HP_PSU_STATE)
                if hp_psu:
                    total, on_cnt, detail = mib.parse_hp_procurve_psu(hp_psu)
        elif vendor == "bdcom":
            vb = self._safe_get(sock, addr, pinned_ip, target, (mib.OID_BDCOM_PSU_STATUS,))
            total, on_cnt, detail = mib.parse_bdcom_psu(vb.get(mib.OID_BDCOM_PSU_STATUS))

        if total == 0 and ent_classes and any(mib._int_val(v, 0) == 6 for v in ent_classes.values()):
            ent_state_oper = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_STATE_OPER)
            if ent_state_oper:
                if ent_names is None:
                    ent_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_NAME)
                total, on_cnt, detail = mib.parse_entity_state_psu(ent_classes, ent_state_oper, ent_descrs, ent_names)
        return total, on_cnt, detail

    def _poll_cpu_list(self, sock, addr, pinned_ip: str, target, oids, mode: str = "max"):
        for oid in oids:
            if oid.endswith(".0"):
                vals = self._safe_get(sock, addr, pinned_ip, target, (oid,)).get(oid)
            else:
                vals = self._safe_walk(sock, addr, pinned_ip, target, oid)
            cpu = mib.parse_cpu_percent(vals, mode=mode)
            if cpu is not None:
                return cpu
        return None

    def _poll_cpu(self, sock, addr, pinned_ip: str, target, vendor: str):
        cpu = None
        zero_seen = None

        def _try_entity_table(oid: str):
            nonlocal zero_seen
            val = self._poll_cpu_list(sock, addr, pinned_ip, target, (oid,), mode="max")
            if val is not None and val > 0:
                return val
            if val == 0:
                zero_seen = 0
            return None

        if vendor == "cisco":
            cpu = self._poll_cpu_list(
                sock, addr, pinned_ip, target,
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
                cpu = self._poll_cpu_list(
                    sock, addr, pinned_ip, target,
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
        elif vendor == "fortinet":
            cpu = self._poll_cpu_list(sock, addr, pinned_ip, target, (mib.OID_FG_CPU,), mode="max")
            if cpu is None:
                cpu = self._poll_cpu_list(sock, addr, pinned_ip, target, (mib.OID_FG_PROC_CPU,), mode="avg")
        elif vendor == "hpe":
            cpu = _try_entity_table(mib.OID_HH3C_ENT_CPU)
            if cpu is None:
                cpu = self._poll_cpu_list(sock, addr, pinned_ip, target, (mib.OID_HP_SWITCH_CPU,), mode="max")
        elif vendor == "bdcom":
            cpu = self._poll_cpu_list(
                sock, addr, pinned_ip, target,
                (mib.OID_BDCOM_CPU_5M, mib.OID_BDCOM_CPU_1M, mib.OID_BDCOM_CPU_5S),
                mode="max",
            )
        elif vendor == "tplink":
            cpu = self._poll_cpu_list(
                sock, addr, pinned_ip, target,
                (mib.OID_TPLINK_CPU_5M, mib.OID_TPLINK_CPU_1M, mib.OID_TPLINK_CPU_5S),
                mode="max",
            )

        if cpu is None:
            cpu = self._poll_cpu_list(sock, addr, pinned_ip, target, (mib.OID_HR_CPU_LOAD,), mode="avg")
        if cpu is None:
            idle_vb = self._safe_get(sock, addr, pinned_ip, target, (mib.OID_UCD_CPU_IDLE,))
            cpu = mib.parse_cpu_idle(idle_vb.get(mib.OID_UCD_CPU_IDLE))
        if cpu is None:
            cpu = zero_seen
        return cpu

    def _poll_temperature(
        self, sock, addr, pinned_ip: str, target, vendor: str, ent_descrs: dict, ent_names: dict = None
    ) -> tuple:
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
                        ent_descrs,
                        c_t_sevs,
                        c_t_rels,
                        c_t_vals,
                        c_t_evals,
                        include_alert=True,
                    )
        elif vendor == "huawei":
            vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_ENT_TEMP)
            if vals:
                thresholds = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_ENT_TEMP_THRESH)
                temp_c, detail, temp_alert = mib.parse_huawei_temp(
                    vals, ent_descrs, thresholds, include_alert=True, ent_names=ent_names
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
                    vals, ent_descrs, include_alert=True, ent_names=ent_names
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
                    e_types, e_scales, e_precs, e_vals, e_stats, ent_descrs, include_alert=True
                )
        return temp_c, detail, temp_alert

    def poll_inventory(self, target) -> SnmpSnapshot:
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
            ent_models = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_MODEL) if ent_classes else {}
            ent_serials = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_SERIAL) if ent_classes else {}
            ent_soft = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_SOFT_REV) if ent_classes else {}
            ent_descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_DESCR) if ent_classes else {}
            ent_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_NAME) if ent_classes else {}
            chassis = mib.extract_entity_chassis(ent_classes, ent_models, ent_serials, ent_soft, ent_descrs)

            if_types = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_TYPE)
            if_opers = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_OPER_STATUS) if if_types else {}
            if_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_NAME) if if_types else {}
            if_descrs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_DESCR) if (if_types and not if_names) else {}
            port_count, ports_up = mib.summarize_ports(if_types, if_opers, if_names, if_descrs)

            vendor = mib.vendor_from_sysoid(sys_object_id)
            psu_total, psu_on, psu_detail = self._poll_psu(
                sock, addr, pinned_ip, target, vendor, ent_classes, ent_descrs, ent_names=ent_names
            )
            cpu_percent = self._poll_cpu(sock, addr, pinned_ip, target, vendor)
            temperature_c, temperature_detail, temp_alert = self._poll_temperature(
                sock, addr, pinned_ip, target, vendor, ent_descrs, ent_names=ent_names
            )

            os_version = chassis["os_version"] or mib.parse_os_from_sysdescr(sys_descr)
            model_name = chassis["model_name"]
            if mib.is_generic_model_name(model_name):
                model_name = mib.parse_model_from_sysdescr(sys_descr) or model_name
            return SnmpSnapshot(
                sys_name=sys_name,
                sys_descr=sys_descr,
                sys_object_id=sys_object_id,
                sys_location=sys_location,
                sys_contact=sys_contact,
                model_name=model_name,
                serial_number=chassis["serial_number"],
                os_version=os_version,
                uptime_cs=uptime_cs,
                port_count=port_count,
                ports_up=ports_up,
                psu_total=psu_total,
                psu_on=psu_on,
                psu_detail=psu_detail,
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

        def _walk_entity_map():
            nonlocal ent_meta
            if ent_meta is None:
                ent_meta = (
                    self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_DESCR),
                    self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_NAME),
                    self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_PHYSICAL_CONTAINED_IN),
                    self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_ALIAS_MAPPING),
                )
            return ent_meta

        if vendor == "cisco":
            c_types = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_TYPE)
            if c_types and any(mib._int_val(v, 0) in (14, 6) for v in c_types.values()):
                c_scales = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_SCALE)
                c_precs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_PREC)
                c_vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_VAL)
                c_stats = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_CISCO_SENSOR_STATUS)
                descrs, names, contained, aliases = _walk_entity_map()
                optical = mib.parse_entity_sensor_optical(
                    c_types, c_scales, c_precs, c_vals, c_stats, descrs, names, contained, aliases, interfaces
                )
        elif vendor == "huawei":
            hw_rx = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_OPTICAL_RX)
            hw_tx = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HW_OPTICAL_TX)
            if hw_rx or hw_tx:
                descrs, names, contained, aliases = _walk_entity_map()
                optical = mib.parse_huawei_optical(
                    hw_rx, hw_tx, descrs, names, contained, aliases, interfaces
                )
        elif vendor == "juniper":
            j_rx = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_JNX_DOM_RX)
            j_tx = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_JNX_DOM_TX)
            if j_rx or j_tx:
                optical = mib.parse_juniper_optical(j_rx, j_tx, interfaces)
        elif vendor == "mikrotik":
            mt_tx = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_MT_OPTICAL_TX)
            mt_rx = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_MT_OPTICAL_RX)
            if mt_tx or mt_rx:
                mt_names = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_MT_OPTICAL_NAME)
                optical = mib.parse_mikrotik_optical(mt_names, mt_tx, mt_rx, interfaces)
        elif vendor == "hpe":
            h_tx = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HH3C_OPTICAL_TX)
            h_rx = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_HH3C_OPTICAL_RX)
            if h_tx or h_rx:
                optical = mib.parse_hpe_optical(h_tx, h_rx, interfaces)

        if not optical:
            e_types = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_SENSOR_TYPE)
            if e_types and any(mib._int_val(v, 0) in (14, 6) for v in e_types.values()):
                e_scales = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_SENSOR_SCALE)
                e_precs = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_SENSOR_PREC)
                e_vals = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_SENSOR_VAL)
                e_stats = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_ENT_SENSOR_STATUS)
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

            if_descr = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_DESCR)
            if_name = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_NAME)
            if_alias = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_ALIAS)
            if_type = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_TYPE)
            if_mtu = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_MTU)
            if_speed = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_SPEED)
            if_high_speed = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_HIGH_SPEED)
            if_mac = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_PHYS_ADDR)
            if_admin = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_ADMIN_STATUS)
            if_oper = self._safe_walk(sock, addr, pinned_ip, target, mib.OID_IF_OPER_STATUS)

            interfaces = mib.parse_interfaces(
                {
                    "descr": if_descr,
                    "name": if_name,
                    "alias": if_alias,
                    "type": if_type,
                    "mtu": if_mtu,
                    "speed": if_speed,
                    "high_speed": if_high_speed,
                    "mac": if_mac,
                    "admin": if_admin,
                    "oper": if_oper,
                }
            )
            if interfaces:
                optical = self._poll_optical_power(sock, addr, pinned_ip, target, vendor, interfaces)
                if optical:
                    interfaces = mib.attach_optical_power(interfaces, optical)
            return interfaces, []
        finally:
            sock.close()
