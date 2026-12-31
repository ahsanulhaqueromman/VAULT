"""Monitoring - use cases: the Ping column and the Dashboard (backups per day, uptime, vendors, schedule, server
health, devices that need a look, recent changes, device logins and who is on a device right now).

The Dashboard only combines what other features know: devices through DeviceDirectory, backups through
BackupStats, the schedule through the Scheduling use cases, the Session Log through its use cases, and the server
through ServerHealth / PingMonitor / RadiusAccess. Times leave as datetimes; presentation formats them.
Presentation gets an instance from config/container.py.
"""
import logging
from datetime import datetime, timedelta

from domain.devices.vendors import get_vendor
from domain.backups import change_alert
from domain.monitoring import rules
from domain.scheduling import rules as schedule
from domain.shared.errors import ValidationError

logger = logging.getLogger("dbms")
CHANGED_DAYS = 7     # "Changed since the last backup": the Session Log changes of this many days (= last_changes)


def _vendor_group(device_type):
    return get_vendor(device_type).group


class DashboardUseCases:
    def __init__(self, devices, backups, health, pings, radius, cache, scheduling, session_log, clock, ping_seconds,
                 snmp=None):
        """clock() -> aware datetime in the project time zone."""
        self.devices, self.backups, self.health, self.pings, self.radius = devices, backups, health, pings, radius
        self.cache, self.scheduling, self.session_log = cache, scheduling, session_log
        self.clock, self.ping_seconds, self.snmp = clock, ping_seconds, snmp

    # ---------- the Ping column ----------
    def ping(self, ids=()):
        """{device id: {up, ms}}. No ids: the monitor's latest sweep (no new ping of the whole inventory).
        At most rules.PING_IDS_MAX ids per call, so one request cannot sweep the whole inventory on demand."""
        if len(ids) > rules.PING_IDS_MAX:
            raise ValidationError(f"Ping at most {rules.PING_IDS_MAX} devices at a time")
        return self.pings.ping(ids)

    def device_outage(self, device_id, *, snmp_failed, failed_since):
        """Prefer the monitor's current outage. A failed poll alone only describes SNMP."""
        now = self.clock()
        up, stamp = self.pings.device_state(device_id)
        if up is False:
            source = "ping"
            started = datetime.fromtimestamp(stamp, now.tzinfo) if stamp is not None else None
        elif snmp_failed:
            source, started = "snmp", failed_since
        else:
            return None
        if not started or started > now:
            return {"source": source, "since": None, "seconds": None}
        return {"source": source, "since": started, "seconds": int((now - started).total_seconds())}

    # ---------- Dashboard cards ----------
    def uptime(self, hours=24):
        """[{ts, total, up, avg_ms}] for the uptime chart, oldest first, at most rules.CHART_POINTS."""
        return [{"ts": ts, "total": total, "up": up, "avg_ms": avg}
                for ts, total, up, avg in rules.thin_out(self.pings.sweeps(hours))]

    def attention(self, latest=None):
        """Devices offline in the latest sweep (offline_count None while the monitor has no sweep yet), devices
        whose last backup failed, with the error, and how many wait for an automatic retry."""
        latest = self.pings.latest() if latest is None else latest
        offline, offline_count = [], None
        if latest:
            down = sorted(int(k) for k, r in latest.items() if not (r or {}).get("up"))
            if down:
                quiet = self.devices.maintenance_ids()
                down = [pk for pk in down if pk not in quiet]
            down_devs = self.devices.devices_with_pks(down) if down else []
            offline_count = len(down_devs)
            if down_devs:
                fails, since, now = self.pings.fail_sweeps(), self.pings.down_since(), self.clock()
                # Prefer the actual transition time. Older caches may only have the failed sweep count.
                for d in down_devs:
                    if d.id in since:
                        started = datetime.fromtimestamp(since[d.id], now.tzinfo)
                        duration = max(0, int((now - started).total_seconds()))
                    else:
                        duration = rules.down_for(fails.get(d.id, 0), self.ping_seconds)
                        started = now - timedelta(seconds=duration) if duration else None
                    offline.append({"id": d.id, "name": d.name, "ip": d.ip, "down_s": duration, "ts": started})
                offline.sort(key=lambda r: (r["ts"] is not None, r["ts"], r["id"]), reverse=True)
                offline = offline[:rules.SHOW]
        failing = self.devices.failing_devices()
        shown = failing[:rules.SHOW]
        why = self.backups.last_failure_messages([d["ip"] for d in shown])
        failed = [{"id": d["id"], "name": d["name"], "ip": d["ip"], "ts": d["last_run"],
                   "message": (why.get(d["ip"]) or "")[:160]} for d in shown]
        return {"limit": rules.SHOW, "offline": offline, "offline_count": offline_count,
                "failed": failed, "failed_count": len(failing),
                "retry_count": self.backups.retry_count(), "hardware": self.hardware_alarms(),
                "review": self.changes_to_review(), "reboots": self.snmp_reboots(),
                "snmp_health": self.snmp_health()}

    def snmp_health(self):
        """Devices with SNMP PSU faults, high CPU utilization or high temperature; None when unavailable."""
        if self.snmp is None:
            return None
        try:
            return self.snmp.open_health_alerts(rules.SHOW, newest_first=True)
        except Exception:
            logger.info("Dashboard: SNMP PSU/CPU health unavailable", exc_info=True)
            return None

    def snmp_overview(self):
        """Fleet-wide SNMPv2c PSU, CPU, temperature and physical port summary; None when unavailable."""
        if self.snmp is None:
            return None
        try:
            return self.snmp.fleet_overview(rules.SHOW)
        except Exception:
            logger.info("Dashboard: SNMP fleet overview unavailable", exc_info=True)
            return None

    def snmp_reboots(self):
        """Devices whose SNMP sysUpTime dropped unexpectedly; None when unavailable."""
        if self.snmp is None:
            return None
        try:
            return self.snmp.open_reboots(rules.SHOW)
        except Exception:
            logger.info("Dashboard: SNMP reboots unavailable", exc_info=True)
            return None

    def hardware_alarms(self):
        """Open power supply, fan, temperature and CPU alarms from the devices' syslog; device_id links one to its
        device when it is in Device Inventory (id stays the alarm's). None when they cannot be read."""
        try:
            data = self.session_log.hardware_alarms(rules.SHOW)
        except Exception:
            logger.info("Dashboard: hardware alarms unavailable", exc_info=True)
            return None
        ids = {d.ip: d.id for d in self.devices.devices_with_ips({r["device_ip"] for r in data["rows"]})}
        return {"count": data["count"], "rows": [{**r, "device_id": ids.get(r["device_ip"])} for r in data["rows"]]}

    def changes_to_review(self):
        """Saved configuration changes nobody has reviewed yet (newest first), each with its device id and what
        changed; None when they cannot be read."""
        try:
            rows, total = self.backups.changes_to_review(rules.SHOW)
        except Exception:
            logger.info("Dashboard: changes to review unavailable", exc_info=True)
            return None
        ids = {d.ip: d.id for d in self.devices.devices_with_ips({r["ip"] for r in rows})}
        return {"count": total, "rows": [{**r, "device_id": ids.get(r["ip"]),
                                          "what": change_alert.what(r["added"], r["removed"])} for r in rows]}

    def break_glass(self):
        """Device logins that did not go through RADIUS (a local account), not yet acknowledged; device_id links one
        to its device. None when they cannot be read."""
        try:
            data = self.session_log.break_glass(rules.SHOW, separate_users=rules.SEPARATE_LOCAL_ACCOUNTS)
        except Exception:
            logger.info("Dashboard: break-glass logins unavailable", exc_info=True)
            return None
        groups = (data, data["separate"])
        ips = {r["device_ip"] for group in groups for r in group["rows"]}
        ids = {d.ip: d.id for d in self.devices.devices_with_ips(ips)}
        for group in groups:
            group["rows"] = [{**r, "device_id": ids.get(r["device_ip"])} for r in group["rows"]]
        return data

    def recent_changes(self):
        """The newest saved configuration changes, linked to their device when it still exists."""
        rows = self.backups.recent_changes(rules.SHOW)
        ids = {d.ip: d.id for d in self.devices.devices_with_ips({r["ip"] for r in rows})}
        return [{**r, "id": ids.get(r["ip"])} for r in rows]

    def backup_age(self, storage_available=True):
        """Keep collection recency separate from verification. No cached green recovery counts."""
        inventory = self.devices.backup_inventory()
        devices = [(d.id, d.name, d.ip) for d in inventory if getattr(d, "backup_enabled", True)]
        now = self.clock()
        try:
            points = self.backups.recovery_points()
        except Exception:
            logger.exception("Dashboard: recovery records unavailable")
            points = {}
        # A collection belongs to a device at a specific address. An IP-only
        # log can belong to a previous owner, even immediately after an edit.
        collected = {ip: point["collected_at"] for device_id, _, ip in devices
                     if (point := points.get(device_id)) and point["ip"] == ip}
        age = rules.backup_age(devices, collected, now)
        age["paused"] = len(inventory) - len(devices)
        age["recovery"] = rules.recovery_summary(devices, points if storage_available else {}, now)
        return age

    def response_times(self, latest=None):
        """Median and slowest ping replies of the last sweep (None before the first sweep)."""
        rt = rules.response_times(self.pings.latest() if latest is None else latest)
        if rt and rt["slowest"]:
            by_id = {d.id: d for d in self.devices.devices_with_pks([i for i, _ in rt["slowest"]])}
            rt["slowest"] = [{"id": i, "name": by_id[i].name, "ip": by_id[i].ip, "ms": ms}
                             for i, ms in rt["slowest"] if i in by_id]
        return rt

    def unsaved_changes(self):
        """Devices changed (Session Log, last 7 days) after their last good backup; None when it cannot be read."""
        try:
            changes = self.session_log.last_changes()
            # not the 2-minute cache: a device just backed up must leave the list at once
            good = self.backups.newest_good(list(changes)) if changes else {}
            rows = rules.changed_after_backup(changes, good)
            if rows:
                # real changes only, as backup on change counts them: a save, the lines it writes itself and the
                # answer to its prompt after the last backup leave nothing to back up
                since = self.clock() - timedelta(days=CHANGED_DAYS)
                ips = {r["ip"] for r in rows}
                real, _saved, _autosave = self.session_log.change_state(since, ips)
                real_users = (self.session_log.real_change_users(since, ips)
                              if hasattr(self.session_log, "real_change_users") else {})
                rows = sorted(({**r, "ts": real[r["ip"]][-1], "user": real_users.get(r["ip"], r["user"])}
                               for r in rows
                               if real.get(r["ip"]) and (good.get(r["ip"]) is None or real[r["ip"]][-1] > good[r["ip"]])),
                              key=lambda r: r["ts"], reverse=True)
        except Exception:
            logger.info("Dashboard: Session Log changes unavailable", exc_info=True)
            return None
        ids = {d.ip: d for d in self.devices.devices_with_ips({r["ip"] for r in rows[:rules.SHOW]})}
        plans = self._change_backup_plans({r["ip"] for r in rows[:rules.SHOW] if r["ip"] in ids}, good)
        return {"count": len(rows),
                "rows": [{**r, "id": ids[r["ip"]].id if r["ip"] in ids else None,
                          "name": ids[r["ip"]].name if r["ip"] in ids else "", "backup": plans.get(r["ip"])}
                         for r in rows[:rules.SHOW]]}

    def _change_backup_plans(self, ips, good):
        """{ip: {"at", "in_s", "why"}}: when backup-on-change backs up each changed device (only while the switch is
        on, and only devices in Device Inventory); {} when off or unreadable. in_s 0 = due now (next minute's tick,
        or after the backup job that is running); why "running": in the change backup job running now."""
        values = self.scheduling.current()
        if not ips or values.get("change_backup") != "1":
            return {}
        try:
            now = self.clock()
            since = float(values.get("change_backup_since") or 0)
            start = max(since, now.timestamp() - schedule.CHANGE_LOOKBACK_S)
            real, saved, _autosave = self.session_log.change_state(datetime.fromtimestamp(start, now.tzinfo), ips=ips)
            tried = self.scheduling.change_backup_tried()
            last_job = float(values.get("change_backup_last") or 0)
            running = bool(last_job) and self.backups.job_is_running()
            out = {}
            for ip in ips:
                plan = schedule.change_backup_plan(
                    [t.timestamp() for t in real.get(ip, [])], good[ip].timestamp() if good.get(ip) else None,
                    tried.get(ip), saved[ip].timestamp() if saved.get(ip) else None, now.timestamp(), since)
                if plan and plan["why"] == "retry" and running and tried.get(ip) == last_job:
                    out[ip] = {"at": now, "in_s": 0, "why": "running"}     # being backed up, not failed
                elif plan:
                    out[ip] = {"at": datetime.fromtimestamp(plan["due"], now.tzinfo),
                               "in_s": max(0, int(plan["due"] - now.timestamp())), "why": plan["why"]}
            return out
        except Exception:
            logger.info("Dashboard: backup-on-change times unavailable", exc_info=True)
            return {}

    def device_access(self):
        """Device logins through RADIUS in the last 24 hours and logins outside a user's allowed devices; None when
        RADIUS cannot be read (the card is hidden). Read once a minute."""
        def compute():
            try:
                return self.radius.summary(24)
            except Exception:
                logger.info("Dashboard: RADIUS login summary unavailable", exc_info=True)
                return {}
        return self.cache.remember("dash-access", 60, compute) or None

    def active_sessions(self):
        """Who is signed in to a device right now (Session Log: no logout, recent activity); None when it cannot
        be read. Read at most every 5 s (the card asks every 10 s)."""
        def compute():
            try:
                now = self.clock()
                live = self.session_log.active_sessions()
                shown = live[:rules.SHOW]
                ids = {d.ip: d.id for d in self.devices.devices_with_ips({s["device_ip"] for s in shown})}
                rows = [{"key": s["key"], "user": s["username"], "device": s["device"], "ip": s["device_ip"],
                         "id": ids.get(s["device_ip"]), "from": s["source_ip"], "since": s["start"] or s["last"],
                         "for_s": max(0, int((now - (s["start"] or s["last"])).total_seconds())), "last": s["last"],
                         "commands": s["commands"], "changes": s["changes"]} for s in shown]
                return {"count": len(live), "users": len({s["username"].casefold() for s in live}),
                        "devices": len({s["device_ip"] for s in live}), "rows": rows}
            except Exception:
                logger.info("Dashboard: active sessions unavailable", exc_info=True)
                return {}
        return self.cache.remember("dash-ssh", 5, compute) or None

    def syslog_receiver(self):
        st = self.session_log.receiver_status()
        return {"running": st["running"], "seen": st.get("seen", False), "heartbeat": st.get("heartbeat")}

    def dashboard(self, show_internals):
        """Every Dashboard number. show_internals=False (non-administrators) hides the database engine and name,
        the syslog receiver, device logins, active sessions, who changed a device and logins without RADIUS."""
        self.backups.close_stale_jobs()
        today = self.clock().date()
        per_day = self.backups.results_per_day([today - timedelta(days=i) for i in range(13, -1, -1)])
        vendors, status, total = rules.inventory_counts(self.devices.type_and_status(), _vendor_group)
        values = self.scheduling.current()
        db = self.health.database()
        health = {"disk": rules.disk_summary(self.health.disk_usage()), "database_bytes": db["bytes"],
                  "database_engine": db["engine"] if show_internals else "Database",
                  "database_name": db["name"] if show_internals else "",
                  "backup_dir_exists": self.health.backup_dir_exists(),
                  "retention_months": schedule.retention_months(values["log_retention_months"]),
                  "syslog": self.syslog_receiver() if show_internals else None}
        latest_pings = self.pings.latest()
        return {"days": [{"d": k, **v} for k, v in per_day.items()], "ping": self.uptime(), "status": status,
                "vendors": vendors, "total": total, "sched_on": values["sched_on"] == "1",
                "change_on": values.get("change_backup") == "1", "change_wait_min": schedule.CHANGE_QUIET_S // 60,
                "next_run": schedule.next_run(values, self.clock()), "ping_seconds": self.ping_seconds, "slow_ms": rules.SLOW_MS,
                "job_running": self.backups.job_is_running(), "health": health, "last_job": self.backups.last_job(),
                "attention": self.attention(latest=latest_pings), "changes": self.recent_changes(),
                "snmp": self.snmp_overview(),
                "access": self.device_access() if show_internals else None,
                "ssh": self.active_sessions() if show_internals else None,
                "age": self.backup_age(health["backup_dir_exists"]), "rtt": self.response_times(latest=latest_pings),
                "unsaved": self.unsaved_changes() if show_internals else None,
                "break_glass": self.break_glass() if show_internals else None}
