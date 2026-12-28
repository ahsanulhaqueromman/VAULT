"""Backups - use cases: Back up now and Stop, the running job, Backup Jobs, Activity Logs and the audit trail,
the top-bar notifications, the saved versions (view, compare, download, delete) and the reports.

The rules are domain/backups/rules.py and secret_masking.py; the files, jobs and reports come through the
ports in domain/backups/ports.py. The views record who did what (presentation/shared/audit.py) and turn
datetimes into text. Presentation gets an instance from config/container.py.

`masked` = hide passwords, keys and SNMP communities inside saved configurations (everyone but administrators).
"""
import logging
import time

from domain.backups import config_search, ip_search, rules, secret_masking
from application.backups.ip_search import IpSearchSessions
from domain.shared.errors import Conflict, NotFound, Unavailable, ValidationError

logger = logging.getLogger("dbms")


class BackupUseCases:
    def __init__(self, queries, actions, jobs, reports, summary, audit, radius, clock, alarms=None, pings=None,
                 snmp=None):
        """alarms: the Session Log use cases (alarm_notices()); pings: PingMonitor (offline_alerts())."""
        self.queries, self.actions, self.jobs = queries, actions, jobs
        self.reports, self.summary, self.audit, self.radius, self.clock = reports, summary, audit, radius, clock
        self.alarms = alarms
        self.pings = pings
        self.snmp = snmp
        self.ip_search_sessions = IpSearchSessions(queries)

    # ---------- jobs ----------
    def start(self, ids, force_ssh, started_by):
        """Back up the chosen devices (every device when none are chosen) -> (job id, device count)."""
        return self.actions.start_manual_backup(rules.device_ids(ids), force_ssh is True, started_by)

    def start_reduced(self, ids, confirmation, actor):
        """Administrator approval applies only to this address and one manual collection."""
        from domain.shared.errors import PermissionDenied, ValidationError

        if not actor.is_admin or not actor.id:
            raise PermissionDenied("Only an administrator can approve a reduced configuration")
        ids = rules.device_ids(ids)
        if len(ids) != 1 or ids[0] <= 0 or not isinstance(confirmation, str) or not confirmation.strip():
            raise ValidationError("Select one device and confirm its management address")
        return self.actions.start_manual_backup(ids, False, actor.username, confirmed_address=confirmation)

    def stop(self):
        """Stop the running backup (devices that have not started are skipped) -> its job id."""
        return self.actions.stop_backup()

    def running(self):
        return self.jobs.running_job()

    def progress(self, job_id):
        return self.queries.job_progress(job_id)

    def history(self, limit=None):
        return self.queries.job_history(rules.limit(limit, 200, 200))

    # ---------- Activity Logs, audit trail, notifications ----------
    def logs(self, status, period, q, limit=None):
        return self.queries.log_rows(status, period, q, rules.limit(limit, 1000, 5000))

    def log_summary(self, status, period, q):
        return self.queries.log_summary(status, period, q)

    def audit_trail(self, limit=None):
        """Every administrative action, the panel's own and the RADIUS pages', newest first ("when" is a
        datetime). With the RADIUS database down the panel's own are still shown."""
        return self.audit_page(limit)["rows"]

    def audit_page(self, limit=None):
        """Read one extra row per source to distinguish an exact fit from a capped history."""
        limit = rules.limit(limit, 200, 1000)
        partial = False
        try:
            radius = self.radius.admin_events(limit + 1)
        except Unavailable:
            logger.warning("Audit trail: the RADIUS changes could not be read; showing the panel's own only")
            partial = True
            radius = []
        merged = rules.audit_trail(self.audit.recent(limit + 1), radius, limit + 1)
        return {"rows": merged[:limit], "partial": partial, "truncated": len(merged) > limit, "limit": limit}

    def alerts(self):
        return self.queries.alerts()

    def notifications(self, show_radius):
        """Top-bar notifications: backup, device and hardware problems for everyone, RADIUS ones for
        administrators; "ringing": the hardware alarms that ring in the browser until silenced (alarms.ringing)."""
        items, ringing = list(self.queries.notifications()), {"sound": False, "rows": []}
        if self.alarms is not None:
            try:
                items.extend(self.alarms.alarm_notices())
                ringing = self.alarms.ringing()
            except Exception:                   # alarms unreadable: the backup ones are still shown
                logger.warning("Notifications: hardware alarms could not be read", exc_info=True)
        if show_radius and self.alarms is not None:
            try:
                bg = self.alarms.break_glass_notice()
                if bg:
                    items.append(bg)
            except Exception:
                logger.warning("Notifications: break-glass logins could not be read", exc_info=True)
        if show_radius:
            try:
                status, violations = self.radius.limit_diagnostic()
            except Exception:                   # RADIUS down or unreadable: the backup ones are still shown
                logger.warning("Notifications: RADIUS device limits could not be read", exc_info=True)
                status, violations = "unavailable", []
            notice = rules.limit_notice(violations)
            if notice:
                items.append(notice)
            if status not in ("checked", "not_applicable"):
                items.append({"key": "radius-diagnostic-unavailable", "severity": "warning", "icon": "shield",
                              "title": "RADIUS device limits could not be checked",
                              "detail": "Device login log lacks NAS addresses." if status == "unsupported" else
                                        "RADIUS diagnostic unavailable; absence of alerts does not confirm compliance.",
                              "page": "radius-users"})
        offline = {"sound": False, "seq": 0, "events": []}
        if self.pings is not None:
            try:
                state = self.pings.offline_alerts() or {}
                if state.get("notice"):
                    items.append(state["notice"])
                offline = {
                    "sound": bool(state.get("sound")),
                    "seq": int(state.get("seq") or 0),
                    "events": list(state.get("events") or []),
                }
            except Exception:
                # A missing sequence leaves the browser's last confirmed cursor intact.
                offline["seq"] = None
                items.append({"key": "ping-state-unavailable", "severity": "warning", "icon": "offline",
                              "title": "Device monitoring status unavailable",
                              "detail": "Offline devices cannot be verified right now. Refresh to retry.",
                              "page": "devices"})
                logger.warning("Notifications: device ping state could not be read", exc_info=True)
        if self.snmp is not None:
            try:
                h_notice = self.snmp.health_notice()
                if h_notice:
                    items.append(h_notice)
                notice = self.snmp.reboot_notice()
                if notice:
                    items.append(notice)
            except Exception:
                logger.warning("Notifications: SNMP alerts could not be read", exc_info=True)
        return {"items": rules.by_severity(items), "ringing": ringing, "offline": offline}

    # ---------- saved versions ----------
    def overview(self):
        return self.queries.backup_overview()

    def versions(self, device):
        return self.queries.folder_versions(device)

    def tree(self, device_id):
        return self.queries.device_tree(device_id)

    def verify(self, device, filename):
        status, message = self.queries.verify_version(device, filename)
        return {"status": status, "message": message}

    def text(self, device, filename, masked):
        return self.queries.version_text(device, filename, masked)

    def download(self, device, filename, masked):
        """Authorized export: masked text or original decrypted bytes (never the storage envelope)."""
        path = self.queries.version_path(device, filename)
        if masked:
            return "text", path.name, self.queries.version_text(device, filename, True)
        return "bytes", path.name, self.queries.version_bytes(device, filename)

    def diff(self, device, a, b, masked):
        if not a or not b:
            raise ValidationError("Two backup versions are required")
        return self.queries.version_diff(device, a, b, masked)

    def search_configs(self, query, masked, seconds=20):
        """Devices whose saved configuration has a line with every piece of `query`
        (domain/backups/config_search.py). Each device is searched newest version first: the newest version that
        matches is shown (newest=True when it is the device's newest configuration; otherwise the text is only
        in an older one). {query, terms, searched, versions, matched, in_newest, lines, rows, more, partial}:
        searched counts devices, versions the configurations read. Each row: device (folder), file, time, newest,
        count and the first matching lines [{n, text}]; devices that match in the newest configuration come
        first. Stops after `seconds` (partial=True) so a very large inventory never ties up the server."""
        pieces = config_search.terms(query)
        newest_rows, older_rows, seen, found, versions, matched, in_newest, lines, partial = (
            [], [], set(), set(), 0, 0, 0, 0, False
        )
        end = time.monotonic() + seconds
        for device, info, text in self.queries.all_configs(masked, skip=found):
            if time.monotonic() > end:
                partial = True
                break
            seen.add(device)
            versions += 1
            count, shown = config_search.find_lines(text, pieces)
            if not count:
                continue
            found.add(device)                          # its older versions are not read
            matched += 1
            is_newest = bool(info.get("newest"))
            in_newest += is_newest
            lines += count
            entry = {"device": device, "file": info["file"], "time": info["time"],
                     "newest": is_newest, "count": count,
                     "lines": [{"n": n, "text": t} for n, t in shown]}
            bucket = newest_rows if is_newest else older_rows
            if len(bucket) < config_search.MAX_DEVICES:
                bucket.append(entry)
        rows = (newest_rows + older_rows)[:config_search.MAX_DEVICES]
        return {"query": " ".join(str(query).split()), "terms": pieces, "searched": len(seen), "versions": versions,
                "matched": matched, "in_newest": in_newest, "lines": lines, "rows": rows,
                "more": matched - len(rows), "partial": partial}

    def search_ips(self, **params):
        return self.ip_search_sessions.request(**params)

    def duplicate_audit(self, *, masked, page=1, size=10, group=None, generation=None):
        import re
        try:page,size=int(page),int(size)
        except (TypeError,ValueError):
            raise ValidationError("Invalid duplicate audit page")
        if not 1<=page<=50_000 or size not in (10,25,50):
            raise ValidationError("Invalid duplicate audit page")
        if group is not None and (not isinstance(group,str) or not re.fullmatch(r"[0-9a-f]{64}",group)):
            raise ValidationError("Invalid duplicate audit group")
        if generation is not None and (not isinstance(generation,str) or not re.fullmatch(r"[0-9a-f]{24}",generation)):
            raise ValidationError("Invalid duplicate audit generation")
        return self.queries.duplicate_audit(masked=masked,page=page,size=size,group=group,generation=generation)

    def suggest_ips(self, query):
        # While typing an IPv6 prefix, use each completed group as 16 bits.
        # The full search still requires a valid address or CIDR.
        text=str(query or "").strip()
        if ":" in text and "::" not in text and "/" not in text:
            prefix=text.removesuffix(":")
            groups=prefix.split(":")
            if 1<=len(groups)<8 and all(group and len(group)<=4 for group in groups):
                query=f"{prefix}::/{16*len(groups)}"
        return self.queries.suggest_ips(ip_search.parse_query(query,"auto"))

    def verified_line_text(self, device, filename, masked, line, digest):
        try:
            number=int(line)
        except (TypeError,ValueError):
            raise ValidationError("Invalid backup line")
        if number<1 or not isinstance(digest,str) or len(digest)!=64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValidationError("Invalid backup line verification")
        original=self.queries.version_text(device,filename,False)
        displayed=secret_masking.mask(original) if masked else original
        lines=displayed.split("\n")
        if number>len(lines) or ip_search.line_digest(lines[number-1])!=digest:
            raise Conflict("The searched backup line changed or cannot be verified; run the search again")
        return original

    def zip_selected(self, names, every_version, masked):
        """(zip, file count) of the chosen devices: the newest version of each, or every version."""
        return self.queries.zip_selected(rules.names(names), bool(every_version), masked)

    def zip_all(self, masked):
        return self.queries.zip_all_latest(masked)

    def delete_version(self, device, filename):
        self.actions.delete_version(device, filename)

    def delete_device(self, device):
        """-> (folder name, files deleted)."""
        return self.actions.delete_device_backups(device)

    def delete_selected(self, names):
        """-> (folders, files deleted)."""
        return self.actions.delete_selected_backups(rules.names(names))

    def review_change(self, change_id, username):
        """Mark one configuration change reviewed -> {ip, name, file}; NotFound when it is not open."""
        done = self.actions.review_change(change_id, username)
        if done is None:
            raise NotFound("That change is reviewed already")
        return done

    def review_all_changes(self, username):
        return self.actions.review_all_changes(username)

    def delete_all(self):
        return self.actions.delete_all_backups()

    # ---------- reports ----------
    def change_report(self, months, from_month, to_month, can_read, masked):
        """What changed in the last 1, 3, 6 or 12 months, or in a month range; the configuration lines only for
        people who may read configurations (rules.protect_previews)."""
        window = rules.report_window(months, from_month, to_month, self.clock())
        return rules.protect_previews(self.reports.change_report(**window), can_read, masked)

    def summary_pdf(self, period, show_users=True):
        """(pdf, file name) of the weekly or monthly summary. show_users=False (everyone but administrators)
        leaves out the names of the RADIUS users who logged in: the RADIUS pages are for administrators only."""
        return self.summary.build_pdf(rules.summary_period(period), show_users=bool(show_users))

    def compliance_rows(self):
        return self.queries.compliance_rows()
