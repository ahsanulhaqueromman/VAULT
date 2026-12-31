"""RADIUS - use cases: RADIUS users (who may log in on the network devices, at which level, on which devices),
NAS Clients (the devices FreeRADIUS answers), showing one shared secret, and Authentication Audit.

Every change writes a line to RADIUS's own audit log (shown in Activity Logs beside the panel's own). The form
rules are domain/radius/rules.py; the FreeRADIUS database comes through the RadiusDirectory and RadiusAdmin
ports; the From column of Authentication Audit comes from the Session Log use cases. Presentation gets an
instance from config/container.py.
"""
from domain.radius import rules
from domain.shared.errors import Conflict, NotFound, ValidationError


class RadiusUseCases:
    def __init__(self, directory, admin, session_log):
        self.directory, self.admin, self.session_log = directory, admin, session_log

    # ---------- RADIUS users ----------
    def users_page(self, query="", *, level="", paging=None):
        if paging:
            users, meta = self.directory.paged_users(query.strip(), level, paging)
        else:
            users = self.directory.list_users((query or "").strip())
        limits, violations = self.directory.limit_diagnostic()
        deactivation, accepted = self.directory.deactivation_diagnostic()
        return {**({"pagination": meta} if paging else {}), "users": users, "levels": rules.LEVELS,
                "devices": self.directory.selectable_devices(), "roles": self.directory.distinct_roles(),
                "limit_violations": violations, "disabled_accepted": accepted,
                "diagnostics": {"limit_violations": limits, "disabled_accepted": deactivation}}

    def _pickable(self):
        return {d["ip"] for d in self.directory.selectable_devices() if d["single"]}

    def create_user(self, actor, ip, data):
        """Add a RADIUS user: name, password, level and - optionally - the devices / device groups they may use."""
        username = rules.username(rules.text(data, "username", 64))
        password, level = rules.password(data, required=True), rules.level(data)
        devices, groups = rules.devices(data, self._pickable()), rules.device_groups(data)
        if self.directory.user_exists(username):
            raise Conflict("A RADIUS user with this name already exists", field="username")
        mode = rules.access_mode(data, devices, groups)
        allow_all = mode == "all"
        self.admin.create_user(username, password, level, devices, groups, allow_all=allow_all)
        self.admin.audit(actor, "user.create", username, f"{level}; {rules.scope(devices, groups, allow_all=allow_all)}", ip)
        return {"username": username, "level": level, "devices": devices, "types": groups, "access_mode": mode}

    def _existing(self, username):
        if hasattr(self.directory, "canonical_username"):
            stored = self.directory.canonical_username(username)
            if stored is None:
                raise NotFound("RADIUS user not found")
            return stored
        if not self.directory.user_exists(username):
            raise NotFound("RADIUS user not found")
        return username

    def update_user(self, actor, ip, username, data):
        """Preserve grants on edits that omit devices, types and access_mode."""
        username = self._existing(username)
        level, password = rules.level(data), rules.password(data, required=False)
        access = "devices" in data or "types" in data or "access_mode" in data
        allow_all = False
        if access:
            current = self.directory.access_of(username) if ("devices" in data) != ("types" in data) else {}
            devices = (rules.devices(data, self._pickable()) if "devices" in data
                       else list(current.get("devices") or ()))
            groups = (rules.device_groups(data) if "types" in data
                      else list(current.get("types") or ()))
            allow_all = rules.access_mode(data, devices, groups) == "all"
        else:
            devices = groups = None
        self.admin.update_user(username, level, password or None, devices, groups, allow_all=allow_all)
        detail = level + (f"; {rules.scope(devices, groups, allow_all=allow_all)}" if access else "") + (" +password" if password else "")
        self.admin.audit(actor, "user.update", username, detail, ip)
        return {"username": username, "level": level}

    def set_active(self, actor, ip, username, data):
        """Deactivate ({"active": false}) or activate ({"active": true}) a user. A deactivated user cannot log in
        to any device; the password, level and devices are kept, so activating gives the same access back."""
        username = self._existing(username)
        active = data.get("active")
        if not isinstance(active, bool):
            raise ValidationError("Send active: true or false", field="active")
        self.admin.set_user_active(username, active)
        self.admin.audit(actor, "user.enable" if active else "user.disable", username, "", ip)
        return {"username": username, "active": active}

    def delete_user(self, actor, ip, username):
        username = self._existing(username)
        self.admin.delete_user(username)
        self.admin.audit(actor, "user.delete", username, "", ip)

    # ---------- NAS Clients ----------
    def nas_page(self, *, query="", paging=None, check=""):
        """The NAS Clients list without shared secrets (one is sent only when asked for: nas_secret)."""
        extra = {}
        if paging:
            devices, extra["pagination"] = self.directory.paged_nas(query.strip(), paging)
            if check:
                extra["already_registered"] = self.directory.nas_exists(check)
        else:
            devices = self.directory.nas_rows()
        return {**extra, "devices": devices, "vendors": [{"key": k, "label": v} for k, v in rules.VENDORS],
                "roles": self.directory.distinct_roles(), "reload_ok": self.admin.reload_permission_ok()}

    def add_nas(self, actor, ip, data):
        """Add one device or several ("nasname" and "name" may be comma-separated lists in the same order).
        Conflict when nothing could be added (all already there or listed twice)."""
        result = self.admin.add_nas_devices(
            rules.text(data, "nasname", 6000), rules.text(data, "name", 8000), data.get("vendor", ""),
            rules.text(data, "secret", 60), rules.text(data, "description", 200),
            rules.text(data, "role", rules.ROLE_MAX_LEN))
        for d in result["added"]:
            self.admin.audit(actor, "nas.create", d["nasname"], data.get("vendor", ""), ip)
        if not result["added"]:
            reasons = "; ".join(f"{x['nasname']}: {x['reason']}" for x in result["skipped"][:5])
            raise Conflict(f"Nothing was added. {reasons}")
        return {**result, "id": result["added"][0]["id"]}

    def change_nas(self, actor, ip, pk, data):
        """Change the vendor and / or the device group; either may be sent on its own. The vendor takes effect on
        the next login (the FreeRADIUS policies read nas.type on every request); the group is VAULT's own."""
        device = self.directory.get_nas(pk)
        vendor = rules.vendor(data.get("vendor", "")) if "vendor" in data else None
        raw_role = rules.text(data, "role", rules.ROLE_MAX_LEN) if "role" in data else None
        if vendor is None and raw_role is None:
            raise ValidationError("Nothing to change")
        changed = []
        if vendor is not None:
            self.admin.update_nas_type(device, vendor)
            changed.append(f"type {device.type} -> {vendor}")
        if raw_role is not None:
            role = self.admin.update_nas_role(device, raw_role)
            changed.append(f"role -> {role}")
        self.admin.audit(actor, "nas.update", device.nasname, "; ".join(changed), ip)

    def delete_nas(self, actor, ip, pk):
        """Remove a device and restart FreeRADIUS so its access stops at once. True when the restart worked."""
        device = self.directory.get_nas(pk)
        restarted = self.admin.delete_nas(device)     # audited only once the NAS is really gone
        self.admin.audit(actor, "nas.delete", device.nasname, "", ip)
        return restarted

    def nas_secret(self, actor, ip, pk):
        """One shared secret, for an administrator who asked for it; the request is audited."""
        device = self.directory.get_nas(pk)
        self.admin.audit(actor, "nas.secret.view", device.nasname, "", ip)
        return device.secret

    # ---------- Authentication Audit ----------
    def audit_page(self, q="", since=None, until=None, hours=24, result="", page=1, size=10, anchor=None):
        """One page of device logins; the summary still covers the whole selected period."""
        def number(value, fallback):
            try:
                return int(value)
            except (TypeError, ValueError, OverflowError):
                return fallback

        page = max(1, min(number(page, 1), 2147483647))
        size = number(size, 10)
        size = size if size in (10, 50, 100) else 10
        anchor = number(anchor, None)
        if anchor is not None and not 0 <= anchor <= 9223372036854775807:
            anchor = None
        logins, logging_on, pagination = self.directory.paged_logins(
            q=q, since=since, until=until, result=result if result in ("accept", "reject") else "",
            page=page, size=size, anchor=anchor)
        self.session_log.fill_login_sources(logins)
        return {"logins": logins, "device_logging": logging_on, "pagination": pagination,
                "summary": self.directory.login_summary(hours or 24, since=since, until=until)}
