"""Session Log - ports: the syslog events VAULT stores, and the FreeRADIUS data they are joined with.
Infrastructure implements them; a source that cannot be read raises domain.shared.errors.Unavailable."""
from typing import Callable, Iterable, Optional, Protocol


class SessionLogStore(Protocol):
    # {"totals", "events" (newest first, at most limit), "top_changers"}; q also matches device names (name_of)
    def history(self, since, until, q: str, kind: str, limit: int, name_of: Callable) -> dict: ...

    # [{"id", "ts", "username", "device_ip", "kind", "command", "result", "source_ip"}], oldest first: the newest
    # `limit` events from `since` (to `until`), of one user / one device when given
    def session_events(self, since, until, user: str, device: str, limit: int) -> list: ...

    def last_changes(self, since) -> dict: ...               # {device ip: (time, username) of its newest change}

    # (real {ip: [change times]}, saved {ip: time a save covers}, autosave {ip}) - syslog_parsers.change_state
    def change_state(self, since, ips=None) -> tuple: ...

    def save_reporters(self, since) -> set: ...              # addresses that reported a configuration save

    def syslog_devices(self) -> set: ...                     # addresses that ever sent syslog

    def hostnames(self) -> dict: ...                         # {ip: host name the device sends in syslog}

    def receiver_state(self) -> Optional[dict]: ...          # heartbeat, port, rejected, rejected_at, ... or None

    def syslog_sources(self, limit: int) -> list: ...        # [{ip, first_seen, last_seen, received, ...}] newest

    def dismiss_note(self, note: str) -> bool: ...

    # open hardware alarms, newest first: ([{id, device_ip, kind, part, text, first_at, last_at, count}], total);
    # ([], 0) while System Settings > Hardware alarms is off
    def open_alarms(self, limit: Optional[int]) -> tuple: ...

    def dismiss_alarm(self, alarm_id: int, username: str) -> Optional[dict]: ...   # {device_ip, kind, part} or None

    def alarm_sound_on(self) -> bool: ...                       # System Settings > Hardware alarms > Ring

    def silence_alarm(self, alarm_id: int, username: str) -> Optional[dict]: ...   # {device_ip, kind, part} or None

    def silence_all_alarms(self, username: str, kinds) -> int: ...             # how many were silenced

    # break-glass logins (domain/commandlog/break_glass.py)
    def break_glass_on(self) -> bool: ...                       # System Settings > Login without RADIUS

    def recent_logins(self, since, until) -> list: ...          # syslog logins not recorded yet: [{id, username, ...}]

    def record_break_glass(self, rows: list) -> int: ...        # how many were new

    def open_break_glass(self, limit: int) -> tuple: ...        # ([{id, device_ip, username, source_ip, at}], total)

    def acknowledge_break_glass(self, row_id: int, username: str) -> Optional[dict]: ...   # {device_ip, username}

    # [(username, device_ip, time, source address, is_login_line)] near these logins (Authentication Audit From)
    def login_lines(self, devices: Iterable[str], usernames: Iterable[str], since, until) -> list: ...


class RadiusLogins(Protocol):
    def nas_addresses(self) -> list: ...                     # [(address or network, vendor)] of NAS Clients

    def accepted_logins(self, since, nas_ips, username: str, until) -> list: ...    # [(u, ip, time, calling id)]

    def accounting_stops(self, since, nas_ips, username: str, until, usernames) -> list: ...

    # sessions accounting still holds open: [(u, nas ip, start, last update, calling id)]
    def accounting_open(self, since, nas_ips, username: str, usernames) -> list: ...

    def radius_devices(self, since) -> set: ...              # device addresses with an Access-Accept since `since`

    # ip -> device name (NAS Clients / Device Inventory, else the syslog host name); never raises
    def namer(self, hostnames: dict) -> Callable: ...
