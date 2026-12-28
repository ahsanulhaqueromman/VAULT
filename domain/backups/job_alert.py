"""The ONE alert (Telegram / email) a finished backup job sends. Pure rule, no I/O.

One message per job, not one per device: when an AAA server or an uplink is down, hundreds of devices fail at
once, and one message each would flood the team (and Telegram drops most of them). A job alerts about:
  * failures that need a person (login rejected, command rejected, host key changed ...);
  * temporary failures only when the automatic retry failed too (reason "retry-after-reconnect");
  * devices that went offline in this job (not those already offline before: no repeat every night);
  * offline devices VAULT stopped waiting for (offline longer than the retry limit).
"""
MAX_LINES = 40               # device lines in one message; the rest are counted
MAX_CHARS = 3800             # Telegram accepts 4096 characters


def _name(row):
    ip = str(row.get("ip") or "")
    name = str(row.get("name") or row.get("hostname") or ip)
    return f"{name} ({ip})" if ip and name != ip else name


def _device_id(row):
    value = str(row.get("device_id", ""))
    return int(value) if value.isdigit() else None


def job_alert(job_id, reason, results, offline_before, still_waiting, max_days, when):
    """{"title", "body"} of the job's alert, or None when nothing needs attention.

    offline_before: ids that were already waiting as offline before this job; still_waiting: ids in the retry
    queue after it; when: the finish time as text."""
    offline_before, still_waiting = set(offline_before), set(still_waiting)
    needs_person, retry_failed, went_offline, gave_up = [], [], [], []
    good = failed = 0
    for row in results if isinstance(results, list) else []:
        if not isinstance(row, dict):
            continue
        status = row.get("status")
        if status in ("SUCCESS", "UNCHANGED"):
            good += 1
        if status != "FAILED":
            continue
        failed += 1
        kind, dev = row.get("failure") or ("offline" if row.get("offline") is True else "permanent"), _device_id(row)
        message = " ".join(str(row.get("message") or "").split())[:160]
        if kind == "offline":
            if dev not in offline_before:
                went_offline.append(_name(row))
            elif dev not in still_waiting:
                gave_up.append(_name(row))
        elif kind == "transient":
            if reason == "retry-after-reconnect":
                retry_failed.append(f"{_name(row)}: {message}")
        else:
            needs_person.append(f"{_name(row)}: {message}")
    sections = [("Failed, needs a person:", needs_person),
                ("Failed again on the automatic retry:", retry_failed),
                ("Offline (no ping reply; backed up automatically as soon as it answers):", went_offline),
                (f"No longer waited for (offline for more than {max_days} days):", gave_up)]
    count = sum(len(items) for _, items in sections)
    if not count:
        return None
    label = str(reason or "manual").replace("-", " ")
    title = (f"VAULT: {count} device{'s need' if count != 1 else ' needs'} attention after the {label} backup")
    lines = [title, f"Job {job_id} finished {when}: {good} saved or unchanged, {failed} failed.", ""]
    shown = 0
    for heading, items in sections:
        if not items or shown >= MAX_LINES:
            continue
        lines.append(heading)
        for item in items:
            if shown >= MAX_LINES:
                break
            lines.append(f"- {item}")
            shown += 1
        lines.append("")
    if count > shown:
        lines.append(f"... and {count - shown} more: see Backup Jobs.")
    body = "\n".join(lines).strip()
    if len(body) > MAX_CHARS:
        body = body[:MAX_CHARS - 30].rsplit("\n", 1)[0] + "\n... (cut; see Backup Jobs)"
    return {"title": title, "body": body}
