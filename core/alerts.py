"""Optional failure notifications. Disabled unless explicitly configured in environment."""
import logging
import os
import re
import threading
import time
import urllib.parse
import urllib.request

log = logging.getLogger(__name__)
_DEDUP_LOCK = threading.Lock()
_DEDUP_SENT = {}
_DEDUP_MAX = 1000
_ALERT_SEM = threading.Semaphore(16)
_TG_TOKEN_RE = re.compile(r"^\d+:[A-Za-z0-9_-]+$")


def _send_alerts(title, body, token, chat_id, recipients):
    try:
        if token and chat_id and _TG_TOKEN_RE.fullmatch(token):
            try:
                text = f"{title}\n{body}" if title and title not in (body or "") else (body or title)
                data = urllib.parse.urlencode({"chat_id": chat_id, "text": text}).encode()
                req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=data)
                with urllib.request.urlopen(req, timeout=3) as response:
                    response.read(256)
            except Exception as exc:
                log.warning("Telegram failure alert could not be delivered (%s)", type(exc).__name__)
        if recipients:
            try:
                from django.conf import settings
                from django.core.mail import send_mail
                send_mail(title, body, getattr(settings, "DEFAULT_FROM_EMAIL", None), recipients,
                          fail_silently=False)
            except Exception as exc:
                log.warning("Email failure alert could not be delivered (%s)", type(exc).__name__)
    finally:
        _ALERT_SEM.release()


def send_alert(title, body, dedup_key=None, cooldown_s=300):
    """Send one alert in the background, with short timeouts and optional cooldown deduplication;
    return False only when admission failed and a later retry is safe."""
    token = os.environ.get("DBMS_TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("DBMS_TELEGRAM_CHAT_ID", "").strip()
    recipients = [x.strip() for x in os.environ.get("DBMS_ALERT_EMAILS", "").split(",") if x.strip()]
    if not (token and chat_id) and not recipients:
        return True
    with _DEDUP_LOCK:
        if dedup_key:
            now = time.monotonic()
            last = _DEDUP_SENT.get(dedup_key)
            if last is not None and (now - last) < cooldown_s:
                return True
        # A full queue must not consume the cooldown or evict another key.
        if not _ALERT_SEM.acquire(blocking=False):
            log.warning("Alert delivery queue full; alert not admitted")
            return False
        if dedup_key:
            if len(_DEDUP_SENT) >= _DEDUP_MAX:
                cutoff = now - max(cooldown_s, 300)
                expired = [k for k, ts in _DEDUP_SENT.items() if ts <= cutoff]
                for k in expired:
                    _DEDUP_SENT.pop(k, None)
                if len(_DEDUP_SENT) >= _DEDUP_MAX:
                    oldest = sorted(_DEDUP_SENT.items(), key=lambda kv: kv[1])[: max(1, _DEDUP_MAX // 4)]
                    for k, _ in oldest:
                        _DEDUP_SENT.pop(k, None)
            _DEDUP_SENT[dedup_key] = now
    try:
        threading.Thread(
            target=_send_alerts,
            args=(title, body, token, chat_id, recipients),
            daemon=True,
            name="vault-alert",
        ).start()
    except Exception:
        if dedup_key:
            with _DEDUP_LOCK:
                if _DEDUP_SENT.get(dedup_key) == now:
                    _DEDUP_SENT.pop(dedup_key, None)
        _ALERT_SEM.release()
        log.warning("Could not start alert delivery worker", exc_info=True)
        return False
    return True
