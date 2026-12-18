"""Optional failure notifications. Disabled unless explicitly configured in environment."""
import logging
import os
import threading
import time
import urllib.parse
import urllib.request

log = logging.getLogger(__name__)
_DEDUP_LOCK = threading.Lock()
_DEDUP_SENT = {}
_DEDUP_MAX = 1000


def _send_alerts(title, body, token, chat_id, recipients):
    if token and chat_id:
        try:
            data = urllib.parse.urlencode({"chat_id": chat_id, "text": body}).encode()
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


def send_alert(title, body, dedup_key=None, cooldown_s=300):
    """Send one alert in the background, with short timeouts and optional cooldown deduplication;
    never blocks or fails a job or poller."""
    token = os.environ.get("DBMS_TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("DBMS_TELEGRAM_CHAT_ID", "").strip()
    recipients = [x.strip() for x in os.environ.get("DBMS_ALERT_EMAILS", "").split(",") if x.strip()]
    if not (token and chat_id) and not recipients:
        return
    if dedup_key:
        now = time.monotonic()
        with _DEDUP_LOCK:
            last = _DEDUP_SENT.get(dedup_key)
            if last is not None and (now - last) < cooldown_s:
                return
            if len(_DEDUP_SENT) >= _DEDUP_MAX:
                cutoff = now - max(cooldown_s, 300)
                expired = [k for k, ts in _DEDUP_SENT.items() if ts <= cutoff]
                for k in expired:
                    _DEDUP_SENT.pop(k, None)
                if len(_DEDUP_SENT) >= _DEDUP_MAX:
                    _DEDUP_SENT.clear()
            _DEDUP_SENT[dedup_key] = now
    threading.Thread(
        target=_send_alerts,
        args=(title, body, token, chat_id, recipients),
        daemon=True,
        name="vault-alert",
    ).start()
