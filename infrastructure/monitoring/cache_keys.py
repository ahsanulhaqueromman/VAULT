"""Monitoring - cache keys shared by the ping monitor (services.py) and the Dashboard numbers (selectors.py)."""
LATEST_KEY = "ping-latest"          # last full-inventory ping result {device id: {up, ms}}, written by the monitor
FAILS_KEY = "ping-fails"            # consecutive failed sweeps per device id (offline only after 2 in a row)
DOWN_SINCE_KEY = "ping-down-since"  # {device id: unix timestamp when it first went down}
EVENTS_KEY = "ping-events"          # recent down/recovery transition events [{seq, kind, id, name, ip, at, down_s}]
EVENT_SEQ_KEY = "ping-event-seq"    # monotonically increasing transition sequence for browser pollers
