"""Private, bounded-memory staging for already parsed route evidence."""
from dataclasses import asdict
import json
import tempfile

from domain.snmp.route_inventory import RouteFact
from domain.snmp.config_inventory import safe


class RouteSpool:
    # GETBULK cursors are strictly increasing and each route key is unique.
    unique_route_keys = True

    def __init__(self):
        self._file = tempfile.SpooledTemporaryFile(max_size=1024 * 1024, mode="w+t", encoding="utf-8")
        self._count = 0

    def append(self, row):
        data = asdict(row)
        data["description"] = safe(data["description"])
        data["details"] = {k: safe(v) if isinstance(v, str) else v for k, v in data["details"].items()}
        self._file.write(json.dumps(data, ensure_ascii=True) + "\n")
        self._count += 1

    def __len__(self):
        return self._count

    def __iter__(self):
        self._file.seek(0)
        for line in self._file:
            yield RouteFact(**json.loads(line))

    def close(self):
        self._file.close()
