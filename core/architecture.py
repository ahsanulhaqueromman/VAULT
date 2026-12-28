"""The architecture rules of this project, checked automatically.

Clean Architecture: dependencies point INWARDS only.

    domain/<app>/          entities, value objects, rules, ports (interfaces). Pure Python: standard library
                           and domain/ only - no Django, no core, no outer layer.
    application/<app>/     use cases. Use domain/ (and application/) only - no Django, no I/O.
    infrastructure/<app>/  adapters that implement the ports: Django models + migrations, repositories,
                           Fernet, SSH, FreeRADIUS SQL. May use domain/, application/, core/ and Django.
    infrastructure/<app>/  never imports config/ (an adapter does not fetch other parts from the container).
    presentation/<app>/    HTTP views, urls, serializers. Get use cases from config/container.py (the
                           composition root); never import infrastructure/ or django.db, never query the database.
    config/                container.py: the only place that wires adapters to ports; background.py: starts the
                           periodic work; settings/, urls.py.

Every app lives in these four layers; the old N-tier folders (business / data_access / database) are gone
and must not come back. Apps whose code is Django / SSH / OS work throughout (backups, commandlog, radius,
scheduling, monitoring) keep that code in infrastructure/<app>/ and their pure rules in domain/<app>/.
core/ is the shared kernel under the outer layers: it may use domain/ and Django, never application/,
infrastructure/, presentation/ or config/. Maintenance commands, admin.py, migrations and
tests are not checked.  Run:  python manage.py check_architecture   (or core.architecture.check(root))
"""
import ast
import sys
from dataclasses import dataclass
from pathlib import Path

CLEAN = ("domain", "application", "infrastructure")
OUTER = ("presentation",)
OLD_TIERS = ("business", "data_access", "database")     # the removed N-tier folders
DB_PATTERNS = (".objects.", "transaction.atomic", "connection.cursor")
STDLIB = set(sys.stdlib_module_names) | {"__future__"}
ALLOWED = {                            # layer -> top-level packages it may import (besides the stdlib)
    "domain": {"domain"},
    "application": {"domain", "application"},
}


@dataclass
class Violation:
    path: str
    line: int
    rule: str

    def __str__(self):
        return f"{self.path}:{self.line}: {self.rule}"


def _imports(tree):
    """(line, dotted module or None for a relative import)."""
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            yield node.lineno, (None if node.level else node.module or "")
        elif isinstance(node, ast.Import):
            for a in node.names:
                yield node.lineno, a.name


def _skipped(parts, path):
    return ("migrations" in parts or "tests" in parts or path.name.startswith("test") or path.name == "admin.py"
            or (parts[0] == "core" and "management" in parts))


def check(root=None):
    """Return every Violation found (empty list = the architecture is respected)."""
    if root is None:
        from django.conf import settings
        root = settings.BASE_DIR
    root = Path(root)
    found = []
    for tier in OLD_TIERS:
        if any((root / tier).rglob("*.py")):
            found.append(Violation(tier, 0, "the old N-tier folders are gone: put this code in "
                                            "domain / application / infrastructure"))
    for top in (*CLEAN, *OUTER, "core", "config"):
        for path in sorted((root / top).rglob("*.py")):
            parts = path.relative_to(root).parts
            if _skipped(parts, path):
                continue
            rel = path.relative_to(root).as_posix()
            text = path.read_text(encoding="utf-8")
            if top == "presentation":
                for i, line in enumerate(text.splitlines(), 1):
                    if any(p in line.split("#", 1)[0] for p in DB_PATTERNS):
                        found.append(Violation(rel, i, "presentation must not query the database: "
                                                       "call a use case (config.container)"))
            for line, module in _imports(ast.parse(text)):
                found += [Violation(rel, line, rule) for rule in _rules(top, module)]
    return found


def _rules(layer, module):
    if module is None:                                     # config/settings: "from .base import *" is Django's way
        return [] if layer == "config" else ["use absolute imports (from <layer>.<app> import <file>)"]
    target = module.split(".")[0]
    if layer in ALLOWED:                                   # the inner circle: pure Python
        if target in STDLIB or target in ALLOWED[layer]:
            return []
        return [f"{layer} must stay pure: it may import only the standard library and "
                f"{' / '.join(sorted(ALLOWED[layer]))} (found {module})"]
    if layer == "infrastructure":
        if target == "presentation":
            return [f"infrastructure must not import {target} ({module})"]
        if target == "config":
            return [f"infrastructure must not use the composition root ({module}): an adapter gets what it "
                    f"needs from another adapter or a port, never from config.container"]
        return []
    if layer == "core":                                    # the shared kernel sits under every outer layer
        if target in ("application", "infrastructure", "presentation", "config"):
            return [f"core is the shared kernel and must not import {target} ({module}): feature code belongs "
                    f"in that feature's layers, start-up code in config/"]
        return []
    if target in OLD_TIERS:
        return [f"{target} no longer exists ({module}): use domain / application / infrastructure"]
    if layer == "presentation":
        if target == "infrastructure":
            return [f"presentation must not import adapters ({module}): use config.container"]
        if module == "django.db" or module.startswith("django.db."):
            return [f"presentation must not use the database layer ({module}): infrastructure turns database "
                    f"errors into domain.shared.errors.Unavailable"]
        return []
    if layer == "config":
        return [f"config must not import presentation ({module})"] if target == "presentation" else []
    return []
