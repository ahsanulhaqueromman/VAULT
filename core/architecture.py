"""The architecture rules of this project, checked automatically.

Clean Architecture: dependencies point INWARDS only.

    domain/<app>/          entities, value objects, rules, ports (interfaces). Pure Python: standard library
                           and domain/ only - no Django, no core, no outer layer.
    application/<app>/     use cases. Use domain/ (and application/) only - no Django, no I/O.
    infrastructure/<app>/  adapters that implement the ports: Django models + migrations, repositories,
                           Fernet, SSH, FreeRADIUS SQL. May use domain/, application/, core/ and Django.
    presentation/<app>/    HTTP views, urls, serializers, templates. Get use cases from config/container.py
                           (the composition root); never import infrastructure/ or query the database.
    config/container.py    the only place that wires adapters to ports.

Apps not migrated yet keep the old N-tier folders (business -> data_access -> database) and their old
rules; they may call the new layers. MIGRATED lists the apps that must have NO legacy folder left.
core/ is the shared kernel (it must not use presentation). Maintenance commands, admin.py, migrations and
tests are not checked.  Run:  python manage.py check_architecture   (or core.architecture.check(root))
"""
import ast
import sys
from dataclasses import dataclass
from pathlib import Path

CLEAN = ("domain", "application", "infrastructure")
LEGACY = {"presentation": 1, "business": 2, "data_access": 3, "database": 4}
MIGRATED = ("devices", "accounts", "compliance", "operations")               # apps fully moved to domain / application / infrastructure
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
    for app in MIGRATED:
        for tier in ("business", "data_access", "database"):
            if any((root / tier / app).glob("*.py")):
                found.append(Violation(f"{tier}/{app}", 0, f"{app} is migrated: move this code to "
                                                             f"domain / application / infrastructure"))
    for top in (*CLEAN, *LEGACY, "core"):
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
    if module is None:
        return ["use absolute imports (from <layer>.<app> import <file>)"]
    target = module.split(".")[0]
    if layer in ALLOWED:                                   # the inner circle: pure Python
        if target in STDLIB or target in ALLOWED[layer]:
            return []
        return [f"{layer} must stay pure: it may import only the standard library and "
                f"{' / '.join(sorted(ALLOWED[layer]))} (found {module})"]
    if layer == "infrastructure":
        return [f"infrastructure must not import {target} ({module})"] if target == "presentation" else []
    if layer == "core":
        return [f"core must not import presentation ({module})"] if target == "presentation" else []
    if layer == "presentation":
        if target == "infrastructure":
            return [f"presentation must not import adapters ({module}): use config.container"]
        if target == "database":
            return [f"presentation must not import models ({module}): use a use case or data_access"]
        return []
    # legacy tiers: business -> data_access -> database, downwards only
    if target in LEGACY and LEGACY[target] < LEGACY[layer]:
        return [f"{layer} must not import {target} ({module}): tiers point downwards only"]
    return []
