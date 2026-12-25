"""Settings shared with maintenance tools. Importing this module never loads local secrets."""
import os
from pathlib import Path


def load_dotenv(path, environ):
    """Load simple KEY=VALUE entries; tolerate BOM, export, quotes and inline comments.

    Existing non-empty process environment variables take precedence. An empty
    variable in the shell does not suppress a value supplied by the project .env.
    """
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except FileNotFoundError:
        if path.is_symlink():
            raise
        return
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if value and value[0] in ("'", '"'):
            quote = value[0]
            end_q = value.find(quote, 1)
            if end_q != -1 and not value[end_q + 1:].split("#", 1)[0].strip():
                value = value[1:end_q]
            else:
                value = value.split(" #", 1)[0].rstrip()
        else:
            value = value.split(" #", 1)[0].rstrip()
        if not environ.get(key):
            environ[key] = value


def data_directory(base, environ):
    return Path(base) / ((environ.get("DBMS_DATA") or "").strip() or "data")


def protected_data_path(base, environ):
    """Return a literal relative exclusion, or an empty string for external storage."""
    base = Path(base).resolve()
    path = data_directory(base, environ)
    normalized = Path(os.path.abspath(path))
    if normalized != path.resolve() or any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError("DBMS_DATA traverses a symlink. Use a direct storage path before upgrading.")
    if normalized == base or normalized in base.parents:
        raise ValueError("DBMS_DATA must be separate from the application root")
    if not normalized.is_relative_to(base):
        return ""
    rel = normalized.relative_to(base).as_posix()
    if any(c in rel for c in "*?[]\\") or not rel.isprintable():
        raise ValueError("DBMS_DATA contains unsupported exclude pattern characters")
    return rel


if __name__ == "__main__":
    import sys

    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--env-file", type=Path)
    parser.add_argument("--data-dir", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    values = {}
    load_dotenv(args.env_file or root / ".env", values)
    if os.environ.get("DBMS_DATA") and data_directory(root, os.environ) != data_directory(root, values):
        sys.exit("DBMS_DATA differs between the environment and .env. Resolve this before upgrading.")
    if args.data_dir:
        print(data_directory(root, values).resolve())
    else:
        print(protected_data_path(root, values))
