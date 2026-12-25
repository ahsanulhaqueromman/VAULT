"""Build the release zip of this project:  python deploy/build/build_release.py [output.zip]

Packs the project folder as vault/... with forward-slash paths (Linux unzip friendly), including the release roots declared below and excluding what
is created at run time or must never ship:
  - top-level runtime folders: data/, logs/ (an empty logs/README.md is kept), staticfiles/, .venv/, venv/
  - top-level tool folders: .git/, .idea/, .vscode/, .claude/ (editor and assistant files, may hold keys)
  - anywhere: __pycache__/, *.pyc, tests.py, .env
Folders with the same name deeper in the project (presentation/templates/logs/, for example) ARE included.
Then checks that every template, static file, Python module and deploy script of the project is in the zip.
"""
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE_DIRS = {"application", "config", "core", "deploy", "docs", "domain", "infrastructure", "presentation",
                "tests", ".github"}
RELEASE_FILES = {".dockerignore", ".editorconfig", ".env.example", ".gitattributes", ".gitignore", "CITATION.cff",
                 "CODE_OF_CONDUCT.md", "CONTRIBUTING.md", "docker-compose.yml", "Dockerfile", "LICENSE", "manage.py",
                 "README.md", "requirements-e2e.txt", "requirements.txt", "SECURITY.md"}
ANYWHERE_SKIP_DIRS = {"__pycache__", ".ruff_cache", ".pytest_cache", ".mypy_cache", ".cache", "node_modules", ".codex", ".agents"}
SKIP_FILES = {".env", "tests.py"}
SKIP_SUFFIXES = {".pyc", ".key", ".zip"}


def wanted(rel):
    parts = rel.parts
    if len(parts) == 1:
        return rel.name in RELEASE_FILES
    if parts[0] not in RELEASE_DIRS:
        return rel.as_posix() == "logs/README.md"
    if any(p in ANYWHERE_SKIP_DIRS for p in parts):
        return False
    if rel.name == ".env" or (rel.name.startswith(".env.") and rel.name != ".env.example"):
        return False
    return rel.name not in SKIP_FILES and rel.suffix not in SKIP_SUFFIXES


def build(out):
    out_resolved = Path(out).resolve()
    files = sorted(p for p in ROOT.rglob("*")
                   if wanted(p.relative_to(ROOT)) and not p.is_symlink() and p.is_file() and p.resolve() != out_resolved)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in files:
            # Fixed Linux permissions inside the zip: owner may write, everyone else may only read
            # (scripts may also be run). A zip built on Windows otherwise unpacks every program file as
            # rw-rw-rw-, so any other account on the server could change the application's code.
            info = zipfile.ZipInfo.from_file(p, "vault/" + p.relative_to(ROOT).as_posix())
            info.create_system = 3                                   # Unix: unzip applies the mode below
            info.external_attr = (0o100755 if p.suffix == ".sh" else 0o100644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, p.read_bytes())
    with zipfile.ZipFile(out) as z:
        names = set(z.namelist())
        loose = [i.filename for i in z.infolist() if (i.external_attr >> 16) & 0o022]
    if loose:
        sys.exit(f"Release check FAILED. Writable by other accounts: {loose[:10]}")
    # every source file that matters must be inside
    must = [p for p in ROOT.rglob("*") if p.is_file() and p.relative_to(ROOT).parts[0] in
            ("presentation", "domain", "application", "infrastructure", "core", "config", "tests", "deploy", "docs") and wanted(p.relative_to(ROOT))]
    missing = [p.relative_to(ROOT).as_posix() for p in must if "vault/" + p.relative_to(ROOT).as_posix() not in names]
    leaked = [n for n in names if n.endswith((".env", ".pyc", "/tests.py")) or "/data/" in n]
    if missing or leaked:
        sys.exit(f"Release check FAILED. Missing: {missing[:10]} Not allowed: {leaked[:10]}")
    print(f"{out}: {len(names)} files, {Path(out).stat().st_size:,} bytes - every source file included")


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else str(ROOT.parent / "BdREN-VAULT.zip"))
