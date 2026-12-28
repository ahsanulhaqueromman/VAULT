#!/usr/bin/env python3
"""Install a trusted certificate in a dedicated VAULT nginx vhost; never downgrade TLS."""
import argparse
import ipaddress
import hashlib
import json
import uuid
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

WEBROOT = Path("/var/lib/vault-acme")
LE = Path("/etc/letsencrypt")
SITES = Path("/etc/nginx/sites-available")
ENABLED = Path("/etc/nginx/sites-enabled")
SYSTEMD = Path("/etc/systemd/system")
HOOKS = LE / "renewal-hooks/deploy"
BACKUP_ROOT = Path("/var/backups/vault")
MARKER = "# VAULT managed trusted HTTPS"
CAFILE = "/etc/ssl/certs/ca-certificates.crt"
EMAIL_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}\Z")
DOMAIN_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")


def identity(mode, value):
    value = value.lower()
    if mode.lower() == "ip":
        ip = ipaddress.ip_address(value)
        if "%" in value or not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, "ipv4_mapped", None):
            raise ValueError("Let's Encrypt needs a globally routable public IP; use a private CA or self-signed mode instead.")
        return str(ip)
    if mode.lower() != "domain" or len(value) > 253 or not DOMAIN_RE.fullmatch(value):
        raise ValueError("Use a public DNS hostname such as backup.example.com (no scheme, path, wildcard or port).")
    if value.rsplit(".", 1)[-1] in {"local", "localhost", "test", "invalid", "example", "onion"}:
        raise ValueError("This is not a public DNS suffix; use private CA or self-signed mode.")
    return value


def host(value):
    return f"[{value}]" if ":" in value else value


def cert_name(mode, value):
    # IPv6 colons are not suitable in systemd unit names or Certbot lineage paths.
    name = f"vault-{mode}-{value.replace(':', '_')}"
    return name if len(name) <= 180 else name[:140] + "-" + hashlib.sha256(value.encode()).hexdigest()[:24]


def issue_args(certbot, mode, value, email, lineage, webroot):
    if not EMAIL_RE.fullmatch(email) or email.startswith("-") or len(email) > 254:
        raise ValueError("Enter a valid contact email for Let's Encrypt.")
    if not re.fullmatch(r"vault-(?:ip|domain)-[a-z0-9_.-]+", lineage):
        raise ValueError("Invalid certificate lineage name.")
    args = [certbot, "certonly", "--non-interactive", "--agree-tos", "--email", email,
            "--server", "https://acme-v02.api.letsencrypt.org/directory", "--webroot",
            "--webroot-path", str(webroot), "--cert-name", lineage, "--keep-until-expiring"]
    if mode == "ip":
        args += ["--preferred-profile", "shortlived", "--ip-address", value]
    else:
        args += ["-d", value]
    return args


def challenge_config(value, webroot, redirect=False, ipv6=False):
    return ("server {\n    listen 80;\n"
            + ("    listen [::]:80;\n" if ":" in value or ipv6 else "")
            + f"    server_name {host(value)};\n    server_tokens off;\n"
            + "    location ^~ /.well-known/acme-challenge/ {\n"
            + f"        root {webroot};\n"
            + "        default_type text/plain;\n        try_files $uri =404;\n"
            + "        limit_except GET { deny all; }\n    }\n"
            + (f"    location / {{ return 301 https://{host(value)}$request_uri; }}\n"
               if redirect else "    location / { return 503; }\n")
            + "}\n")


def server_names(config):
    return {name.lower() for match in re.finditer(r"(?m)^\s*server_name\s+([^;]+);", config)
            for name in re.sub(r"(?m)#.*$", "", match.group(1)).split()}


def tls_config(template, value, webroot, certdir, port, existing_zones=False, ipv6=False):
    # Keep the repository's login limits, body limits, proxy headers and TLS policy.
    http = re.search(r"(?ms)^server \{\n.*?^\}", template)
    if not http or "listen 80;" not in http.group(0):
        raise ValueError("Unexpected VAULT nginx template: HTTP server block not found.")
    conf = template[:http.start()] + challenge_config(value, webroot, True, ipv6) + template[http.end():]
    conf = conf.replace("server_name backup.example.com;", f"server_name {host(value)};")
    conf = conf.replace("/etc/ssl/certs/dbms.crt", str(certdir / "fullchain.pem"))
    conf = conf.replace("/etc/ssl/private/dbms.key", str(certdir / "privkey.pem"))
    conf = conf.replace("127.0.0.1:8495", f"127.0.0.1:{port}")
    if ":" in value or ipv6:
        conf = conf.replace("    listen 443 ssl;", "    listen 443 ssl;\n    listen [::]:443 ssl;")
    zones = {"vault_login", "vault_api"} if existing_zones is True else (existing_zones or set())
    for zone in zones:
        conf = re.sub(rf"(?m)^limit_req_zone [^\n]*\bzone={zone}:.*\n", "", conf)
    return MARKER + "\n" + conf


def certbot_version(output, mode):
    match = re.search(r"certbot\s+(\d+)\.(\d+)(?:\.\d+)?", output, re.I)
    if not match or (mode == "ip" and tuple(map(int, match.groups())) < (5, 4)):
        raise RuntimeError("Public-IP issuance requires Certbot 5.4+ with webroot support. "
                           "Install a current Certbot from https://certbot.eff.org/ before retrying.")
    return tuple(map(int, match.groups()))


class FileTransaction:
    """Back up each touched path, including symlink identity; restore on any failed step."""

    def __init__(self, backup):
        self.backup = Path(backup)
        self.originals = {}
        self.rollback_errors = []

    def __enter__(self):
        self.backup.mkdir(mode=0o700, parents=True, exist_ok=False)
        return self

    def remember(self, path):
        path = Path(path)
        if path in self.originals:
            return
        saved = self.backup / f"path-{len(self.originals)}-{path.name}"
        if path.is_symlink():
            saved.symlink_to(path.readlink())
            self.originals[path] = (saved, "link")
        elif path.is_file():
            shutil.copy2(path, saved)
            self.originals[path] = (saved, path.stat())
        elif path.exists():
            raise RuntimeError(f"Refusing to replace non-file: {path}")
        else:
            self.originals[path] = (None, None)
        with (self.backup / "manifest.jsonl").open("a", encoding="utf-8") as manifest:
            metadata = self.originals[path][1]
            manifest.write(json.dumps({"original": str(path), "backup": saved.name if metadata is not None else None,
                                       "type": "symlink" if metadata == "link" else ("file" if metadata else "absent")}) + "\n")

    def write(self, path, value, mode=0o644):
        path = Path(path)
        self.remember(path)
        if path.is_symlink():
            raise RuntimeError(f"Refusing to rewrite symlink: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        st = path.stat() if path.exists() else None
        fd, tmp = tempfile.mkstemp(prefix=".vault-https-", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(value)
            if st:
                os.chmod(tmp, stat.S_IMODE(st.st_mode))
                if os.geteuid() == 0:
                    os.chown(tmp, st.st_uid, st.st_gid)
            else:
                os.chmod(tmp, mode)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def symlink(self, path, target):
        path = Path(path)
        self.remember(path)
        if path.exists() and not path.is_symlink():
            raise RuntimeError(f"Refusing to replace non-symlink site entry: {path}")
        path.unlink(missing_ok=True)
        path.symlink_to(target)

    def __exit__(self, typ, *_):
        if typ is None:
            return False
        for path, (saved, metadata) in reversed(list(self.originals.items())):
            try:
                path.unlink(missing_ok=True)
                if metadata == "link":
                    path.symlink_to(saved.readlink())
                elif saved:
                    shutil.copy2(saved, path)
                    if os.geteuid() == 0:
                        os.chown(path, metadata.st_uid, metadata.st_gid)
            except OSError as exc:
                self.rollback_errors.append(f"{path}: {exc}")
        if self.rollback_errors:
            print("ERROR: some files could not be restored; see backup:", self.backup, file=sys.stderr)
            for error in self.rollback_errors:
                print(error, file=sys.stderr)
        return False


def renewal_units(certbot, lineage):
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", certbot):
        raise ValueError("Certbot executable path is not safe for a systemd unit.")
    unit = f"{lineage}-renew"
    hookpath = HOOKS / f"{lineage}-reload"
    service = f"""{MARKER}
[Unit]
Description=Renew VAULT Let's Encrypt certificate {lineage}
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart={certbot} renew --cert-name {lineage} --quiet --non-interactive --deploy-hook {hookpath}
"""
    timer = f"""{MARKER}
[Unit]
Description=Check VAULT HTTPS certificate hourly

[Timer]
OnCalendar=hourly
Persistent=true
RandomizedDelaySec=5min
Unit={unit}.service

[Install]
WantedBy=timers.target
"""
    hook = f"""#!/bin/sh
{MARKER}
set -eu
[ "${{RENEWED_LINEAGE:-}}" = "{LE}/live/{lineage}" ] || exit 0
/usr/sbin/nginx -t
/usr/bin/systemctl reload nginx
"""
    return service, timer, hook


def run(args, *, timeout=60, check=True, input_text=""):
    result = subprocess.run([str(arg) for arg in args], text=True, input=input_text, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed (exit {result.returncode}).")
    return result


def verify_certificate(certdir, mode, value):
    leaf, chain, key = certdir / "fullchain.pem", certdir / "chain.pem", certdir / "privkey.pem"
    for path in (leaf, chain, key):
        if not path.is_file() or not path.stat().st_size:
            raise RuntimeError(f"Certificate lineage is incomplete: {path.name}.")
    flag = "-verify_ip" if mode == "ip" else "-verify_hostname"
    san = run(["openssl", "x509", "-in", leaf, "-noout", "-ext", "subjectAltName"]).stdout
    if mode == "ip":
        requested = ipaddress.ip_address(value)
        try:
            present = any(ipaddress.ip_address(item.strip()) == requested
                          for item in re.findall(r"IP Address:([^,\n]+)", san))
        except ValueError:
            present = False
    else:
        present = value in {item.strip().lower() for item in re.findall(r"DNS:([^,\n]+)", san)}
    if not present:
        raise RuntimeError("Certificate SAN does not contain the requested address.")
    run(["openssl", "verify", "-CAfile", CAFILE, "-untrusted", chain, flag, value, leaf])
    run(["openssl", "x509", "-in", leaf, "-checkend", "3600", "-noout"])
    cert_key = run(["openssl", "x509", "-in", leaf, "-pubkey", "-noout"]).stdout
    private_pub = run(["openssl", "pkey", "-in", key, "-pubout"]).stdout
    if cert_key.strip() != private_pub.strip():
        raise RuntimeError("Certificate and private key do not match.")


def dotenv_assignment(raw):
    """Same simple syntax and first nonempty semantics as core.environment.load_dotenv."""
    line = raw.strip()
    if not line or line.startswith("#"):
        return None, ""
    if line.startswith("export "):
        line = line[7:].lstrip()
    if "=" not in line:
        return None, ""
    name, _, val = line.partition("=")
    val = val.strip()
    if val and val[0] in ("'", '"'):
        end = val.find(val[0], 1)
        if end != -1 and not val[end + 1:].split("#", 1)[0].strip():
            val = val[1:end]
        else:
            val = val.split(" #", 1)[0].rstrip()
    else:
        val = val.split(" #", 1)[0].rstrip()
    return name.strip(), val


def update_env(contents, value):
    bom = "\ufeff" if contents.startswith("\ufeff") else ""
    lines = contents.removeprefix(bom).splitlines()
    effective = {}
    for line in lines:
        name, val = dotenv_assignment(line)
        if name and not effective.get(name):
            effective[name] = val
    changes = {"DBMS_BEHIND_PROXY": "1", "DBMS_FORCE_HTTPS": "1", "DBMS_SECURE_COOKIES": "1"}
    for key, extra in (("DJANGO_ALLOWED_HOSTS", host(value)), ("DJANGO_CSRF_TRUSTED_ORIGINS", "https://" + host(value))):
        values = [v.strip() for v in effective.get(key, "").split(",") if v.strip()]
        if key == "DJANGO_CSRF_TRUSTED_ORIGINS":
            values = [v for v in values if v != "http://" + host(value)]
        if extra not in values:
            values.append(extra)
        changes[key] = ",".join(values)
    seen = set()
    out = []
    for line in lines:
        name, _ = dotenv_assignment(line)
        if name not in changes:
            out.append(line)
        elif name not in seen:
            out.append(f"{name}={changes[name]}")
            seen.add(name)
        # Drop duplicate assignments for the five touched keys; retain every unrelated line.
    out.extend(f"{key}={val}" for key, val in changes.items() if key not in seen)
    return bom + "\n".join(out) + "\n"



def reload_nginx():
    validation = run(["nginx", "-t"])
    if re.search(r"conflicting server name|duplicate listen|duplicate default server", validation.stdout + validation.stderr, re.I):
        raise RuntimeError("nginx reports a conflicting virtual host/listener. Original preserved; resolve the conflict manually.")
    if run(["systemctl", "is-active", "--quiet", "nginx"], check=False).returncode:
        run(["systemctl", "start", "nginx"])
    else:
        run(["systemctl", "reload", "nginx"])


def verify_https(mode, value, certdir, port):
    # Connect to the local vhost, with ordinary system trust and hostname/IP verification.
    remote = host(value)
    destination = "[::1]" if ":" in value else "127.0.0.1"
    url = f"https://{remote}/healthz"
    args = ["curl", "--fail", "--silent", "--show-error", "--max-time", "7", "--noproxy", "*",
            "--dump-header", "-", "--connect-to", f"{remote}:443:{destination}:443", url]
    for _ in range(20):
        response = run(args, check=False)
        if response.returncode == 0:
            try:
                headers, _, body = response.stdout.partition("\n\n")
                if json.loads(body).get("status") == "ok":
                    if not re.search(r"(?im)^strict-transport-security:\s*max-age=[1-9][0-9]*", headers):
                        raise RuntimeError("Effective Django HTTPS/proxy/cookie settings are not active (HSTS absent). Check service environment overrides.")
                    plaintext = run(["curl", "--silent", "--show-error", "--max-time", "7", "--noproxy", "*",
                                     "--dump-header", "-", "--output", "/dev/null", "--header", f"Host: {remote}",
                                     f"http://127.0.0.1:{port}/healthz"], check=False)
                    if (plaintext.returncode or not re.search(r"(?im)^HTTP/\S+ (301|308)\b", plaintext.stdout)
                            or not re.search(rf"(?im)^location:\s*https://{re.escape(remote)}/healthz\s*$", plaintext.stdout)):
                        raise RuntimeError("Effective Django HTTPS redirect is not active; check service environment overrides.")
                    connection = ["openssl", "s_client", "-connect", destination + ":443", "-verify_return_error",
                                  "-CAfile", CAFILE, "-verify_ip" if mode == "ip" else "-verify_hostname", value]
                    if mode == "domain":
                        connection += ["-servername", value]
                    served = run(connection, timeout=7).stdout
                    served_fp = run(["openssl", "x509", "-fingerprint", "-sha256", "-noout"], input_text=served).stdout.strip()
                    expected_fp = run(["openssl", "x509", "-in", certdir / "fullchain.pem", "-fingerprint", "-sha256", "-noout"]).stdout.strip()
                    if served_fp != expected_fp:
                        raise RuntimeError("nginx served a different certificate; check competing default TLS virtual hosts.")
                    return
            except (ValueError, AttributeError):
                pass
        time.sleep(1)
    raise RuntimeError("Trusted HTTPS health check failed. Check vhost selection, DNS/IP, certificate and application service.")


def select_site(dump, value, lineage, port):
    desired = host(value)
    target = SITES / lineage
    enabled = ENABLED / lineage
    # Look at actual loaded file sections rather than searching config snippets recursively.
    parts = re.split(r"(?m)^# configuration file (.+?):\s*$", dump)
    matches = [(Path(name.strip()), content) for name, content in zip(parts[1::2], parts[2::2])
               if desired in server_names(content)]
    old = None
    if matches:
        if len(matches) != 1:
            raise RuntimeError("More than one loaded nginx configuration claims this address; resolve the collision manually.")
        loaded, old = matches[0]
        old = old.strip() + "\n"
        real = loaded.resolve()
        if real == target and old.startswith(MARKER):
            pass
        elif real == SITES / "dbms" and re.search(rf"proxy_pass\s+http://127\.0\.0\.1:{port};", old):
            target, enabled = SITES / "dbms", ENABLED / "dbms"
        else:
            raise RuntimeError("The address belongs to a custom nginx site. No configuration changed; use its existing certificate workflow.")
        if server_names(old) != {desired}:
            raise RuntimeError("The existing site has additional names. No config changed; migrate each alias explicitly to preserve its certificate.")
        if not enabled.is_symlink() or enabled.resolve() != target:
            raise RuntimeError("The nginx site link is not VAULT-managed. No configuration changed.")
    elif target.exists() or enabled.exists() or enabled.is_symlink():
        raise RuntimeError("An unused VAULT certificate site already exists. Review it before retrying.")
    return target, enabled, old


def amend_site(old, value, certdir=None):
    # Only rewrite the expected simple HTTP server and the one certificate/key pair;
    # preserve all other settings in an existing VAULT vhost.
    blocks = list(re.finditer(r"(?ms)^server \{\n.*?^\}", old))
    http = [b for b in blocks if re.search(r"(?m)^\s*listen\s+80;", b.group())]
    if len(http) != 1 or len(blocks) != 2:
        raise RuntimeError("Existing VAULT nginx site layout is not recognized; original preserved.")
    block = http[0]
    if "location" in block.group() and not old.startswith(MARKER):
        raise RuntimeError("Existing HTTP vhost includes custom locations. Original preserved.")
    if old.startswith(MARKER):
        # A managed TLS site already has the renewal challenge path in its HTTP redirect.
        changed = old
    else:
        ipv6 = "listen [::]:80;" in block.group()
        changed = old[:block.start()] + challenge_config(value, WEBROOT, True, ipv6) + old[block.end():]
    if certdir:
        for key, filename in (("ssl_certificate", "fullchain.pem"), ("ssl_certificate_key", "privkey.pem")):
            changed, count = re.subn(rf"(?m)^(\s*{key}\s+)[^;\n]+;", lambda m: m[1] + str(certdir / filename) + ";", changed)
            if count != 1:
                raise RuntimeError("Existing certificate directives are ambiguous; original preserved.")
    return changed if changed.startswith(MARKER) else MARKER + "\n" + changed


def validated_request(mode, value, email, accept_terms):
    value = identity(mode, value)
    lineage = cert_name(mode, value)
    if not accept_terms:
        raise ValueError("Explicitly accept Let's Encrypt's subscriber agreement with --agree-tos.")
    issue_args("certbot", mode, value, email, lineage, WEBROOT)
    return value, lineage


def prerequisites(mode, value, email, accept_terms):
    if os.geteuid() != 0:
        raise RuntimeError("Run the trusted HTTPS helper with sudo.")
    value, lineage = validated_request(mode, value, email, accept_terms)
    # Use a current, preinstalled client. Never replace the system Certbot or install snap/pip as root silently.
    certbot = shutil.which("certbot") or ("/snap/bin/certbot" if Path("/snap/bin/certbot").is_file() else None)
    if not certbot:
        raise RuntimeError("Certbot is not installed. Install an official current client (IP mode: 5.4+) from https://certbot.eff.org/.")
    executable = Path(certbot).resolve()
    if executable.stat().st_uid != 0 or executable.stat().st_mode & 0o022:
        raise RuntimeError("Certbot must be installed through an official root-controlled package.")
    version = run([certbot, "--version"])
    certbot_version(version.stdout + version.stderr, mode)
    args = issue_args(certbot, mode, value, email, lineage, WEBROOT)
    return value, lineage, certbot, args


def secure_directory(path, mode, forbidden):
    path.mkdir(mode=mode, parents=True, exist_ok=True)
    if path.is_symlink() or path.stat().st_uid != 0 or path.stat().st_mode & forbidden:
        raise RuntimeError(f"Directory must be root-owned and not writable by other users: {path}")


def install(mode, value, email, app_dir, port, accept_terms):
    if not 1 <= port <= 65535:
        raise ValueError("Invalid VAULT local application port.")
    value, lineage, certbot, args = prerequisites(mode, value, email, accept_terms)
    env = app_dir / ".env"
    template = app_dir / "deploy/nginx/nginx-dbms.conf"
    if not env.is_file() or env.is_symlink() or not template.is_file():
        raise RuntimeError("VAULT must already be installed with a regular .env and nginx template.")
    certdir = LE / "live" / lineage
    print("Public ACME validation requires TCP 80; HTTPS requires TCP 443. This helper does not modify firewall policy.")
    dump = run(["nginx", "-T"]).stdout
    site, link, old = select_site(dump, value, lineage, port)
    zones = set(re.findall(r"limit_req_zone[^;\n]*\bzone=(vault_login|vault_api):", dump))
    ipv6 = ":" in value or (mode == "domain" and Path("/proc/net/if_inet6").is_file()
                              and bool(Path("/proc/net/if_inet6").read_text().strip()))
    if old:
        bootstrap = amend_site(old, value)
        final = amend_site(old, value, certdir)
    else:
        bootstrap = MARKER + "\n" + challenge_config(value, WEBROOT, ipv6=ipv6)
        final = tls_config(template.read_text(), value, WEBROOT, certdir, port, zones, ipv6)
    service, timer, hook = renewal_units(certbot, lineage)
    unit = f"{lineage}-renew"
    timername = unit + ".timer"
    hookpath = HOOKS / (lineage + "-reload")
    was_enabled = run(["systemctl", "is-enabled", "--quiet", timername], check=False).returncode == 0
    was_active = run(["systemctl", "is-active", "--quiet", timername], check=False).returncode == 0
    previous_nginx_active = run(["systemctl", "is-active", "--quiet", "nginx"], check=False).returncode == 0
    previous_nginx_enabled = run(["systemctl", "is-enabled", "--quiet", "nginx"], check=False).returncode == 0
    backup = BACKUP_ROOT / (f"https-{lineage}-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8]}")
    secure_directory(BACKUP_ROOT, 0o700, 0o077)
    secure_directory(WEBROOT, 0o755, 0o022)
    secure_directory(HOOKS, 0o755, 0o022)
    try:
        with FileTransaction(backup) as tx:
            tx.write(site, bootstrap)
            if not old:
                tx.symlink(link, site)
            reload_nginx()
            # No challenge traffic is admitted to VAULT itself over HTTP. Certbot validates public control.
            print(f"Requesting trusted {mode} certificate for {value} (HTTP port 80 must be reachable).")
            cert_result = run(args, check=False, timeout=600)
            (backup / "certbot.log").write_text(cert_result.stdout + cert_result.stderr, encoding="utf-8")
            os.chmod(backup / "certbot.log", 0o600)
            if cert_result.returncode:
                raise RuntimeError(f"Certificate issuance failed; see {backup / 'certbot.log'}. Check DNS/public routing and port 80.")
            verify_certificate(certdir, mode, value)
            tx.write(site, final)
            tx.write(env, update_env(env.read_text(), value), 0o640)
            reload_nginx()
            run(["systemctl", "restart", "vault"])
            verify_https(mode, value, certdir, port)
            if not previous_nginx_enabled:
                run(["systemctl", "enable", "nginx"])
            tx.write(hookpath, hook, 0o755)
            os.chmod(hookpath, 0o755)
            tx.write(SYSTEMD / f"{unit}.service", service)
            tx.write(SYSTEMD / timername, timer)
            run(["systemctl", "daemon-reload"])
            run(["systemctl", "enable", "--now", timername])
            run(["systemctl", "is-active", "--quiet", timername])
            run(["systemctl", "is-enabled", "--quiet", timername])
    except Exception:
        # Stop/disable only the newly activated timer; do not touch unrelated or pre-existing jobs.
        try:
            if not was_active:
                run(["systemctl", "stop", timername], check=False)
            if not was_enabled:
                run(["systemctl", "disable", timername], check=False)
            run(["systemctl", "daemon-reload"], check=False)
            if not previous_nginx_enabled:
                run(["systemctl", "disable", "nginx"], check=False)
            if previous_nginx_active:
                reload_nginx()
            else:
                run(["systemctl", "stop", "nginx"], check=False)
            run(["systemctl", "restart", "vault"], check=False)
        except (RuntimeError, OSError, subprocess.SubprocessError):
            print("ERROR: rollback could not fully reload services; inspect the restored files and backup.", file=sys.stderr)
        raise
    print(f"Trusted HTTPS verified at https://{host(value)}; automatic renewal timer {timername} enabled.")
    print(f"Configuration backup: {backup}")
    print("After install, verify public DNS/routing and the renewal timer from an external browser.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("ip", "domain"))
    parser.add_argument("address")
    parser.add_argument("--email", required=True)
    parser.add_argument("--agree-tos", action="store_true")
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--check-only", action="store_true", help="Validate name, email, agreed terms and client version only")
    options.add_argument("--validate-only", action="store_true", help="Validate requested name, email and consent without checking/installing a client")
    parser.add_argument("--app-dir", type=Path, default=Path("/opt/vault"))
    parser.add_argument("--port", type=int, default=8495)
    a = parser.parse_args()
    try:
        if a.validate_only:
            validated_request(a.mode, a.address, a.email, a.agree_tos)
            print("Trusted HTTPS parameters validated.")
        elif a.check_only:
            prerequisites(a.mode, a.address, a.email, a.agree_tos)
            print("Trusted HTTPS prerequisites validated; no server changes made.")
        else:
            install(a.mode, a.address, a.email, a.app_dir, a.port, a.agree_tos)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print("Trusted HTTPS not enabled by this attempt. Previous configuration retained when rollback succeeds; no self-signed fallback was attempted.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
