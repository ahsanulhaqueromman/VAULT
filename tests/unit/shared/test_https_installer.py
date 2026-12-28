"""Trusted HTTPS must never silently fall back to a self-signed site."""
import importlib.util
from types import SimpleNamespace
from unittest.mock import patch
from contextlib import ExitStack
import sys
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("vault_https", ROOT / "deploy/lib/trusted_https.py")
https = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = https
SPEC.loader.exec_module(https)


class TrustedHttpsTests(unittest.TestCase):
    def test_identifiers_are_validated(self):
        self.assertEqual(https.identity("IP", "8.8.8.8"), "8.8.8.8")
        self.assertEqual(https.identity("domain", "BACKUP.Example.com"), "backup.example.com")
        for mode, value in (
            ("ip", "10.0.0.1"), ("ip", "127.0.0.1"), ("ip", "192.0.2.1"),
            ("ip", "224.0.0.1"), ("ip", "169.254.1.1"), ("ip", "8.8.8.8;"),
            ("domain", "localhost"), ("domain", "x.test"), ("domain", "a.com;"),
            ("domain", "https://backup.example.com"), ("domain", "a.com\ninclude"),
        ):
            with self.subTest(mode=mode, value=value), self.assertRaises(ValueError):
                https.identity(mode, value)

    @unittest.skipUnless(shutil.which("bash") and shutil.which("python3"), "requires bash and Python 3")
    def test_installer_browser_address_is_safe_for_nginx_and_env(self):
        script = (ROOT / "deploy/install.sh").read_text()
        function = script[script.index("browser_address() {"):script.index("as_app() {")]
        for value, expected in (("8.8.8.8", "8.8.8.8"), ("Backup.Example.com", "backup.example.com"),
                                ("::1", "[::1]"), ("[2001:4860::1]", "[2001:4860::1]")):
            r = subprocess.run(["bash", "-c", function + '\nbrowser_address "$1"', "fixture", value],
                               capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), expected)
        for value in ("8.8.8.8;include", "http://host", "invalid:443", "8.8.8.999", "a\nDBMS_FORCE_HTTPS=0"):
            r = subprocess.run(["bash", "-c", function + '\nbrowser_address "$1"', "fixture", value],
                               capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r.returncode, 0, value)

    def test_ip_command_uses_webroot_and_shortlived_profile(self):
        argv = https.issue_args("/usr/bin/certbot", "ip", "8.8.8.8", "admin@example.com",
                                "vault-ip-8.8.8.8", Path("/var/lib/vault-acme"))
        self.assertIn("--preferred-profile", argv)
        self.assertEqual(argv[argv.index("--preferred-profile") + 1], "shortlived")
        self.assertEqual(argv[argv.index("--ip-address") + 1], "8.8.8.8")
        self.assertNotIn("-d", argv)
        self.assertNotIn("--nginx", argv)
        self.assertIn("--non-interactive", argv)

    def test_domain_command_and_email_validation(self):
        argv = https.issue_args("/usr/bin/certbot", "domain", "backup.example.com", "admin@example.com",
                                "vault-domain-backup.example.com", Path("/var/lib/vault-acme"))
        self.assertEqual(argv[argv.index("-d") + 1], "backup.example.com")
        self.assertNotIn("--ip-address", argv)
        self.assertNotIn("--preferred-profile", argv)
        for email in ("", "a\nb@example.com", "-m", "a@"):
            with self.assertRaises(ValueError):
                https.issue_args("certbot", "domain", "backup.example.com", email, "vault-domain-backup.example.com",
                                 Path("/var/lib/vault-acme"))

    def test_http_bootstrap_only_serves_acme_and_never_app(self):
        config = https.challenge_config("backup.example.com", Path("/var/lib/vault-acme"), redirect=False)
        self.assertIn("location ^~ /.well-known/acme-challenge/", config)
        self.assertIn("location / { return 503; }", config)
        self.assertNotIn("proxy_pass", config)
        self.assertNotIn("return 301", config)

    def test_tls_redirect_is_inside_location_and_uses_exact_identifier(self):
        template = (ROOT / "deploy/nginx/nginx-dbms.conf").read_text()
        conf = https.tls_config(template, "8.8.8.8", Path("/var/lib/vault-acme"),
                                Path("/etc/letsencrypt/live/vault-ip-8.8.8.8"), 8495, True)
        self.assertIn("location / { return 301 https://8.8.8.8$request_uri; }", conf)
        self.assertIn("location ^~ /.well-known/acme-challenge/", conf)
        self.assertIn("ssl_certificate     /etc/letsencrypt/live/vault-ip-8.8.8.8/fullchain.pem;", conf)
        self.assertIn("proxy_pass http://127.0.0.1:8495;", conf)
        self.assertNotIn("limit_req_zone", conf)

    def test_old_certbot_rejected_for_public_ip(self):
        for version in ("certbot 4.0.0", "certbot 5.3.1", "unknown"):
            with self.assertRaises(RuntimeError):
                https.certbot_version(version, "ip")
        self.assertEqual(https.certbot_version("certbot 5.4.0", "ip"), (5, 4))
        self.assertEqual(https.certbot_version("certbot 2.9.0", "domain"), (2, 9))

    def test_new_env_preserves_unrelated_options_and_no_plaintext_origin(self):
        source = "DJANGO_ALLOWED_HOSTS=localhost,10.0.0.1\nDJANGO_CSRF_TRUSTED_ORIGINS=http://8.8.8.8,http://localhost\nDBMS_FORCE_HTTPS=0\nOTHER=keep\n"
        result = https.update_env(source, "8.8.8.8")
        self.assertIn("DJANGO_ALLOWED_HOSTS=localhost,10.0.0.1,8.8.8.8", result)
        self.assertIn("DJANGO_CSRF_TRUSTED_ORIGINS=http://localhost,https://8.8.8.8", result)
        self.assertNotIn("http://8.8.8.8", result)
        self.assertIn("OTHER=keep", result)
        self.assertIn("DBMS_SECURE_COOKIES=1", result)
        self.assertEqual(https.update_env(result, "8.8.8.8"), result)

    def test_env_parser_matches_app_loader_first_nonempty_and_export_syntax(self):
        from core.environment import load_dotenv
        raw = "\ufeff# preserve\n export DJANGO_ALLOWED_HOSTS = ''\n  DJANGO_ALLOWED_HOSTS = 'localhost,old.example.com' # old\nDJANGO_ALLOWED_HOSTS=ignored.example.com\n  export DBMS_FORCE_HTTPS = 0\nDBMS_FORCE_HTTPS=0\nOTHER=value\n"
        updated = https.update_env(raw, "backup.example.com")
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / ".env"
            env.write_text(updated, encoding="utf-8")
            actual = {}
            load_dotenv(env, actual)
        self.assertEqual(actual["DJANGO_ALLOWED_HOSTS"], "localhost,old.example.com,backup.example.com")
        self.assertEqual(actual["DBMS_FORCE_HTTPS"], "1")
        self.assertEqual(actual["DBMS_SECURE_COOKIES"], "1")
        self.assertEqual(actual["DBMS_BEHIND_PROXY"], "1")
        self.assertEqual(actual["OTHER"], "value")
        self.assertEqual(updated.count("DBMS_FORCE_HTTPS="), 1)
        self.assertEqual(https.update_env(updated, "backup.example.com"), updated)

    def test_effective_secure_settings_are_checked_before_success(self):
        headers = 'HTTP/2 200\ncontent-type: application/json\n\n{"status":"ok"}'
        with patch.object(https, "run", return_value=SimpleNamespace(stdout=headers, stderr="", returncode=0)):
            with self.assertRaisesRegex(RuntimeError, "HSTS absent"):
                https.verify_https("ip", "8.8.8.8", Path("/unused"), 8495)
        secure = headers.replace("content-type", "strict-transport-security: max-age=31536000\ncontent-type")
        with patch.object(https, "run", side_effect=[
            SimpleNamespace(stdout=secure, stderr="", returncode=0),
            SimpleNamespace(stdout="HTTP/1.1 200 OK\n\n", stderr="", returncode=0),
        ]):
            with self.assertRaisesRegex(RuntimeError, "redirect is not active"):
                https.verify_https("ip", "8.8.8.8", Path("/unused"), 8495)

    def test_nginx_names_and_aliases(self):
        self.assertEqual(https.server_names("server {\n server_name 8.8.8.8;\n}\n"), {"8.8.8.8"})
        self.assertEqual(https.server_names("server_name 8.8.8.8 example.com; # generated\n"),
                         {"8.8.8.8", "example.com"})

    def test_transaction_restores_original_files_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            site, link, new = base / "site", base / "link", base / "new"
            site.write_text("original")
            link.symlink_to(site)
            with self.assertRaises(RuntimeError):
                with https.FileTransaction(base / "backup") as tx:
                    tx.write(site, "new")
                    tx.symlink(link, new)
                    tx.write(new, "extra")
                    raise RuntimeError("stub failure")
            self.assertEqual(site.read_text(), "original")
            self.assertEqual(link.readlink(), site)
            self.assertFalse(new.exists())

    def test_safe_vhost_selection_rejects_aliases_and_custom_site(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            sites, enabled = root / "sites", root / "enabled"
            sites.mkdir(); enabled.mkdir()
            stack.enter_context(patch.object(https, "SITES", sites))
            stack.enter_context(patch.object(https, "ENABLED", enabled))
            site, link = sites / "dbms", enabled / "dbms"
            site.write_text("fixture")
            link.symlink_to(site)
            template = (ROOT / "deploy/nginx/nginx-dbms.conf").read_text().replace("backup.example.com", "8.8.8.8")
            dump = f"# configuration file {link}:\n{template}"
            self.assertEqual(https.select_site(dump, "8.8.8.8", "vault-ip-8.8.8.8", 8495)[:2], (site, link))
            self.assertIn("location ^~ /.well-known/acme-challenge/",
                          https.amend_site(template, "8.8.8.8"))
            with self.assertRaises(RuntimeError):
                https.select_site(dump.replace("server_name 8.8.8.8;", "server_name 8.8.8.8 example.com;"),
                                  "8.8.8.8", "vault-ip-8.8.8.8", 8495)
            with self.assertRaises(RuntimeError):
                https.select_site(dump.replace(str(link), str(root / "custom")),
                                  "8.8.8.8", "vault-ip-8.8.8.8", 8495)

    def test_failed_issuance_and_reload_rollback_existing_config(self):
        for failing in ("issue", "reload", "timer"):
            with self.subTest(failing=failing), tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
                root = Path(tmp)
                app = root / "app"; app.mkdir()
                (app / "deploy/nginx").mkdir(parents=True)
                template = (ROOT / "deploy/nginx/nginx-dbms.conf").read_text()
                (app / "deploy/nginx/nginx-dbms.conf").write_text(template)
                env = app / ".env"; original_env = "DJANGO_ALLOWED_HOSTS=localhost,8.8.8.8\n"
                env.write_text(original_env)
                sites, enabled = root / "sites", root / "enabled"
                sites.mkdir(); enabled.mkdir()
                site, link = sites / "dbms", enabled / "dbms"
                original = template.replace("backup.example.com", "8.8.8.8")
                site.write_text(original); link.symlink_to(site)
                for name, directory in (("SITES", sites), ("ENABLED", enabled), ("LE", root / "le"),
                                        ("SYSTEMD", root / "units"), ("HOOKS", root / "hooks"),
                                        ("WEBROOT", root / "webroot"), ("BACKUP_ROOT", root / "backups")):
                    stack.enter_context(patch.object(https, name, directory))
                stack.enter_context(patch.object(https, "prerequisites", return_value=("8.8.8.8", "vault-ip-8.8.8.8",
                                                                                   "/usr/bin/certbot", ["certbot", "certonly"])))
                stack.enter_context(patch.object(https, "verify_certificate"))
                stack.enter_context(patch.object(https, "verify_https"))
                stack.enter_context(patch.object(https, "secure_directory", side_effect=lambda path, *_: path.mkdir(exist_ok=True, parents=True)))
                commands = []
                reload_count = 0

                def fake(args, **kwargs):
                    nonlocal reload_count
                    args = [str(a) for a in args]
                    commands.append(args)
                    if args == ["nginx", "-T"]:
                        return SimpleNamespace(stdout=f"# configuration file {link}:\n{original}", stderr="", returncode=0)
                    if args == ["certbot", "certonly"] and failing == "issue":
                        return SimpleNamespace(stdout="", stderr="challenge failed", returncode=1)
                    if args == ["systemctl", "reload", "nginx"]:
                        reload_count += 1
                        if reload_count == 2 and failing == "reload":
                            raise RuntimeError("mock reload failure")
                    if args[:3] == ["systemctl", "enable", "--now"] and failing == "timer":
                        raise RuntimeError("mock timer failure")
                    if args[:2] == ["systemctl", "is-enabled"] or (args[:2] == ["systemctl", "is-active"] and args[-1] != "nginx"):
                        return SimpleNamespace(stdout="", stderr="", returncode=1)
                    return SimpleNamespace(stdout="", stderr="", returncode=0)
                stack.enter_context(patch.object(https, "run", side_effect=fake))
                with self.assertRaises(RuntimeError):
                    https.install("ip", "8.8.8.8", "admin@example.com", app, 8495, True)
                self.assertEqual(site.read_text(), original)
                self.assertEqual(env.read_text(), original_env)
                self.assertEqual(link.readlink(), site)
                self.assertFalse((root / "units/vault-ip-8.8.8.8-renew.timer").exists())
                self.assertNotIn(["systemctl", "reload", "nginx"], commands[:commands.index(["nginx", "-t"])])
                if failing == "issue":
                    self.assertNotIn(["systemctl", "enable", "--now", "vault-ip-8.8.8.8-renew.timer"], commands)

    def test_nginx_successful_repeated_install_does_not_duplicate_configuration(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            app = root / "app"; app.mkdir(); (app / "deploy/nginx").mkdir(parents=True)
            (app / "deploy/nginx/nginx-dbms.conf").write_text((ROOT / "deploy/nginx/nginx-dbms.conf").read_text())
            env = app / ".env"; env.write_text("DJANGO_ALLOWED_HOSTS=localhost\n")
            for name, directory in (("SITES", root / "sites"), ("ENABLED", root / "enabled"), ("LE", root / "le"),
                                    ("SYSTEMD", root / "units"), ("HOOKS", root / "hooks"),
                                    ("WEBROOT", root / "webroot"), ("BACKUP_ROOT", root / "backups")):
                directory.mkdir()
                stack.enter_context(patch.object(https, name, directory))
            stack.enter_context(patch.object(https, "prerequisites", return_value=("backup.example.com", "vault-domain-backup.example.com",
                                                                               "/usr/bin/certbot", ["certbot", "certonly"])))
            stack.enter_context(patch.object(https, "verify_certificate"))
            stack.enter_context(patch.object(https, "verify_https"))
            stack.enter_context(patch.object(https, "secure_directory"))
            link = https.ENABLED / "vault-domain-backup.example.com"
            site = https.SITES / "vault-domain-backup.example.com"
            commands = []
            def fake(args, **kwargs):
                args = [str(a) for a in args]; commands.append(args)
                if args == ["nginx", "-T"]:
                    return SimpleNamespace(stdout=f"# configuration file {link}:\n{site.read_text()}" if site.exists() else "",
                                           stderr="", returncode=0)
                return SimpleNamespace(stdout="", stderr="", returncode=0)
            stack.enter_context(patch.object(https, "run", side_effect=fake))
            https.install("domain", "backup.example.com", "admin@example.com", app, 8495, True)
            first, first_env = site.read_text(), env.read_text()
            https.install("domain", "backup.example.com", "admin@example.com", app, 8495, True)
            self.assertEqual(site.read_text(), first)
            self.assertEqual(env.read_text(), first_env)
            self.assertEqual(link.readlink(), site)
            self.assertEqual(first.count("location ^~ /.well-known/acme-challenge/"), 1)
            self.assertEqual(first.count("limit_req_zone"), 2)
            self.assertTrue((https.SYSTEMD / "vault-domain-backup.example.com-renew.timer").is_file())

    def test_renewal_is_scoped_and_hook_checks_nginx_before_reload(self):
        service, timer, hook = https.renewal_units("/usr/bin/certbot", "vault-ip-8.8.8.8")
        self.assertIn("renew --cert-name vault-ip-8.8.8.8", service)
        self.assertIn("--deploy-hook /etc/letsencrypt/renewal-hooks/deploy/vault-ip-8.8.8.8-reload", service)
        self.assertIn("OnCalendar=hourly", timer)
        self.assertLess(hook.index("nginx -t"), hook.index("systemctl reload nginx"))

if __name__ == "__main__":
    unittest.main()
