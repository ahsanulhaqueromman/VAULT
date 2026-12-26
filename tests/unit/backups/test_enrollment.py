"""Exercise the operator command and SSH session boundary offline. Only a pre-existing public fixture."""
import argparse
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from domain.devices.vendors import ALIASES, VENDORS, get_vendor
from infrastructure import backups
from infrastructure.backups import host_trust as trust
from tests.unit.backups.test_host_trust import offline_client
from tests.unit.shared.test_offline_guards import isolated

# Same public test data as test_explain_failure.py. No private key or live host.
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
FP = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
IP = "192.0.2.1"


class CommandError(Exception):
    pass


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pub = Path(tmp.name) / "host.pub"
        self.pub.write_text(KEY + " fixture-comment\n", encoding="ascii")
        self.device = SimpleNamespace(id=7, device_type="mikrotik_routeros", ip=IP, port=22, username="fixture",
                                      password="", secret="")
        ssh = self.ssh = offline_client()
        ssh.settings = SimpleNamespace(DATA_DIR=tmp.name, SSH_TIMEOUT=5, SLOW_DEVICES=False,
                                       SSH_HOSTKEY_CHECK=True, SSH_ENROLLMENT="verified")
        ssh.crypto = mock.Mock()
        ssh.crypto.decrypt.return_value = ""
        ssh.NetmikoAuthenticationException = type("AuthError", (Exception,), {})
        ssh.NetmikoTimeoutException = type("SSHTimeout", (Exception,), {})
        self.login_impl = ssh._login
        ssh._login = mock.MagicMock()
        ssh._remember_host_key = mock.Mock()
        ssh.probe_tcp = mock.Mock(side_effect=AssertionError("unexpected probe"))
        self.target = ssh.device_known_hosts_path(self.device, IP)
        self.manifest = trust.manifest_path(self.target.parent, self.device.id)
        deps = {"django.core.management.base": SimpleNamespace(BaseCommand=object, CommandError=CommandError),
                "django.db": SimpleNamespace(DatabaseError=RuntimeError)}
        with mock.patch.dict(sys.modules, deps), mock.patch.object(backups, "ssh_client", ssh, create=True):
            command = isolated("core.management.commands.ssh_host_key", "django.conf", "infrastructure.audit.models",
                               "infrastructure.devices.models")
        command.settings = ssh.settings
        command._actor = lambda: "local:operator"
        command.Device.objects.only.return_value.get.return_value = self.device
        self.audit = command.AuditEvent.objects.create
        self.command = command.Command()
        self.command.stdout = mock.Mock()
        self.parser = argparse.ArgumentParser()
        self.command.add_arguments(self.parser)

    def invoke(self, action="enroll", *extra):
        args = [action, "--device", "7", "--endpoint", IP, "--port", str(self.device.port)]
        if action != "show":
            args += ["--public-key", str(self.pub), "--fingerprint", FP, "--ticket", "CHG-1"]
        self.command.handle(**vars(self.parser.parse_args(args + list(extra))))

    def session(self, ip=IP):
        return self.ssh.open_session(self.device, approved_ip=ip)

    def test_offline_inspection_and_audited_enrollment(self):
        self.invoke("show")
        self.assertFalse(self.target.parent.exists())
        self.invoke()
        self.invoke("show")
        self.assertEqual(self.target.read_text().strip(), IP + " " + KEY)
        self.assertEqual(trust.approvals(self.manifest), {self.target.name: FP})
        self.assertEqual([c.kwargs["action"] for c in self.audit.call_args_list],
                         ["ssh.hostkey.approved", "ssh.hostkey.installed"])
        self.assertIn("CHG-1", self.audit.call_args.kwargs["detail"])
        self.assertIn(FP, str(self.command.stdout.write.call_args_list))
        self.assertNotIn(KEY, str(self.audit.call_args_list))
        self.ssh._login.assert_not_called()

    def test_invalid_inputs_do_not_write_or_approve(self):
        for args in (("--endpoint", "192.0.2.2"), ("--fingerprint", "wrong"), ("--ticket", "bad ticket"),
                     ("--port", "2222"), ("--current", FP)):
            with self.subTest(args=args), self.assertRaises(CommandError):
                self.invoke("enroll", *args)
        for text in ("", "ssh-ed25519 INVALID!", KEY + "\n" + KEY):
            self.pub.write_text(text)
            with self.assertRaises(CommandError):
                self.invoke()
        self.audit.assert_not_called()
        self.assertFalse(self.target.exists() or self.manifest.exists())

    def test_dns_confirmation_and_nonstandard_port(self):
        self.device.ip, self.device.port = "edge.example", 2222
        with self.assertRaises(CommandError):
            self.invoke()
        self.invoke("enroll", "--inventory-host", self.device.ip)
        target = self.ssh.device_known_hosts_path(self.device, IP)
        self.assertEqual(target.read_text().strip(), f"[{IP}]:2222 {KEY}")
        with self.session():
            pass
        self.ssh.settings.SSH_ENROLLMENT = "compat"
        with self.assertRaises(trust.TrustError), self.session("192.0.2.2"):
            self.fail()
        self.assertEqual(self.ssh._login.call_count, 1)

    def test_unavailable_approval_audit_prevents_writes(self):
        self.audit.side_effect = RuntimeError
        with self.assertRaisesRegex(CommandError, "audit unavailable"):
            self.invoke()
        self.assertFalse(self.target.exists() or self.manifest.exists())

    def test_missing_completion_event_requires_inspection(self):
        self.audit.side_effect = [None, RuntimeError]
        with self.assertRaisesRegex(CommandError, "completion audit failed"):
            self.invoke()
        self.assertEqual(trust.current_identity(self.target, IP).fingerprint, FP)

    def test_interrupted_update_blocks_login_until_matching_restore(self):
        write = self.ssh._atomic_write_text

        def interrupted(path, text):
            if path == self.target:
                raise OSError
            write(path, text)

        with mock.patch.object(self.ssh, "_atomic_write_text", interrupted), self.assertRaises(CommandError):
            self.invoke()
        self.assertEqual(self.audit.call_args.kwargs["action"], "ssh.hostkey.write_failed")
        with self.assertRaisesRegex(CommandError, "Inconsistent"):
            self.invoke("show")
        self.ssh.settings.SSH_ENROLLMENT = "compat"
        with self.assertRaises(trust.TrustError), self.session():
            self.fail()
        self.ssh._login.assert_not_called()
        with self.assertRaises(CommandError):
            self.invoke("restore", "--current", FP)
        self.invoke("restore")
        with self.session():
            pass
        self.ssh._remember_host_key.assert_not_called()

    def test_rotation_requires_prior_and_independent_replacement(self):
        old = trust.Identity("ssh-ed25519", "fixture", "SHA256:" + "A" * 43)
        self.target.parent.mkdir()
        self.manifest.write_text('{"%s": "%s"}' % (self.target.name, old.fingerprint))
        with mock.patch.object(trust, "current_identity", return_value=old):
            for args in (("enroll",), ("rotate",), ("rotate", "--current", "stale"), ("restore",)):
                with self.assertRaises(CommandError):
                    self.invoke(*args)
            self.audit.assert_not_called()
            self.invoke("rotate", "--current", old.fingerprint)
        self.assertIn("old=" + old.fingerprint, self.audit.call_args.kwargs["detail"])
        self.assertEqual(trust.approvals(self.manifest)[self.target.name], FP)
        self.assertEqual(trust.current_identity(self.target, IP).fingerprint, FP)

    def test_verified_login_for_all_profiles_and_aliases(self):
        self.invoke()
        for key in sorted(set(VENDORS) | set(ALIASES)):
            with self.subTest(key=key):
                self.device.device_type = key
                with self.session() as session:
                    self.assertEqual(session.driver, get_vendor(key).driver or ALIASES.get(key, key))
                    if key == "mikrotik_routeros":
                        self.assertEqual((session.driver, session.vendor.cmd), ("mikrotik_routeros", "/export"))
                params = self.ssh._login.call_args.args[0]
                self.assertTrue(params["ssh_strict"] and params["alt_host_keys"])
                self.assertEqual(params["alt_key_file"], str(self.target))
                self.assertNotIn("disabled_algorithms", params)
        self.ssh._remember_host_key.assert_not_called()

    def test_verified_requires_approval_but_compat_keeps_legacy_pins_strict(self):
        with self.assertRaises(trust.TrustError), self.session():
            self.fail()
        self.target.write_text(IP + " " + KEY + "\n")
        with self.assertRaises(trust.TrustError), self.session():
            self.fail()
        self.ssh._login.assert_not_called()
        self.ssh.settings.SSH_ENROLLMENT = "compat"
        with self.session():
            pass
        self.assertTrue(self.ssh._login.call_args.args[0]["ssh_strict"])
        self.target.unlink()
        with self.assertRaises(trust.TrustError), self.session():
            self.fail()
        self.assertEqual(self.ssh._login.call_count, 1)

    def test_only_new_unmanaged_compat_endpoints_use_first_contact(self):
        self.ssh.settings.SSH_ENROLLMENT = "compat"
        with self.session():
            pass
        self.assertFalse(self.ssh._login.call_args.args[0]["ssh_strict"])
        self.ssh._remember_host_key.assert_called_once()
        self.assertTrue(trust.seen_path(self.target).is_file())

    def test_managed_devices_reject_disabled_checks_bad_state_and_wrong_labels(self):
        self.invoke()
        self.ssh.settings.SSH_ENROLLMENT = "compat"
        self.ssh.settings.SSH_HOSTKEY_CHECK = False
        with self.assertRaises(trust.TrustError), self.session():
            self.fail()
        self.ssh.settings.SSH_HOSTKEY_CHECK = True
        self.target.write_text("192.0.2.2 " + KEY + "\n")
        with self.assertRaises(trust.TrustError), self.session():
            self.fail()
        self.manifest.write_text("{}")
        with self.assertRaises(trust.TrustError), self.session():
            self.fail()
        self.ssh._login.assert_not_called()

    def test_wrapped_changed_key_never_retries_probes_or_counts_as_aaa(self):
        self.invoke()
        ssh = self.ssh
        for error in (ssh.NetmikoAuthenticationException, ssh.NetmikoTimeoutException):
            wrapped = error("handshake failed")
            wrapped.__cause__ = Exception("Server not found in known_hosts")
            self.assertFalse(ssh._is_rejection(wrapped))
            self.assertEqual(ssh.failure_kind(wrapped), "permanent")
            self.assertIn("CHANGED", ssh.explain_failure(wrapped, self.device))
            ssh._login.side_effect = wrapped
            with self.assertRaisesRegex(trust.TrustError, "CHANGED"), self.session():
                self.fail()
        ssh.LOGIN_PACER = mock.Mock()
        ssh.ConnectHandler.side_effect = wrapped
        with self.assertRaises(ssh.NetmikoTimeoutException):
            ssh.connect_with_retry({"device_type": "mikrotik_routeros"})
        ssh.ConnectHandler.assert_called_once()
        ssh.probe_tcp.assert_not_called()
        ssh._remember_host_key.assert_not_called()
        self.assertEqual(self.target.read_text().strip(), IP + " " + KEY)

    def test_manual_backup_records_trust_refusal_without_retry(self):
        self.device.name = "fixture"
        self.device.command = ""
        deps = {name: mock.MagicMock() for name in (
            "core.netguard", "infrastructure.devices.models", "infrastructure.audit.models",
            "infrastructure.backups.repositories")}
        with mock.patch.dict(sys.modules, deps), mock.patch.object(backups, "ssh_client", self.ssh, create=True):
            service = isolated("infrastructure.backups.services", "django.conf", "django.db", "django.db.models",
                               "django.utils", "infrastructure.backups.models")
            service.finalize_failure = mock.Mock()
            with self.assertLogs("dbms", "WARNING"):
                result = service.backup_device(self.device, reason="manual", defer_retryable=True,
                                               preflight={"approved_ip": IP, "ping": {"up": True}})
        self.assertEqual(result["failure"], "permanent")
        self.assertIn("enroll", result["message"])
        service.finalize_failure.assert_called_once()
        self.ssh._login.assert_not_called()
        create = deps["infrastructure.audit.models"].AuditEvent.objects.create
        self.assertEqual(create.call_args.kwargs["action"], "ssh.hostkey.refused")

    def test_collection_dispatch_for_all_vendors_without_transport(self):
        self.invoke()
        ssh = self.ssh
        ssh._login = self.login_impl
        ssh.LOGIN_PACER = mock.Mock()
        ssh.settings.COMMAND_TIMEOUT = 30
        ssh.settings.COMMAND_IDLE_SECONDS = 10
        conn = mock.MagicMock(base_prompt="fixture")
        conn.send_command.return_value = "fixture"
        ssh.read_paged = mock.Mock(return_value="fixture")
        ssh.ConnectHandler = mock.Mock(return_value=conn)
        ssh._READ_ONLY_DRIVERS = {key: mock.Mock(return_value=conn) for key in ssh._READ_ONLY_DRIVERS}
        for key in sorted(set(VENDORS) | set(ALIASES)):
            with self.subTest(key=key):
                self.device.device_type = key
                vendor = get_vendor(key)
                driver = vendor.driver or ALIASES.get(key, key)
                self.device.command = "" if vendor.cmd else "show version"
                conn.reset_mock()
                conn.read_channel = mock.Mock(return_value="")  # watch_silence restores the class method
                factory = ssh._READ_ONLY_DRIVERS.get(driver, ssh.ConnectHandler)
                factory.reset_mock()
                ssh.read_paged.reset_mock()
                result = ssh.fetch_config(self.device, approved_ip=IP)
                self.assertEqual(result.text, "fixture")
                factory.assert_called_once()
                params = factory.call_args.kwargs
                self.assertEqual(params.get("device_type", driver), driver)
                self.assertTrue(params["ssh_strict"] and params["alt_host_keys"])
                if vendor.paged:
                    self.assertEqual(ssh.read_paged.call_args.args[1], vendor.cmd)
                else:
                    conn.send_command.assert_any_call(vendor.cmd or self.device.command, read_timeout=30)
                if key == "mikrotik_routeros":
                    conn.send_command.assert_any_call(":put [/system identity get name]", read_timeout=15)
                    self.assertEqual(result.hostname, "fixture")

    def test_disabled_or_unknown_policy_cannot_discard_prior_trust(self):
        self.target.parent.mkdir()
        self.target.write_text(IP + " " + KEY + "\n")
        for checking, mode in ((False, "compat"), (False, "verified"), (True, "unknown")):
            self.ssh.settings.SSH_HOSTKEY_CHECK = checking
            self.ssh.settings.SSH_ENROLLMENT = mode
            with self.assertRaises(trust.TrustError), self.session():
                self.fail()
            with self.assertRaises(CommandError):
                self.invoke()
        self.ssh._login.assert_not_called()

    def test_malformed_approved_pin_is_preserved_for_investigation(self):
        self.invoke()
        contents = self.target.read_text() + "unexpected line\n"
        self.target.write_text(contents)
        with self.assertRaises(trust.TrustError), self.session():
            self.fail()
        self.assertEqual(self.target.read_text(), contents)
        self.ssh._login.assert_not_called()
