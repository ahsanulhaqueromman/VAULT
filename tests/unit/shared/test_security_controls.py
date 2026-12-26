"""In-memory administrative and receiver tests. No listener, real hashes, keys or databases."""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

from application.radius.use_cases import RadiusUseCases
from domain.commandlog.rules import parse_allowed
from domain.shared.errors import Unavailable
from tests.unit.shared.test_offline_guards import isolated


class RadiusTests(unittest.TestCase):
    def setUp(self):
        self.admin = isolated("infrastructure.radius.services", "django.conf", "django.db", "django.db.models",
                              "infrastructure.radius.repositories", "infrastructure.radius.selectors",
                              "infrastructure.radius.models", "core.nthash", "core.sha512crypt")
        self.admin.nt_hash = mock.Mock(return_value=mock.sentinel.nt)
        self.admin.sha512_crypt = mock.Mock(return_value=mock.sentinel.pap)

    def test_pap_then_mikrotik_mschap_password_attribute_dispatch(self):
        service = self.admin
        service._set_password("fixture", mock.sentinel.input)
        service.nt_hash.assert_called_once_with(mock.sentinel.input)
        service.sha512_crypt.assert_called_once_with(mock.sentinel.input)
        self.assertEqual(service.RadCheck.objects.create.call_args_list, [
            mock.call(username="fixture", attribute="Crypt-Password", op=":=", value=mock.sentinel.pap),
            mock.call(username="fixture", attribute="NT-Password", op=":=", value=mock.sentinel.nt)])

    def test_secret_access_stops_before_read_if_audit_fails(self):
        directory = mock.Mock()
        device = directory.get_nas.return_value
        device.nasname = "fixture"
        secret = mock.PropertyMock(return_value=mock.sentinel.response)
        type(device).secret = secret
        use_cases = RadiusUseCases(directory, self.admin, None)
        create = self.admin.AuditLog.objects.create
        create.side_effect = RuntimeError("database details")
        with self.assertLogs("dbms", "ERROR") as captured, self.assertRaises(Unavailable):
            use_cases.nas_secret("admin", None, 1)
        self.assertNotIn("database details", str(captured.output))
        secret.assert_not_called()
        create.side_effect = None
        self.assertIs(use_cases.nas_secret("admin", None, 1), mock.sentinel.response)
        self.assertEqual(create.call_args.kwargs["action"], "nas.secret.view")

    def test_completed_action_logs_audit_failure_without_replaying_it(self):
        self.admin.AuditLog.objects.create.side_effect = RuntimeError("database details")
        with self.assertLogs("dbms", "ERROR") as captured:
            self.admin.audit("admin", "nas.update", "fixture")
        self.assertIn("nas.update", str(captured.output))
        self.assertNotIn("database details", str(captured.output))


class SyslogTests(unittest.TestCase):
    def setUp(self):
        self.module = isolated("infrastructure.commandlog.syslog_receiver", "django.db", "django.utils",
                               "infrastructure.commandlog.selectors", "infrastructure.commandlog.services")
        self.module.selectors = mock.Mock()
        self.module.services = mock.Mock()
        self.module.selectors.allowed_sources.return_value = parse_allowed([
            ("192.0.2.0/24", "network"), ("192.0.2.1/32", "mikrotik"), ("2001:db8::1/128", "cisco")])

    def test_exact_mode_refuses_ranges_and_refresh_invalidates_cache(self):
        receiver = self.module.Receiver()
        self.assertEqual(receiver.refresh(), 3)
        self.assertEqual(receiver.vendor_of("192.0.2.2"), "network")
        receiver.exact_only = True
        self.assertEqual(receiver.refresh(), 2)
        self.assertIsNone(receiver.vendor_of("192.0.2.2"))
        self.assertEqual(receiver.vendor_of("192.0.2.1"), "mikrotik")
        self.assertEqual(receiver.vendor_of("2001:db8::1"), "cisco")

    def test_tcp_only_discards_datagrams_before_parsing(self):
        receiver = self.module.Receiver(udp=False)
        receiver.refresh()
        receiver.handle(b"fixture", "192.0.2.1")
        self.assertEqual((receiver.dropped, receiver.events, receiver.stats), (1, [], {}))

    def test_command_flags_validated_before_mock_binding(self):
        base = SimpleNamespace(BaseCommand=object, CommandError=ValueError)
        module = "infrastructure.commandlog.syslog_receiver"
        with mock.patch.dict(sys.modules, {"django.core.management.base": base, module: self.module}):
            cmd = isolated("core.management.commands.syslog_receive")
        cmd.signal = mock.Mock()
        cmd.Receiver = mock.Mock()
        obj = cmd.Command()
        obj.stdout = mock.Mock()
        with mock.patch.dict(os.environ, {"DBMS_SYSLOG_UDP": "off", "DBMS_SYSLOG_EXACT_ONLY": "1"}):
            obj.handle(host="fixture", port=514)
            self.assertIs(cmd.Receiver.call_args.kwargs["udp"], False)
            self.assertIs(cmd.Receiver.call_args.kwargs["exact_only"], True)
            os.environ["DBMS_SYSLOG_UDP"] = "invalid"
            with self.assertRaises(ValueError):
                obj.handle(host="fixture", port=514)
            cmd.Receiver.assert_called_once()
