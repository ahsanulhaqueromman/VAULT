"""Inspect and approve SSH public host keys locally. Never connect to a device."""
import getpass
import os
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import DatabaseError

from infrastructure.audit.models import AuditEvent
from infrastructure.backups import host_trust as trust
from infrastructure.backups import ssh_client as ssh
from infrastructure.devices.models import Device


def _actor():
    if hasattr(os, "getuid"):
        import pwd
        return f"local:{pwd.getpwuid(os.getuid()).pw_name}"
    return f"local:{getpass.getuser()}"


class Command(BaseCommand):
    help = "Inspect, enroll, rotate or restore one independently verified SSH public host key. No network probe."

    def add_arguments(self, parser):
        parser.add_argument("operation", choices=("show", "enroll", "rotate", "restore"))
        parser.add_argument("--device", required=True, type=int, help="Inventory device ID")
        parser.add_argument("--endpoint", required=True, help="Literal management IP used by SSH")
        parser.add_argument("--port", required=True, type=int, help="Current inventory SSH port")
        parser.add_argument("--inventory-host", help="Also required for devices identified by DNS name")
        parser.add_argument("--public-key", help="Local OpenSSH public host key file, never a private key")
        parser.add_argument("--fingerprint", help="Independently obtained SHA256:... fingerprint for the new key")
        parser.add_argument("--current", help="Current pinned SHA256:... fingerprint for rotation")
        parser.add_argument("--ticket", help="Required change reference for an approval")

    def handle(self, *args, **opts):
        operation = opts["operation"]
        try:
            device = Device.objects.only("id", "ip", "port").get(pk=opts["device"])
        except Device.DoesNotExist:
            raise CommandError("Device not found. Check the inventory ID.") from None
        except DatabaseError:
            raise CommandError("Inventory database unavailable. Check access before retrying.") from None
        try:
            ip = trust.endpoint(device, opts["endpoint"], opts["port"], opts.get("inventory_host"))
            label = trust.host_label(ip, opts["port"])
            target = ssh.device_known_hosts_path(device, ip)
            manifest = trust.manifest_path(target.parent, device.id)
            if operation == "show":
                approved = trust.approvals(manifest).get(target.name)
                self.stdout.write(f"Device {device.id} endpoint {label} policy={settings.SSH_ENROLLMENT} "
                                  f"hostkey_check={settings.SSH_HOSTKEY_CHECK}")
                self.stdout.write(f"Approved fingerprint: {approved or 'none'}")
                saved = trust.current_identity(target, label)
                self.stdout.write(f"Stored fingerprint: {saved.fingerprint if saved else 'none'}")
                if approved and (not saved or saved.fingerprint != approved):
                    raise CommandError("Inconsistent trust state. SSH blocked. Check the change record and restore.")
                if not approved:
                    self.stdout.write("No independently verified enrollment recorded for this endpoint.")
                return
            if settings.SSH_ENROLLMENT not in ("compat", "verified"):
                raise CommandError("Set DBMS_SSH_ENROLLMENT to compat or verified before enrollment.")
            if not settings.SSH_HOSTKEY_CHECK:
                raise CommandError("Enable SSH host key checking before enrollment.")
            if not opts.get("public_key") or not opts.get("fingerprint"):
                raise CommandError("Supply --public-key and an independent --fingerprint.")
            try:
                actor = _actor()
            except (KeyError, OSError):
                raise CommandError("Cannot determine the local account for the trust audit.") from None

            def audit(action, detail):
                try:
                    AuditEvent.objects.create(username=actor[:150], action=action, target=label, detail=detail)
                except DatabaseError:
                    message = ("Approval was recorded but completion audit failed. Inspect the installed pin."
                               if action == "ssh.hostkey.installed" else
                               "Trust audit unavailable. Stop and inspect the current trust state.")
                    raise CommandError(message) from None

            # Serialize manifest updates across endpoints and exclude sessions for this endpoint.
            with ssh._cross_process_file_lock(Path(str(manifest) + ".lock")), \
                    ssh._cross_process_file_lock(Path(str(target) + ".lock")):
                identity = trust.apply_approval(
                    device, ip, operation, target, opts["public_key"], opts["fingerprint"],
                    opts.get("current"), opts.get("ticket"), audit, ssh._atomic_write_text)
            self.stdout.write(f"Verified SSH pin for device {device.id} {label} "
                              f"{identity.algorithm} {identity.fingerprint}. No SSH connection was made.")
        except trust.TrustError as exc:
            raise CommandError(str(exc)) from None
        except OSError as exc:
            raise CommandError(f"SSH trust file unavailable ({type(exc).__name__}). Check storage and permissions.") from None
