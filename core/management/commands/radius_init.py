from django.core.management.base import BaseCommand
from django.db import connections

from infrastructure.radius.models import AuditLog, NasRole, UserDevice, UserGrant
from infrastructure.radius.repositories import DB
from infrastructure.radius.services import seed_groups


class Command(BaseCommand):
    help = ("Prepare an existing FreeRADIUS database for the RADIUS Admin pages: create the panel's "
            "tables when they are missing (audit log, per-switch login limits, device types) and seed the "
            "access-level groups. Safe to run again.")

    def handle(self, *args, **opts):
        connection = connections[DB]
        existing = connection.introspection.table_names()
        for model in (AuditLog, UserDevice, NasRole, UserGrant):
            table = model._meta.db_table
            if table in existing:
                self.stdout.write(f"{table}: already there.")
            else:
                with connection.schema_editor() as editor:
                    editor.create_model(model)
                self.stdout.write(self.style.SUCCESS(f"{table}: created."))
        self.index_login_time(connection, existing)
        seed_groups()
        self.stdout.write(self.style.SUCCESS("Access-level groups seeded."))

    def index_login_time(self, connection, existing):
        """radpostauth (written by FreeRADIUS) has no index on authdate; the Authentication Audit summary
        counts the logins of the last 24 hours / 7 / 30 days, which would read the whole table without it."""
        if "radpostauth" not in existing:
            return
        with connection.cursor() as cursor:
            constraints = connection.introspection.get_constraints(cursor, "radpostauth")
            if any(c.get("index") and (c.get("columns") or [None])[0] == "authdate" for c in constraints.values()):
                return
            cursor.execute("CREATE INDEX dbms_authdate ON radpostauth (authdate)")
        self.stdout.write(self.style.SUCCESS("radpostauth: added an index on authdate."))
