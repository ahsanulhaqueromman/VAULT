from django.core.management.base import BaseCommand, CommandError
from django.db import connections

from infrastructure.radius.models import AuditLog, NasRole, RejectedMinute, UserDevice, UserGrant
from infrastructure.radius.repositories import DB
from infrastructure.radius.services import ensure_all_device_markers, seed_groups


class Command(BaseCommand):
    help = ("Prepare an existing FreeRADIUS database for the RADIUS Admin pages: create the panel's "
            "tables when they are missing (audit log, per-switch login limits, device types) and seed the "
            "access-level groups. Safe to run again.")

    def add_arguments(self, parser):
        parser.add_argument("--grant-legacy-all", action="store_true",
                            help="One-time migration only. Allow all NAS for reviewed users with no grants or markers.")

    def handle(self, *args, **opts):
        connection = connections[DB]
        existing = connection.introspection.table_names()
        for model in (AuditLog, UserDevice, NasRole, UserGrant, RejectedMinute):
            table = model._meta.db_table
            if table in existing:
                self.stdout.write(f"{table}: already there.")
            else:
                with connection.schema_editor() as editor:
                    editor.create_model(model)
                self.stdout.write(self.style.SUCCESS(f"{table}: created."))
        self.index_login_time(connection, existing)
        self.index_admin_log_time(connection)
        self.index_device_limit_user(connection)
        seed_groups()
        self.stdout.write(self.style.SUCCESS("Access-level groups seeded."))
        if "radcheck" in existing:
            migrate = opts.get("grant_legacy_all", False)
            missing, collisions = ensure_all_device_markers(grant_legacy_all=migrate)
            if collisions:
                raise CommandError("Resolve RADIUS username case collisions before applying device limits: "
                                   + ", ".join(collisions))
            if missing and not migrate:
                raise CommandError(f"{missing} RADIUS user(s) lack device-access rows. Review their access in "
                                   "VAULT before switching policies. No wildcard grants were added.")
            if missing:
                self.stdout.write(self.style.SUCCESS(f"Added wildcard markers for {missing} reviewed legacy user(s)."))

    @staticmethod
    def _has_index(connection, table, column):
        with connection.cursor() as cursor:
            constraints = connection.introspection.get_constraints(cursor, table)
        return any(c.get("index") and (c.get("columns") or [None])[0] == column for c in constraints.values())

    def index_admin_log_time(self, connection):
        """radius_auditlog tables made before created_at had db_index=True (the newest-first list and the daily
        clean-up by "Keep logs and backup files for" both search by time). New tables get it from the model."""
        if self._has_index(connection, AuditLog._meta.db_table, "created_at"):
            return
        with connection.cursor() as cursor:
            cursor.execute(f"CREATE INDEX dbms_auditlog_created ON {AuditLog._meta.db_table} (created_at)")
        self.stdout.write(self.style.SUCCESS(f"{AuditLog._meta.db_table}: added an index on created_at."))

    def index_device_limit_user(self, connection):
        """Case-insensitive lookup index for dbms_device_limit (WHERE LOWER(username) IN (...))."""
        with connection.cursor() as cursor:
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS dbms_user_nas_user_lower "
                "ON dbms_user_nas (LOWER(username))"
            )

    def index_login_time(self, connection, existing):
        """radpostauth (written by FreeRADIUS) has no index on authdate; the Authentication Audit summary
        counts the logins of the last 24 hours / 7 / 30 days, which would read the whole table without it."""
        if "radpostauth" not in existing:
            return
        if self._has_index(connection, "radpostauth", "authdate"):
            return
        with connection.cursor() as cursor:
            cursor.execute("CREATE INDEX dbms_authdate ON radpostauth (authdate)")
        self.stdout.write(self.style.SUCCESS("radpostauth: added an index on authdate."))
