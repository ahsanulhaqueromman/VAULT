# The audit trail moved to its own app (infrastructure/audit, migration audit 0001). The table stays where it
# is; only Django's record of which app owns the model changes, so no audit entry is lost.

from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [
        ("backups", "0001_initial"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            state_operations=[migrations.DeleteModel(name="AuditEvent")],
            database_operations=[],
        ),
    ]
