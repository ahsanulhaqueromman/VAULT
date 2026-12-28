# The audit trail moved from the backups app to its own app. The table (backups_auditevent) already exists -
# created by backups 0001 - so this migration only tells Django the model now belongs here.

import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        ("backups", "0002_auditevent_moved_to_audit"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            state_operations=[
                migrations.CreateModel(
                    name="AuditEvent",
                    fields=[
                        ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                        ("ts", models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                        ("username", models.CharField(blank=True, max_length=150)),
                        ("action", models.CharField(db_index=True, max_length=80)),
                        ("target", models.CharField(blank=True, max_length=255)),
                        ("detail", models.TextField(blank=True)),
                        ("remote_addr", models.GenericIPAddressField(blank=True, null=True)),
                    ],
                    options={"db_table": "backups_auditevent", "ordering": ["-id"]},
                ),
            ],
            database_operations=[],
        ),
    ]
