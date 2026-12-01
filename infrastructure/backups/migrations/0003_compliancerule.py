# Compliance rules (domain/backups/compliance.py)

import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("backups", "0002_auditevent_moved_to_audit"),
    ]

    operations = [
        migrations.CreateModel(
            name="ComplianceRule",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=80)),
                ("kind", models.CharField(choices=[("must", "Must have"), ("must_not", "Must not have")],
                                          max_length=10)),
                ("text", models.CharField(max_length=210)),
                ("applies_if", models.CharField(blank=True, default="", max_length=210)),
                ("enabled", models.BooleanField(default=True)),
                ("updated_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("updated_by", models.CharField(blank=True, default="", max_length=150)),
            ],
            options={"ordering": ["name", "id"]},
        ),
    ]
