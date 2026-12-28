# Configuration changes to review (domain/backups/change_alert.py)

import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("backups", "0003_compliancerule"),
    ]

    operations = [
        migrations.CreateModel(
            name="ConfigChange",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("ip", models.CharField(max_length=253)),
                ("name", models.CharField(max_length=100)),
                ("file", models.CharField(max_length=300)),
                ("previous", models.CharField(max_length=300)),
                ("added", models.PositiveIntegerField(default=0)),
                ("removed", models.PositiveIntegerField(default=0)),
                ("changed_by", models.CharField(blank=True, default="", max_length=300)),
                ("at", models.DateTimeField(default=django.utils.timezone.now)),
                ("reviewed_at", models.DateTimeField(blank=True, null=True)),
                ("reviewed_by", models.CharField(blank=True, default="", max_length=150)),
            ],
            options={
                "ordering": ["-at", "-id"],
                "indexes": [models.Index(fields=["reviewed_at"], name="cfgchange_open")],
            },
        ),
    ]
