# Break-glass logins (domain/commandlog/break_glass.py)

import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("commandlog", "0002_hardwarealarm"),
    ]

    operations = [
        migrations.CreateModel(
            name="BreakGlassLogin",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("event_id", models.BigIntegerField(unique=True)),
                ("device_ip", models.CharField(max_length=45)),
                ("username", models.CharField(max_length=64)),
                ("source_ip", models.CharField(blank=True, default="", max_length=64)),
                ("at", models.DateTimeField()),
                ("found_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("acknowledged_at", models.DateTimeField(blank=True, null=True)),
                ("acknowledged_by", models.CharField(blank=True, default="", max_length=150)),
            ],
            options={
                "ordering": ["-at", "-id"],
                "indexes": [models.Index(fields=["acknowledged_at"], name="breakglass_open")],
            },
        ),
    ]
