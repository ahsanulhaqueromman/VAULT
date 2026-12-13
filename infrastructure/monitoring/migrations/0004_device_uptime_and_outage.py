# Generated manually for DeviceUptimeDay and DeviceOutage.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("monitoring", "0003_remove_power_monitoring"),
    ]

    operations = [
        migrations.CreateModel(
            name="DeviceOutage",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("device_id", models.BigIntegerField(db_index=True)),
                ("started_at", models.DateTimeField(db_index=True)),
                ("ended_at", models.DateTimeField(blank=True, null=True)),
                ("duration_s", models.PositiveIntegerField(blank=True, null=True)),
                ("source", models.CharField(default="monitor", max_length=20)),
                ("maintenance", models.BooleanField(default=False)),
            ],
            options={
                "ordering": ["-started_at"],
            },
        ),
        migrations.CreateModel(
            name="DeviceUptimeDay",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("device_id", models.BigIntegerField(db_index=True)),
                ("day", models.DateField(db_index=True)),
                ("checks", models.PositiveIntegerField(default=0)),
                ("up_checks", models.PositiveIntegerField(default=0)),
                ("rtt_sum", models.FloatField(default=0.0)),
                ("rtt_count", models.PositiveIntegerField(default=0)),
                ("max_ms", models.FloatField(blank=True, null=True)),
            ],
            options={
                "ordering": ["day"],
                "unique_together": {("device_id", "day")},
            },
        ),
    ]
