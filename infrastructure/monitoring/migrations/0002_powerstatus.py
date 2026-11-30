import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("devices", "0001_initial"),
        ("monitoring", "0001_initial"),
    ]

    operations = [
        migrations.CreateModel(
            name="PowerStatus",
            fields=[
                ("device", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, primary_key=True,
                                                related_name="power_status", serialize=False, to="devices.device")),
                ("status", models.CharField(default="unknown", max_length=10)),
                ("ok", models.PositiveSmallIntegerField(default=0)),
                ("fault", models.PositiveSmallIntegerField(default=0)),
                ("absent", models.PositiveSmallIntegerField(default=0)),
                ("total", models.PositiveSmallIntegerField(default=0)),
                ("expected", models.PositiveSmallIntegerField(default=0)),
                ("psus", models.JSONField(blank=True, default=list)),
                ("source", models.CharField(blank=True, max_length=20)),
                ("error", models.CharField(blank=True, max_length=200)),
                ("checked_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("changed_at", models.DateTimeField(default=django.utils.timezone.now)),
            ],
        ),
    ]
