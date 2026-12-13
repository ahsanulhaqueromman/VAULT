# Generated manually to match infrastructure.devices.models.Device maintenance fields.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("devices", "0002_remove_device_schedule_last_date"),
    ]

    operations = [
        migrations.AddField(
            model_name="device",
            name="maintenance_reason",
            field=models.CharField(blank=True, default="", max_length=200),
        ),
        migrations.AddField(
            model_name="device",
            name="maintenance_until",
            field=models.DateTimeField(blank=True, db_index=True, null=True),
        ),
    ]
