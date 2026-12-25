"""Allow device-reported optical power alarms in existing hardware alert records."""
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("commandlog", "0006_huawei_log_on_off")]
    operations = [
        migrations.AlterField(
            model_name="hardwarealarm",
            name="kind",
            field=models.CharField(choices=[("power", "Power supply"), ("fan", "Fan"),
                                           ("temperature", "Temperature"), ("optical", "Optical power"),
                                           ("cpu", "CPU")], max_length=16),
        ),
    ]
