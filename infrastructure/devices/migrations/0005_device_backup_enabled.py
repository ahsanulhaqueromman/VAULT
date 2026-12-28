from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("devices", "0004_port_poll_time")]
    operations = [
        migrations.AddField(model_name="device", name="backup_enabled", field=models.BooleanField(default=True)),
    ]
