from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("snmp", "0018_duplicate_history_and_ignores")]

    operations = [
        # An older last_poll_at is not necessarily the first failed observation.
        migrations.AddField(
            model_name="devicesnmp",
            name="failed_since",
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
