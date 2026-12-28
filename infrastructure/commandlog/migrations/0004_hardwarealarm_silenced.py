# Hardware alarms: silenced (stops ringing in the browser, stays open until it clears)

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("commandlog", "0003_breakglasslogin"),
    ]

    operations = [
        migrations.AddField(
            model_name="hardwarealarm",
            name="silenced_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="hardwarealarm",
            name="silenced_by",
            field=models.CharField(blank=True, default="", max_length=150),
        ),
    ]
