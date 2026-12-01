# Compliance was removed: drop its rules table

from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [
        ("backups", "0004_configchange"),
    ]

    operations = [
        migrations.DeleteModel(name="ComplianceRule"),
    ]
