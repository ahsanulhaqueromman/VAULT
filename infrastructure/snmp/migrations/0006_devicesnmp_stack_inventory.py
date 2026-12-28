from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("snmp", "0005_devicesnmp_slots")]

    operations = [
        migrations.AddField(
            model_name="devicesnmp", name="stack_inventory",
            field=models.JSONField(blank=True, default=dict),
        ),
    ]
