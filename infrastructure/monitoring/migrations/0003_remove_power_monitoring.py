"""Power supply monitoring (SNMP) was removed: drop its table and the stored SNMP settings, including the
encrypted community and SNMPv3 passwords, so no secret is left behind for a feature that no longer exists."""
from django.db import migrations

SNMP_KEYS = ("snmp_on", "snmp_version", "snmp_port", "snmp_interval", "snmp_community", "snmp_user",
             "snmp_auth_proto", "snmp_auth_pass", "snmp_priv_proto", "snmp_priv_pass", "snmp_last")


def forget_snmp_settings(apps, schema_editor):
    apps.get_model("scheduling", "AppSetting").objects.filter(key__in=SNMP_KEYS).delete()


class Migration(migrations.Migration):

    dependencies = [
        ("monitoring", "0002_powerstatus"),
        ("scheduling", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(forget_snmp_settings, migrations.RunPython.noop),
        migrations.DeleteModel(name="PowerStatus"),
    ]
