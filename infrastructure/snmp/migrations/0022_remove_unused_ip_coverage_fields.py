from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [
        ("snmp", "0021_devicesnmp_ipv4_coverage_devicesnmp_ipv6_coverage"),
    ]

    # RESTRICT rather than CASCADE: unexpected dependent objects must not
    # be silently removed with these two obsolete columns.
    operations = [
        migrations.SeparateDatabaseAndState(
            database_operations=[
                migrations.RunSQL(
                    sql=(
                        'ALTER TABLE "snmp_devicesnmp" '
                        'DROP COLUMN "ipv4_coverage" RESTRICT, '
                        'DROP COLUMN "ipv6_coverage" RESTRICT;'
                    ),
                    reverse_sql=(
                        'ALTER TABLE "snmp_devicesnmp" '
                        "ADD COLUMN ipv4_coverage varchar(12) DEFAULT 'unknown' NOT NULL, "
                        "ADD COLUMN ipv6_coverage varchar(12) DEFAULT 'unknown' NOT NULL;"
                        'ALTER TABLE "snmp_devicesnmp" '
                        'ALTER COLUMN ipv4_coverage DROP DEFAULT, '
                        'ALTER COLUMN ipv6_coverage DROP DEFAULT;'
                    ),
                ),
            ],
            state_operations=[
                migrations.RemoveField(model_name="devicesnmp", name="ipv4_coverage"),
                migrations.RemoveField(model_name="devicesnmp", name="ipv6_coverage"),
            ],
        ),
    ]
