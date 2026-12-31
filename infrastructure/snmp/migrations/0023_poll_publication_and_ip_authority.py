from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [("snmp", "0022_remove_unused_ip_coverage_fields")]

    # Additive, non-destructive. Old cached readings remain searchable but
    # cannot prove an address family was completely observed.
    operations = [
        migrations.AddField(model_name="devicesnmp", name="poll_token",
                            field=models.CharField(blank=True, default="", editable=False, max_length=32)),
        migrations.AddField(model_name="devicesnmp", name="poll_scope_valid",
                            field=models.BooleanField(default=True, editable=False)),
        migrations.AddField(model_name="devicesnmp", name="ip_v4_complete",
                            field=models.BooleanField(default=False, editable=False)),
        migrations.AddField(model_name="devicesnmp", name="ip_v6_complete",
                            field=models.BooleanField(default=False, editable=False)),
        migrations.AddField(model_name="devicesnmp", name="ip_authority_incomplete",
                            field=models.BooleanField(default=True, editable=False)),
        migrations.AddField(model_name="devicesnmp", name="ip_snapshot_context",
                            field=models.CharField(blank=True, default="", editable=False, max_length=128)),
        migrations.AddField(model_name="ipanalysis", name="pending", field=models.BooleanField(default=False)),
        # Force automatic analysis to refresh its cached summary once; this does
        # not delete conflicts/history or readings.
        migrations.RunSQL("UPDATE snmp_ipanalysis SET analyzed_at = '1970-01-01 00:00:00+00'", migrations.RunSQL.noop),
    ]
