"""Index canonical IPv4/IPv6 addresses for subnet range searches."""
from django.db import migrations, models
from django.db.models.functions import Cast


class Migration(migrations.Migration):
    dependencies = [("snmp", "0010_scoped_ipv6")]
    operations = [
        migrations.AddIndex(
            model_name="snmpaddress",
            index=models.Index(Cast("address", models.GenericIPAddressField()), name="snmp_addr_inet_idx"),
        ),
    ]
