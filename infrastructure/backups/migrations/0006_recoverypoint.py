from django.db import migrations, models


class Migration(migrations.Migration):
    # Never guess ownership from historical IPs. The next collection binds the exact file.
    dependencies = [("backups", "0005_delete_compliancerule"), ("devices", "0004_port_poll_time")]

    operations = [
        migrations.CreateModel(
            name="RecoveryPoint",
            fields=[
                ("device", models.OneToOneField(on_delete=models.CASCADE, primary_key=True,
                                                serialize=False, to="devices.device")),
                ("ip", models.CharField(max_length=253)),
                ("folder", models.CharField(max_length=100)),
                ("file", models.CharField(max_length=300)),
                ("collected_at", models.DateTimeField()),
                ("captured_at", models.DateTimeField()),
                ("checked_at", models.DateTimeField(db_index=True, null=True)),
                ("state", models.CharField(default="unknown", max_length=16)),
            ],
        ),
    ]
