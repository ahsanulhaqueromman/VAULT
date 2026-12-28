from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models
from django.db.models.functions import Upper


class Migration(migrations.Migration):
    # PostgreSQL builds indexes while the Syslog receiver continues writing.
    atomic = False
    dependencies = [("commandlog", "0009_session_report_details")]
    operations = [
        AddIndexConcurrently(model_name="commandevent", index=models.Index(fields=["-received_at", "-id"],
            condition=~models.Q(kind="login-failed"), name="cmdlog_session_time")),
        AddIndexConcurrently(model_name="commandevent", index=models.Index(Upper("username"), "received_at", "device_ip",
            name="cmdlog_upper_user_time")),
    ]
