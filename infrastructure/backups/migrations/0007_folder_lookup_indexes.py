"""Match the UPPER(column) predicates Django uses for PostgreSQL iexact."""
from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models
from django.db.models.functions import Upper


class Migration(migrations.Migration):
    atomic = False
    dependencies = [("backups", "0006_recoverypoint")]
    operations = [
        AddIndexConcurrently(
            model_name="backuplog",
            index=models.Index(Upper("name"), "id", name="backuplog_upper_name_id"),
        ),
        AddIndexConcurrently(
            model_name="recoverypoint",
            index=models.Index(Upper("folder"), name="recovery_upper_folder"),
        ),
    ]
