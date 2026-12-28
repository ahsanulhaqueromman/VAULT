from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("audit", "0001_initial")]
    operations = [
        migrations.AddField(
            model_name="auditevent", name="occurrences",
            field=models.PositiveBigIntegerField(default=1, db_default=1),
        ),
    ]
