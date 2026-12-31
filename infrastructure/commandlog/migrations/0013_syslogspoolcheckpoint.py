from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("commandlog", "0012_syslogloss")]

    operations = [
        migrations.CreateModel(
            name="SyslogSpoolCheckpoint",
            fields=[
                ("stream", models.CharField(max_length=32, primary_key=True, serialize=False)),
                ("sequence", models.PositiveBigIntegerField(default=0)),
            ],
        ),
    ]
