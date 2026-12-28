# Huawei also writes the start and end of a session as plain command records: Command="log on" (with
# Result=Success or Fail) and Command="log off" (the user quit, or closed the window). These were stored as
# configuration changes, so a session that had ended still showed as Active, with "log off" as a change, and
# Backup on configuration change saw a change. Store them as what they are: a login, a failed login, a logout.

from django.db import migrations

LOG_ON = r"^log ?(on|in)$"
LOG_OFF = r"^log ?(off|out)$"


def forwards(apps, schema_editor):
    CommandEvent = apps.get_model("commandlog", "CommandEvent")
    rows = CommandEvent.objects.filter(vendor="huawei", kind__in=("change", "command"))
    rows.filter(command__iregex=LOG_OFF).update(kind="logout")
    log_on = rows.filter(command__iregex=LOG_ON)
    log_on.filter(result__istartswith="fail").update(kind="login-failed")
    log_on.update(kind="login")      # the failed ones are no longer "change", so this leaves them


class Migration(migrations.Migration):

    dependencies = [
        ("commandlog", "0005_huawei_login_records"),
    ]

    operations = [
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]
