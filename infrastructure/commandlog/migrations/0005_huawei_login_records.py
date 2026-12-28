# Huawei writes the outcome of a login as a command record: Command="log on fail" (refused) or
# "log on success" (accepted). These were stored as configuration changes, so a refused login showed in the
# Session Log as an active session with one change. Store them as what they are: a failed login, or a login.

from django.db import migrations

FAILED = r"^log ?(on|in) +fail"
ACCEPTED = r"^log ?(on|in) +succe"


def forwards(apps, schema_editor):
    CommandEvent = apps.get_model("commandlog", "CommandEvent")
    rows = CommandEvent.objects.filter(vendor="huawei", kind__in=("change", "command"))
    rows.filter(command__iregex=FAILED).update(kind="login-failed")
    rows.filter(command__iregex=ACCEPTED).update(kind="login")


class Migration(migrations.Migration):

    dependencies = [
        ("commandlog", "0004_hardwarealarm_silenced"),
    ]

    operations = [
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]
