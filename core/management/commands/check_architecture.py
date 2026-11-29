"""python manage.py check_architecture  - verify the tier rules of core/architecture.py."""
from django.core.management.base import BaseCommand, CommandError

from core.architecture import check


class Command(BaseCommand):
    help = "Check the Clean Architecture rules (domain <- application <- infrastructure / presentation) and the legacy tier rules."

    def handle(self, *args, **options):
        problems = check()
        if problems:
            for p in problems:
                self.stderr.write(str(p))
            raise CommandError(f"{len(problems)} architecture rule(s) broken. See core/architecture.py.")
        self.stdout.write(self.style.SUCCESS("Architecture OK: every dependency points inwards."))
