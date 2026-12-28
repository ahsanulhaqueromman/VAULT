"""Off-peak resumable catalogue of role-safe, indexed saved-backup IPs."""
from django.core.management.base import BaseCommand,CommandError
from infrastructure.backups import repositories as storage,ip_suggestions


class Command(BaseCommand):
    help="Refresh encrypted masked IP suggestions from existing candidate sidecars. Run build_ip_index first; no raw config reads or network queries."

    def add_arguments(self,parser):
        parser.add_argument('--limit',type=int,default=200)
        parser.add_argument('--seconds',type=int,default=15)
        parser.add_argument('--reset',action='store_true',help='Start a new pass after backup changes or index prewarm.')

    def handle(self,*args,**options):
        limit=options['limit'];seconds=options['seconds']
        if not 1<=limit<=1000 or not 1<=seconds<=120:
            raise CommandError("Use --limit 1–1000 and --seconds 1–120")
        try:
            obj=ip_suggestions.build_batch(storage,limit=limit,seconds=seconds,reset=options['reset'])
        except (OSError,ValueError) as exc:
            raise CommandError("Catalogue unavailable; retry off peak or start a fresh pass with --reset") from exc
        self.stdout.write(f"Examined={obj['examined']} IndexedAddresses={len(obj['entries'])} Deferred={obj['deferred']} Truncated={obj['truncated']} CompletePass={obj['complete']}")
        if not obj['complete']:
            self.stdout.write("Run again without --reset to continue.")
        self.stdout.write("Suggestions use indexed backups only. Full IP Search independently checks all eligible backups.")
