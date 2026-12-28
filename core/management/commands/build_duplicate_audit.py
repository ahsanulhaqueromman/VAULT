"""Off-peak bounded latest-saved-configuration duplicate analysis."""
from django.core.management.base import BaseCommand,CommandError
from infrastructure.backups import duplicate_audit


class Command(BaseCommand):
    help="Build the encrypted duplicate IP candidate catalogue in resumable bounded batches; no device queries."

    def add_arguments(self,parser):
        parser.add_argument("--limit",type=int,default=100)
        parser.add_argument("--seconds",type=int,default=15)
        parser.add_argument("--reset",action="store_true",help="Start a fresh scan; keep any prior published snapshot.")

    def handle(self,*args,**opts):
        if not 1<=opts["limit"]<=500 or not 1<=opts["seconds"]<=120:
            raise CommandError("Use --limit 1–500 and --seconds 1–120")
        result=duplicate_audit.maintain(limit=opts["limit"],seconds=opts["seconds"],force=True,reset=opts["reset"])
        self.stdout.write(f"State={result['state']} Checked={result.get('scanned',0)} Total={result.get('total',0)} Unavailable={result.get('unavailable',0)} UnverifiedFolders={result.get('unverified_folders',0)} UnknownVRF={result.get('unknown_vrf',0)} Capacity={result.get('capacity',False)}")
        if result["state"]=="building":self.stdout.write("Run again without --reset to continue.")
