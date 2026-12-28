"""Explicit off-peak bounded prewarm for the derived encrypted IP evidence index."""
import base64
import json
import time
from django.core.management.base import BaseCommand, CommandError
from domain.backups import ip_search
from infrastructure.backups import ip_candidate_index as index, repositories as storage


def _encode(key):
    return base64.urlsafe_b64encode(json.dumps(list(key),separators=(",",":")).encode()).decode()


def _decode(value):
    if not value:
        return ("","")
    try:
        key=json.loads(base64.urlsafe_b64decode(value))
        if not isinstance(key,list) or len(key)!=2 or not all(isinstance(v,str) and len(v)<=2048 for v in key):
            raise ValueError
        return tuple(key)
    except (ValueError,TypeError,UnicodeError) as exc:
        raise CommandError("Invalid IP index continuation cursor") from exc


class Command(BaseCommand):
    help="Prewarm role-safe encrypted IP candidate sidecars only; original backups are unchanged. Run off peak, one bounded batch at a time."

    def add_arguments(self,parser):
        parser.add_argument("--limit",type=int,default=200,help="Maximum examined snapshots in this batch (1–1000).")
        parser.add_argument("--seconds",type=int,default=15,help="Soft elapsed target, checked between snapshots (1–120 sec).")
        parser.add_argument("--cursor",default="",help="Resume after the prior returned cursor; omit for a fresh pass.")

    def handle(self,*args,**opts):
        limit=opts["limit"]; seconds=opts["seconds"]
        if not 1<=limit<=1000 or not 1<=seconds<=120:
            raise CommandError("Use --limit 1–1000 and --seconds 1–120")
        cursor=_decode(opts["cursor"]); last=cursor; examined=already=built=deferred=0; more=False
        deadline=time.monotonic()+seconds
        try:
            for folder,stamp in sorted(storage.device_folders(strict=True),key=lambda item:item[0].name):
                if folder.name<cursor[0]:
                    continue
                paths=sorted(storage.versions(folder,stamp),key=lambda p:p.relative_to(folder).as_posix())
                for path in paths:
                    key=(folder.name,path.relative_to(folder).as_posix())
                    if key<=cursor:
                        continue
                    if examined>=limit or (examined and time.monotonic()>=deadline):
                        more=True; break
                    examined+=1;last=key
                    try:
                        source=storage.resolve(*key)
                        if index.ready(source): already+=1
                        elif index.build(source,storage.read_text,max_chars=ip_search.MAX_CANDIDATE_CHARS): built+=1
                        else: deferred+=1
                    except Exception:
                        deferred+=1
                if more: break
        except OSError as exc:
            raise CommandError("Unable to enumerate all saved backups; retry a fresh pass") from exc
        self.stdout.write(f"Checked={examined} AlreadyIndexed={already} Built={built} Deferred={deferred}")
        if more:
            self.stdout.write(f"Continue with --cursor {_encode(last)}")
        else:
            self.stdout.write("Pass complete. Deferred, changed or newly added snapshots remain readable using the original search; repeat a fresh pass later if needed.")
