"""Shared notification cache invalidation across presentation modules."""
from django.core.cache import cache

NOTIF_KEYS = ("vault:notif:0", "vault:notif:1")


def clear_notif_cache():
    cache.delete_many((*NOTIF_KEYS,"vault:ip-duplicate-notices"))
