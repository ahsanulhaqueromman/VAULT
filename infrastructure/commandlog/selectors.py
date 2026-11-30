"""Session Log - what the syslog receiver reads: which addresses may send. Everything the pages read goes through
application/commandlog/use_cases.py and the adapters in store.py."""
import logging

from django.db import Error as DatabaseError

from domain.commandlog import rules
from domain.commandlog.rules import HEARTBEAT_SECONDS  # noqa: F401  (the receiver's heartbeat interval)
from infrastructure.radius import selectors as radius

logger = logging.getLogger("dbms")


def allowed_sources():
    """Who may send syslog: ({ip: vendor}, [(network, vendor)]) from NAS Clients - the same addresses the
    firewall opens UDP 514 for (deploy/radius/vault-radius-firewall). Messages from any other address are
    dropped by the receiver."""
    try:
        return rules.parse_allowed(radius.nas_addresses())
    except DatabaseError:
        logger.warning("Syslog receiver: the RADIUS database (NAS Clients) cannot be read")
        raise
