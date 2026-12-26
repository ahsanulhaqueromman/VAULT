"""VAULT-specific warnings for manage.py check --deploy. Never log secrets or addresses."""
from ipaddress import ip_network

from django.conf import settings
from django.core.checks import Tags, Warning, register

from core.netguard import inventory_mode


@register(Tags.security, deploy=True)
def device_protection(app_configs, **kwargs):
    warnings = []
    if not settings.SSH_HOSTKEY_CHECK:
        warnings.append(Warning("SSH device host key verification is disabled.",
                                hint="Enable DBMS_SSH_HOSTKEY_CHECK and verify trusted device identities.",
                                id="vault.W001"))
    policy = getattr(settings, "SSH_ENROLLMENT", "compat")
    if policy not in ("compat", "verified") or (policy == "verified" and not settings.SSH_HOSTKEY_CHECK):
        warnings.append(Warning("Invalid SSH enrollment configuration. Device logins will be blocked.",
                                hint="Use compat or verified and enable host key checks.", id="vault.W006"))
    if settings.REVEAL_SAVED_PASSWORDS:
        warnings.append(Warning("Saved device passwords can be revealed to administrators.",
                                hint="Set DBMS_REVEAL_PASSWORDS=0 unless password display is required.",
                                id="vault.W002"))
    if settings.SETUP_FROM_ANYWHERE:
        warnings.append(Warning("Initial administrator setup allows remote access.",
                                hint="Turn off DBMS_SETUP_FROM_ANYWHERE after provisioning.",
                                id="vault.W003"))
    if inventory_mode():
        return warnings  # membership is enforced at connection time, including for an empty inventory
    try:
        networks = [ip_network(value, strict=False) for value in settings.ALLOWED_DEVICE_NETWORKS]
    except ValueError:
        warnings.append(Warning("The device network list contains an invalid network.",
                                hint="Correct DBMS_ALLOWED_NETWORKS before polling devices.", id="vault.W004"))
    else:
        if not networks or any(net.prefixlen == 0 for net in networks):
            warnings.append(Warning("Device destinations are not restricted to specific management networks.",
                                    hint="Use DBMS_ALLOWED_NETWORKS=inventory or specify management CIDRs.",
                                    id="vault.W005"))
    return warnings
