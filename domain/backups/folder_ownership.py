"""Which backup folder a device's configuration goes into. Pure rule, no I/O.

A device names its own folder with the hostname written in its configuration. That name is not unique
(factory defaults such as "Switch" or "HUAWEI") and it is controlled by whoever can configure the device.
So a folder belongs to the device ADDRESS that saved into it first:

  * two devices reporting the same hostname never share one history (no false "unchanged", no mixed
    versions an engineer could restore onto the wrong box);
  * a device cannot plant configurations in another device's history by copying its hostname.

The second device gets "<hostname>_<its address>". An owner that is no longer in the inventory (the device
was deleted or moved to a new address) hands the folder over.
"""
NAME_MAX = 100


def address_suffix(ip):
    return "_" + "".join(ch if ch.isalnum() else "_" for ch in ip)


def folder_for(wanted, device_ip, owner_ip, owner_in_inventory):
    """`wanted` (already a safe folder name) or a per-address variant when another device owns it."""
    if not owner_ip or owner_ip == device_ip or not owner_in_inventory:
        return wanted[:NAME_MAX]
    suffix = address_suffix(device_ip)
    return wanted[:NAME_MAX - len(suffix)] + suffix
