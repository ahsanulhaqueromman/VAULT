# Device operations

Apply migration `devices.0003_device_operations` with `python manage.py migrate` during the normal release. Refresh static assets and restart the web and worker processes together. There is no SNMP sweep or backup during migration.

## Search ports

Choose **Find ports** in Device Inventory or enter two or more characters in global search and choose **Search all ports**. Search matches the device name, IP, interface name and description. Open a result to see the matching interface on the device.

Results use the last SNMP inventory poll or live port read. The device count shows how much of the inventory is indexed. Enable periodic polling or run **Poll SNMP** on a configured device to populate the index. Optical readings come from **Live ports**. Their measurement time appears separately when older than the inventory poll. An empty or failed poll can leave an older result visible. Check its timestamp.

## Dashboard and maintenance

* Choose **Pin to dashboard** in the device action menu. Pins belong to the signed-in account. Unpin from the dashboard or the same menu.
* Operators and administrators can choose **Maintenance** for 15 minutes to 24 hours. Use **End now** to finish early. Changing the duration starts a new period from now.
* During maintenance, reachability, hardware, SNMP and backup failure notifications for the device are muted. Monitoring, configuration collection, actual job results, security notices and audit logs continue. Existing problems can reappear after expiry. A muted transition is not replayed.

## Same address, new hardware

With SNMP polling enabled, a change between two valid single-chassis serial numbers on the same device produces a notice and requests a backup after the poll commits. A busy worker queues the request. Identical configuration is saved once for the replacement. Existing snapshots follow normal retention. Acknowledging the notice does not approve SSH keys or mark the backup successful.

If no reliable single chassis serial is available, use **Edit** and mark the hardware as replaced. Check the login, device type and SSH host key using the normal replacement procedure. Address, authentication and configuration-size safeguards still apply. Check Backup Jobs for the actual result.

## Verify a backup

Choose **Verify** beside a saved version. VAULT compares the file with its stored SHA-256 checksum and flags empty files, binary content and a trailing paging prompt. A legacy file without a checksum is unverified. A match confirms consistency with the recorded snapshot. It cannot prove that every command was captured or that the device will accept a restore.
