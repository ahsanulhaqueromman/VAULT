# Device operations

Apply the device migrations through `devices.0004_port_poll_time` with `python manage.py migrate` during the normal release. Refresh static assets and restart the web and worker processes together. There is no SNMP sweep or backup during migration.

## Polling load and deployment checks

* Background inventory sweeps use five concurrent workers by default. An explicit `DBMS_SNMP_WORKERS` value takes precedence. Each result is processed as it arrives. Unchanged inventory readings advance the device timestamp without replacing the port rows.
* Manual **Poll SNMP** requests allow up to three active reads per web process. Requests for the same device share a ten-second cooldown after a poll. A busy response returns HTTP 429 and `Retry-After`. The default cache is local to each process, so multiple web processes have independent limits. Live port refreshes and scheduled polls have separate limits.
* Run `python manage.py check --deploy` with the deployment settings to review SSH host key checks, password display, remote setup and allowed device networks. Warnings leave the settings unchanged. Verify that the management addresses of all devices are covered before narrowing `DBMS_ALLOWED_NETWORKS`.
* To check server load after a release, compare a complete sweep and a scheduled backup with a previous run of similar size. Look at device CPU, SNMP timeouts, backup duration and database writes.

## Cisco ASR 9000 power supplies

On **Hardware & Ports**, run **Poll SNMP**. **Present** means the device exposed an installed power module without a usable operating state. These modules do not count toward the ON or DOWN totals. An existing fault stays open when a poll returns no power states.

If other readings succeed but **No PSU data** persists, check **Configure** for a community override. A port-only override still uses the profile's community. Have the network administrator verify the effective read-only community's access to the chassis inventory and power tables. Some IOS XR releases restrict these readings to [SystemOwner](https://community.cisco.com/t5/service-providers-knowledge-base/asr9000-monitoring-power-supply-information-via-snmp/ta-p/3109984). VAULT requires no write access. Keep management access limited to approved monitoring hosts.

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

## Backup collection and checksums

Paged SSH reads require the complete prompt for the current session. The
reader removes a matching command echo and refuses empty or interrupted
responses. VAULT limits decoded SSH output to 128 MiB per command and
512 MiB across active reads in one process. These limits cover input bytes.
Allow extra memory for normalization, encryption and completed responses.
After a limit failure check command scope and worker concurrency. A failed
collection leaves the previous recovery point intact.

The verification API compares the file with its stored SHA-256 checksum and flags empty files, binary content and a trailing paging prompt. A legacy file without a checksum is unverified. A match confirms consistency with the recorded snapshot. It cannot prove that every command was captured or that the device will accept a restore.
