# Operations release gate

This document records a **release checklist, not a claim that a site has passed it**. The
installer and diagnostic tests use temporary fixture paths and fake service/firewall
output. They do not authenticate to devices, change a deployed service, or certify a
real recovery copy. Record an owner, site, exact release SHA, UTC time and independent
evidence for every item. Mark unknown items as **not verified**, and resolve them before
a public or production rollout.

## 1. Deployment boundary checks (read-only first)

| Boundary | Evidence to capture | Release gate |
| --- | --- | --- |
| Browser/proxy/Django | Actual intended URL and certificate hostname/SAN, chain, expiry and trust; HTTPS redirect; Secure, HttpOnly, SameSite session cookies; allowed hosts and trusted proxy settings (record booleans/hostname only, never values of secrets); `python manage.py check --deploy` | Use trusted HTTPS and restricted management access; do not override browser certificate warnings. HSTS/preload warnings intentionally scoped to this deployment should be reviewed, not blindly suppressed further. Existing idle/session and role revocation policy stays intact. |
| PostgreSQL and FreeRADIUS | Actual endpoints and connection type, approved grants and encrypted/isolated network paths; sanitized outputs of schema validation against a disposable database | Confirm separate DB users, no unintended public listener, approved NAS and compatibility profiles. Keep legacy MS-CHAP / SSH exceptions until the actual devices have been evaluated. |
| Collector/device identity | Approved inventory and host-key fingerprint records, recoverable prior pins, baseline collection success | Pilot identity enrollment only on authorized devices; stop and investigate any key change. No global compatibility toggle or credential migration as part of this release. |
| Off-host recovery | Matching complete encrypted transfer set, manifest and independent integrity record; last successful off-site copy and documented restoration test | A copy on the VAULT server is not off-site recovery. Verify both configured databases, key preservation, device snapshots and host pins before any irreversible cutover. See below. |
| Dependencies and supported platforms | CI results for Python 3.10 and 3.12, every advisory waiver and owner, accepted risk and exit condition | No automatic upgrade/waiver change. Review an update's compatibility separately; failing CI blocks release. Use the existing documented exceptions only while the affected profiles still require them. |

## 2. Syslog transport rollout and rollback

- Inventory each approved sender's address, transport and port first. UDP-only equipment must be
  migrated explicitly before choosing TCP-only; **TCP does not encrypt or authenticate syslog**.
  Keep sensitive logs on a protected management network.
- Record configured `SYSLOG_PORT` and `DBMS_SYSLOG_UDP`, verified service-owned
  listeners, UFW state and the managed `vault-syslog` rules. Review unmanaged rules
  individually; a matching allow rule is not proof that the firewall is enforcing an intended policy.
- On a separately authorized maintenance window, retain the exact old unit, environment settings and
  root-managed firewall configuration. Maintain a verified independent administrative path, such as
  console access, before touching firewall or service configuration.
- With senders migrated, set `DBMS_SYSLOG_UDP=0` for TCP-only (default `1` is mixed).
  Rerun `deploy/maintenance/enable_syslog.sh` **only on the authorized target**. It verifies
  both the expected port and receiver PID, then reconciles tagged rules; unverified or mismatched
  listeners leave old syslog rules in place. Do not mistake the listener check for end-to-end delivery.
- Compare representative sender records, timestamps, rejected packets and alarm continuity before
  and after cutover. Inactive UFW means managed rules are **not enforced**; unknown status is an error.
- If continuity drops or verification fails, restore the prior explicit port/transport and unit
  configuration, verify original listeners, resynchronize the old managed policy, and have the
  affected sender owners confirm receipt again. Do not remove unrelated firewall rules or broadly
  open ports to recover access. If the independent management path is unavailable, stop the rollout.

## 3. Isolated disaster recovery rehearsal

1. Establish target RPO (data-loss window) and RTO (restore time), name the recovery operator,
   and record actual values after the exercise; backup staging alone cannot prove either.
2. Quiesce writes or coordinate consistent snapshots. Generate the existing encrypted
   `backup_vault.sh --for-transfer` set using the approved existing recovery public key. Keep the
   private key off the server. Transfer only the complete matching encrypted files and SHA-256 marker
   through separately authorized authenticated storage, not the entire mixed archive directory.
3. In a disposable, network-isolated restore environment, check expected filenames, nonempty files,
   matching timestamp, manifest hashes and independent origin authentication. A manifest alone is not
   proof of producer identity or cross-database snapshot consistency.
4. Decrypt using the authorized off-host recovery key; restore app and RADIUS dumps only into fresh
   empty fixture/recovery databases. Inspect tar members before extracting into an empty staging
   directory; reject unsafe paths, links, unexpected members, or archive ownership. Never extract
   directly into the running server. Confirm row/table counts, device snapshots, key file integrity,
   recovery of encrypted fixture credentials and retained approved host keys without logging secrets.
5. Start the restored application **without background jobs or outbound device/RADIUS traffic**.
   Validate portal authentication and role restrictions, inventory, backup history and representative
   saved configuration checksums. No real device commands, live AAA requests or device access during
   rehearsal. Record times, gaps, and the operator's sign-off. Clean disposable recovery secrets and
   data from that environment according to its retention policy.

Do not claim site readiness or start another deployment until the independent management path and
actual recovery evidence have been reviewed. Preserve the original session/authentication policy and
existing live data throughout this release.
