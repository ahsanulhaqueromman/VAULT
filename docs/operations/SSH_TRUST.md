# SSH host identity and recovery

## Before rollout

Use the normal VAULT service account on the protected server, with the installed application environment, existing keys, data directory and database. Restrict command access to authorized administrators. Record the named human, device and approval in the change ticket. The audit records the local execution account, which may be a shared service identity. Protect local sudo logs separately.

Keep `DBMS_SSH_HOSTKEY_CHECK=1`. Use the same policy on every worker. Review `python manage.py check --deploy` before rollout. A configuration error can stop collection. Do not change credentials, AAA policies or device keys to resolve a trust warning.

| Setting | What happens before login |
| --- | --- |
| `DBMS_SSH_ENROLLMENT=compat` (default) | Existing pins remain strict. Previously unseen endpoints of unmanaged devices still use trust on first use. The first session can disclose credentials to the wrong peer. |
| After an enrollment in `compat` | Every approved endpoint must match. Other already pinned endpoints remain strict. A new address or port for that device requires explicit enrollment. |
| `DBMS_SSH_ENROLLMENT=verified` | Every endpoint needs an independently approved pin, including legacy devices. Missing approval blocks collection before authentication. |
| Explicitly disabled checking | Unsafe legacy configuration. Verified mode, a device approval or prior endpoint trust state will block a login. Unmanaged devices without trust state have no identity assurance. |

A new inventory ID is a new identity. Pre-enroll replacements and every expected resolved address before enabling verified mode. Inventory changes may queue an immediate backup. Until verified mode is enabled, coordinate changes with the scheduler and use a trusted management path. Check all workers, DNS failover, IPv6 and nonstandard ports in an isolated environment. Existing device pins cannot establish who verified them.

## Inspect and approve

1. Identify the device ID, inventory address, exact management IP and SSH port. Check for a replacement, routing or DNS change. Stop if unexpected.
2. Obtain **one OpenSSH public host key** (Ed25519, RSA or a supported NIST ECDSA key) and the unpadded `SHA256:...` fingerprint from an independent trusted source such as an authenticated console or approved provisioning record. Never use a private key. Comparing two values from the same unverified session provides no independent assurance.
3. Use the command below with your values. For a DNS inventory entry add `--inventory-host "$NAME"` to each invocation and repeat for each approved IP. The command reads inventory and writes audit events for changes. It makes no SSH or DNS probe.

```sh
python manage.py ssh_host_key show --device "$ID" --endpoint "$IP" --port "$PORT"

# New endpoint or endorsement of a matching legacy pin
python manage.py ssh_host_key enroll --device "$ID" --endpoint "$IP" --port "$PORT" \
  --public-key "$PUBLIC_FILE" --fingerprint "$VERIFIED_FP" --ticket "$CHANGE"

# Only for an independently confirmed change, with the previous fingerprint checked against records
python manage.py ssh_host_key rotate --device "$ID" --endpoint "$IP" --port "$PORT" \
  --current "$OLD_FP" --public-key "$REPLACEMENT_FILE" --fingerprint "$NEW_FP" --ticket "$CHANGE"
```

4. Repeat `show`. Check the approved and stored fingerprints against the ticket and inspect the administrative audit. An `ssh.hostkey.approved` event must precede file changes. Expect `ssh.hostkey.installed` on completion. Approval alone does not establish installation. A verification refusal during collection is permanent for that job, logged and recorded as `ssh.hostkey.refused` when the audit store is available.
5. Confirm normal collection and the negotiated key type in an authorized test environment before rollout. Existing driver selection and Paramiko compatibility are unchanged. A different key type can indicate a negotiation change. Assess that endpoint independently. Require an owner, isolated management path, expiry and firmware plan for legacy exceptions. Do not relax fleet settings.

## Interrupted change or recovery

Never delete a pin to learn a replacement. Preserve suspect files. Check the change record, `show` output, audit failures and storage permissions. The approval record and pin are separate atomic writes. An interrupted update may leave them inconsistent and block login. If the approved fingerprint is correct and its stored pin is absent, use the independently verified public key again.

```sh
python manage.py ssh_host_key restore --device "$ID" --endpoint "$IP" --port "$PORT" \
  --public-key "$PUBLIC_FILE" --fingerprint "$APPROVED_FP" --ticket "$CHANGE"
```

If a valid old pin remains, also supply `--current "$STORED_FP"`. Restore only reinstalls the approved key. For malformed or ambiguous records, preserve evidence and recover a consistent trusted set before retrying. Resolve partial audits separately. If reverting policy to `compat`, retain the complete trust directory. This reopens first-use risk for unmanaged endpoints.

Protect and restore the entire `DBMS_DATA/hostkeys/` directory with its inventory database, including `.known_hosts`, `.seen` and `.trust.json` files. Markers are written on enrollment and first use of each legacy pin after upgrade. They cannot protect earlier losses or removal of the entire directory. Files on the same host cannot defend against its compromise. Run incident recovery against a known-good independent copy and review later rotations.

## Syslog and audit

- Plain TCP and UDP provide no sender authentication or confidentiality. Source filtering, rate limits and recent TCP suppression of UDP are partial safeguards. Treat events as unverified signals and corroborate sensitive findings.
- Inventory sender addresses first. `DBMS_SYSLOG_EXACT_ONLY=1` ignores NAS ranges except single-address entries including /32 and /128. `DBMS_SYSLOG_UDP=0` turns off UDP. Each option can cause gaps. Invalid switches stop the receiver. Check event counts, rejections, alarms and database health during a staged rollout. Restore prior settings if coverage drops.
- Decide between authenticated tunnels and a mutually authenticated TLS collector with certificate lifecycle management. Preserve verified source-to-device mapping. VAULT currently uses the socket peer address, so an ordinary relay can collapse sender identities. Never infer trusted identity from message text. Plan ingress filtering separately.
- A NAS shared-secret display request now fails if its audit insert fails. Other changes can complete before an audit error. Monitor VAULT errors and reconcile state before retrying. Choose a durable per-database outbox and independently protected log destination for reliable administrative records. Separate filesystem, database and service actions need explicit completion and reconciliation.

## Encrypted recovery

`deploy/maintenance/backup_vault.sh --for-transfer` stages files locally. It requires the full fingerprint of an existing approved recovery public key in `DBMS_DR_GPG_RECIPIENT`, both configured databases, regular nonempty `secret.key` and `session.key`, and real `backups/` and `hostkeys/` directories. Sites with externally managed session keys, linked directories or no RADIUS database need a separate reviewed plan. The flag includes configurations and refuses plaintext. Check capacity and local retention first.

- Require a new `vault-set-<timestamp>.sha256` and the four matching encrypted files (app, RADIUS, keys, device configurations). Reject partial, unexpected or stale sets. A marker verifies staging order only. Validate expected filenames and checksums at the destination. Neither checksums nor public-key encryption prove the producer's identity or a consistent point in time.
- Arrange a separately administered, authenticated pull and immutable retention. Do not copy the entire directory. Keep the private recovery key and storage administration off the VAULT server. Protect signing or independent integrity records, configuration and recovery dependencies separately. Alert on missed copies and failed checks.
- Establish recovery time and recovery point targets. Quiesce writes or coordinate consistent snapshots. Rehearse isolated restoration of both databases, inventory, key files, approved pins and representative configurations, including decryption, checksums and identity mapping. Keep all outbound device and AAA connections disabled in the restore environment.
