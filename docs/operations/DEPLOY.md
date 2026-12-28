# Deploy

The same installer sets up a new Ubuntu / Debian server and updates an existing one.

## New server

```bash
unzip -q BdREN-VAULT.zip -d /tmp/dbms-new
sudo bash /tmp/dbms-new/vault/deploy/install.sh
```

It asks for the address people will use, the first administrator, and whether to install FreeRADIUS and HTTPS
(FreeRADIUS enabled and self-signed HTTPS are defaults), then installs everything: Python packages, PostgreSQL and both databases, FreeRADIUS with
the DBMS policies, nginx on HTTPS, the `dbms` service and a final health check. Passwords it generates are
stored only in `/opt/vault/.env`.

## Update (3 commands)

```bash
rm -rf /tmp/dbms-new && unzip -q -o ~/BdREN-VAULT.zip -d /tmp/dbms-new
sudo SVC_USER="$(systemctl show -p User --value vault || echo vault)" bash /tmp/dbms-new/vault/deploy/install.sh
sudo bash /opt/vault/deploy/radius/check_levels.sh
```

The update keeps `.env`, `data/` (backups, `secret.key`) and the databases; replaces the program files exactly
(removes files that no longer exist), migrates the database, refreshes the RADIUS level attributes and restarts.
The installer saves the previous version in `/var/backups/vault/` and restores it if migration or the
startup health check fails. Review the deployment checks below before opening the site.

### Shared sign-in limits

Manual deployments must run `python manage.py migrate --noinput` on the portal database before
starting the updated web workers. Migration `accounts.0002_throttlewindow` creates the shared
sign-in and password-change counters. The installer runs migrations automatically. Restart all
web workers together because counters in older workers' memory cannot carry over to PostgreSQL.

All workers must use the same portal database. Expired counters stop applying immediately.
The background service removes expired rows every five minutes. For a web service started
with `--no-background`, keep the separate `manage.py run_background` process running.

## Django deployment checks

Every install and update runs `manage.py check --deploy` as the service user after HTTPS and domain setup.
Errors fail verification. Warnings appear in the terminal and installer log. To make warnings fail verification
too, run `sudo VAULT_STRICT_DEPLOY=1 bash deploy/install.sh`. A failed final check returns a nonzero exit
status and leaves the installed services running. It does not trigger a rollback.

For `vault.W005`, see [restrict device destinations](#restrict-device-destinations-vaultw005). Resolve HTTPS warnings by checking
the reverse proxy and TLS settings. Restart affected services after changing settings. To repeat strict
verification without reinstalling, use the installed directory and service account (defaults shown).

```bash
cd /opt/vault
sudo -u vault -H .venv/bin/python manage.py check --deploy --fail-level WARNING
```

The Security workflow runs the strict check on Python 3.10 and 3.12 with a simulated HTTPS site and a
documentation-only network. The installer checks the server's own settings.

## Restrict device destinations (vault.W005)

With `DBMS_ALLOWED_NETWORKS` unset, blank or set to `inventory`, the installed application uses
Device Inventory as its destination list. Review existing devices and administrator accounts before
upgrading. After the normal update, no additional command or restart is needed for inventory edits.
This setting has no effect on website access.

* Administrators can add, import, move and delete destinations. Operators can edit other details and
  run backups. Only saved IPs and hostnames are eligible. An empty inventory allows no connections.
* Each new SSH, ping or SNMP operation reads the saved targets. Polling workers share one list per
  sweep. An ongoing sweep can finish with its original list. SSH checks the current ID and address
  again after preflight. Existing sessions are not interrupted.
* A saved DNS name follows its current DNS answers. VAULT checks all answers for special-use
  addresses and pins the chosen IP for that connection. Prefer literal IPs for a fixed destination.
* Explicit CIDRs remain in manual mode, independent of inventory edits. A /0 still triggers
  `vault.W005`. Keep manual limits if the site needs a fixed management boundary.

To check the active mode in a newly started process, use the installed directory and service account.

```bash
cd /opt/vault
sudo -u vault -H .venv/bin/python manage.py show_network_policy
```

### Migrate a previous exact IP snapshot

Only use this step if you previously applied the static snapshot script and now want live updates.
Install the new code first. Pause inventory edits, preview the switch, check the device count and
apply while backups are idle. The script verifies policy coverage without contacting devices.

```bash
sudo python3 -I deploy/maintenance/restrict_device_networks.py --inventory
sudo python3 -I deploy/maintenance/restrict_device_networks.py --inventory --apply
```

The script refuses a mismatched snapshot or an existing scoped network policy. Review such settings
manually before choosing `DBMS_ALLOWED_NETWORKS=inventory`. The script saves a private copy under
`/var/backups/vault/` and restores it if verification fails. A change of mode requires a one-time
`sudo systemctl restart vault` during maintenance. Allow for a brief monitoring gap. Verify the next
ping, SNMP readings and a test backup. To undo the change, restore the prior setting and restart when idle.

## Backup account on the devices

VAULT needs an account on each device that can **see the whole configuration but change nothing**. A plain
read-only level is often not enough: the device then returns only part of the configuration (or refuses the
command) while the backup still looks successful. Set this up once per device. Commands differ between OS
versions, so **test on one device first** and compare the saved file with a full `show running-config`.

| Vendor | One-time setup (example) |
|---|---|
| Cisco IOS / IOS-XE | `privilege exec level 3 show running-config` and `file privilege 3`, backup user at privilege 3. On some versions `privilege exec level 3 show running-config view full` is enough. |
| Huawei VRP | `command-privilege level 1 view shell display current-configuration` |
| Juniper Junos | `set system login class backup-ro permissions [ view view-configuration ]` (add `secret` to include secrets) |
| MikroTik RouterOS | `/user group add name=backup policy=ssh,read,sensitive,!write,!policy` |
| Fortinet FortiOS | A read-only admin profile can usually run `show full-configuration`; check on your version |

## HTTPS choices: public IP, DNS domain, private network

On a fresh installation choose one of the following in the HTTPS prompt. The default remains
`self-signed` for compatibility; normal updates leave the existing certificate and Nginx configuration alone.

| Installer choice | Intended endpoint |
|---|---|
| `trusted-ip` | Publicly reachable IPv4/IPv6. Let's Encrypt issues a six-day IP certificate. Requires Certbot **5.4 or newer** (webroot support). |
| `trusted-domain` | Public DNS hostname pointing at the server. Let's Encrypt issues a trusted domain certificate. The installer installs the OS Certbot package if none is present. |
| `self-signed` | Private/lab installation (browser warning unless you trust the private CA/certificate). Prefer an organization-managed CA for real private management networks. |
| `off` | Do not create a VAULT Nginx proxy; the internal app still binds loopback. Use an independently managed secure proxy. |

Trusted modes require a contact email, explicit acceptance of the [Let's Encrypt terms](https://letsencrypt.org/repository/),
and public validation over TCP port 80 (plus port 443 for HTTPS). For a DNS name, ensure the A/AAAA records actually reach
the correct server. For an address behind NAT, route ports to the VAULT server. Public IP issuance cannot be used for private,
loopback, or special-use addresses. ACME validation cannot be bypassed. Do not open management access to the public
internet solely to obtain a certificate; secure it with a management VPN or a private CA if public validation is unsuitable.

For IP mode, install a recent official Certbot first using [Certbot's instructions](https://certbot.eff.org/) and check
`certbot --version` (at least 5.4; older distro packages may not support IP webroot challenges). The installer does not
replace an existing Certbot with a different package provider. The certificate itself and normal renewal are free.
See [Let's Encrypt's IP certificate guidance](https://letsencrypt.org/2026/03/11/shorter-certs-certbot).

Unattended installation/update (explicit opt-in; replace placeholders):

```bash
sudo VAULT_HTTPS_MODE=trusted-domain VAULT_HTTPS_ADDRESS=backup.example.com \
  VAULT_HTTPS_EMAIL=you@example.com VAULT_HTTPS_ACCEPT_TOS=1 bash deploy/install.sh --yes
# IP option: set VAULT_HTTPS_MODE=trusted-ip and VAULT_HTTPS_ADDRESS to your actual public IP.
```

After installing VAULT you can also use the safe helper without reinstalling:

```bash
sudo bash /opt/vault/deploy/maintenance/set-domain.sh backup.example.com you@example.com --agree-tos
sudo python3 -I -B /opt/vault/deploy/lib/trusted_https.py ip YOUR_PUBLIC_IP \
  --email you@example.com --agree-tos
```

The helper checks for conflicting/custom vhosts, serves only ACME files on HTTP before issuance (never
application credentials), validates the trusted chain, exact SAN, expiry and matching key, and verifies that the
new certificate is actually presented with a healthy HTTPS portal. It snapshots changes under
`/var/backups/vault/https-*/` and restores prior configuration on failure; no self-signed fallback is made.
It does not automatically change an already-active firewall. If the address is controlled by a custom
site or a vhost with multiple aliases, follow that site's certificate workflow instead of overwriting it.
Different identifiers need matching certificates; a trusted DNS certificate does not also trust a raw IP.
Nginx uses the default TLS vhost for clients that omit SNI, as IP clients often do; if another site owns
that default, the helper refuses a mismatched certificate rather than taking over that site.

A dedicated `vault-ip-…-renew.timer` or `vault-domain-…-renew.timer` checks the associated certificate
hourly and renews when due (not a forced issuance every hour). The Certbot deployment hook checks
`nginx -t` before reloading to serve the renewed certificate. Verify renewal and monitor failures:

```bash
sudo certbot certificates                       # find the actual Certificate Name
sudo systemctl list-timers 'vault-*-renew.timer'
sudo certbot renew --cert-name YOUR_VAULT_CERTIFICATE_NAME --dry-run
sudo journalctl -u YOUR_VAULT_CERTIFICATE_NAME-renew.service --no-pager
```

Check the real public endpoint from an external trusted browser. Certificate issuance and renewal
depend on the server's public DNS/routing and ACME availability; tests using isolated localhost
fixtures cannot certify a live endpoint. Keep port 80's challenge route reachable for renewals.
Do not disable verification or bypass certificate warnings. Uninstall removes only marked VAULT vhosts,
renewal jobs and hooks; Certbot lineages remain for manual review because they may be shared elsewhere.

## Checks

For fixing problems, see [TROUBLESHOOTING.md](TROUBLESHOOTING.md).


| What | Command |
|---|---|
| Service running | `systemctl status vault freeradius nginx --no-pager` |
| Application log | `sudo journalctl -u vault -n 100 --no-pager` |
| Health check | `curl -k https://127.0.0.1/healthz` → `{"status": "ok"}` |
| RADIUS users get the right level | `sudo bash /opt/vault/deploy/radius/check_levels.sh` |
| FreeRADIUS has room for a big backup run | `sudo bash /opt/vault/deploy/radius/check_capacity.sh` |
| FreeRADIUS configuration | `sudo freeradius -XC` |
| Everything after an operating-system update | `sudo bash /opt/vault/deploy/maintenance/after_os_update.sh` (read-only) |

## Operating-system updates

**Supported:** Ubuntu 22.04 and Debian 12 or newer (VAULT needs Python 3.10+; Ubuntu 20.04 and Debian 11 are too old).

- **Normal updates** (`apt upgrade`, the daily security updates) need nothing: VAULT runs in its own Python
  environment under `/opt/vault/.venv`, and its services start again by themselves after a reboot.
- **A release upgrade** (for example Ubuntu 22.04 to 24.04) replaces the system Python and may restore the
  package's own FreeRADIUS files. Afterwards run, from your VAULT git folder:

  ```bash
  git pull && sudo bash deploy/install.sh        # rebuilds the Python environment if needed, re-applies VAULT's FreeRADIUS setup
  sudo bash /opt/vault/deploy/maintenance/after_os_update.sh # read-only check: environment, services, FreeRADIUS, health
  ```

- Check disaster recovery jobs before upgrading. Set `DBMS_DR_GPG_RECIPIENT` to the fingerprint of a public
  key already available to root. Keep its private key off the VAULT server and verify that a recovery copy
  can be decrypted in an isolated environment. If no recipient is configured the script exits before
  dumping anything. `--allow-plaintext` is an explicit exception for independently protected destinations.
  Existing recovery archives remain sensitive, including after encryption is enabled.
- Relative `DBMS_DATA` is anchored at the installation root. Use a dedicated directory outside the code
  tree or a dedicated top-level folder within it. The installer stops before synchronization on ambiguous
  paths, symlinks or deployment environment conflicts. Check service-specific environment overrides too.
- Review NAS access before switching FreeRADIUS policies. `radius_init` stops on ambiguous usernames or
  users missing both grants and access rows. Assign each account its intended devices. The optional
  `--grant-legacy-all` migration grants every unassigned legacy account all NAS access. Use it only if
  every such account has been reviewed and requires unrestricted access. Existing NT-Password rows remain
  available for MikroTik MS-CHAPv2.
- API clients must use `POST /api/config-search` with JSON `{"q":"search text"}`, a CSRF token and at
  least Operator access. RADIUS clients should send `access_mode` as `all`, `none` or `restricted` with
  matching device and type lists. Omit all three fields on unrelated edits.
- Before a release upgrade take a VM snapshot and run `sudo bash /opt/vault/deploy/maintenance/backup_vault.sh`.

## Back up the server (disaster recovery)

```bash
sudo bash /opt/vault/deploy/maintenance/backup_vault.sh
```

The default job stages local dumps and key files under `/var/backups/vault-dr/` for 14 days.
For an encrypted set including both databases, keys and configurations, see [the transfer checklist](SSH_TRUST.md#encrypted-recovery).
Schedule independent off-host copies and test restoration in isolation. Avoid copying the entire directory.
Without `secret.key`, every saved device password becomes permanently unreadable - there is no way to "reset" it.
