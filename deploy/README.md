# Deploy scripts

Everything needed to install, run and look after VAULT on a Linux server (Ubuntu 22.04+ / Debian 12+).
Run every script with `sudo` from the installed folder (`/opt/vault` unless you chose another `APP_DIR`).

## Folders

| Folder / file | Kind | Main job |
|---|---|---|
| `install.sh` | Install | Install a new server or update an existing one (one command, safe to run again) |
| `uninstall.sh` | Install | Remove VAULT from a server (asks first; `--yes` skips the question) |
| `maintenance/` | Maintenance | Scripts for looking after a running server (below) |
| `systemd/` | Service | `vault.service` (web application), `vault-syslog.service` (Session Log receiver) |
| `nginx/` | Web server | `nginx-dbms.conf`: the HTTPS site in front of the application |
| `radius/` | FreeRADIUS | Policies (`dbms_device_limit`, `dbms_dynamic_clients`, `dbms_huawei_levels`) and their setup / check scripts |
| `build/` | Build | `build_release.py` (release zip), `build_compiled.sh` (compiled package with migration and setup sources retained) |

## Maintenance scripts (`maintenance/`)

| Script | When to run | What it does |
|---|---|---|
| `backup_vault.sh` | Before every update, and nightly | Requires an existing `DBMS_DR_GPG_RECIPIENT` or explicit `--allow-plaintext`. Saves database dumps and recovery keys to `/var/backups/vault-dr/` (`--with-configs` adds the saved configurations) |
| `after_os_update.sh` | After an Ubuntu / Debian upgrade | Read-only check: Python environment, services, FreeRADIUS configuration, health page |
| `restrict_device_networks.py` | Migrating an older static snapshot | Use `--inventory` to preview switching to live inventory. See [vault.W005](../docs/operations/DEPLOY.md#restrict-device-destinations-vaultw005) before using `--apply`. |
| `harden.sh` | Run by `install.sh`; again after a fix | Firewall, sign-in rate limit, automatic security updates |
| `set-domain.sh` | When the server gets a public DNS name | Trusted domain certificate via the transactional helper (requires `--agree-tos`); explicit `--self-signed` is available for legacy private setups |
| `../lib/trusted_https.py` | Installer or existing server | Opt-in trusted IP/domain certificates, scoped renewal and rollback; see [HTTPS setup](../docs/operations/DEPLOY.md#https-choices-public-ip-dns-domain-private-network) |
| `enable_syslog.sh` | Run by `install.sh`; again after changing `SYSLOG_PORT` or `DBMS_SYSLOG_UDP` | Installs and verifies the configured Session Log listeners; synchronizes managed NAS firewall rules only after listener verification |

## Usual order

```bash
sudo APP_DIR=/opt/vault bash /opt/vault/deploy/maintenance/backup_vault.sh --with-configs   # 1. back up
cd /path/to/clone && git pull                                                            # 2. new code
sudo bash deploy/install.sh                                                              # 3. install / update
sudo bash /opt/vault/deploy/maintenance/after_os_update.sh                               # 4. check (read-only)
```

The FreeRADIUS scripts in `radius/` are described in [docs/operations/DEPLOY.md](../docs/operations/DEPLOY.md) and
[docs/operations/TROUBLESHOOTING.md](../docs/operations/TROUBLESHOOTING.md).

Before a site rollout, record the [operations release gate and rollback/recovery rehearsal](../docs/operations/PHASE3_RELEASE_GATE.md). Fixture tests do not verify actual deployment exposure or off-host recoverability.
