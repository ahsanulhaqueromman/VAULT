## What changed

<!-- One or two sentences: what this pull request does. -->

## Why

<!-- The problem it solves, or the review finding / issue it closes (Closes #...). -->

## Area

- [ ] Configuration backup (SSH, schedules, versions, reports)
- [ ] RADIUS / AAA (users, NAS Clients, levels, FreeRADIUS)
- [ ] Session Log / syslog receiver
- [ ] Dashboard, monitoring, alerts
- [ ] Web panel (UI, sign-in, users, settings)
- [ ] Server scripts (`deploy/`), nginx, systemd
- [ ] Documentation only

## Checks

- [ ] `python -m unittest discover -s tests/unit -t .` passes
- [ ] `python manage.py check_architecture` passes
- [ ] New rules have a unit test in `tests/unit/<app>/`
- [ ] No secret, password, key or real device address in the code, tests or screenshots
- [ ] VAULT still sends only read-only commands to devices
- [ ] Documentation updated (README, SECURITY, docs/) where behaviour changed

## On the server

<!-- Anything an operator must do after `git pull && sudo bash deploy/install.sh`: a migration, a new .env
     setting, a FreeRADIUS restart, a script to run. Write "Nothing" when there is nothing. -->

## Tested on devices

<!-- Which vendors / models this was tried on (Cisco IOS-XE, Huawei VRP, MikroTik 7, FortiGate ...),
     or "Not device-related". -->
