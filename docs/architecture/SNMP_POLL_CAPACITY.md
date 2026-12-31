# SNMP collection capacity

The scheduled poller uses an oldest-due per-device queue and a PostgreSQL session advisory lease so multiple
web/background processes cannot run the fleet coordinator twice. Each finite batch reserves space for a
coalesced Missing refresh; it never submits a device twice. The worker count is still operator-configured
(default five); the short delay between backlog batches is used only when regular due work remains.
Unconfigured targets and failed publications have bounded cooldowns. Profile changes invalidate the old
scope and become due promptly. The attempt token prevents an older manual/scheduled attempt from publishing
after a newer attempt or scope mutation. Manual on-demand work retains its separate bounded controls.

Set `DBMS_SNMP_BATCH_DEVICES`, `DBMS_SNMP_BACKLOG_DELAY` and `DBMS_SNMP_WORKERS` using measured
device latency, queue age, network bandwidth and server CPU/database headroom. Logs show batch size, completion,
elapsed time and remaining due work, and warn when the observed rate cannot drain it within the configured
interval. Do not treat a fast SQL selection benchmark as proof of an entire device sweep.

The IP-MIB/IF-MIB table bounds and whole-device I/O deadline are configurable, with conservative defaults:
`DBMS_SNMP_MAX_WALK_ROWS=5000`, `DBMS_SNMP_ADDRESS_WALK_PACKETS=256`,
`DBMS_SNMP_ADDRESS_WALK_SECONDS=15`, `DBMS_SNMP_POLL_DEADLINE_SECONDS=180`. Increase for a measured
large-chassis scenario, not blindly for the entire fleet. Address-family authority is separate from individual
observations. Incomplete walks cannot prove a historical conflict resolved, and no backup-only interface row
becomes live evidence. Dynamic routing tables are not polled.

Sizing example: 30,000 devices at 15 minutes requires 33.3 complete polls/s. Five workers would need a
sustained mean service time of no more than 150 ms/device even before queue and database overhead. Real
throughput, 30,000-device cadences, p95/p99 delays and timeout-heavy fleets require lab/production staging,
not synthetic ID selection alone.
