-- VAULT cached SNMP coverage. No device traffic, credentials, names or addresses.
-- Run from the project directory with the installed application's database role.
-- sudo -u vault /opt/vault/.venv/bin/python /opt/vault/manage.py dbshell -- -X -q < snmp-audit.sql
\set ON_ERROR_STOP on
\pset pager off
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '20s';
SET LOCAL lock_timeout = '2s';
SET LOCAL TIME ZONE 'Asia/Dhaka';

SELECT now() AS checked_at,
       coalesce(max(value) FILTER (WHERE key = 'snmp_poll_on'), '0') = '1' AS automatic,
       greatest(15, coalesce(max(value::int) FILTER
         (WHERE key = 'snmp_poll_minutes' AND value ~ '^[0-9]{1,4}$'), 30)) AS interval_min,
       to_timestamp(max(value::float8) FILTER
         (WHERE key = 'snmp_poll_last' AND value ~ '^[0-9]{1,11}([.][0-9]+)?$')) AS last_sweep_started
FROM scheduling_appsetting WHERE key IN ('snmp_poll_on','snmp_poll_minutes','snmp_poll_last')
\gset cfg_
\echo Checked :cfg_checked_at  Scheduled :cfg_automatic  Interval_min :cfg_interval_min
\if :{?cfg_last_sweep_started}
\echo Last_sweep_started :cfg_last_sweep_started
\else
\echo No recorded sweep start
\endif

-- A recent poll is an OK result within two configured intervals.
-- Individual fields can be retained from older polls. Optional hardware may be absent.
WITH fleet AS (
  SELECT d.device_type AS platform, d.id, s.last_poll_at,
         CASE WHEN s.enabled IS FALSE THEN 'disabled'
              WHEN s.last_poll_at IS NULL THEN 'never'
              WHEN s.last_status IS DISTINCT FROM 'OK' THEN 'failed'
              WHEN s.last_poll_at < now() - make_interval(mins => 2 * :cfg_interval_min) THEN 'old'
              ELSE 'recent' END AS status,
         CASE split_part(ltrim(s.sys_object_id, '.'), '.', 7)
              WHEN '9' THEN 'Cisco' WHEN '2011' THEN 'Huawei' WHEN '2636' THEN 'Juniper'
              WHEN '14988' THEN 'MikroTik' WHEN '12356' THEN 'Fortinet' WHEN '3320' THEN 'BDCOM'
              WHEN '11' THEN 'HPE' WHEN '25506' THEN 'HPE' WHEN '47196' THEN 'HPE'
              WHEN '11863' THEN 'TP-Link' WHEN '37950' THEN 'V-SOL'
              WHEN '30065' THEN 'Arista' WHEN '6027' THEN 'Dell'
              ELSE 'other/unknown' END AS oid_family,
         s.uptime_cs, s.cpu_percent, s.temperature_c, s.psu_total, s.slot_total,
         s.model_name, s.serial_number, s.os_version, s.port_count, d.ports_polled_at
  FROM devices_device d LEFT JOIN snmp_devicesnmp s ON s.device_id = d.id
)
SELECT platform, oid_family, count(*) AS total,
       count(*) FILTER (WHERE status = 'recent') AS recent_ok,
       count(*) FILTER (WHERE status = 'old') AS old_ok,
       count(*) FILTER (WHERE status = 'failed') AS failed,
       count(*) FILTER (WHERE status = 'never') AS never,
       count(*) FILTER (WHERE status = 'disabled') AS disabled,
       max(last_poll_at) AS latest_attempt,
       count(*) FILTER (WHERE status = 'recent' AND uptime_cs IS NOT NULL) AS uptime,
       count(*) FILTER (WHERE status = 'recent' AND cpu_percent BETWEEN 0 AND 100) AS cpu,
       count(*) FILTER (WHERE status = 'recent' AND temperature_c IS NOT NULL) AS temp,
       count(*) FILTER (WHERE status = 'recent' AND psu_total > 0) AS psu,
       count(*) FILTER (WHERE status = 'recent' AND slot_total > 0) AS slots,
       count(*) FILTER (WHERE status = 'recent' AND trim(model_name) <> '') AS model,
       count(*) FILTER (WHERE status = 'recent' AND trim(serial_number) <> '') AS serial,
       count(*) FILTER (WHERE status = 'recent' AND trim(os_version) <> '') AS os,
       count(*) FILTER (WHERE status = 'recent' AND port_count > 0) AS ports,
       count(*) FILTER (WHERE status = 'recent' AND ports_polled_at >=
         now() - make_interval(mins => 2 * :cfg_interval_min)) AS recent_port_table
FROM fleet GROUP BY platform, oid_family ORDER BY platform, oid_family;
ROLLBACK;
