"""Correlate displayed duplicate candidates with current inventory and saved IF-MIB readings."""
from collections import defaultdict
from datetime import datetime, timedelta
import re

from django.db import DatabaseError
from django.db.models import Max, Q
from django.db.models.functions import Lower
from django.utils import timezone

from core.utils import DT_FORMAT
from domain.devices.vendors import get_vendor
from infrastructure.devices.models import Device, PortReading, Replacement
from infrastructure.scheduling.selectors import get_setting

# Explicit Cisco spelling pairs only; never strip suffixes/VLAN IDs or guess
# Huawei/RouterOS/Juniper port mappings. Ambiguous candidates remain unknown.
_CISCO_PAIRS = (("gi","gigabitethernet"),("te","tengigabitethernet"),
                ("fa","fastethernet"),("po","port-channel"),("eth","ethernet"),
                ("hu","hundredgige"),("twe","twentyfivegige"))
_MAX_MATCHED_ROWS=2000


def _names(vendor, interface):
    name=str(interface).strip()
    if not name or len(name)>255 or not any(ch.isalpha() for ch in name):
        return set()
    if vendor != "Cisco":
        return {name}
    result={name.lower()}
    for short,full in _CISCO_PAIRS:
        match=re.fullmatch(r"(?:"+re.escape(short)+"|"+re.escape(full)+r")(\d+(?:[/.:]\d+)*)",name.lower())
        if match:
            result.update((short+match[1],full+match[1]))
            break
    return result


def _unknown(reason,at=None):
    return {"state":"unknown","read_at":at.isoformat() if at else None,"reason":reason}


def _state(row):
    if row["admin"]=="down":return "admin-down"
    if row["oper"] in ("down","lowerLayerDown"):return "down"
    if row["oper"]=="up":return "up"
    return "unknown"


def _annotate(eligible,now):
    """Return matched Up reading IDs internally so two aliases count as one port."""
    if not eligible:return {}
    ips={m["device_ip"] for m in eligible}
    inventory={d["ip"]:d for d in Device.objects.filter(ip__in=ips).values(
        "id","ip","device_type","ports_polled_at","created_at","snmp__enabled","snmp__last_status","snmp__last_poll_at")}
    if not inventory:return {}
    # The backup owner was verified against saved evidence. Do not link to a
    # current inventory record if its management IP may have been reassigned
    # since that backup. One batched replacement lookup also serves port status.
    changes=dict(Replacement.objects.filter(device_id__in={d["id"] for d in inventory.values()}).values("device_id").annotate(
        latest=Max("detected_at")).values_list("device_id","latest"))
    requested=defaultdict(set)
    keys={}
    for member in eligible:
        device=inventory.get(member["device_ip"])
        if not device:continue
        did=device["id"]
        try:backup_time=timezone.make_aware(datetime.strptime(member["time"],DT_FORMAT))
        except (TypeError,ValueError,KeyError):backup_time=None
        if backup_time is not None and device["created_at"]<=backup_time and (did not in changes or changes[did]<=backup_time):
            member["device_id"]=did
        if device["snmp__enabled"] is False:
            member["port_status"]=_unknown("SNMP disabled");continue
        vendor=get_vendor(device["device_type"]).group
        names=_names(vendor,member["interface"])
        if not names:continue
        casefold=vendor=="Cisco"
        requested[did,casefold].update(names);keys[id(member)]=(did,casefold,names)
    if not requested:return {}
    predicate=Q()
    for (did,casefold),names in requested.items():
        predicate |= Q(device_id=did,**{("normalized_name" if casefold else "name")+"__in":names})
    rows=list(PortReading.objects.annotate(normalized_name=Lower("name")).filter(predicate).values(
        "id","device_id","name","admin","oper","polled_at")[:_MAX_MATCHED_ROWS+1])
    if len(rows)>_MAX_MATCHED_ROWS:
        for member in eligible:
            if id(member) in keys:member["port_status"]=_unknown("Interface matching limit reached")
        return {}
    index=defaultdict(list)
    for row in rows:
        index[row["device_id"]].append(row)
    try:interval=max(15,min(360,int(get_setting("snmp_poll_minutes") or 30)))
    except (TypeError,ValueError):interval=30
    grace=timedelta(minutes=interval+5)
    up={}
    for member in eligible:
        key=keys.get(id(member))
        if not key:continue
        did,casefold,names=key
        matches=[r for r in index[did] if (r["name"].lower() if casefold else r["name"]) in names]
        if len(matches)!=1:
            member["port_status"]=_unknown("Ambiguous interface name" if matches else "No matching SNMP interface")
            continue
        row=matches[0];device=inventory[member["device_ip"]]
        at=device["ports_polled_at"] or row["polled_at"]
        # Device-level epoch confirms unchanged ports too, but cannot predate
        # the saved row in a consistent snapshot.
        if not at or at<row["polled_at"] or at<device["created_at"]:
            member["port_status"]=_unknown("Unverified reading time");continue
        if did in changes:
            try:backup_time=timezone.make_aware(datetime.strptime(member["time"],DT_FORMAT))
            except (TypeError,ValueError):backup_time=None
            if backup_time is None or changes[did]>backup_time or changes[did]>at:
                member["port_status"]=_unknown("Device replacement after backup or reading",at);continue
        if at>now+timedelta(minutes=2) or now-at>grace:
            member["port_status"]=_unknown("SNMP reading is stale",at);continue
        if (device["snmp__last_status"]=="FAILED" and device["snmp__last_poll_at"]
                and device["snmp__last_poll_at"]>at):
            member["port_status"]=_unknown("Newer SNMP poll failed",at);continue
        state=_state(row)
        if state=="up":up[id(member)]=row["id"]
        member["port_status"]={"state":state,"read_at":at.isoformat(),
                               "reason":"Last saved IF-MIB reading" if state!="unknown" else "IF-MIB state unavailable"}
    return up


def up_readings(members):
    """Look up a batch of assignments authenticated by the catalogue worker."""
    up=_annotate(members,timezone.now())
    return [up.get(id(m)) for m in members]


def annotate(payload):
    """No device polls, no raw config reads, at most four batched DB queries."""
    members=payload.get("members",[]) if "members" in payload else [
        m for group in payload.get("groups",[]) for m in group.get("members",[])]
    for member in members:
        member["device_id"]=None
        member["port_status"]=_unknown("No verified SNMP interface reading" if member.get("source_verified") else "Backup source unverified")
    if members:
        try:
            up=_annotate([m for m in members if m.get("source_verified")],timezone.now())
            # Readings can change between worker ticks. Recheck visible evidence
            # without changing which members or groups belong to this page.
            if "members" in payload:
                members.sort(key=lambda m:id(m) not in up)
            else:
                for group in payload["groups"]:
                    group["members"].sort(key=lambda m:id(m) not in up)
                payload["groups"].sort(key=lambda g:len({up[id(m)] for m in g["members"] if id(m) in up})<2)
        except DatabaseError:
            # A monitoring lookup failure must not hide the duplicate report.
            for member in members:
                member["device_id"]=None
                member["port_status"]=_unknown("SNMP reading unavailable")
    return payload
