"""Standard SNMP MIB OID constants and pure-Python parsers (SNMPv2-MIB, ENTITY-MIB, IF-MIB, LLDP, CDP)."""
from dataclasses import dataclass, replace
import math
import re

from domain.snmp.codec import END_OF_MIB, NO_SUCH
from domain.snmp.entities import InterfaceRow, NeighborRow
from domain.snmp.rules import DEFAULT_TEMP_THRESHOLD

# ---------- SNMPv2-MIB system group ----------
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_CONTACT = "1.3.6.1.2.1.1.4.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_LOCATION = "1.3.6.1.2.1.1.6.0"

SYSTEM_OIDS = (
    OID_SYS_DESCR,
    OID_SYS_OBJECT_ID,
    OID_SYS_UPTIME,
    OID_SYS_CONTACT,
    OID_SYS_NAME,
    OID_SYS_LOCATION,
)

# ---------- ENTITY-MIB (RFC 6933) entPhysicalTable ----------
OID_ENT_PHYSICAL_DESCR = "1.3.6.1.2.1.47.1.1.1.1.2"
OID_ENT_PHYSICAL_CONTAINED_IN = "1.3.6.1.2.1.47.1.1.1.1.4"
OID_ENT_PHYSICAL_CLASS = "1.3.6.1.2.1.47.1.1.1.1.5"       # 3 = chassis, 5 = container, 9 = module
OID_ENT_PHYSICAL_NAME = "1.3.6.1.2.1.47.1.1.1.1.7"
OID_ENT_PHYSICAL_SOFT_REV = "1.3.6.1.2.1.47.1.1.1.1.10"
OID_ENT_PHYSICAL_SERIAL = "1.3.6.1.2.1.47.1.1.1.1.11"
OID_ENT_PHYSICAL_MODEL = "1.3.6.1.2.1.47.1.1.1.1.13"
OID_ENT_ALIAS_MAPPING = "1.3.6.1.2.1.47.1.3.2.1.2"

# ---------- IF-MIB (ifTable + ifXTable) ----------
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
OID_IF_MTU = "1.3.6.1.2.1.2.2.1.4"
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
OID_IF_PHYS_ADDR = "1.3.6.1.2.1.2.2.1.6"
OID_IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_DISCARDS = "1.3.6.1.2.1.2.2.1.13"
OID_IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
OID_IF_OUT_DISCARDS = "1.3.6.1.2.1.2.2.1.19"
OID_IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"

OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
OID_IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"
OID_BRIDGE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
OID_Q_VLAN_EGRESS = "1.3.6.1.2.1.17.7.1.4.2.1.4"
OID_Q_VLAN_UNTAGGED = "1.3.6.1.2.1.17.7.1.4.2.1.5"
OID_Q_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"
OID_IF_STACK_STATUS = "1.3.6.1.2.1.31.1.2.1.3"
# IEEE 802.1AX LAG MIB: physical port ifIndex -> currently attached aggregator ifIndex.
OID_LAG_ATTACHED_AGG_ID = "1.2.840.10006.300.43.1.2.1.1.13"
LAG_ATTACHED_SOURCE = "IEEE8023-LAG-MIB dot3adAggPortAttachedAggID"

# ---------- LLDP-MIB (1.0.8802.1.1.2.1.4) ----------
OID_LLDP_LOC_PORT_ID = "1.0.8802.1.1.2.1.3.7.1.3"
OID_LLDP_LOC_PORT_DESC = "1.0.8802.1.1.2.1.3.7.1.4"
OID_LLDP_REM_PORT_ID = "1.0.8802.1.1.2.1.4.1.1.7"
OID_LLDP_REM_PORT_DESC = "1.0.8802.1.1.2.1.4.1.1.8"
OID_LLDP_REM_SYS_NAME = "1.0.8802.1.1.2.1.4.1.1.9"
OID_LLDP_REM_SYS_DESC = "1.0.8802.1.1.2.1.4.1.1.10"
OID_LLDP_REM_MAN_ADDR_IF = "1.0.8802.1.1.2.1.4.2.1.3"

# ---------- CISCO-CDP-MIB (1.3.6.1.4.1.9.9.23.1.2.1.1) ----------
OID_CDP_CACHE_ADDR = "1.3.6.1.4.1.9.9.23.1.2.1.1.4"
OID_CDP_CACHE_VERSION = "1.3.6.1.4.1.9.9.23.1.2.1.1.5"
OID_CDP_CACHE_DEVICE_ID = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
OID_CDP_CACHE_DEVICE_PORT = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"
OID_CDP_CACHE_PLATFORM = "1.3.6.1.4.1.9.9.23.1.2.1.1.8"

# ---------- Power Supply (PSU) MIBs ----------
OID_CISCO_PSU_DESCR = "1.3.6.1.4.1.9.9.13.1.5.1.2"
OID_CISCO_PSU_STATE = "1.3.6.1.4.1.9.9.13.1.5.1.3"
OID_CISCO_FRU_PSU_OPER = "1.3.6.1.4.1.9.9.117.1.1.2.1.2"
OID_CISCO_FRU_CURRENT = "1.3.6.1.4.1.9.9.117.1.1.2.1.3"  # cefcFRUCurrent: sources positive, loads negative
OID_HW_PWR_PRESENT = "1.3.6.1.4.1.2011.5.25.31.1.1.18.1.5"     # HUAWEI-ENTITY-EXTENT-MIB hwEntityPwrPresent (1=present, 2=absent)
OID_HW_PWR_STATE = "1.3.6.1.4.1.2011.5.25.31.1.1.18.1.6"       # HUAWEI-ENTITY-EXTENT-MIB hwEntityPwrState (1=supply, 2=notSupply, 3=sleep, 4=unknown)
OID_HW_PWR_DESC = "1.3.6.1.4.1.2011.5.25.31.1.1.18.1.9"        # HUAWEI-ENTITY-EXTENT-MIB hwEntityPwrDesc
OID_HW_DEV_PSU_STATUS = "1.3.6.1.4.1.2011.2.23.1.9.1.2.1.2"    # HUAWEI-LswDEVM-MIB hwdevMPowerStatus (1=active, 2=deactive, 3=not-install, 4=unsupport)
OID_HW_ENT_STANDBY = "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.3"  # hwEntityStandbyStatus
OID_HW_ENT_OPER_STATUS = "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.2"  # HUAWEI-ENTITY-EXTENT-MIB hwEntityOperStatus
# HUAWEI-STACK-MIB (S5735 family): both tables list CURRENT members, not failed hardware.
# https://github.com/librenms/librenms/blob/master/mibs/huawei/HUAWEI-STACK-MIB
OID_HW_STACK_LEGACY_ROLE = "1.3.6.1.4.1.2011.5.25.183.1.20.1.3"
OID_HW_STACK_ROLE = "1.3.6.1.4.1.2011.5.25.183.1.25.1.3"
OID_HW_STACK_ID = "1.3.6.1.4.1.2011.5.25.183.1.25.1.6"
# Current CSS frame identity (the configured frame ID is a different object).
# This reports visible member identities only, not roles or physical health.
OID_HW_CSS_FRAME_ID = "1.3.6.1.4.1.2011.5.25.183.3.2.1.1"
MAX_STACK_MEMBERS = 32
OID_JNX_OP_DESCR = "1.3.6.1.4.1.2636.3.1.13.1.5"
OID_JNX_OP_STATE = "1.3.6.1.4.1.2636.3.1.13.1.6"
OID_JNX_FRU_STATE = "1.3.6.1.4.1.2636.3.1.15.1.8"              # JUNIPER-MIB::jnxFruState (2=empty, 3=present, 6=online, 8=offline, 10=standby)
OID_MT_PSU1 = "1.3.6.1.4.1.14988.1.1.3.15.0"
OID_MT_PSU2 = "1.3.6.1.4.1.14988.1.1.3.16.0"
OID_MT_GAUGE_NAME = "1.3.6.1.4.1.14988.1.1.3.100.1.2"
OID_MT_GAUGE_VAL = "1.3.6.1.4.1.14988.1.1.3.100.1.3"
OID_FG_SENSOR_NAME = "1.3.6.1.4.1.12356.101.4.3.2.1.2"
OID_FG_SENSOR_ALARM = "1.3.6.1.4.1.12356.101.4.3.2.1.4"
OID_HH3C_ENT_ERR = "1.3.6.1.4.1.25506.2.6.1.1.1.1.19"
OID_HP_PSU_STATE = "1.3.6.1.4.1.11.2.14.11.5.1.55.1.1.1.2"    # HP POWERSUPPLY-MIB::hpicfPsState
OID_BDCOM_PSU_STATUS = "1.3.6.1.4.1.3320.9.189.1.0"            # NMS-POWER-MIB::powerStatus
OID_ENT_STATE_OPER = "1.3.6.1.2.1.131.1.1.1.3"
OID_CISCO_MODULE_OPER = "1.3.6.1.4.1.9.9.117.1.2.1.1.2"      # CISCO-ENTITY-FRU-CONTROL-MIB::cefcModuleOperStatus
OID_CISCO_CPU_PHYS_IDX = "1.3.6.1.4.1.9.9.109.1.1.1.1.2"     # CISCO-PROCESS-MIB::cpmCPUTotalPhysicalIndex
OID_CISCO_PROC_NAME = "1.3.6.1.4.1.9.9.109.1.2.1.1.2"        # CISCO-PROCESS-MIB::cpmProcessName
OID_ENT_STATE_STANDBY = "1.3.6.1.2.1.131.1.1.1.6"            # ENTITY-STATE-MIB::entStateStandby (2=hotStandby, 3=coldStandby, 4=providingService)
OID_CISCO_RF_UNIT_ID = "1.3.6.1.4.1.9.9.176.1.1.1.0"         # CISCO-RF-MIB::cRFStatusUnitId
OID_CISCO_RF_UNIT_STATE = "1.3.6.1.4.1.9.9.176.1.1.2.0"      # CISCO-RF-MIB::cRFStatusUnitState (14=active)
OID_CISCO_RF_PEER_ID = "1.3.6.1.4.1.9.9.176.1.1.3.0"         # CISCO-RF-MIB::cRFStatusPeerUnitId
OID_CISCO_RF_PEER_STATE = "1.3.6.1.4.1.9.9.176.1.1.4.0"      # CISCO-RF-MIB::cRFStatusPeerUnitState (5..9/17=standby, 9=standbyHot)
CISCO_RF_OIDS = (OID_CISCO_RF_UNIT_ID, OID_CISCO_RF_UNIT_STATE, OID_CISCO_RF_PEER_ID, OID_CISCO_RF_PEER_STATE)
OID_CISCO_REDUN_STATE_DESCR = "1.3.6.1.4.1.9.9.498.1.1.3.1.3"    # CISCO-ENTITY-REDUNDANCY-MIB::ceRedunInternalStateDescr
OID_CISCO_REDUN_MBR_PHYS_IDX = "1.3.6.1.4.1.9.9.498.1.2.2.1.2"   # CISCO-ENTITY-REDUNDANCY-MIB::ceRedunMbrPhysIndex
OID_CISCO_REDUN_MBR_STATUS = "1.3.6.1.4.1.9.9.498.1.2.4.1.1"     # CISCO-ENTITY-REDUNDANCY-MIB::ceRedunMbrStatusCurrent
OID_CISCO_REDUN_MBR_PROTECTING = "1.3.6.1.4.1.9.9.498.1.2.4.1.2" # CISCO-ENTITY-REDUNDANCY-MIB::ceRedunMbrProtectingMbr
OID_CISCO_REDUN_MBR_STATE = "1.3.6.1.4.1.9.9.498.1.2.4.1.3"      # CISCO-ENTITY-REDUNDANCY-MIB::ceRedunMbrInternalState

# ---------- CPU Utilization (%) MIBs ----------
OID_CISCO_CPU_5M_REV = "1.3.6.1.4.1.9.9.109.1.1.1.1.8"
OID_CISCO_CPU_1M_REV = "1.3.6.1.4.1.9.9.109.1.1.1.1.7"
OID_CISCO_CPU_5S_REV = "1.3.6.1.4.1.9.9.109.1.1.1.1.6"
OID_CISCO_CPU_5M = "1.3.6.1.4.1.9.9.109.1.1.1.1.5"
OID_CISCO_CPU_1M = "1.3.6.1.4.1.9.9.109.1.1.1.1.4"
OID_CISCO_NXOS_CPU = "1.3.6.1.4.1.9.9.305.1.1.1.0"             # CISCO-SYSTEM-EXT-MIB::cseSysCPUUtilization
OID_CISCO_SMB_CPU_5M = "1.3.6.1.4.1.9.6.1.101.1.9.0"           # CISCOSB-rndMng::rlCpuUtilDuringLast5Minutes
OID_CISCO_SMB_CPU_1M = "1.3.6.1.4.1.9.6.1.101.1.8.0"           # CISCOSB-rndMng::rlCpuUtilDuringLastMinute
OID_HW_ENT_CPU = "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.5"
OID_HW_CPU_5M = "1.3.6.1.4.1.2011.6.3.4.1.4"
OID_HW_CPU_1M = "1.3.6.1.4.1.2011.6.3.4.1.3"
OID_HW_CPU_5S = "1.3.6.1.4.1.2011.6.3.4.1.2"
OID_HW_CPU_MULTI = "1.3.6.1.4.1.2011.6.3.33.1.2"               # HUAWEI-CPU-MIB::hwMultiCpuDuty
OID_HW_LSW_CPU = "1.3.6.1.4.1.2011.2.23.1.18.1.3"              # HUAWEI-LSW-DEV-ADM-MIB::hwLswSysCpuRatio
OID_JNX_OP_CPU = "1.3.6.1.4.1.2636.3.1.13.1.8"
OID_FG_CPU = "1.3.6.1.4.1.12356.101.4.1.3.0"
OID_FG_PROC_CPU = "1.3.6.1.4.1.12356.101.4.4.2.1.2"            # FORTINET-FORTIGATE-MIB::fgProcessorUsage
OID_HH3C_ENT_CPU = "1.3.6.1.4.1.25506.2.6.1.1.1.1.6"
OID_HP_SWITCH_CPU = "1.3.6.1.4.1.11.2.14.11.5.1.9.6.1.0"       # HP-ICF-CHASSIS::hpSwitchCpuStat
OID_BDCOM_CPU_5M = "1.3.6.1.4.1.3320.9.109.1.1.1.1.5"
OID_BDCOM_CPU_1M = "1.3.6.1.4.1.3320.9.109.1.1.1.1.4"
OID_BDCOM_CPU_5S = "1.3.6.1.4.1.3320.9.109.1.1.1.1.3"
OID_TPLINK_CPU_5M = "1.3.6.1.4.1.11863.6.4.1.1.1.1.4"          # TPLINK-SYSMONITOR-MIB
OID_TPLINK_CPU_1M = "1.3.6.1.4.1.11863.6.4.1.1.1.1.3"
OID_TPLINK_CPU_5S = "1.3.6.1.4.1.11863.6.4.1.1.1.1.2"
# DELL-NETWORKING-CHASSIS-MIB, dellNetSystemComponent
OID_DELL_CPU_5M = "1.3.6.1.4.1.6027.3.26.1.4.4.1.5"
OID_DELL_PSU_STATE = "1.3.6.1.4.1.6027.3.26.1.4.6.1.4"
OID_HR_CPU_LOAD = "1.3.6.1.2.1.25.3.3.1.2"
OID_UCD_CPU_IDLE = "1.3.6.1.4.1.2021.11.11.0"                  # UCD-SNMP-MIB::ssCpuIdle

# ---------- Temperature (°C) MIBs ----------
OID_CISCO_TEMP_DESCR = "1.3.6.1.4.1.9.9.13.1.3.1.2"
OID_CISCO_TEMP_VAL = "1.3.6.1.4.1.9.9.13.1.3.1.3"
OID_CISCO_TEMP_THRESHOLD = "1.3.6.1.4.1.9.9.13.1.3.1.4"
OID_CISCO_TEMP_STATE = "1.3.6.1.4.1.9.9.13.1.3.1.6"

OID_CISCO_SENSOR_TYPE = "1.3.6.1.4.1.9.9.91.1.1.1.1.1"
OID_CISCO_SENSOR_SCALE = "1.3.6.1.4.1.9.9.91.1.1.1.1.2"
OID_CISCO_SENSOR_PREC = "1.3.6.1.4.1.9.9.91.1.1.1.1.3"
OID_CISCO_SENSOR_VAL = "1.3.6.1.4.1.9.9.91.1.1.1.1.4"
OID_CISCO_SENSOR_STATUS = "1.3.6.1.4.1.9.9.91.1.1.1.1.5"
OID_CISCO_SENSOR_THRESH_SEV = "1.3.6.1.4.1.9.9.91.1.2.1.1.2"
OID_CISCO_SENSOR_THRESH_REL = "1.3.6.1.4.1.9.9.91.1.2.1.1.3"
OID_CISCO_SENSOR_THRESH_VAL = "1.3.6.1.4.1.9.9.91.1.2.1.1.4"
OID_CISCO_SENSOR_THRESH_EVAL = "1.3.6.1.4.1.9.9.91.1.2.1.1.5"

OID_HW_ENT_TEMP = "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.11"
OID_HW_ENT_TEMP_THRESH = "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.12"
OID_JNX_OP_TEMP = "1.3.6.1.4.1.2636.3.1.13.1.7"
OID_MT_TEMP = "1.3.6.1.4.1.14988.1.1.3.10.0"
OID_MT_CPU_TEMP = "1.3.6.1.4.1.14988.1.1.3.11.0"
OID_MT_GAUGE_TYPE = "1.3.6.1.4.1.14988.1.1.3.100.1.4"
OID_FG_SENSOR_VAL = "1.3.6.1.4.1.12356.101.4.3.2.1.3"
OID_HH3C_ENT_TEMP = "1.3.6.1.4.1.25506.2.6.1.1.1.1.12"
OID_BDCOM_CARD_TEMP = "1.3.6.1.4.1.3320.3.6.10.1.13"           # nmscardTemperature
OID_BDCOM_BOX_TEMP = "1.3.6.1.4.1.3320.3.6.14.0"               # nmsBoxTemp
OID_BDCOM_SYS_TEMP = "1.3.6.1.4.1.3320.9.181.1.1.7"

OID_ENT_SENSOR_TYPE = "1.3.6.1.2.1.99.1.1.1.1"
OID_ENT_SENSOR_SCALE = "1.3.6.1.2.1.99.1.1.1.2"
OID_ENT_SENSOR_PREC = "1.3.6.1.2.1.99.1.1.1.3"
OID_ENT_SENSOR_VAL = "1.3.6.1.2.1.99.1.1.1.4"
OID_ENT_SENSOR_STATUS = "1.3.6.1.2.1.99.1.1.1.5"

# ---------- Optical TX / RX Power (DOM / DDM) MIBs ----------
OID_HW_OPTICAL_RX = "1.3.6.1.4.1.2011.5.25.31.1.1.3.1.8"
OID_HW_OPTICAL_TX = "1.3.6.1.4.1.2011.5.25.31.1.1.3.1.9"
OID_JNX_DOM_RX = "1.3.6.1.4.1.2636.3.60.1.1.1.1.5"
OID_JNX_DOM_TX = "1.3.6.1.4.1.2636.3.60.1.1.1.1.7"
OID_MT_OPTICAL_NAME = "1.3.6.1.4.1.14988.1.1.19.1.1.2"
OID_MT_OPTICAL_TX = "1.3.6.1.4.1.14988.1.1.19.1.1.9"
OID_MT_OPTICAL_RX = "1.3.6.1.4.1.14988.1.1.19.1.1.10"
OID_HH3C_OPTICAL_TX = "1.3.6.1.4.1.25506.2.70.1.1.1.9"
OID_HH3C_OPTICAL_RX = "1.3.6.1.4.1.25506.2.70.1.1.1.12"

IF_STATUS_MAP = {
    1: "up",
    2: "down",
    3: "testing",
    4: "unknown",
    5: "dormant",
    6: "notPresent",
    7: "lowerLayerDown",
}

# IANAifType values for physical Ethernet / FastEthernet / GigabitEthernet / optical / PON ports.
PHYSICAL_IF_TYPES = {6, 62, 69, 117, 250}
_VIRTUAL_NAME_PREFIXES = (
    "lo", "null", "vlan", "vl", "vlanif", "irb", "bdi", "svi", "loopback", "tunnel", "tun", "mgmt",
    "meth", "inloopback", "register", "stack", "nve", "vxlan", "br-", "bridge", "docker", "veth",
    "port-channel", "ae", "eth-trunk", "bundle", "lag", "unrouted", "cpu", "virtual", "console",
    "efp", "serviceinstance", "voip-null", "vti", "gre", "lsi", "cpp", "eobc", "stacksub",
)
_VIRTUAL_SHORT_RE = re.compile(r"^(?:lo|nu|vi|tu|bd|bdi|vl|po|ae|pw)\d", re.I)
_INTERNAL_SUBLAYER_RE = re.compile(
    r"(?:-mpls\s+layer|-aal5\s+layer|-atm\s+subif|-sig\b|^unrouted\s+vlan|^stacksub|^eobc|^control\s*plane|^voip-null)",
    re.I,
)


def is_internal_sublayer(name: str, descr: str) -> bool:
    """Return True for internal IF-MIB protocol sub-layers that duplicate or clutter physical ports."""
    for text in ((name or "").strip(), (descr or "").strip()):
        if text and _INTERNAL_SUBLAYER_RE.search(text):
            return True
    return False


def is_valid_val(val) -> bool:
    return val is not None and val is not NO_SUCH and val is not END_OF_MIB


def decode_text(val, max_len: int = 255) -> str:
    """Convert raw SNMP OCTET STRING bytes (or scalar) into clean single-line text."""
    if not is_valid_val(val):
        return ""
    if isinstance(val, (bytes, bytearray)):
        raw = bytes(val).split(b"\x00", 1)[0]
        text = raw.decode("utf-8", errors="replace")
    else:
        text = str(val)
    text = re.sub(r"[\r\n\t]+", " ", text).strip()
    return text[:max_len]


def format_mac(val) -> str:
    if not is_valid_val(val):
        return ""
    if isinstance(val, (bytes, bytearray)):
        b = bytes(val)
        if len(b) == 6:
            return ":".join(f"{x:02x}" for x in b)
        if len(b) > 0 and all(32 <= x <= 126 for x in b):
            return b.decode("ascii", errors="ignore").strip()
        return ""
    return str(val).strip()


def _int_val(val, default: int = 0) -> int:
    if not is_valid_val(val):
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def parse_os_from_sysdescr(sys_descr: str) -> str:
    """Extract a concise OS / firmware version string from SNMP sysDescr."""
    s = (sys_descr or "").strip()
    if not s:
        return ""
    patterns = (
        r"Cisco IOS(?:\s+XE)? Software[^,]*,\s*Version\s+([^,\s]+)",
        r"Cisco Nexus Operating System \(NX-OS\) Software.*?version\s+([^\s,]+)",
        r"VRP \(R\) software,\s*Version\s+([^\s,]+(?:\s*\([^)]+\))?)",
        r"JUNOS\s+([^\s,\]]+)",
        r"RouterOS\s+([^\s,]+)",
        r"FortiGate[^\s]*\s+(v[^\s,]+)",
        r"FortiSwitch[^\s]*\s+(v[^\s,]+)",
        r"Arista Networks EOS version\s+([^\s,]+)",
        r"Comware Software,\s*Version\s+([^,\s]+)",
        r"Version\s+([0-9A-Za-z().\-_]+)",
    )
    for pat in patterns:
        m = re.search(pat, s, re.IGNORECASE)
        if m:
            return m.group(1).strip()[:160]
    first = s.split(",", 1)[0].strip()
    return first[:160]


_GENERIC_MODEL_NAMES = {
    "chassis", "switch", "router", "huawei", "cisco", "juniper", "mikrotik", "fortinet",
    "device", "frame", "backplane", "system", "unknown", "n/a", "none", "null",
}


def is_generic_model_name(name: str) -> bool:
    """True when an ENTITY-MIB model string is empty or just a generic label (e.g. 'Chassis')."""
    clean = re.sub(r"\s+", " ", (name or "").strip()).lower()
    return not clean or clean in _GENERIC_MODEL_NAMES


def parse_model_from_sysdescr(sys_descr: str) -> str:
    """Fallback model extractor from SNMP sysDescr for Huawei VRP and other platforms."""
    s = re.sub(r"[\r\n\t]+", " ", (sys_descr or "").strip())
    if not s:
        return ""

    # 1. Huawei VRP banner prefix (e.g. "S5720-28X-LI-AC Huawei Versatile Routing Platform...")
    m_hw_pre = re.search(r"^(.*?)\s+Huawei\s+Versatile\s+Routing\s+Platform", s, re.I)
    if m_hw_pre:
        cand = m_hw_pre.group(1).strip(" ,")
        cand = re.sub(r"^(?:HUAWEI|Quidway)\s+", "", cand, flags=re.I)
        cand = re.sub(
            r"(?:\s+(?:Terabit\s+Routing\s+Switch|Routing\s+Switch|Switch|Router|Series))+$",
            "",
            cand,
            flags=re.I,
        ).strip(" ,")
        if cand and any(ch.isdigit() for ch in cand) and not is_generic_model_name(cand):
            return cand[:160]

    # 2. Huawei VRP parenthesized product tag (e.g. "Version 8.210 (NE40E V800R021C00)")
    m_hw_ver = re.search(r"VRP\s*\(R\)\s*software,\s*Version\s+[^\s(]+\s*\(([^)]+?)\s+V\d+R\d+", s, re.I)
    if m_hw_ver:
        cand = m_hw_ver.group(1).strip(" ,")
        if cand and any(ch.isdigit() for ch in cand) and not is_generic_model_name(cand):
            return cand[:160]

    # 3. Huawei family token fallback anywhere inside sysDescr
    if "huawei" in s.lower() or "quidway" in s.lower():
        m_hw_tok = re.search(r"\b((?:S|CE|NE|AR|USG|MA|EA|ATN|PTN|OSN)\d[A-Za-z0-9\-/]*)\b", s)
        if m_hw_tok and not is_generic_model_name(m_hw_tok.group(1)):
            return m_hw_tok.group(1)[:160]

    # 4. MikroTik / Juniper / Arista / HPE / Cisco IOS
    patterns = (
        r"^RouterOS\s+([A-Za-z0-9][A-Za-z0-9\-+/.]*)",
        r"Juniper Networks,\s*Inc\.\s+([A-Za-z0-9][A-Za-z0-9\-_/]*)",
        r"running on an?\s+Arista Networks\s+([A-Za-z0-9][A-Za-z0-9\-_/]*)",
        r"\b(?:HPE|HP|H3C)\s+([A-Z]?\d{3,5}[A-Za-z0-9\-+]*)",
        r"Cisco IOS(?:\s+XE)? Software[^,]*,\s*([A-Za-z0-9][A-Za-z0-9\-/]+)\s+Software\b",
    )
    for pat in patterns:
        m = re.search(pat, s, re.I)
        if m:
            tok = m.group(1).strip(" ,")
            if tok and any(ch.isdigit() for ch in tok) and not is_generic_model_name(tok):
                return tok[:160]
    return ""


def extract_entity_chassis(classes: dict, models: dict, serials: dict, soft_revs: dict, descrs: dict) -> dict:
    """Pick the primary chassis (entPhysicalClass == 3) or first populated entity record."""
    all_idx = sorted(
        set(classes) | set(models) | set(serials) | set(soft_revs),
        key=lambda x: (0 if classes.get(x) == 3 else 1, int(x) if str(x).isdigit() else 999999),
    )
    model, serial, os_rev = "", "", ""
    for idx in all_idx:
        cls = classes.get(idx)
        m = decode_text(models.get(idx), 160)
        sn = decode_text(serials.get(idx), 120)
        sr = decode_text(soft_revs.get(idx), 160)
        d = decode_text(descrs.get(idx), 160)
        if cls == 3:
            cand = m if (m and not is_generic_model_name(m)) else (d if (d and not is_generic_model_name(d)) else (m or d))
            if not model or (is_generic_model_name(model) and cand and not is_generic_model_name(cand)):
                model = cand
            serial = serial or sn
            os_rev = os_rev or sr
            if model and not is_generic_model_name(model) and serial:
                break
        else:
            if (not model or is_generic_model_name(model)) and m and not is_generic_model_name(m):
                model = m
            elif not model and m:
                model = m
            if not serial and sn:
                serial = sn
            if not os_rev and sr:
                os_rev = sr
    return {"model_name": model, "serial_number": serial, "os_version": os_rev}


def is_physical_interface(if_type: int, name: str, descr: str) -> bool:
    if if_type not in PHYSICAL_IF_TYPES:
        return False
    if is_internal_sublayer(name, descr):
        return False
    cands = [s for s in ((name or "").strip().lower(), (descr or "").strip().lower()) if s]
    if not cands:
        return True
    for cand in cands:
        if any(cand.startswith(p) for p in _VIRTUAL_NAME_PREFIXES) or _VIRTUAL_SHORT_RE.match(cand):
            return False
        if ("." in cand and " " not in cand) or "serviceinstance" in cand or "bridge-domain" in cand:
            return False
    return True


def summarize_ports(if_types: dict, oper_statuses: dict, if_names: dict = None, if_descrs: dict = None) -> tuple:
    """Count physical ports and active (up) physical ports -> (port_count, ports_up)."""
    if_names = if_names or {}
    if_descrs = if_descrs or {}
    indices = set(if_types) | set(oper_statuses)
    total = 0
    up = 0
    for idx in indices:
        t = _int_val(if_types.get(idx), 0)
        name = decode_text(if_names.get(idx), 80)
        descr = decode_text(if_descrs.get(idx), 80)
        if is_physical_interface(t, name, descr):
            total += 1
            if _int_val(oper_statuses.get(idx), 2) == 1:
                up += 1
    return total, up


def _counter32(value):
    """A missing, malformed or unsupported IF-MIB counter is distinct from zero."""
    return value if type(value) is int and 0 <= value <= 0xffffffff else None


def parse_interfaces(columns: dict) -> list:
    """Assemble sorted list[InterfaceRow] from walked IF-MIB column dicts keyed by ifIndex."""
    descrs = columns.get("descr", {})
    names = columns.get("name", {})
    aliases = columns.get("alias", {})
    types = columns.get("type", {})
    mtus = columns.get("mtu", {})
    speeds = columns.get("speed", {})
    high_speeds = columns.get("high_speed", {})
    macs = columns.get("mac", {})
    admins = columns.get("admin", {})
    opers = columns.get("oper", {})
    in_errs = columns.get("in_errors", {})
    out_errs = columns.get("out_errors", {})
    in_discs = columns.get("in_discards", {})
    out_discs = columns.get("out_discards", {})

    indices = set(descrs) | set(names) | set(opers) | set(types)
    rows = []
    for raw_idx in sorted(indices, key=lambda k: int(k) if str(k).isdigit() else 999999):
        if not str(raw_idx).isdigit() or not 1 <= int(raw_idx) <= 2147483647:
            continue
        idx = int(raw_idx)
        descr = decode_text(descrs.get(raw_idx), 120)
        reported_name = decode_text(names.get(raw_idx), 80)
        name = reported_name or descr or f"ifIndex {idx}"
        name_source = "IF-MIB ifName" if reported_name else ("IF-MIB ifDescr" if descr else "IF-MIB ifIndex (name unavailable)")
        if is_internal_sublayer(name, descr):
            continue
        alias = decode_text(aliases.get(raw_idx), 160)
        if_type = _int_val(types.get(raw_idx), 0)
        admin = IF_STATUS_MAP.get(_int_val(admins.get(raw_idx), 0), "unknown")
        oper = IF_STATUS_MAP.get(_int_val(opers.get(raw_idx), 0), "unknown")
        hs = _int_val(high_speeds.get(raw_idx), 0)
        sp = _int_val(speeds.get(raw_idx), 0)
        # RFC 2863: Gauge32 max is saturation; exact speed needs ifHighSpeed.
        speed_mbps = hs if 0 < hs <= 4294967295 else (sp // 1_000_000 if 1_000_000 <= sp < 4294967295 else 0)
        mtu = _int_val(mtus.get(raw_idx), 0)
        mac = format_mac(macs.get(raw_idx))
        rows.append(
            InterfaceRow(
                index=idx,
                name=name,
                name_source=name_source,
                descr=descr,
                alias=alias,
                if_type=if_type,
                admin_status=admin,
                oper_status=oper,
                speed_mbps=speed_mbps,
                mtu=mtu,
                mac=mac,
                in_errors=_counter32(in_errs.get(raw_idx)),
                out_errors=_counter32(out_errs.get(raw_idx)),
                in_discards=_counter32(in_discs.get(raw_idx)),
                out_discards=_counter32(out_discs.get(raw_idx)),
                is_physical=is_physical_interface(if_type, name, descr),
            )
        )
    return rows


def _nonnegative(value):
    n = _int_val(value, -1) if is_valid_val(value) else -1
    return n if n >= 0 else None


def attach_vlan_membership(interfaces, bridge_map, egress, untagged, pvids):
    """RFC 4363 current egress/untagged bitmap; absent or incomplete table is unknown."""
    ports = {}
    for k, v in (bridge_map or {}).items():
        bp, ix = _nonnegative(k), _nonnegative(v)
        if bp and ix and bp <= 65535 and ix <= 2147483647:
            ports.setdefault(ix, []).append(bp)
    complete = bool(egress) and set(egress) == set(untagged or {})
    # Avoid expanding dense switch-wide bitmaps into unbounded per-port lists.
    if len(egress or {}) * len(interfaces) > 2_000_000:
        complete = False
    memberships = []
    seen = set()
    if complete:
        for k, eb in egress.items():
            parts = str(k).split(".")
            vid = _nonnegative(parts[-1]) if len(parts) == 2 else None
            ub = untagged[k]
            if (not vid or vid > 4094 or vid in seen or not parts[0].isdigit()
                    or not isinstance(eb, bytes) or not isinstance(ub, bytes)
                    or len(eb) != len(ub) or any(u & ~e for e, u in zip(eb, ub))):
                complete = False
                break
            seen.add(vid)
            memberships.append((vid, eb, ub))
    def has(bitmap, bp):
        off = bp - 1
        return bool(bitmap[off // 8] & (0x80 >> (off % 8)))
    out = []
    for r in interfaces:
        bps = ports.get(r.index, [])
        if len(bps) != 1:
            out.append(r)
            continue
        bp = bps[0]
        pv = _nonnegative((pvids or {}).get(str(bp)))
        pv = pv if pv and pv <= 4094 else None
        tagged = untag = None
        if complete and all(bp <= len(e) * 8 for _, e, _ in memberships):
            tagged = tuple(sorted(v for v, e, u in memberships if has(e, bp) and not has(u, bp)))
            untag = tuple(sorted(v for v, e, u in memberships if has(u, bp)))
        out.append(replace(r, pvid=pv, tagged_vlans=tagged, untagged_vlans=untag))
    return out


def _interface_names(row):
    """Exact reported name/description tokens, not inferred interface identity."""
    return {v.strip().casefold() for v in (row.name, row.descr) if v and not re.search(r"\s", v.strip())}


def _is_aggregate(row):
    # IEEE 802.3ad link aggregate IANA type, not name or configured member count.
    return row.if_type == 161 and not row.is_physical and not any(
        re.search(r"\.\d+$", n) for n in _interface_names(row)
    )


def _is_subinterface(child, parent):
    if child.is_physical or _is_aggregate(child):
        return False
    names = _interface_names(child)
    parent_names = _interface_names(parent)
    # Explicit stack edge is mandatory. The matching dotted token helps exclude
    # bridge/SVI layers; the name suffix alone is never sufficient.
    if any(re.sub(r"\.\d+$", "", n) in parent_names and re.search(r"\.\d+$", n) for n in names):
        return True
    # A directly layered L2 VLAN (IANA ifType 135) may have an arbitrary name,
    # e.g. RouterOS. Do not infer conventional SVI/VLANIF/IRB interface parents.
    if child.if_type == 135 and not any(re.match(r"^(?:vlanif|vlan|vl|irb|svi)\d+", n) for n in names):
        return True
    return False


def attach_interface_hierarchy(interfaces, stack):
    """Attach confirmed active IF-MIB stack relations, never names alone.

    ifStackStatus indexes higher/lower. Aggregates are above their physical
    members (UI parent = higher); VLAN subinterfaces are above the physical or
    aggregate interface they run on (UI parent = lower). Unsupported, partial,
    malformed or ambiguous observations must not imply a relationship.
    """
    if not stack:
        return interfaces
    by_index = {row.index: row for row in interfaces}
    if len(by_index) != len(interfaces):
        return interfaces
    members = {}
    lower_parents = {}
    for suffix, value in stack.items():
        if not isinstance(suffix, str) or not re.fullmatch(r"\d+\.\d+", suffix) or type(value) is not int:
            return interfaces
        hi, lo = map(int, suffix.split("."))
        if hi > 2147483647 or lo > 2147483647 or value not in range(1, 7):
            return interfaces
        if value != 1 or not hi or not lo or hi == lo:
            continue
        higher, lower = by_index.get(hi), by_index.get(lo)
        if higher is None or lower is None:
            continue
        if _is_aggregate(higher) and lower.is_physical:
            members.setdefault(lo, set()).add(hi)
        if not higher.is_physical and not _is_aggregate(higher) and (lower.is_physical or _is_aggregate(lower)):
            lower_parents.setdefault(hi, set()).add(lo)
    parents = {}
    for child, choices in members.items():
        if len(choices) == 1:
            parents[child] = (next(iter(choices)), "member")
    for child, choices in lower_parents.items():
        if len(choices) == 1:
            parent = next(iter(choices))
            if _is_subinterface(by_index[child], by_index[parent]):
                parents[child] = (parent, "subinterface")
    # Defense in depth: a conflicting/cyclic path is not rendered as a tree.
    invalid = set()
    for child in parents:
        seen = set()
        current = child
        while current in parents:
            if current in seen:
                invalid.update(seen)
                break
            seen.add(current)
            current = parents[current][0]
    return [
        replace(row, parent_index=parents[row.index][0], parent_relation=parents[row.index][1],
                parent_source="IF-MIB ifStackStatus")
        if row.index in parents and row.index not in invalid else row
        for row in interfaces
    ]


def memberless_aggregate_indices(interfaces):
    """Aggregate ifIndexes with no observed physical member, not proven empty."""
    observed = {r.parent_index for r in interfaces if r.parent_relation == "member"}
    return {r.index for r in interfaces if _is_aggregate(r)} - observed


def attach_ieee_lag_members(interfaces, stack, attached):
    """Supplement absent attachment evidence, never infer configured membership.

    IEEE8023-LAG-MIB's indexed port and attached aggregator are ifIndex values.
    Preserve existing stack evidence; zero means unattached now, not unconfigured.
    Unknown, malformed, or ambiguous sources must not create a parent edge.
    """
    if not attached or stack is None:
        return interfaces
    by_index = {r.index: r for r in interfaces}
    if len(by_index) != len(interfaces):
        return interfaces
    missing = memberless_aggregate_indices(interfaces)
    # Do not use a fallback to resolve conflicting active IF-MIB aggregate edges.
    possible = {}
    for suffix, value in stack.items():
        if not isinstance(suffix, str) or not re.fullmatch(r"\d+\.\d+", suffix) or type(value) is not int:
            return interfaces
        hi, lo = map(int, suffix.split("."))
        if hi > 2147483647 or lo > 2147483647 or value not in range(1, 7):
            return interfaces
        if value == 1 and hi in by_index and _is_aggregate(by_index[hi]):
            possible.setdefault(lo, set()).add(hi)
    edges = {}
    for suffix, parent in attached.items():
        if (not isinstance(suffix, str) or not re.fullmatch(r"[1-9]\d*", suffix)
                or type(parent) is not int or not 0 <= parent <= 2147483647):
            return interfaces
        child = int(suffix)
        if child > 2147483647:
            return interfaces
        row = by_index.get(child)
        if (row is None or not row.is_physical or row.parent_index is not None
                or parent not in missing or child == parent or possible.get(child)):
            continue
        edges[child] = parent
    return [replace(row, parent_index=edges[row.index], parent_relation="member",
                    parent_source=LAG_ATTACHED_SOURCE) if row.index in edges else row for row in interfaces]


def _lldp_port_key(suffix: str):
    parts = suffix.split(".")
    if len(parts) >= 3:
        return parts[1], ".".join(parts[:3])  # (local_port_num, timeMark.locPort.remIdx)
    return "", suffix


def parse_lldp_neighbors(
    loc_port_ids: dict,
    loc_port_descs: dict,
    rem_sys_names: dict,
    rem_port_ids: dict,
    rem_port_descs: dict,
    rem_sys_descs: dict,
    rem_man_addrs: dict,
    if_names: dict = None,
) -> list:
    """Parse LLDP-MIB remote tables into list[NeighborRow]."""
    if_names = if_names or {}
    # Map (timeMark, locPort, remIdx) -> management IPv4
    man_ips = {}
    for suffix in rem_man_addrs:
        parts = suffix.split(".")
        # <timeMark>.<locPort>.<remIdx>.<addrSubtype=1>.<addrLen=4>.a.b.c.d
        if len(parts) == 9 and parts[3] == "1" and parts[4] == "4":
            key = ".".join(parts[:3])
            ip_parts = parts[5:9]
            if all(p.isdigit() and 0 <= int(p) <= 255 for p in ip_parts):
                man_ips.setdefault(key, ".".join(ip_parts))

    all_keys = sorted(set(rem_sys_names) | set(rem_port_ids) | set(rem_port_descs))
    rows = []
    for key in all_keys:
        if not re.fullmatch(r"\d+\.\d+\.\d+", key):
            continue
        loc_num, _ = _lldp_port_key(key)
        local_port = (
            decode_text(loc_port_ids.get(loc_num), 80)
            or decode_text(loc_port_descs.get(loc_num), 80)
            or decode_text(if_names.get(loc_num), 80)
            or (f"Port {loc_num}" if loc_num else "")
        )
        remote_device = decode_text(rem_sys_names.get(key), 120)
        remote_port = decode_text(rem_port_ids.get(key), 80) or decode_text(rem_port_descs.get(key), 80)
        remote_descr = decode_text(rem_sys_descs.get(key), 160)
        if not (remote_device or remote_port):
            continue
        rows.append(
            NeighborRow(
                protocol="LLDP",
                local_port=local_port,
                remote_device=remote_device or "Unknown",
                remote_port=remote_port,
                remote_ip=man_ips.get(key, ""),
                remote_descr=remote_descr,
            )
        )
    return rows


def _decode_cdp_ip(val) -> str:
    if not is_valid_val(val):
        return ""
    if isinstance(val, (bytes, bytearray)):
        b = bytes(val)
        if len(b) == 4:
            return ".".join(str(x) for x in b)
    if isinstance(val, str) and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", val.strip()):
        return val.strip() if all(int(n) <= 255 for n in val.strip().split(".")) else ""
    return ""


def parse_cdp_neighbors(
    device_ids: dict,
    device_ports: dict,
    platforms: dict,
    addrs: dict,
    versions: dict,
    if_names: dict = None,
) -> list:
    """Parse CISCO-CDP-MIB cdpCacheTable (indexed by <ifIndex>.<deviceIndex>) into list[NeighborRow]."""
    if_names = if_names or {}
    all_keys = sorted(set(device_ids) | set(device_ports))
    rows = []
    for key in all_keys:
        if not re.fullmatch(r"\d+\.\d+", key):
            continue
        if_idx = key.split(".", 1)[0]
        local_port = decode_text(if_names.get(if_idx), 80) or f"if{if_idx}"
        remote_device = decode_text(device_ids.get(key), 120)
        remote_port = decode_text(device_ports.get(key), 80)
        plat = decode_text(platforms.get(key), 80)
        ver = decode_text(versions.get(key), 120)
        remote_descr = f"{plat} · {ver}".strip(" ·") if (plat or ver) else ""
        if not (remote_device or remote_port):
            continue
        rows.append(
            NeighborRow(
                protocol="CDP",
                local_port=local_port,
                remote_device=remote_device or "Unknown",
                remote_port=remote_port,
                remote_ip=_decode_cdp_ip(addrs.get(key)),
                remote_descr=remote_descr[:160],
            )
        )
    return rows


# ---------- Vendor detection + PSU & CPU parsers ----------
_SYSOID_VENDORS = (
    ("1.3.6.1.4.1.9.", "cisco"),
    ("1.3.6.1.4.1.2011.", "huawei"),
    ("1.3.6.1.4.1.2636.", "juniper"),
    ("1.3.6.1.4.1.14988.", "mikrotik"),
    ("1.3.6.1.4.1.12356.", "fortinet"),
    ("1.3.6.1.4.1.25506.", "hpe"),
    ("1.3.6.1.4.1.11.", "hpe"),
    ("1.3.6.1.4.1.47196.", "hpe"),
    ("1.3.6.1.4.1.3320.", "bdcom"),
    ("1.3.6.1.4.1.30065.", "arista"),
    ("1.3.6.1.4.1.11863.", "tplink"),
    ("1.3.6.1.4.1.6027.", "dell"),
    ("1.3.6.1.4.1.37950.", "vsol"),
)


def _descr_counts(descrs) -> dict:
    counts = {}
    for d in descrs:
        if d:
            k = d.lower()
            counts[k] = counts.get(k, 0) + 1
    return counts


def _pick_entity_label(name: str, descr: str, descr_counts: dict, fallback: str, max_descr: int = 36) -> str:
    """Prefer concise entPhysicalName when entPhysicalDescr is empty, duplicated, long, or contains commas."""
    if name and (not descr or descr_counts.get(descr.lower(), 0) > 1 or len(descr) > max_descr or "," in descr):
        return name
    return descr or name or fallback


def vendor_from_sysoid(sys_object_id: str) -> str:
    """Identify the enterprise, including agents reporting the enterprise root itself."""
    s = (sys_object_id or "").strip().lstrip(".")
    for prefix, vendor in _SYSOID_VENDORS:
        if s == prefix[:-1] or s.startswith(prefix):
            return vendor
    return "generic"


def _sorted_idx(keys):
    return sorted(keys, key=lambda k: tuple(int(p) if p.isdigit() else 999999 for p in str(k).split(".")))


_DETAIL_COMMA_RE = re.compile(r"\s*,\s*")


def _clean_detail_label(label) -> str:
    return _DETAIL_COMMA_RE.sub(" · ", str(label).strip())


_ABSENT_PSU_TEXT_RE = re.compile(
    r"\b(?:not\s+present|notpresent|absent|not\s+installed|not[- ]?install|uninstalled|empty(?:\s+(?:bay|slot|psu))?|no\s+power\s+supply)\b|^(?:none|n/a|empty)$",
    re.I,
)


def _is_absent_psu_text(*texts) -> bool:
    for raw in texts:
        t = str(raw or "").strip()
        if t and _ABSENT_PSU_TEXT_RE.search(t):
            return True
    return False


def _entity_slot_has_hw(idx, ent_models, ent_serials) -> bool:
    for tbl in (ent_models, ent_serials):
        if tbl and idx in tbl:
            txt = decode_text(tbl.get(idx), 64).strip()
            if txt and not _is_absent_psu_text(txt):
                return True
    return False


def _has_entity_hw_info(indices, ent_models, ent_serials) -> bool:
    if not (ent_models or ent_serials):
        return False
    return any(_entity_slot_has_hw(idx, ent_models, ent_serials) for idx in indices)


def _hardware_result(entries, healthy, limit):
    """Only measured binary states contribute to total - healthy (the fault count).

    Keep non-binary states in detail so the UI can explain partial readings.
    """
    total = good = 0
    parts = []
    for label, state in entries:
        if isinstance(state, bool):
            total += 1
            good += int(state)
            state = healthy if state else "DOWN"
        parts.append((state or "UNKNOWN", _clean_detail_label(label)))
    # Never cut a status token in half or hide faults behind healthy rows.
    if sum(len(status) + len(label) + 4 for status, label in parts) > limit + 2:
        parts.sort(key=lambda pair: (pair[0] not in ("DOWN", "POWER CRITICAL"), pair[0] == healthy))
    detail = ""
    for state, label in parts:
        item = f"{label}: {state}"
        if len(detail) + len(item) + (2 if detail else 0) > limit:
            break
        detail += (", " if detail else "") + item
    return total, good, detail


def _format_psu_result(entries) -> tuple:
    return _hardware_result(entries, "ON", 255)


def parse_dell_psu(states: dict) -> tuple:
    """dellNetPowerSupplyOperStatus: up(1), down(2), absent(3)."""
    entries = []
    for idx in _sorted_idx(states):
        value = _int_val(states[idx])
        if value in (1, 2):
            entries.append((f"PSU-{idx}", value == 1))
    return _format_psu_result(entries)


def parse_cisco_envmon_psu(descrs: dict, states: dict) -> tuple:
    """CISCO-ENVMON-MIB ciscoEnvMonSupplyStatusTable: 1=normal(ON), 5=notPresent(skip), 2/3/4/6=fault."""
    entries = []
    for idx in _sorted_idx(states):
        st = _int_val(states.get(idx), 0)
        if st not in (1, 2, 3, 4, 6):
            continue
        raw_desc = decode_text(descrs.get(idx), 48)
        if _is_absent_psu_text(raw_desc):
            continue
        label = raw_desc or f"PSU-{idx}"
        entries.append((label, st == 1))
    return _format_psu_result(entries)


# cefcFRUPowerOperStatus also covers powered consumers (optics, cards, processors).
# Some IOS XR releases describe the actual power modules as generic module(9).
_CISCO_XR_PM_NAME_RE = re.compile(
    r"^(?:power-module\s+)?(?:\d+/)?(?:(?:PT\d+[-/])?PM\d+(?:/M?\d+)?|PS\d+/M\d+)(?:/SP)?$",
    re.I,
)
_CISCO_AUTHORITATIVE_PSU_MODEL_RE = re.compile(
    r"^(?:[A-Z0-9]+-)*(?:PWR|PAC|PDC|PUV|PEM)-[A-Z0-9.-]+$"
    r"|^(?:A9K|ASR\d+|NC5\d|NCS\d*|N\dK|NXA|C9K|C3KX|PWR)[-_](?:PWR[-_])?\d+(?:\.\d+)?K?W(?:$|[-_][A-Z0-9.-]+)$",
    re.I,
)
_CISCO_PSU_ID = re.compile(
    r"\b(?:power[\s_-]*(?:supply|(?:entry[\s_-]*)?module)|(?:psu|pem|psm)\d*|ps\d+|pwr[-_]?[ab1-9])\b"
    r"|\b(?:[A-Z0-9]+-)*(?:PWR|PAC|PDC|PUV|PEM)-(?:[A-Z0-9]+-)*\d+[A-Z0-9.-]*\b"
    r"|\b(?:A9K|ASR\d+|NC5\d|NCS\d*|N\dK|NXA|C9K|C3KX|PWR)[-_](?:PWR[-_])?\d+(?:\.\d+)?K?W[-_\w]*\b"
    r"|^(?:power-module\s+)?(?:\d+/)?(?:(?:PT\d+[-/])?PM\d+(?:/M?\d+)?|PS\d+/M\d+)(?:/SP)?$",
    re.I,
)
_CISCO_PSU_HARD_COMPONENT = re.compile(
    r"\b(?:fan\d*|sensor|temp(?:erature)?|voltage|current|controller|"
    r"processor|RSP\d*|RP\d*|transceiver|optics?|(?:Q|C|X)?SFP\+?\w*|XFP\w*|CFP\w*|XPAK\w*|X2\b|XENPAK\b|"
    r"SMF|MMF|line\s*card|ethernet|gigabit|tengig\w*|hundredgig\w*|fortygig\w*|"
    r"backplane|fabric|supervisor|sup\d*|MPA|EPA|MOD\d+|LED|capacity)\b"
    r"|Power-Module\s+host|^host$|^slot\s+"
    r"|\b\d+[\s-]*(?:port|GE|G\b)"
    r"|\d+G?BASE[-\w]*",
    re.I,
)
_CISCO_PSU_COMPONENT = re.compile(
    r"\b(?:fan\d*|tray|slot|sensor|temp(?:erature)?|voltage|current|wattage|input|output|controller|"
    r"processor|RSP\d*|RP\d*|transceiver|optics?|(?:Q|C|X)?SFP\+?\w*|XFP\w*|CFP\w*|XPAK\w*|X2\b|XENPAK\b|"
    r"SMF|MMF|line\s*card|ethernet|gigabit|tengig\w*|hundredgig\w*|fortygig\w*|"
    r"backplane|chassis|fabric|supervisor|sup\d*|MPA|EPA|MOD\d+|LED|container|host|capacity)\b"
    r"|\b\d+[\s-]*(?:port|GE|G\b)"
    r"|\d+G?BASE[-\w]*",
    re.I,
)
_BOGUS_PSU_DETAIL_RE = re.compile(
    r"\b(?:transceiver|optics?|(?:Q|C|X)?SFP\+?\w*|XFP\w*|CFP\w*|XPAK\w*|SMF|MMF|"
    r"line\s*card|route\s+switch\s+processor|RSP\d*|supervisor)\b"
    r"|\b\d+[\s-]*(?:port|GE)\b"
    r"|\d+G?BASE[-\w]*",
    re.I,
)


def has_non_psu_detail(detail: str) -> bool:
    """True when a cached psu_detail string contains non-PSU FRU consumers (optics, line cards, RSPs)."""
    return bool(detail and _BOGUS_PSU_DETAIL_RE.search(detail))


def _cisco_psu_identity(cls, descr, name, model, has_psu_class, current=0):
    if _is_absent_psu_text(descr, name, model):
        return False
    if cls == 6:
        return True
    if has_psu_class or cls not in (0, 1, 2, 9):
        return False
    labels = (descr, name, model)
    if current < 0:
        return False
    clean_name = (name or "").strip()
    clean_model = (model or "").strip()
    is_auth_psu = bool(
        (clean_model and _CISCO_AUTHORITATIVE_PSU_MODEL_RE.fullmatch(clean_model))
        or (clean_name and _CISCO_XR_PM_NAME_RE.fullmatch(clean_name))
    )
    comp_re = _CISCO_PSU_HARD_COMPONENT if is_auth_psu else _CISCO_PSU_COMPONENT
    if any(comp_re.search(s) for s in labels if s):
        return False
    if is_auth_psu or any(_CISCO_PSU_ID.search(s) for s in labels if s):
        return True
    # Only use positive cefcFRUCurrent output rating alone when ENTITY-MIB has no descriptive labels at all.
    return current > 0 and not any(s.strip() for s in labels if s)


def cisco_power_modules(classes, descrs, names, models, serials, currents):
    """Installed supplies when the operational table is missing or uses generic FRU labels.

    An ASR slot, its host module and the sensors beneath it are distinct entities.
    Require hardware evidence or a positive supply rating. Neither proves ON/OFF.
    """
    has_psu_class = any(_int_val(v) == 6 for v in classes.values())
    modules = {}
    for idx in _sorted_idx(classes.keys() | currents.keys() | models.keys() | serials.keys()):
        current = _int_val(currents.get(idx))
        cls = _int_val(classes.get(idx))
        if cls not in (0, 1, 2, 6, 9):
            continue
        descr = decode_text(descrs.get(idx), 96)
        name = decode_text(names.get(idx), 64)
        model = decode_text(models.get(idx), 64)
        if not _cisco_psu_identity(cls, descr, name, model, has_psu_class, current):
            continue
        # XR 32-bit/64-bit may omit serial and model while still naming the actual class-6
        # power-module entity (including DC PEMs like 0/PM0/0/SP). Its parent slot and child host have other classes.
        named_module = cls == 6 and bool(_CISCO_XR_PM_NAME_RE.fullmatch((name or "").strip()))
        if current <= 0 and not named_module and not _entity_slot_has_hw(idx, models, serials):
            continue
        modules[idx] = name or model or descr or f"PSU-{idx}"
    return modules


def present_psu_detail(modules):
    """Keep inventory-only entries out of monitored totals and fault calculations."""
    if not modules:
        return ""
    # Keep complete status tokens in the existing 255-character detail column.
    width = min(32, 257 // len(modules) - len(": PRESENT, "))
    if width < 5:
        return f"{len(modules)} power supplies: PRESENT"
    return ", ".join(f"{_clean_detail_label(label)[-width:]}: PRESENT" for label in modules.values())


def parse_cisco_fru_psu(
    oper_states: dict,
    ent_descrs: dict = None,
    ent_classes: dict = None,
    ent_models: dict = None,
    ent_serials: dict = None,
    ent_names: dict = None,
) -> tuple:
    """Only identified power supplies contribute to totals. Power state alone is not a type."""
    ent_descrs = ent_descrs or {}
    ent_names = ent_names or {}
    ent_classes = ent_classes or {}
    ent_models = ent_models or {}
    has_psu_class = any(_int_val(v, 0) == 6 for v in ent_classes.values())
    rows = []
    for idx in _sorted_idx(oper_states):
        st = _int_val(oper_states.get(idx), 0)
        if not 1 <= st <= 12:
            continue
        cls = _int_val(ent_classes.get(idx), 0)
        descr = decode_text(ent_descrs.get(idx), 96)
        name = decode_text(ent_names.get(idx), 64)
        model = decode_text(ent_models.get(idx), 64)
        if _cisco_psu_identity(cls, descr, name, model, has_psu_class):
            rows.append((idx, st, name, descr, model))
    has_hw = _has_entity_hw_info([r[0] for r in rows], ent_models, ent_serials)
    counts = _descr_counts(r[3] for r in rows)
    entries = []
    for idx, st, name, descr, model in rows:
        if st in (1, 3, 4) and has_hw and not _entity_slot_has_hw(idx, ent_models, ent_serials):
            continue
        label = _pick_entity_label(name, descr, counts, model or f"PSU-{idx}")[:48]
        entries.append((label, st == 2))
    return _format_psu_result(entries)


def _huawei_oper_state(value):
    # HwOperState describes operability, never the redundancy role.
    if value in (3, 11, 15, 16):
        return True
    if value in (2, 4, 12, 17):
        return False
    return "PRESENT" if value == 18 else None


def parse_huawei_psu(
    dev_states: dict = None,
    ent_classes: dict = None,
    ent_oper: dict = None,
    ent_descrs: dict = None,
    ent_names: dict = None,
    pwr_states: dict = None,
    pwr_present: dict = None,
    pwr_descrs: dict = None,
    ent_models: dict = None,
    ent_serials: dict = None,
) -> tuple:
    """Huawei PSU status from hwPwrStatusTable, hwEntityOperStatus (class 6), or hwdevMPowerStatus."""
    if pwr_states:
        pwr_present = pwr_present or {}
        pwr_descrs = pwr_descrs or {}
        raw_rows = []
        for idx in _sorted_idx(pwr_states):
            if idx in pwr_present and is_valid_val(pwr_present.get(idx)) and _int_val(pwr_present.get(idx), 1) != 1:
                continue
            st = _int_val(pwr_states.get(idx), 0)
            if st not in (1, 2, 3):
                continue
            raw_desc = pwr_descrs.get(idx)
            desc = decode_text(raw_desc, 48) if isinstance(raw_desc, (bytes, bytearray)) else ""
            if st not in (1, 3) and _is_absent_psu_text(desc):
                continue
            raw_rows.append((idx, st, desc))
        if raw_rows:
            desc_counts = {}
            for _, _, d in raw_rows:
                if d:
                    desc_counts[d.lower()] = desc_counts.get(d.lower(), 0) + 1
            entries = []
            for idx, st, desc in raw_rows:
                slot_lbl = str(idx).replace(".", "/") if "." in str(idx) else str(idx)
                if desc and desc_counts.get(desc.lower(), 0) == 1:
                    label = desc
                elif desc:
                    label = f"PSU {slot_lbl} ({desc})"[:48]
                else:
                    label = f"PSU {slot_lbl}"
                entries.append((label, {1: True, 2: False, 3: "SLEEP"}[st]))
            return _format_psu_result(entries)

    if ent_oper:
        ent_classes = ent_classes or {}
        ent_descrs = ent_descrs or {}
        ent_names = ent_names or {}
        cand_rows = []
        for idx in _sorted_idx(ent_oper):
            if _int_val(ent_classes.get(idx), 0) != 6:
                continue
            st = _int_val(ent_oper.get(idx), 0)
            if st <= 1 or st == 19:
                continue
            cand_rows.append((idx, st, decode_text(ent_names.get(idx), 48), decode_text(ent_descrs.get(idx), 48)))
        has_hw = _has_entity_hw_info([r[0] for r in cand_rows], ent_models, ent_serials)
        ent_rows = []
        for idx, st, name, descr in cand_rows:
            if st not in (3, 11, 15, 16) and _is_absent_psu_text(name, descr):
                continue
            if st in (2, 4) and has_hw and not _entity_slot_has_hw(idx, ent_models, ent_serials):
                continue
            ent_rows.append((idx, st, name, descr))
        if ent_rows:
            descr_counts = _descr_counts(r[3] for r in ent_rows)
            entries = [
                (_pick_entity_label(name, descr, descr_counts, f"PSU-{idx}"), _huawei_oper_state(st))
                for idx, st, name, descr in ent_rows
            ]
            return _format_psu_result(entries)

    if dev_states:
        entries = []
        for idx in _sorted_idx(dev_states):
            st = _int_val(dev_states.get(idx), 0)
            if st not in (1, 2):
                continue
            entries.append((f"PSU-{idx}", st == 1))
        if entries:
            return _format_psu_result(entries)

    return 0, 0, ""


def _juniper_state(value):
    # jnxOperatingState: fullSpeed(5) is defined only for fans.
    return {2: True, 3: "READY", 4: "RESET", 6: False, 7: True}.get(value)


def parse_juniper_psu(descrs: dict, states: dict, fru_states: dict = None) -> tuple:
    """JUNIPER-MIB jnxOperatingTable: power supplies/PEM/PSM/PSU."""
    fru_states = fru_states or {}
    entries = []
    for idx in _sorted_idx(states):
        descr = decode_text(descrs.get(idx), 64)
        is_psu = idx.startswith("2.") or bool(re.search(r"\b(pem|psm|psu)\b|power\s+supply", descr, re.I))
        if not is_psu:
            continue
        if idx in fru_states and _int_val(fru_states.get(idx), 0) == 2:
            continue
        st = _int_val(states.get(idx), 0)
        if st <= 1:
            continue
        if st not in (2, 5, 7) and _is_absent_psu_text(descr):
            continue
        entries.append((descr or f"PEM-{idx}", _juniper_state(st)))
    return _format_psu_result(entries)


def parse_mikrotik_psu(psu1, psu2, gauge_names: dict = None, gauge_vals: dict = None,
                       gauge_types: dict = None) -> tuple:
    """MIKROTIK-MIB scalar PSU1/PSU2 (1=ON, 0=fault) or RouterOS v7 health gauge table."""
    entries = []
    for label, val in (("PSU-1", psu1), ("PSU-2", psu2)):
        if is_valid_val(val):
            v = _int_val(val, -1)
            if v in (0, 1):
                entries.append((label, v == 1))
    if entries:
        return _format_psu_result(entries)

    gauge_names = gauge_names or {}
    gauge_vals = gauge_vals or {}
    for idx in _sorted_idx(gauge_names):
        name = decode_text(gauge_names.get(idx), 48)
        # mtxrGaugeUnit 6 is status. Voltage/current gauges can also read 0 or 1.
        if gauge_types and idx in gauge_types and _int_val(gauge_types[idx]) != 6:
            continue
        if not re.fullmatch(r"(?:psu|power(?:[-_ ]?supply)?)[-_ ]?\d*(?:[-_ ]?(?:state|status|ok))?", name, re.I):
            continue
        if idx not in gauge_vals or not is_valid_val(gauge_vals.get(idx)):
            continue
        v = _int_val(gauge_vals.get(idx), -1)
        if v in (0, 1):
            entries.append((name, v == 1))
    return _format_psu_result(entries)


def parse_fortinet_psu(sensor_names: dict, sensor_alarms: dict, sensor_vals: dict = None) -> tuple:
    """FORTINET-FORTIGATE-MIB: combine explicit PSU text with the alarm flag."""
    sensor_vals = sensor_vals or {}
    entries = []
    for idx in _sorted_idx(sensor_names):
        name = decode_text(sensor_names.get(idx), 48)
        if not re.search(r"\bpsu?\d*\b|power", name, re.I):
            continue
        if re.search(r"\b(?:temp|temperature|fan|volt|voltage|curr|current|rpm|dts)\b|\b\d+(?:\.\d+)?\s*(?:v|mv|a|ma|w|c)\b", name, re.I):
            continue
        value = decode_text(sensor_vals.get(idx), 64).strip().lower()
        if _is_absent_psu_text(name, value):
            continue
        alarm = _int_val(sensor_alarms.get(idx), -1)
        # An alarm bit of zero alone cannot establish power on sensors
        # without a threshold. Prefer an explicit fault over a clear bit.
        if alarm == 1 or re.fullmatch(r"(?:psu?\d* )?(?:fail(?:ed|ure)?|fault(?:y)?|off|down|bad|not ok|no power)", value):
            entries.append((name, False))
        elif value in ("ok", "normal", "on", "up", "good", "operational", "healthy", "power good"):
            entries.append((name, True))
        else:
            entries.append((name, None))
    return _format_psu_result(entries)


def parse_hpe_psu(
    ent_classes: dict,
    err_states: dict,
    ent_descrs: dict = None,
    ent_names: dict = None,
    ent_models: dict = None,
    ent_serials: dict = None,
) -> tuple:
    """HPE Comware HH3C-ENTITY-EXT-MIB hh3cEntityExtErrorStatus joined with entPhysicalClass == 6."""
    ent_descrs = ent_descrs or {}
    ent_names = ent_names or {}
    rows = []
    for idx in _sorted_idx(err_states):
        if _int_val(ent_classes.get(idx), 0) != 6:
            continue
        st = _int_val(err_states.get(idx), 0)
        if st <= 1 or st == 4:
            continue
        name = decode_text(ent_names.get(idx), 48)
        descr = decode_text(ent_descrs.get(idx), 48)
        if st != 2 and _is_absent_psu_text(name, descr):
            continue
        rows.append((idx, st, name, descr))
    if not rows:
        return 0, 0, ""
    descr_counts = _descr_counts(r[3] for r in rows)
    entries = [(_pick_entity_label(name, descr, descr_counts, f"PSU-{idx}"), st == 2) for idx, st, name, descr in rows]
    return _format_psu_result(entries)


def parse_hp_procurve_psu(states: dict) -> tuple:
    """HP ProCurve / Aruba AOS-S POWERSUPPLY-MIB::hpicfPsState (3=psPowered, 1=psNotPresent, 6=psMax)."""
    entries = []
    for idx in _sorted_idx(states or {}):
        st = _int_val(states.get(idx), 0)
        if st <= 0 or st in (1, 6):
            continue
        entries.append((f"PSU-{idx}", st == 3))
    return _format_psu_result(entries)


def parse_bdcom_psu(status_val) -> tuple:
    """BDCOM NMS-POWER-MIB::powerStatus (1=A normal, 2=B normal, 3=A+B normal, 4=other, unspecified)."""
    if not is_valid_val(status_val):
        return 0, 0, ""
    st = _int_val(status_val, 0)
    if st == 3:
        return _format_psu_result([("PSU-A", True), ("PSU-B", True)])
    if st == 1:
        return _format_psu_result([("PSU-A", True)])
    if st == 2:
        return _format_psu_result([("PSU-B", True)])
    if st == 4:
        return _format_psu_result([("PSU", None)])
    return 0, 0, ""


def parse_entity_state_psu(
    ent_classes: dict,
    oper_states: dict,
    ent_descrs: dict = None,
    ent_names: dict = None,
    ent_models: dict = None,
    ent_serials: dict = None,
) -> tuple:
    """RFC 4268 ENTITY-STATE-MIB entStateOper joined with entPhysicalClass == 6 (3=enabled, 2=disabled, 1=unknown)."""
    ent_descrs = ent_descrs or {}
    ent_names = ent_names or {}
    cand_rows = []
    for idx in _sorted_idx(oper_states):
        if _int_val(ent_classes.get(idx), 0) != 6:
            continue
        st = _int_val(oper_states.get(idx), 0)
        if st not in (2, 3):
            continue
        cand_rows.append((idx, st, decode_text(ent_names.get(idx), 48), decode_text(ent_descrs.get(idx), 48)))
    has_hw = _has_entity_hw_info([r[0] for r in cand_rows], ent_models, ent_serials)
    rows = []
    for idx, st, name, descr in cand_rows:
        if _is_absent_psu_text(name, descr):
            continue
        if st == 2 and has_hw and not _entity_slot_has_hw(idx, ent_models, ent_serials):
            continue
        rows.append((idx, st, name, descr))
    if not rows:
        return 0, 0, ""
    descr_counts = _descr_counts(r[3] for r in rows)
    entries = [(_pick_entity_label(name, descr, descr_counts, f"PSU-{idx}"), st == 3) for idx, st, name, descr in rows]
    return _format_psu_result(entries)




# ---------- Modular Chassis Slots / Line Cards / Route Processors ----------

# Always-excluded non-card items (power, fan, sensor, passive chassis, port/MAU wrappers, storage).
_SLOT_HARD_EXCLUDE_RE = re.compile(
    r"\b(?:fantray|FT\d+|blower|sensor|temp(?:erature)?|voltage|current|wattage|"
    r"LED|backplane|midplane|hard\s*disk|nvram|eusb|ssd|clock\s*module|alarm\s*module)\b"
    r"|\b(?:PM\d+(?:/M?\d+)?|PS\d+/M\d+|PT\d+[-/]PM\d+)\b"
    r"|Power-Module\s+host|^host$"
    r"|^(?:module\s+)?mau\b"
    r"|\bsubslot\s+\d+/\d+\s+transceiver\s+\d+\b"
    r"|(?:Gigabit|TenGig|FortyGig|HundredGig|TwentyFiveGig|Fast)Ethernet\d+/"
    r"|^(?:module\s+)?\d+/\d+/\d+/\d+$",
    re.I,
)
# Optic/transceiver filter applied ONLY when the entity is NOT positively identified as a line card / RSP / supervisor
# (because real line-card descriptions like A9K-2T20GE-L say "2-Port 10GE, 20-Port GE Low Queue Line Card, Requires XFPs and SFPs").
_SLOT_OPTIC_OR_MISC_RE = re.compile(
    r"\b(?:transceiver|optics?|(?:Q|C|X)?SFP\+?\w*|XFP\w*|CFP\w*|XPAK\w*|XENPAK\b|X2\b|"
    r"SMF|MMF|fan\d*|chassis|flash)\b"
    r"|\b(?:GLC|ONS|CVR)-[A-Z0-9-]+"
    r"|\d+G?BASE[-\w]*",
    re.I,
)
_AUTHORITATIVE_SLOT_NAME_RE = re.compile(
    r"^\d+/(?:(?:RSP|RP|PRP|LC|FC|SC|SM|SSC)\d*|\d+)(?:/(?:CPU\d+|\d+|SP))?$"
    r"|^(?:R[01]|F[01]|SIP\s*\d+|(?:SPA|NIM|SM)\s+subslot\s+\d+/\d+)$"
    r"|^(?:MPU|SRU|SFU|LPU|NPU|ECU|ICU)\b",
    re.I,
)
_AUTHORITATIVE_CARD_MODEL_RE = re.compile(
    r"^(?:A9K|A99|NC55|NCS\d+|ASR1000|N7K-M|N77-M|N9K-(?:X|SUP|SC)|N9K-C\d+-FM|"
    r"C9[46]00-(?:LC|SUP)|WS-X\d+|WS-SUP\d*|C6800-|SPA-\d|NIM-|SM-X|"
    r"CR\d[A-Z0-9]*(?:MPU|SRU|SFU|LPU))[A-Z0-9-]*$",
    re.I,
)
_AUTHORITATIVE_CARD_DESCR_RE = re.compile(
    r"\b(?:Line\s*Card|Linecard|Route\s*(?:Switch\s*)?Processor|Routing\s*Engine|"
    r"Supervisor\s*(?:Module|Engine)|Fabric\s*Module|Forwarding\s*Processor|"
    r"Packet\s*Transport|Shared\s*Port\s*Adapter|Interface\s*Card|Flexible\s*Card|"
    r"Ethernet\s*Module|ASR\s*9\d{3}\s+\d+-port)\b",
    re.I,
)
_TRANSCEIVER_MODEL_RE = re.compile(
    r"^(?:SFP|QSFP|XFP|CFP|GLC|ONS|CVR|X2|XENPAK|XPAK|DWDM|CWDM)[-+0-9A-Z]",
    re.I,
)
_MODULAR_SLOT_HINT_RE = re.compile(
    r"^(?:module\s+)?\d+/(?:(?:RSP|RP|PRP|LC|FC|SC|SM|SSC)\d*|\d+)(?:/(?:CPU\d+|\d+|SP))?$"
    r"|^(?:module\s+)?(?:R[01]|F[01]|slot\s*\d+|\d+/\d+)$"
    r"|\b(?:RSP|RP|PRP|ESP|SIP|SPA|MPA|EPA|NIM|MPU|SRU|SFU|LPU|NPU|FPC|MPC|SPC|DPC|SCB|"
    r"Supervisor|Sup\d*|Line\s*Card|Linecard|Fabric\s*Module|System\s*Controller|Routing\s*Engine|Uplink\s*Module)\d*\b",
    re.I,
)
_CONTROL_PROC_RE = re.compile(
    r"(?:^|/)(?:RSP|RP|PRP)\d*(?:/|$)|^R[01]$|\b(?:RSP|Route\s*(?:Switch\s*)?Processor|Supervisor|Sup\d*|MPU|SRU|Routing\s*Engine)\b",
    re.I,
)
_FABRIC_CARD_RE = re.compile(
    r"(?:^|/)(?:FC|SC|ESP)\d*(?:/|$)|^F[01]$|\b(?:Fabric|SFU|SCB|Control\s*Board|Forwarding\s*Processor)\b",
    re.I,
)
_GENERIC_SLOT_MODELS = {"", "host", "unknown", "n/a", "na", "none", "null", "not available"}


_INLINE_ROLE_RE = re.compile(r"\(\s*(Active|Standby)\s*\)", re.I)


def _strip_inline_role(text: str) -> str:
    return _INLINE_ROLE_RE.sub("", text or "").strip()


def _clean_slot_name(name: str) -> str:
    s = _strip_inline_role(name)
    s = re.sub(r"^module\s+", "", s, flags=re.I).strip()
    s = re.sub(r"\s+(?:RP|RSP|PRP)$", "", s, flags=re.I).strip()
    if s.isdigit():
        return f"Slot {s}"
    return s


def _slot_sort_key(label: str) -> tuple:
    """Sort slots in natural `show platform` order: RSP/RP/MPU/RE first, Fabric/ESP second, Line Cards third."""
    head = label.split(" · ", 1)[0].split("(", 1)[0].strip()
    if _CONTROL_PROC_RE.search(head) or _CONTROL_PROC_RE.search(label):
        grp = 0
    elif _FABRIC_CARD_RE.search(head) or _FABRIC_CARD_RE.search(label):
        grp = 1
    else:
        grp = 2
    parts = tuple(int(tok) if tok.isdigit() else tok.upper() for tok in re.split(r"(\d+)", head) if tok)
    return (grp, parts)


def _format_slot_result(entries, max_len: int = 512) -> tuple:
    """Return measured counts and all reported states in chassis order."""
    if not entries:
        return 0, 0, ""
    ordered = sorted(entries, key=lambda pair: _slot_sort_key(pair[0]))
    return _hardware_result(ordered, "OK", max_len)


def _format_slot_label(name: str, model: str, descr: str, fallback: str, role: str = "") -> str:
    slot = _clean_slot_name(name)
    mdl = _strip_inline_role(model)
    if mdl.lower() in _GENERIC_SLOT_MODELS or _is_absent_psu_text(mdl):
        mdl = ""
    dsc = _strip_inline_role(descr)
    slot_with_role = f"{slot} ({role})" if (slot and role) else (slot or role)
    if slot_with_role and mdl and mdl.lower() not in slot.lower() and (not slot or slot.lower() not in mdl.lower()):
        return f"{slot_with_role} · {mdl}"[:64]
    if slot_with_role and dsc and not mdl and len(dsc) <= 32 and dsc.lower() not in slot.lower():
        return f"{slot_with_role} · {dsc}"[:64]
    base = slot_with_role or mdl or dsc or fallback
    if role and f"({role})" not in base:
        base = f"{base} ({role})"
    return base[:64]


def _is_authoritative_slot_card(clean_name: str, descr: str, model: str) -> bool:
    mdl = (model or "").strip()
    dsc = (descr or "").strip()
    if mdl and _TRANSCEIVER_MODEL_RE.search(mdl):
        return False
    if re.search(r"\btransceiver\b", dsc, re.I) or re.search(r"\btransceiver\b", clean_name, re.I):
        return False
    if re.search(r"(?:FAN|PWR|PEM|PSU)", mdl, re.I):
        return False
    if clean_name and _AUTHORITATIVE_SLOT_NAME_RE.match(clean_name):
        return True
    if mdl and _AUTHORITATIVE_CARD_MODEL_RE.match(mdl):
        return True
    if dsc and _AUTHORITATIVE_CARD_DESCR_RE.search(dsc):
        return True
    return False


def _is_slot_module_candidate(cls: int, name: str, descr: str, model: str, require_class_9: bool = True) -> bool:
    if require_class_9 and cls != 9:
        return False
    if not require_class_9 and cls not in (0, 9):
        return False
    if _is_absent_psu_text(name, descr, model):
        return False
    labels = (name, descr, model)
    if any(_CISCO_PSU_ID.search(s) for s in labels if s):
        return False
    if any(_SLOT_HARD_EXCLUDE_RE.search(s) for s in labels if s):
        return False
    clean_n = _clean_slot_name(name)
    if not _is_authoritative_slot_card(clean_n, descr, model):
        if any(_SLOT_OPTIC_OR_MISC_RE.search(s) for s in labels if s):
            return False
    return bool(clean_n or (model or "").strip() or (descr or "").strip())


def _filter_single_fixed_board(rows: list, chassis_model: str = "") -> list:
    """Exclude single-board fixed 1U switches whose sole module(9) row is just the switch itself."""
    if len(rows) != 1:
        return rows
    _, name, descr, model, *_ = rows[0]
    c_mdl = (chassis_model or "").strip().lower()
    m_low = (model or "").strip().lower()
    if c_mdl and m_low and m_low == c_mdl:
        return []
    if not any(_MODULAR_SLOT_HINT_RE.search(s) for s in (name, descr, model) if s):
        return []
    return rows


_RF_STANDBY_STATES = {5, 6, 7, 8, 9, 17}


def _resolve_cisco_rp_roles(
    ordered_rows: list,
    ent_standby: dict = None,
    rf_status: dict = None,
    ent_names: dict = None,
    ce_redun: dict = None,
    ent_contained_in: dict = None,
    cpu_phys_indices: dict = None,
    proc_active_cpus: set = None,
    authoritative_mod_ok: bool = False,
) -> dict:
    """Determine {ent_idx: 'Active' | 'Standby'} for Cisco RSP / RP / Supervisor cards."""
    ent_standby = ent_standby or {}
    rf_status = rf_status or {}
    ent_names = ent_names or {}
    ce_redun = ce_redun or {}
    ent_contained_in = ent_contained_in or {}
    cpu_phys_indices = cpu_phys_indices or {}
    roles = {}

    rp_rows = [
        r for r in ordered_rows
        if _CONTROL_PROC_RE.search(_clean_slot_name(r[1]))
        or _CONTROL_PROC_RE.search(r[2])
        or _CONTROL_PROC_RE.search(r[3])
    ]
    if not rp_rows:
        return roles

    rp_sorted = sorted(rp_rows, key=lambda r: _slot_sort_key(_clean_slot_name(r[1]) or r[3] or r[2]))
    rp_idx_set = {str(r[0]) for r in rp_sorted}
    ok_rps = [r for r in rp_sorted if r[4] is True]

    def _fill_pair(partial: dict) -> dict:
        if len(ok_rps) == 2 and len(partial) == 1:
            known_idx, known_role = next(iter(partial.items()))
            other_idx = str(ok_rps[1][0]) if str(ok_rps[0][0]) == str(known_idx) else str(ok_rps[0][0])
            if str(known_idx) in {str(ok_rps[0][0]), str(ok_rps[1][0])}:
                partial[other_idx] = "Standby" if known_role == "Active" else "Active"
        return partial

    def _match_rp_by_token(text: str) -> str:
        m_tok = re.search(r"\b((?:RSP|RP|PRP)\d+|R[01])\b", text or "", re.I)
        if not m_tok:
            return ""
        tok = m_tok.group(1).upper()
        for r in rp_sorted:
            if re.search(rf"\b{re.escape(tok)}\b", _clean_slot_name(r[1]), re.I):
                return str(r[0])
        return ""

    def _match_rp_by_phys_idx(raw_phys) -> str:
        p_str = str(_int_val(raw_phys, -1))
        if p_str == "-1":
            return ""
        if p_str in rp_idx_set:
            return p_str
        cur = p_str
        visited = set()
        while cur and cur not in visited and len(visited) < 8:
            visited.add(cur)
            if cur in rp_idx_set:
                return cur
            by_tok = _match_rp_by_token(decode_text(ent_names.get(cur), 64))
            if by_tok:
                return by_tok
            parent = _int_val(ent_contained_in.get(cur), 0)
            cur = str(parent) if parent > 0 else ""
        return ""

    # 0. Inline "(Active)" / "(Standby)" markers embedded directly in ENTITY-MIB strings on some IOS XR trains
    for idx, name, descr, model, *_ in rp_rows:
        for txt in (name, model, descr):
            m_in = _INLINE_ROLE_RE.search(txt or "")
            if m_in:
                roles[str(idx)] = m_in.group(1).capitalize()
                break
    if roles:
        return _fill_pair(roles)

    # 1. RFC 4268 ENTITY-STATE-MIB::entStateStandby (4=providingService, 2=hotStandby, 3=coldStandby)
    for idx, *_ in rp_rows:
        sb = _int_val(ent_standby.get(str(idx)), 0)
        if sb == 4:
            roles[str(idx)] = "Active"
        elif sb in (2, 3):
            roles[str(idx)] = "Standby"
    if not roles and ent_standby and (ent_names or ent_contained_in):
        for raw_idx, raw_sb in ent_standby.items():
            sb = _int_val(raw_sb, 0)
            if sb not in (2, 3, 4):
                continue
            rp_idx = _match_rp_by_phys_idx(raw_idx)
            if rp_idx:
                roles[rp_idx] = "Active" if sb == 4 else "Standby"
    if roles:
        return _fill_pair(roles)

    # 2. CISCO-RF-MIB scalars (cRFStatusUnitId / UnitState / PeerUnitId / PeerUnitState)
    u_id = _int_val(rf_status.get(OID_CISCO_RF_UNIT_ID), -1)
    u_st = _int_val(rf_status.get(OID_CISCO_RF_UNIT_STATE), 0)
    p_id = _int_val(rf_status.get(OID_CISCO_RF_PEER_ID), -1)
    p_st = _int_val(rf_status.get(OID_CISCO_RF_PEER_STATE), 0)

    if 10 <= u_st <= 16:
        if str(u_id) in rp_idx_set:
            roles[str(u_id)] = "Active"
            if p_st in _RF_STANDBY_STATES and str(p_id) in rp_idx_set:
                roles[str(p_id)] = "Standby"
            return roles
        act_by_name = _match_rp_by_phys_idx(u_id) if str(u_id) in ent_names else ""
        if act_by_name:
            roles[act_by_name] = "Active"
            stby_by_name = (
                _match_rp_by_phys_idx(p_id)
                if (p_st in _RF_STANDBY_STATES and str(p_id) in ent_names)
                else ""
            )
            if stby_by_name and stby_by_name != act_by_name:
                roles[stby_by_name] = "Standby"
            elif len(rp_sorted) == 2 and p_st in _RF_STANDBY_STATES:
                other = rp_sorted[1][0] if str(rp_sorted[0][0]) == act_by_name else rp_sorted[0][0]
                roles[str(other)] = "Standby"
            return roles
        if len(rp_sorted) == 2 and u_id >= 0 and p_id >= 0 and u_id != p_id:
            if p_st in _RF_STANDBY_STATES:
                if u_id < p_id:
                    roles[str(rp_sorted[0][0])] = "Active"
                    roles[str(rp_sorted[1][0])] = "Standby"
                else:
                    roles[str(rp_sorted[1][0])] = "Active"
                    roles[str(rp_sorted[0][0])] = "Standby"
                return roles
            if u_id in (0, 1):
                for r in rp_sorted:
                    if re.search(rf"\b(?:RSP|RP|PRP){u_id}\b|^R{u_id}$", _clean_slot_name(r[1]), re.I):
                        roles[str(r[0])] = "Active"
                        return roles
        if len(rp_sorted) == 1 and rp_sorted[0][4] is True:
            roles[str(rp_sorted[0][0])] = "Active"
            return roles

    # 3. CISCO-ENTITY-REDUNDANCY-MIB (ceRedunMbrPhysIndex + ceRedunMbrStatusCurrent / InternalStateDescr)
    redun_phys = ce_redun.get("phys_idx") or {}
    if redun_phys:
        redun_status = ce_redun.get("mbr_status") or {}
        redun_prot = ce_redun.get("mbr_protecting") or {}
        redun_state = ce_redun.get("mbr_state") or {}
        redun_descr = ce_redun.get("state_descr") or {}
        for key in _sorted_idx(redun_phys):
            rp_idx = _match_rp_by_phys_idx(redun_phys.get(key))
            if not rp_idx:
                continue
            role = ""
            grp_type = str(key).split(".", 1)[0]
            st_num = _int_val(redun_state.get(key), -1)
            if st_num >= 0 and redun_descr:
                st_txt = decode_text(redun_descr.get(f"{grp_type}.{st_num}"), 64).lower()
                if "standby" in st_txt:
                    role = "Standby"
                elif "active" in st_txt:
                    role = "Active"
            if not role and key in redun_status and is_valid_val(redun_status.get(key)):
                raw_bits = redun_status.get(key)
                if isinstance(raw_bits, (bytes, bytearray)) and len(raw_bits) >= 1:
                    b0 = raw_bits[0]
                    # CeRedunMbrStatus BITS: protectionLockedOut(0)=0x80, degraded(1)=0x40, failure(2)=0x20, standby(3)=0x10
                    if b0 & 0x20:
                        continue
                    role = "Standby" if (b0 & 0x10) else "Active"
            if not role and key in redun_prot and is_valid_val(redun_prot.get(key)):
                role = "Standby" if _int_val(redun_prot.get(key), 0) > 0 else "Active"
            if role:
                roles[rp_idx] = role
        if roles:
            return _fill_pair(roles)

    # 4. IOS XR SDR-plane CISCO-PROCESS-MIB fallback (works even without SystemOwner):
    #    - cpmProcessTable is exposed only on the Active RSP in IOS XR (`proc_active_cpus`), OR
    #    - some Classic IOS XR builds omit the Standby RSP from cpmCPUTotalTable while cefcModuleOperStatus marks both OK.
    if len(ok_rps) == 2 and cpu_phys_indices:
        rp_to_cpu_rows = {}
        for cpu_row, raw_phys in cpu_phys_indices.items():
            rp_idx = _match_rp_by_phys_idx(raw_phys)
            if rp_idx in {str(ok_rps[0][0]), str(ok_rps[1][0])}:
                rp_to_cpu_rows.setdefault(rp_idx, set()).add(str(cpu_row))
        if proc_active_cpus is not None and len(rp_to_cpu_rows) == 2:
            with_procs = [
                rp_idx for rp_idx, c_rows in rp_to_cpu_rows.items()
                if any(cr in proc_active_cpus for cr in c_rows)
            ]
            if len(with_procs) == 1:
                act_idx = with_procs[0]
                stby_idx = str(ok_rps[1][0]) if str(ok_rps[0][0]) == act_idx else str(ok_rps[0][0])
                return {act_idx: "Active", stby_idx: "Standby"}
        if authoritative_mod_ok and len(rp_to_cpu_rows) == 1:
            act_idx = next(iter(rp_to_cpu_rows))
            stby_idx = str(ok_rps[1][0]) if str(ok_rps[0][0]) == act_idx else str(ok_rps[0][0])
            return {act_idx: "Active", stby_idx: "Standby"}

    return roles


def _cisco_module_state(value):
    """CISCO-ENTITY-FRU-CONTROL-MIB ModuleOperType, separate from RP role."""
    if value == 2:
        return True
    if value in (3, 7, 9, 10, 11, 13, 14, 15, 17, 25, 27):
        return False
    return {4: "DIAG WARNING", 5: "BOOT", 6: "TESTING", 12: "DORMANT", 16: "POWERED UP",
            18: "CYCLING", 19: "POWER WARNING", 20: "POWER CRITICAL", 21: "SYNCING",
            22: "UPGRADING", 23: "AUTH WARNING"}.get(value)


def parse_cisco_slots(
    mod_oper: dict = None,
    ent_classes: dict = None,
    ent_names: dict = None,
    ent_descrs: dict = None,
    ent_models: dict = None,
    ent_serials: dict = None,
    ent_contained_in: dict = None,
    ent_state_oper: dict = None,
    fru_oper: dict = None,
    cpu_phys_indices: dict = None,
    ent_standby: dict = None,
    rf_status: dict = None,
    ce_redun: dict = None,
    proc_active_cpus: set = None,
    chassis_model: str = "",
) -> tuple:
    """Cisco modular slots/cards (IOS XR ASR 9000/NCS, IOS-XE ASR 1000/Catalyst, NX-OS Nexus)."""
    mod_oper = mod_oper or {}
    ent_classes = ent_classes or {}
    ent_names = ent_names or {}
    ent_descrs = ent_descrs or {}
    ent_models = ent_models or {}
    ent_serials = ent_serials or {}
    ent_contained_in = ent_contained_in or {}
    ent_state_oper = ent_state_oper or {}
    fru_oper = fru_oper or {}
    cpu_phys_indices = cpu_phys_indices or {}
    ce_redun = ce_redun or {}
    has_classes = bool(ent_classes)

    def _cpu_active_sets():
        active_mod_idxs = set()
        active_node_names = set()
        for raw_phys in cpu_phys_indices.values():
            p_idx = str(_int_val(raw_phys, 0))
            if p_idx == "0":
                continue
            p_name = _clean_slot_name(decode_text(ent_names.get(p_idx), 64))
            m_node = re.search(r"(\d+/(?:RSP|RP|PRP|LC|SC|\d+)\d*/CPU\d+)", p_name, re.I)
            if m_node:
                active_node_names.add(m_node.group(1).upper())
            cur = p_idx
            visited = set()
            while cur and cur not in visited and len(visited) < 8:
                visited.add(cur)
                if _int_val(ent_classes.get(cur), 0) == 9:
                    active_mod_idxs.add(cur)
                parent = _int_val(ent_contained_in.get(cur), 0)
                cur = str(parent) if parent > 0 else ""
        return active_mod_idxs, active_node_names

    def _dedup_and_format(cand_rows, authoritative_mod_ok: bool = False):
        cand_rows = _filter_single_fixed_board(cand_rows, chassis_model=chassis_model)
        if not cand_rows:
            return 0, 0, ""
        seen = {}
        ordered = []
        for item in cand_rows:
            idx, name, descr, model, is_ok = item
            slot_key = _clean_slot_name(name).lower() or f"#{idx}"
            has_mdl = bool((model or "").strip() and (model or "").strip().lower() not in _GENERIC_SLOT_MODELS)
            if slot_key not in seen:
                seen[slot_key] = (has_mdl, len(ordered))
                ordered.append(item)
            elif has_mdl and not seen[slot_key][0]:
                pos = seen[slot_key][1]
                ordered[pos] = item
                seen[slot_key] = (True, pos)
        roles = _resolve_cisco_rp_roles(
            ordered,
            ent_standby=ent_standby,
            rf_status=rf_status,
            ent_names=ent_names,
            ce_redun=ce_redun,
            ent_contained_in=ent_contained_in,
            cpu_phys_indices=cpu_phys_indices,
            proc_active_cpus=proc_active_cpus,
            authoritative_mod_ok=authoritative_mod_ok,
        )
        entries = [
            (_format_slot_label(name, model, descr, f"Slot-{idx}", role=roles.get(str(idx), "")), is_ok)
            for idx, name, descr, model, is_ok in ordered
        ]
        return _format_slot_result(entries)

    # Tier 1: CISCO-ENTITY-FRU-CONTROL-MIB::cefcModuleOperStatus (2=ok, 8=missing, 19=okButPowerOverWarning)
    if mod_oper:
        raw_cands = []
        for idx in _sorted_idx(mod_oper):
            st = _int_val(mod_oper.get(idx), 0)
            if st == 8:
                continue
            cls = _int_val(ent_classes.get(idx), 0)
            name = decode_text(ent_names.get(idx), 64)
            descr = decode_text(ent_descrs.get(idx), 96)
            model = decode_text(ent_models.get(idx), 64)
            if not _is_slot_module_candidate(cls, name, descr, model, require_class_9=has_classes):
                continue
            raw_cands.append((idx, st, name, descr, model))
        if raw_cands:
            has_hw = _has_entity_hw_info([r[0] for r in raw_cands], ent_models, ent_serials)
            rows = []
            covered_slots = set()
            for idx, st, name, descr, model in raw_cands:
                if st in (1, 3) and has_hw and not _entity_slot_has_hw(idx, ent_models, ent_serials):
                    continue
                state = _cisco_module_state(st)
                if state is None:
                    state = {2: False, 3: True}.get(_int_val(ent_state_oper.get(idx)))
                rows.append((idx, name, descr, model, state))
                covered_slots.add(_clean_slot_name(name).upper())
            # Supplement any IOS XR 0/<slot>/CPU0 line cards omitted from cefcModuleTable via cpmCPUTotalTable
            if has_classes:
                active_mod_idxs, active_node_names = _cpu_active_sets()
                for idx in _sorted_idx(ent_classes):
                    if _int_val(ent_classes.get(idx), 0) != 9:
                        continue
                    name = decode_text(ent_names.get(idx), 64)
                    clean_n = _clean_slot_name(name)
                    if idx in mod_oper or not clean_n or clean_n.upper() in covered_slots:
                        continue
                    if not re.fullmatch(r"\d+/(?:RSP|RP|PRP|LC|SC|\d+)\d*/CPU\d+", clean_n, re.I):
                        continue
                    descr = decode_text(ent_descrs.get(idx), 96)
                    model = decode_text(ent_models.get(idx), 64)
                    if not _is_slot_module_candidate(9, name, descr, model, require_class_9=True):
                        continue
                    # Absence from the CPU table is not evidence of failure.
                    oper = _int_val(ent_state_oper.get(idx))
                    is_ok = {2: False, 3: True}.get(oper)
                    if is_ok is None and (idx in active_mod_idxs or clean_n.upper() in active_node_names):
                        is_ok = True
                    rows.append((idx, name, descr, model, is_ok))
                    covered_slots.add(clean_n.upper())
            res = _dedup_and_format(rows, authoritative_mod_ok=True)
            if res[2]:
                return res

    # Tier 2: RFC 4268 ENTITY-STATE-MIB::entStateOper (3=enabled, 2=disabled)
    if ent_state_oper and has_classes:
        raw_cands = []
        for idx in _sorted_idx(ent_state_oper):
            cls = _int_val(ent_classes.get(idx), 0)
            if cls != 9:
                continue
            st = _int_val(ent_state_oper.get(idx), 0)
            if st not in (2, 3):
                continue
            name = decode_text(ent_names.get(idx), 64)
            descr = decode_text(ent_descrs.get(idx), 96)
            model = decode_text(ent_models.get(idx), 64)
            if not _is_slot_module_candidate(cls, name, descr, model, require_class_9=True):
                continue
            raw_cands.append((idx, st, name, descr, model))
        if raw_cands:
            has_hw = _has_entity_hw_info([r[0] for r in raw_cands], ent_models, ent_serials)
            rows = []
            for idx, st, name, descr, model in raw_cands:
                if st == 2 and has_hw and not _entity_slot_has_hw(idx, ent_models, ent_serials):
                    continue
                rows.append((idx, name, descr, model, st == 3))
            res = _dedup_and_format(rows, authoritative_mod_ok=True)
            if res[0] > 0:
                return res

    # Tier 3: cefcFRUPowerOperStatus (2=on) for explicit modular slot cards (RSP, Line Card, MPA, SUP, etc.)
    if fru_oper and has_classes:
        raw_cands = []
        for idx in _sorted_idx(fru_oper):
            st = _int_val(fru_oper.get(idx), 0)
            if not 1 <= st <= 12:
                continue
            cls = _int_val(ent_classes.get(idx), 0)
            name = decode_text(ent_names.get(idx), 64)
            descr = decode_text(ent_descrs.get(idx), 96)
            model = decode_text(ent_models.get(idx), 64)
            if not _is_slot_module_candidate(cls, name, descr, model, require_class_9=True):
                continue
            if not any(_MODULAR_SLOT_HINT_RE.search(s) for s in (name, descr, model) if s):
                continue
            raw_cands.append((idx, st, name, descr, model))
        if raw_cands:
            has_hw = _has_entity_hw_info([r[0] for r in raw_cands], ent_models, ent_serials)
            rows = []
            for idx, st, name, descr, model in raw_cands:
                if st in (1, 3, 4) and has_hw and not _entity_slot_has_hw(idx, ent_models, ent_serials):
                    continue
                rows.append((idx, name, descr, model, st == 2))
            res = _dedup_and_format(rows, authoritative_mod_ok=True)
            if res[0] > 0:
                return res

    # Tier 4: IOS XR SDR fallback joining ENTITY-MIB slot modules with cpmCPUTotalPhysicalIndex
    if has_classes:
        active_mod_idxs, active_node_names = _cpu_active_sets()
        rows = []
        for idx in _sorted_idx(ent_classes):
            cls = _int_val(ent_classes.get(idx), 0)
            if cls != 9:
                continue
            name = decode_text(ent_names.get(idx), 64)
            descr = decode_text(ent_descrs.get(idx), 96)
            model = decode_text(ent_models.get(idx), 64)
            if not _is_slot_module_candidate(cls, name, descr, model, require_class_9=True):
                continue
            clean_n = _clean_slot_name(name)
            m_node = re.fullmatch(r"\d+/(?:RSP|RP|PRP|LC|SC|\d+)\d*/CPU\d+", clean_n, re.I)
            if not m_node and idx not in active_mod_idxs:
                continue
            has_cpu = idx in active_mod_idxs or (m_node and m_node.group(0).upper() in active_node_names)
            is_ok = True if has_cpu else None
            rows.append((idx, name, descr, model, is_ok))
        res = _dedup_and_format(rows)
        if res[0] > 0:
            return res

    return 0, 0, ""


def is_huawei_s5735(*labels: str) -> bool:
    """Fixed switch family with documented iStack support; do not probe unrelated chassis."""
    return any(re.search(r"\bS5735(?:[-\s]|$)", label or "", re.I) for label in labels)


def parse_huawei_stack_members(roles: dict, ids: dict = None):
    """A complete role table yields active member IDs; malformed/unknown rows invalidate it.

    Legacy table indices are current member IDs (0..16). The newer table provides
    an explicit read-only current-ID column (0..254); its index need not equal the ID.
    Leaf/spine roles describe SVF, not the ordinary fixed-switch iStack monitored here.
    """
    if not roles or len(roles) > MAX_STACK_MEMBERS or (ids is not None and set(ids) != set(roles)):
        return None
    members = {}
    for idx, raw_role in roles.items():
        if not re.fullmatch(r"0|[1-9]\d{0,2}", str(idx)):
            return None
        member_id = int(idx) if ids is None else ids[idx]
        if (type(member_id) is not int or not 0 <= member_id <= (16 if ids is None else 254)
                or type(raw_role) is not int or raw_role not in (1, 2, 3)
                or str(member_id) in members):
            return None
        members[str(member_id)] = {1: "Master", 2: "Standby", 3: "Member"}[raw_role]
    # A trustworthy ordinary stack has one master. Failover/ambiguous tables are
    # unavailable, not evidence of missing members.
    return members if list(members.values()).count("Master") == 1 else None


def parse_huawei_css_frame_ids(rows: dict):
    """A complete hwCssMemberFrameId column reports current visible CSS frame IDs.

    The read-only value is the row index (1..255). Reject the whole sample on
    inconsistent, duplicated, unsupported or malformed data. In particular, a
    reported identity does not establish role, forwarding or physical health.
    """
    if not rows or len(rows) > MAX_STACK_MEMBERS:
        return None
    members = {}
    for idx, value in rows.items():
        if type(value) is not int or not 1 <= value <= 255 or idx != str(value) or idx in members:
            return None
        members[idx] = ""  # role not reported
    return members


def parse_huawei_slots(
    ent_classes: dict,
    ent_oper: dict,
    ent_names: dict = None,
    ent_descrs: dict = None,
    ent_models: dict = None,
    ent_serials: dict = None,
    chassis_model: str = "",
    ent_standby: dict = None,
) -> tuple:
    """Huawei modular boards (MPU/SRU/SFU/LPU) from hwEntityOperStatus joined with entPhysicalClass == 9."""
    if not ent_oper or not ent_classes:
        return 0, 0, ""
    ent_names = ent_names or {}
    ent_descrs = ent_descrs or {}
    ent_models = ent_models or {}
    ent_serials = ent_serials or {}
    cand_rows = []
    for idx in _sorted_idx(ent_oper):
        cls = _int_val(ent_classes.get(idx), 0)
        if cls != 9:
            continue
        st = _int_val(ent_oper.get(idx), 0)
        if st <= 1 or st == 19:
            continue
        name = decode_text(ent_names.get(idx), 64)
        descr = decode_text(ent_descrs.get(idx), 96)
        model = decode_text(ent_models.get(idx), 64)
        if not _is_slot_module_candidate(cls, name, descr, model, require_class_9=True):
            continue
        cand_rows.append((idx, st, name, descr, model))
    if not cand_rows:
        return 0, 0, ""
    has_hw = _has_entity_hw_info([r[0] for r in cand_rows], ent_models, ent_serials)
    rows = []
    for idx, st, name, descr, model in cand_rows:
        if st in (2, 4) and has_hw and not _entity_slot_has_hw(idx, ent_models, ent_serials):
            continue
        is_ctrl = bool(_CONTROL_PROC_RE.search(name) or _CONTROL_PROC_RE.search(descr) or _CONTROL_PROC_RE.search(model))
        sb = _int_val((ent_standby or {}).get(idx))
        role = {2: "Standby", 3: "Standby", 4: "Active"}.get(sb, "") if is_ctrl else ""
        rows.append((idx, name, descr, model, _huawei_oper_state(st), role))
    rows = _filter_single_fixed_board(rows, chassis_model=chassis_model)
    entries = [
        (_format_slot_label(name, model, descr, f"Slot-{idx}", role=role), is_ok)
        for idx, name, descr, model, is_ok, role in rows
    ]
    return _format_slot_result(entries)


def parse_juniper_slots(descrs: dict, states: dict, fru_states: dict = None, sys_descr: str = "") -> tuple:
    """Juniper modular Routing Engines (9.*), Control/Switch Boards (12.*) & FPC/MPC Line Cards (7.*)."""
    if not states:
        return 0, 0, ""
    descrs = descrs or {}
    fru_states = fru_states or {}
    re_rows, fpc_rows, cb_rows = [], [], []
    for idx in _sorted_idx(states):
        head = str(idx).split(".", 1)[0]
        if head not in ("7", "9", "12"):
            continue
        if idx in fru_states and _int_val(fru_states.get(idx), 0) == 2:
            continue
        st = _int_val(states.get(idx), 0)
        if st <= 1:
            continue
        descr = decode_text(descrs.get(idx), 64)
        if _is_absent_psu_text(descr):
            continue
        if head == "9":
            role = "Active" if st == 2 else ("Standby" if st == 7 else "")
            lbl = f"{descr} ({role})" if (descr and role) else (descr or f"RE-{idx}")
            re_rows.append((lbl, _juniper_state(st)))
        elif head == "7":
            fpc_rows.append((descr or f"FPC-{idx}", _juniper_state(st)))
        else:
            cb_rows.append((descr or f"CB-{idx}", _juniper_state(st)))
    all_rows = re_rows + cb_rows + fpc_rows
    if not all_rows:
        return 0, 0, ""
    is_modular = (
        len(re_rows) > 1
        or len(fpc_rows) > 1
        or bool(cb_rows)
        or any(ok is False for _, ok in all_rows)
        or bool(re.search(r"\b(?:mx|ptx|acx\d{4}|ex92\d+|qfx10\d+)\b", sys_descr or "", re.I))
        or any(
            re.search(r"\b(?:MPC|DPC|SPC|FPC\s+\d+)\b", lbl, re.I)
            and not re.search(r"\b(?:EX[234]\d+|QFX51\d+)\b", lbl, re.I)
            for lbl, _ in fpc_rows
        )
    )
    if not is_modular:
        return 0, 0, ""
    return _format_slot_result(all_rows)


def parse_hpe_slots(
    ent_classes: dict,
    err_states: dict,
    ent_names: dict = None,
    ent_descrs: dict = None,
    ent_models: dict = None,
    ent_serials: dict = None,
    chassis_model: str = "",
) -> tuple:
    """HPE Comware / H3C modular boards from hh3cEntityExtErrorStatus joined with entPhysicalClass == 9."""
    if not err_states or not ent_classes:
        return 0, 0, ""
    ent_names = ent_names or {}
    ent_descrs = ent_descrs or {}
    ent_models = ent_models or {}
    rows = []
    for idx in _sorted_idx(err_states):
        cls = _int_val(ent_classes.get(idx), 0)
        if cls != 9:
            continue
        st = _int_val(err_states.get(idx), 0)
        if st <= 1 or st == 4:
            continue
        name = decode_text(ent_names.get(idx), 64)
        descr = decode_text(ent_descrs.get(idx), 96)
        model = decode_text(ent_models.get(idx), 64)
        if not _is_slot_module_candidate(cls, name, descr, model, require_class_9=True):
            continue
        rows.append((idx, name, descr, model, st == 2))
    rows = _filter_single_fixed_board(rows, chassis_model=chassis_model)
    entries = [(_format_slot_label(name, model, descr, f"Slot-{idx}"), is_ok) for idx, name, descr, model, is_ok in rows]
    return _format_slot_result(entries)


def parse_entity_state_slots(
    ent_classes: dict,
    oper_states: dict,
    ent_names: dict = None,
    ent_descrs: dict = None,
    ent_models: dict = None,
    ent_serials: dict = None,
    ent_standby: dict = None,
    chassis_model: str = "",
) -> tuple:
    """RFC 4268 ENTITY-STATE-MIB entStateOper joined with entPhysicalClass == 9 (Arista/Cisco/Generic)."""
    if not oper_states or not ent_classes:
        return 0, 0, ""
    ent_names = ent_names or {}
    ent_descrs = ent_descrs or {}
    ent_models = ent_models or {}
    ent_serials = ent_serials or {}
    ent_standby = ent_standby or {}
    cand_rows = []
    for idx in _sorted_idx(oper_states):
        cls = _int_val(ent_classes.get(idx), 0)
        if cls != 9:
            continue
        st = _int_val(oper_states.get(idx), 0)
        if st not in (2, 3):
            continue
        name = decode_text(ent_names.get(idx), 64)
        descr = decode_text(ent_descrs.get(idx), 96)
        model = decode_text(ent_models.get(idx), 64)
        if not _is_slot_module_candidate(cls, name, descr, model, require_class_9=True):
            continue
        cand_rows.append((idx, st, name, descr, model))
    if not cand_rows:
        return 0, 0, ""
    has_hw = _has_entity_hw_info([r[0] for r in cand_rows], ent_models, ent_serials)
    rows = []
    for idx, st, name, descr, model in cand_rows:
        if st == 2 and has_hw and not _entity_slot_has_hw(idx, ent_models, ent_serials):
            continue
        sb = _int_val(ent_standby.get(idx), 0)
        role = "Active" if sb == 4 else ("Standby" if sb in (2, 3) else "")
        rows.append((idx, name, descr, model, st == 3, role))
    rows = _filter_single_fixed_board(rows, chassis_model=chassis_model)
    entries = [
        (_format_slot_label(name, model, descr, f"Slot-{idx}", role=role), is_ok)
        for idx, name, descr, model, is_ok, role in rows
    ]
    return _format_slot_result(entries)


def _parse_pct_sample(v):
    if not is_valid_val(v):
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        n = float(v)
    else:
        txt = decode_text(v, 32).rstrip("%").strip()
        if not txt:
            return None
        try:
            n = float(txt)
        except (TypeError, ValueError):
            return None
    return round(n) if 0 <= n <= 100 else None


def parse_cpu_percent(values, mode: str = "max"):
    """Extract CPU % (0..100) from a scalar or dict of SNMP integers/strings. Returns None if no valid samples."""
    if values is None:
        return None
    raw_list = list(values.values()) if isinstance(values, dict) else [values]
    nums = [n for n in (_parse_pct_sample(v) for v in raw_list) if n is not None]
    if not nums:
        return None
    if mode == "avg":
        return round(sum(nums) / len(nums))
    return max(nums)


def parse_cpu_idle(val):
    """Extract busy CPU % from UCD-SNMP-MIB::ssCpuIdle scalar (0..100 idle -> 100 - idle)."""
    idle = _parse_pct_sample(val)
    return (100 - idle) if idle is not None else None


_TRANSCEIVER_TEMP_RE = re.compile(
    r"\b(?:sfp|qsfp|xfp|xcvr|transceiver|dom|optical|optic)\b|subslot.*transceiver", re.I
)
# Internal forwarding ASIC / silicon die sensors normally run 75-90 C (thresholds ~95-115 C).
_SILICON_DIE_TEMP_RE = re.compile(
    r"\b(?:cylon|doppler|uadp|qfp|cpp|esp|npu|fpga|serdes|tcam|nile)\d*\b"
    r"|\b(?:silicon|die|junction|sensordie\w*)\b"
    r"|sensordie_",
    re.I,
)
_PRIMARY_TEMP_RE = re.compile(
    r"\b(?:inlet|intake|outlet|exhaust|ambient|chassis|system|board|cpu|mpu|lpu|rp|re|routing\s*engine|fpc|hotspot|switch)\b",
    re.I,
)
_SILICON_DIE_ALERT_C = 100
_SENSOR_SCALE_FACTORS = {
    1: 1e-24,   # yocto
    2: 1e-21,   # zepto
    3: 1e-18,   # atto
    4: 1e-15,   # femto
    5: 1e-12,   # pico
    6: 1e-9,    # nano
    7: 1e-6,    # micro
    8: 1e-3,    # milli
    9: 1.0,     # units
    10: 1e3,    # kilo
    11: 1e6,    # mega
    12: 1e9,    # giga
    13: 1e12,   # tera
    14: 1e15,   # peta
    15: 1e18,   # exa
    16: 1e21,   # zetta
    17: 1e24,   # yotta
}


@dataclass(frozen=True)
class _TempSensor:
    label: str
    temp_c: int
    device_state: str = None       # "normal" | "warning" | "critical" | None
    high_threshold_c: int = None


def _sensor_alarmed(sensor: _TempSensor, default_threshold: int) -> bool:
    if sensor.device_state in ("warning", "critical"):
        return True
    if sensor.device_state == "normal":
        return False
    if _TRANSCEIVER_TEMP_RE.search(sensor.label):
        return False
    if _SILICON_DIE_TEMP_RE.search(sensor.label):
        return sensor.temp_c >= _SILICON_DIE_ALERT_C
    return sensor.temp_c >= default_threshold


def _sensor_auxiliary(sensor: _TempSensor, default_threshold: int) -> bool:
    if _sensor_alarmed(sensor, default_threshold):
        return False
    if _TRANSCEIVER_TEMP_RE.search(sensor.label) or _SILICON_DIE_TEMP_RE.search(sensor.label):
        return True
    return (
        sensor.device_state == "normal"
        and sensor.high_threshold_c is not None
        and sensor.high_threshold_c >= 95
        and sensor.temp_c >= 65
    )


def _evaluate_temp_sensors(entries, default_threshold: int = DEFAULT_TEMP_THRESHOLD) -> tuple:
    """entries: list of (label, temp_c) or _TempSensor -> (peak_c | None, detail_str, temp_alert | None)."""
    valid = []
    for item in entries:
        sensor = item if isinstance(item, _TempSensor) else _TempSensor(item[0], int(item[1]))
        t = int(sensor.temp_c)
        if -10 <= t <= 125:
            valid.append(
                _TempSensor(sensor.label, t, sensor.device_state, sensor.high_threshold_c)
                if t != sensor.temp_c
                else sensor
            )
    if not valid:
        return None, "", None

    alarmed = [s for s in valid if _sensor_alarmed(s, default_threshold)]
    chassis = [s for s in valid if not _sensor_auxiliary(s, default_threshold)]
    chosen = chassis if chassis else valid
    peak = max(s.temp_c for s in (alarmed if alarmed else chosen))

    dedup = {}
    for s in (alarmed + chosen if alarmed else chosen):
        key = s.label.strip().lower()
        prio = (0 if _sensor_alarmed(s, default_threshold) else 1, -s.temp_c)
        if key not in dedup or prio < dedup[key][0]:
            dedup[key] = (prio, s)

    hottest = sorted(
        (pair[1] for pair in dedup.values()),
        key=lambda s: (
            0 if _sensor_alarmed(s, default_threshold) else 1,
            -s.temp_c,
            0 if _PRIMARY_TEMP_RE.search(s.label) else 1,
        ),
    )[:4]
    parts = [f"{_clean_detail_label(s.label)}: {s.temp_c}°C" for s in hottest]

    if alarmed:
        temp_alert = True
    elif not chassis and all(s.device_state is None for s in valid):
        if all(_SILICON_DIE_TEMP_RE.search(s.label) for s in valid):
            temp_alert = peak >= _SILICON_DIE_ALERT_C
        else:
            temp_alert = peak >= default_threshold
    else:
        temp_alert = False

    return peak, ", ".join(parts)[:255], temp_alert


def _format_temp_result(entries, include_alert: bool = False) -> tuple:
    """entries: list of (label, temp_c_int) or _TempSensor -> (peak, detail[, temp_alert])."""
    peak, detail, temp_alert = _evaluate_temp_sensors(entries)
    return (peak, detail, temp_alert) if include_alert else (peak, detail)


def parse_cisco_envmon_temp(
    descrs: dict, values: dict, states: dict = None, thresholds: dict = None, include_alert: bool = False
) -> tuple:
    """CISCO-ENVMON-MIB ciscoEnvMonTemperatureStatusTable: state 5=notPresent, 6=notFunctioning."""
    states = states or {}
    thresholds = thresholds or {}
    entries = []
    for idx in _sorted_idx(values):
        raw = values.get(idx)
        if not is_valid_val(raw):
            continue
        has_state = bool(states and idx in states and is_valid_val(states.get(idx)))
        st = _int_val(states.get(idx), 1) if has_state else 1
        if st in (5, 6):
            continue
        t = _int_val(raw, -999)
        if t <= 0 or t > 125:
            continue
        dev_state = None
        if has_state:
            if st == 1:
                dev_state = "normal"
            elif st == 2:
                dev_state = "warning"
            elif st in (3, 4):
                dev_state = "critical"
        th_c = _int_val(thresholds.get(idx), -999) if thresholds and idx in thresholds else -999
        high_th = th_c if 30 <= th_c <= 145 else None
        label = decode_text(descrs.get(idx), 40) or f"Temp-{idx}"
        entries.append(_TempSensor(label, t, dev_state, high_th))
    return _format_temp_result(entries, include_alert=include_alert)


def _group_threshold_keys(thresh_sevs: dict, thresh_vals: dict, thresh_evals: dict, thresh_rels: dict) -> dict:
    by_ent = {}
    for mapping in (thresh_sevs, thresh_vals, thresh_evals, thresh_rels):
        if not mapping:
            continue
        for key in mapping:
            ent_idx = str(key).split(".", 1)[0]
            by_ent.setdefault(ent_idx, set()).add(str(key))
    return by_ent


_GENERIC_TEMP_DESCR_RE = re.compile(r"^(?:temperature(?:\s+sensor)?|temp(?:\s+sensor)?|sensor)$", re.I)
_XR_NODE_LOC_RE = re.compile(r"\b(\d+/(?:(?:RSP|RP|PRP|LC|SC|PM|PS|FT)\d*|\d+)(?:/(?:CPU\d+|M?\d+|SP))?)\b", re.I)


def _pick_sensor_temp_label(idx, raw_descr: str, raw_name: str, descr_counts: dict) -> str:
    d = (raw_descr or "").strip()
    n = (raw_name or "").strip()
    if n and (not d or _GENERIC_TEMP_DESCR_RE.fullmatch(d)):
        return n[:40]
    if d and n and descr_counts.get(d.lower(), 0) > 1:
        m_loc = _XR_NODE_LOC_RE.search(n)
        if m_loc and m_loc.group(1).lower() not in d.lower():
            return f"{m_loc.group(1)} {d}"[:40]
        if n.lower() != d.lower():
            return n[:40]
    return (d or n or f"Sensor-{idx}")[:40]


def parse_entity_sensor_temp(
    types: dict,
    scales: dict,
    precs: dict,
    values: dict,
    statuses: dict = None,
    ent_descrs: dict = None,
    thresh_sevs: dict = None,
    thresh_rels: dict = None,
    thresh_vals: dict = None,
    thresh_evals: dict = None,
    include_alert: bool = False,
    ent_names: dict = None,
) -> tuple:
    """RFC 3433 ENTITY-SENSOR-MIB / CISCO-ENTITY-SENSOR-MIB (type 8 = celsius, status 1 = ok)."""
    ent_descrs = ent_descrs or {}
    ent_names = ent_names or {}
    statuses = statuses or {}
    scales = scales or {}
    precs = precs or {}
    thresh_sevs = thresh_sevs or {}
    thresh_rels = thresh_rels or {}
    thresh_vals = thresh_vals or {}
    thresh_evals = thresh_evals or {}
    thresh_keys_by_ent = _group_threshold_keys(thresh_sevs, thresh_vals, thresh_evals, thresh_rels)

    cand_rows = []
    for idx in _sorted_idx(types):
        if _int_val(types.get(idx), 0) != 8:
            continue
        if statuses and idx in statuses and _int_val(statuses.get(idx), 1) != 1:
            continue
        raw = values.get(idx)
        if not is_valid_val(raw):
            continue
        try:
            num = float(raw)
        except (TypeError, ValueError):
            continue
        scale = _SENSOR_SCALE_FACTORS.get(_int_val(scales.get(idx), 9), 1.0)
        prec = max(-6, min(6, _int_val(precs.get(idx), 0)))
        if not math.isfinite(num) or abs(num) > 1_000_000_000:
            continue
        temp_c = round(num * scale * (10.0 ** (-prec)))
        if temp_c <= 0 or temp_c > 125:
            continue

        high_th = None
        worst_sev = 0
        has_eval = False
        for k in sorted(thresh_keys_by_ent.get(str(idx), ())):
            sev = _int_val(thresh_sevs.get(k), 0) if thresh_sevs else 10
            if sev < 10:
                continue
            rel = _int_val(thresh_rels.get(k), 0) if thresh_rels else 0
            if rel in (1, 2):
                continue
            th_c = None
            raw_th = thresh_vals.get(k)
            if is_valid_val(raw_th):
                try:
                    th_c = round(float(raw_th) * scale * (10.0 ** (-prec)))
                except (TypeError, ValueError):
                    th_c = None
                if th_c is not None and not (30 <= th_c <= 145):
                    continue
            if rel == 0 and (th_c is None or th_c < 35):
                continue
            has_eval = True
            if th_c is not None:
                high_th = th_c if high_th is None else min(high_th, th_c)
            if thresh_evals and k in thresh_evals:
                breached = _int_val(thresh_evals.get(k), 0) == 1
            elif th_c is not None:
                breached = temp_c > th_c if rel == 3 else temp_c >= th_c
            else:
                breached = False
            if breached and sev > worst_sev:
                worst_sev = sev

        if worst_sev >= 20:
            dev_state = "critical"
        elif worst_sev >= 10:
            dev_state = "warning"
        elif has_eval:
            dev_state = "normal"
        else:
            dev_state = None

        cand_rows.append((
            idx,
            temp_c,
            dev_state,
            high_th,
            decode_text(ent_descrs.get(idx), 64),
            decode_text(ent_names.get(idx), 64),
        ))

    descr_counts = _descr_counts(r[4] for r in cand_rows)
    entries = []
    for idx, temp_c, dev_state, high_th, raw_descr, raw_name in cand_rows:
        label = _pick_sensor_temp_label(idx, raw_descr, raw_name, descr_counts)
        # Preserve transceiver/silicon-die auxiliary classification when entPhysicalName carries the tag
        combined = f"{raw_name} {raw_descr}".strip()
        if raw_name and not (_TRANSCEIVER_TEMP_RE.search(label) or _SILICON_DIE_TEMP_RE.search(label)):
            if _TRANSCEIVER_TEMP_RE.search(combined) or _SILICON_DIE_TEMP_RE.search(combined):
                label = raw_name[:40]
        entries.append(_TempSensor(label, temp_c, dev_state, high_th))
    return _format_temp_result(entries, include_alert=include_alert)


def parse_huawei_temp(
    temps: dict, ent_descrs: dict = None, thresholds: dict = None, include_alert: bool = False, ent_names: dict = None
) -> tuple:
    """Huawei HUAWEI-ENTITY-EXTENT-MIB hwEntityTemperature (skip 0 / 255 / >= 125 sentinels)."""
    ent_descrs = ent_descrs or {}
    ent_names = ent_names or {}
    thresholds = thresholds or {}
    raw_rows = []
    for idx in _sorted_idx(temps):
        t = _int_val(temps.get(idx), -999)
        if t <= 0 or t >= 125:
            continue
        th_c = _int_val(thresholds.get(idx), -999) if thresholds and idx in thresholds else -999
        high_th = th_c if 30 <= th_c <= 145 else None
        dev_state = ("critical" if t >= high_th else "normal") if high_th is not None else None
        raw_rows.append((idx, t, dev_state, high_th, decode_text(ent_names.get(idx), 40), decode_text(ent_descrs.get(idx), 40)))
    descr_counts = _descr_counts(r[5] for r in raw_rows)
    entries = [
        _TempSensor(_pick_entity_label(name, descr, descr_counts, f"Board-{idx}", max_descr=32), t, dev_state, high_th)
        for idx, t, dev_state, high_th, name, descr in raw_rows
    ]
    return _format_temp_result(entries, include_alert=include_alert)


def parse_juniper_temp(descrs: dict, temps: dict, include_alert: bool = False) -> tuple:
    """JUNIPER-MIB jnxOperatingTemp (°C)."""
    entries = []
    for idx in _sorted_idx(temps):
        t = _int_val(temps.get(idx), -999)
        if t <= 0 or t > 125:
            continue
        label = decode_text(descrs.get(idx), 40) or f"Sensor-{idx}"
        entries.append((label, t))
    return _format_temp_result(entries, include_alert=include_alert)


def parse_mikrotik_temp(
    board_temp,
    cpu_temp,
    gauge_names: dict = None,
    gauge_vals: dict = None,
    gauge_types: dict = None,
    include_alert: bool = False,
) -> tuple:
    """MIKROTIK-MIB scalar board/CPU temperatures (tenths of °C) or RouterOS v7 health gauge table."""
    entries = []
    for label, raw in (("Board", board_temp), ("CPU", cpu_temp)):
        if is_valid_val(raw):
            v = _int_val(raw, -999)
            if v > 0:
                t = round(v / 10)
                if 0 < t <= 125:
                    entries.append((label, t))

    gauge_names = gauge_names or {}
    gauge_vals = gauge_vals or {}
    gauge_types = gauge_types or {}
    for idx in _sorted_idx(gauge_names):
        name = decode_text(gauge_names.get(idx), 40)
        g_type = _int_val(gauge_types.get(idx), 0) if idx in gauge_types else 0
        is_temp = g_type == 1 if idx in gauge_types else bool(re.search(r"temp", name, re.I))
        if not is_temp or idx not in gauge_vals or not is_valid_val(gauge_vals.get(idx)):
            continue
        v = _int_val(gauge_vals.get(idx), -999)
        if v <= 0:
            continue
        t = v if g_type == 1 or v <= 125 else round(v / 10)
        if 0 < t <= 125:
            entries.append((name or f"Temp-{idx}", t))
    return _format_temp_result(entries, include_alert=include_alert)


def parse_fortinet_temp(
    sensor_names: dict, sensor_vals: dict, sensor_alarms: dict = None, include_alert: bool = False
) -> tuple:
    """FORTINET-FORTIGATE-MIB fgHwSensorTable temperature entries."""
    sensor_alarms = sensor_alarms or {}
    entries = []
    for idx in _sorted_idx(sensor_names):
        name = decode_text(sensor_names.get(idx), 40)
        if not re.search(r"temp|thermal|\bdts\b", name, re.I):
            continue
        if idx not in sensor_vals or not is_valid_val(sensor_vals.get(idx)):
            continue
        txt = decode_text(sensor_vals.get(idx), 32)
        m = re.search(r"(-?\d+(?:\.\d+)?)", txt)
        if not m:
            continue
        t = round(float(m.group(1)))
        if 0 < t <= 125:
            dev_state = None
            if sensor_alarms and idx in sensor_alarms and is_valid_val(sensor_alarms.get(idx)):
                alarm = _int_val(sensor_alarms.get(idx), -1)
                if alarm == 1:
                    dev_state = "critical"
                elif alarm == 0:
                    dev_state = "normal"
            entries.append(_TempSensor(name or f"Temp-{idx}", t, dev_state))
    return _format_temp_result(entries, include_alert=include_alert)


def parse_hpe_temp(
    temps: dict, ent_descrs: dict = None, include_alert: bool = False, ent_names: dict = None
) -> tuple:
    """HPE Comware HH3C-ENTITY-EXT-MIB hh3cEntityExtTemperature (skip 65535 / <= 0)."""
    ent_descrs = ent_descrs or {}
    ent_names = ent_names or {}
    raw_rows = []
    for idx in _sorted_idx(temps):
        t = _int_val(temps.get(idx), -999)
        if t <= 0 or t > 125:
            continue
        raw_rows.append((idx, t, decode_text(ent_names.get(idx), 40), decode_text(ent_descrs.get(idx), 40)))
    descr_counts = _descr_counts(r[3] for r in raw_rows)
    entries = [
        (_pick_entity_label(name, descr, descr_counts, f"Module-{idx}", max_descr=32), t)
        for idx, t, name, descr in raw_rows
    ]
    return _format_temp_result(entries, include_alert=include_alert)


def parse_bdcom_temp(
    card_temps: dict = None, sys_temps: dict = None, box_temp=None, include_alert: bool = False
) -> tuple:
    """BDCOM card/system/chassis temperature OIDs."""
    entries = []
    for prefix, table in (("Card", card_temps), ("System", sys_temps)):
        for idx in _sorted_idx(table or {}):
            t = _int_val((table or {}).get(idx), -999)
            if 0 < t <= 125:
                entries.append((f"{prefix}-{idx}", t))
    if not entries and is_valid_val(box_temp):
        t = _int_val(box_temp, -999)
        if 0 < t <= 125:
            entries.append(("Chassis", t))
    return _format_temp_result(entries, include_alert=include_alert)


# ---------- Optical TX / RX Power (DOM / DDM) parsers ----------
_OPTICAL_TX_RE = re.compile(r"\b(?:tx|transmit|output)\b|transmitting", re.I)
_OPTICAL_RX_RE = re.compile(r"\b(?:rx|receive|input)\b|receiving", re.I)
_NON_OPTICAL_PWR_RE = re.compile(
    r"\b(?:pem|psu|power\s+supply|poe|chassis|fan|board|cpu|vadm|inlet|outlet)\b", re.I
)
_ALIAS_IFINDEX_RE = re.compile(r"(?:^|\.)1\.3\.6\.1\.2\.1\.(?:2\.2\.1\.\d+|31\.1\.1\.1\.\d+)\.(\d+)$")
_EMBEDDED_IF_RE = re.compile(
    r"\b(hundredgigabitethernet|fortygigabitethernet|twentyfivegigabitethernet|tengigabitethernet|"
    r"xgigabitethernet|gigabitethernet|fastethernet|ethernet|hundredgige|fortygige|twentyfivegige|"
    r"tengige|gige|10ge|xge|sfp-sfpplus|hu|fo|twe|te|gi|fa|et|ge|xe|sfp|port)[\s\-]*(\d+(?:[/:\.]\d+)*)",
    re.I,
)
_ASR_XCVR_RE = re.compile(r"\bsubslot\s+(\d+/\d+)\s+transceiver\s+(\d+)\b", re.I)
_IF_PREFIX_NORM = (
    (re.compile(r"^(?:hundredgigabitethernet|hundredgige|hu)\s*", re.I), "hu"),
    (re.compile(r"^(?:fortygigabitethernet|fortygige|fo)\s*", re.I), "fo"),
    (re.compile(r"^(?:twentyfivegigabitethernet|twentyfivegige|twe)\s*", re.I), "twe"),
    (re.compile(r"^(?:tengigabitethernet|tengige|xgigabitethernet|10ge|xge|te|xe)\s*", re.I), "te"),
    (re.compile(r"^(?:gigabitethernet|gige|ge|gi)\s*", re.I), "gi"),
    (re.compile(r"^(?:fastethernet|fa)\s*", re.I), "fa"),
    (re.compile(r"^(?:ethernet|eth|et)\s*", re.I), "et"),
)
_SENSOR_SUFFIX_RE = re.compile(
    r"\s+(?:transmit|receive|tx|rx|optical|power|laser|bias|current|voltage|temp(?:erature)?|"
    r"sensor|dom|ddm|lane\s*\d+|ch\s*\d+).*$",
    re.I,
)
_OPTICAL_SENTINELS = {65535, -65535, 2147483647, -2147483648}


def _clean_dbm(val):
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num) or num < -45.0 or num > 15.0:
        return None
    return round(num, 2)


def _watts_to_dbm(watts: float):
    try:
        w = float(watts)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(w) or w <= 0.0 or w > 0.1:
        return None
    return _clean_dbm(10.0 * math.log10(w * 1000.0))


def _canon_ifname(text: str) -> str:
    s = re.sub(r"\s+", " ", (text or "").strip().lower())
    if not s:
        return ""
    for pat, repl in _IF_PREFIX_NORM:
        if pat.match(s):
            s = pat.sub(repl, s, count=1)
            break
    return s.replace(" ", "")


def _build_interface_lookup(interfaces) -> tuple:
    valid_indices = set()
    by_name = {}
    slot_candidates = {}
    ordered = sorted(interfaces or (), key=lambda r: (0 if getattr(r, "is_physical", False) else 1, r.index))
    for row in ordered:
        valid_indices.add(row.index)
        for raw in (row.name, row.descr):
            low = (raw or "").strip().lower()
            if low:
                by_name.setdefault(low, row.index)
                canon = _canon_ifname(low)
                if canon:
                    by_name.setdefault(canon, row.index)
        if getattr(row, "is_physical", False):
            m = re.search(r"(\d+(?:/\d+)+)$", (row.name or row.descr or "").strip())
            if m:
                slot_candidates.setdefault(m.group(1), set()).add(row.index)
    by_slot_port = {slot: next(iter(ids)) for slot, ids in slot_candidates.items() if len(ids) == 1}
    return valid_indices, by_name, by_slot_port


def _parse_alias_ifindex(ent_aliases: dict) -> dict:
    out = {}
    for key, val in (ent_aliases or {}).items():
        if not is_valid_val(val):
            continue
        oid_txt = decode_text(val, 128)
        m = _ALIAS_IFINDEX_RE.search(oid_txt)
        if not m:
            continue
        ent_idx = str(key).split(".", 1)[0]
        if ent_idx not in out:
            out[ent_idx] = int(m.group(1))
    return out


def _match_text_ifindex(text: str, by_name: dict, by_slot_port: dict):
    clean = re.sub(r"\s+", " ", (text or "").strip())
    if not clean:
        return None
    stripped = _SENSOR_SUFFIX_RE.sub("", clean).strip()
    for cand in (clean, stripped):
        low = cand.lower()
        if low in by_name:
            return by_name[low]
        canon = _canon_ifname(low)
        if canon in by_name:
            return by_name[canon]
    m_if = _EMBEDDED_IF_RE.search(clean)
    if m_if:
        token = f"{m_if.group(1)}{m_if.group(2)}"
        for cand in (token.lower(), _canon_ifname(token)):
            if cand in by_name:
                return by_name[cand]
    m_asr = _ASR_XCVR_RE.search(clean)
    if m_asr:
        slot = f"{m_asr.group(1)}/{m_asr.group(2)}"
        if slot in by_slot_port:
            return by_slot_port[slot]
    return None


def _resolve_entity_ifindex(
    ent_idx: str,
    ent_names: dict,
    ent_descrs: dict,
    ent_contained_in: dict,
    alias_map: dict,
    valid_indices: set,
    by_name: dict,
    by_slot_port: dict,
):
    if ent_contained_in:
        cur = str(ent_idx)
        seen = set()
        for _ in range(5):
            if cur in seen or not cur:
                break
            seen.add(cur)
            if cur in alias_map and alias_map[cur] in valid_indices:
                return alias_map[cur]
            nxt = ent_contained_in.get(cur)
            parent = str(_int_val(nxt, 0)) if is_valid_val(nxt) else "0"
            if not parent or parent == "0":
                break
            cur = parent
    elif str(ent_idx) in alias_map and alias_map[str(ent_idx)] in valid_indices:
        return alias_map[str(ent_idx)]

    cur = str(ent_idx)
    seen = set()
    for _ in range(4):
        if cur in seen or not cur:
            break
        seen.add(cur)
        for source in (ent_names, ent_descrs):
            txt = decode_text(source.get(cur), 128) if source else ""
            idx = _match_text_ifindex(txt, by_name, by_slot_port)
            if idx is not None:
                return idx
        nxt = ent_contained_in.get(cur) if ent_contained_in else None
        parent = str(_int_val(nxt, 0)) if is_valid_val(nxt) else "0"
        if not parent or parent == "0":
            break
        cur = parent
    return None


def _merge_optical(result: dict, if_idx: int, side: str, dbm):
    if if_idx is None or dbm is None:
        return
    slot = result.setdefault(int(if_idx), {"tx": None, "rx": None})
    cur = slot[side]
    slot[side] = dbm if cur is None else min(cur, dbm)


def parse_entity_sensor_optical(
    types: dict,
    scales: dict,
    precs: dict,
    values: dict,
    statuses: dict = None,
    ent_descrs: dict = None,
    ent_names: dict = None,
    ent_contained_in: dict = None,
    ent_aliases: dict = None,
    interfaces=(),
) -> dict:
    """Parse ENTITY-SENSOR-MIB / CISCO-ENTITY-SENSOR-MIB optical DOM TX/RX power (type 14=dBm, 6=watts)."""
    statuses = statuses or {}
    scales = scales or {}
    precs = precs or {}
    ent_descrs = ent_descrs or {}
    ent_names = ent_names or {}
    ent_contained_in = ent_contained_in or {}
    valid_indices, by_name, by_slot_port = _build_interface_lookup(interfaces)
    alias_map = _parse_alias_ifindex(ent_aliases)
    if not valid_indices:
        return {}

    result = {}
    for idx in _sorted_idx(types):
        s_type = _int_val(types.get(idx), 0)
        if s_type not in (14, 6):
            continue
        if statuses and idx in statuses and _int_val(statuses.get(idx), 1) != 1:
            continue
        raw = values.get(idx)
        if not is_valid_val(raw):
            continue
        label_bits = f"{decode_text(ent_names.get(idx), 128)} {decode_text(ent_descrs.get(idx), 128)}".strip()
        if s_type == 6 and _NON_OPTICAL_PWR_RE.search(label_bits):
            continue
        if _OPTICAL_TX_RE.search(label_bits):
            side = "tx"
        elif _OPTICAL_RX_RE.search(label_bits):
            side = "rx"
        else:
            continue
        try:
            num = float(raw)
        except (TypeError, ValueError):
            continue
        scale = _SENSOR_SCALE_FACTORS.get(_int_val(scales.get(idx), 9), 1.0)
        prec = max(-6, min(6, _int_val(precs.get(idx), 0)))
        scaled = num * scale * (10.0 ** (-prec))
        dbm = _clean_dbm(scaled) if s_type == 14 else _watts_to_dbm(scaled)
        if dbm is None:
            continue
        if_idx = _resolve_entity_ifindex(
            idx, ent_names, ent_descrs, ent_contained_in, alias_map, valid_indices, by_name, by_slot_port
        )
        _merge_optical(result, if_idx, side, dbm)
    return result


def parse_huawei_optical(
    rx_vals: dict,
    tx_vals: dict,
    ent_descrs: dict = None,
    ent_names: dict = None,
    ent_contained_in: dict = None,
    ent_aliases: dict = None,
    interfaces=(),
) -> dict:
    """Parse Huawei HUAWEI-ENTITY-EXTENT-MIB hwEntityOpticalRxPower / hwEntityOpticalTxPower."""
    ent_descrs = ent_descrs or {}
    ent_names = ent_names or {}
    ent_contained_in = ent_contained_in or {}
    valid_indices, by_name, by_slot_port = _build_interface_lookup(interfaces)
    alias_map = _parse_alias_ifindex(ent_aliases)
    if not valid_indices:
        return {}

    def _hw_dbm(raw):
        if not is_valid_val(raw):
            return None
        v = _int_val(raw, -9999999)
        if v == -1 or v in _OPTICAL_SENTINELS:
            return None
        if -5000 <= v <= 1500:
            return _clean_dbm(v / 100.0)
        if 1500 < v <= 100000:
            return _watts_to_dbm(v / 1e6)
        return None

    result = {}
    all_keys = _sorted_idx({**(rx_vals or {}), **(tx_vals or {})})
    for idx in all_keys:
        raw_rx = (rx_vals or {}).get(idx)
        raw_tx = (tx_vals or {}).get(idx)
        rx_i = _int_val(raw_rx, 0) if is_valid_val(raw_rx) else 0
        tx_i = _int_val(raw_tx, 0) if is_valid_val(raw_tx) else 0
        if rx_i in (0, -1) and tx_i in (0, -1):
            continue
        rx_dbm = _hw_dbm(raw_rx)
        tx_dbm = _hw_dbm(raw_tx)
        if rx_dbm is None and tx_dbm is None:
            continue
        if_idx = _resolve_entity_ifindex(
            idx, ent_names, ent_descrs, ent_contained_in, alias_map, valid_indices, by_name, by_slot_port
        )
        _merge_optical(result, if_idx, "tx", tx_dbm)
        _merge_optical(result, if_idx, "rx", rx_dbm)
    return result


def parse_juniper_optical(rx_vals: dict, tx_vals: dict, interfaces=()) -> dict:
    """Parse JUNIPER-DOM-MIB jnxDomCurrentRxLaserPower / TxLaserOutputPower (0.01 dBm by ifIndex)."""
    valid_indices, _, _ = _build_interface_lookup(interfaces)
    if not valid_indices:
        return {}
    result = {}
    for idx in _sorted_idx({**(rx_vals or {}), **(tx_vals or {})}):
        if not str(idx).isdigit() or int(idx) not in valid_indices:
            continue
        raw_rx = (rx_vals or {}).get(idx)
        raw_tx = (tx_vals or {}).get(idx)
        rx_i = _int_val(raw_rx, -9999999) if is_valid_val(raw_rx) else None
        tx_i = _int_val(raw_tx, -9999999) if is_valid_val(raw_tx) else None
        if (rx_i in (None, 0)) and (tx_i in (None, 0)):
            continue
        rx_dbm = _clean_dbm(rx_i / 100.0) if (rx_i is not None and rx_i not in _OPTICAL_SENTINELS) else None
        tx_dbm = _clean_dbm(tx_i / 100.0) if (tx_i is not None and tx_i not in _OPTICAL_SENTINELS) else None
        _merge_optical(result, int(idx), "tx", tx_dbm)
        _merge_optical(result, int(idx), "rx", rx_dbm)
    return result


def parse_mikrotik_optical(names: dict, tx_vals: dict, rx_vals: dict, interfaces=()) -> dict:
    """Parse MIKROTIK-MIB mtxrOpticalTable (0.001 dBm via IDiv1000)."""
    valid_indices, by_name, by_slot_port = _build_interface_lookup(interfaces)
    if not valid_indices:
        return {}
    names = names or {}
    result = {}
    for idx in _sorted_idx({**(tx_vals or {}), **(rx_vals or {})}):
        raw_tx = (tx_vals or {}).get(idx)
        raw_rx = (rx_vals or {}).get(idx)
        tx_i = _int_val(raw_tx, -9999999) if is_valid_val(raw_tx) else None
        rx_i = _int_val(raw_rx, -9999999) if is_valid_val(raw_rx) else None
        if (tx_i in (None, 0)) and (rx_i in (None, 0)):
            continue
        tx_dbm = _clean_dbm(tx_i / 1000.0) if (tx_i is not None and tx_i not in _OPTICAL_SENTINELS) else None
        rx_dbm = _clean_dbm(rx_i / 1000.0) if (rx_i is not None and rx_i not in _OPTICAL_SENTINELS) else None
        if tx_dbm is None and rx_dbm is None:
            continue
        name = decode_text(names.get(idx), 80)
        if_idx = _match_text_ifindex(name, by_name, by_slot_port) if name else None
        if if_idx is None and str(idx).isdigit() and int(idx) in valid_indices:
            if_idx = int(idx)
        _merge_optical(result, if_idx, "tx", tx_dbm)
        _merge_optical(result, if_idx, "rx", rx_dbm)
    return result


def parse_hpe_optical(tx_vals: dict, rx_vals: dict, interfaces=()) -> dict:
    """Parse HH3C-TRANSCEIVER-INFO-MIB hh3cTransceiverCurTXPower / RXPower (0.01 dBm by ifIndex)."""
    valid_indices, _, _ = _build_interface_lookup(interfaces)
    if not valid_indices:
        return {}
    result = {}
    for idx in _sorted_idx({**(tx_vals or {}), **(rx_vals or {})}):
        if not str(idx).isdigit() or int(idx) not in valid_indices:
            continue
        raw_tx = (tx_vals or {}).get(idx)
        raw_rx = (rx_vals or {}).get(idx)
        tx_i = _int_val(raw_tx, -9999999) if is_valid_val(raw_tx) else None
        rx_i = _int_val(raw_rx, -9999999) if is_valid_val(raw_rx) else None
        if (tx_i in (None, 0)) and (rx_i in (None, 0)):
            continue
        tx_dbm = _clean_dbm(tx_i / 100.0) if (tx_i is not None and tx_i not in _OPTICAL_SENTINELS) else None
        rx_dbm = _clean_dbm(rx_i / 100.0) if (rx_i is not None and rx_i not in _OPTICAL_SENTINELS) else None
        _merge_optical(result, int(idx), "tx", tx_dbm)
        _merge_optical(result, int(idx), "rx", rx_dbm)
    return result


def attach_optical_power(interfaces: list, optical_by_if: dict) -> list:
    """Attach mapped {ifIndex: {'tx': float|None, 'rx': float|None}} onto InterfaceRow instances."""
    if not optical_by_if:
        return interfaces
    out = []
    for row in interfaces:
        opt = optical_by_if.get(row.index)
        if opt:
            out.append(replace(row, tx_power_dbm=opt.get("tx"), rx_power_dbm=opt.get("rx")))
        else:
            out.append(row)
    return out
