"""Map Sigma ``logsource`` blocks onto Windows event log channels and event IDs.

The mapping follows the Sigma taxonomy appendix (Windows folder). Each logsource
resolves to one or more :class:`Target` objects; an event is in scope for a rule
when it matches any target. A target can carry a *field mapping*, which is how
``process_creation`` rules also run against Security 4688 events: Sysmon names
such as ``Image`` and ``ParentImage`` are translated to the 4688 fields
``NewProcessName`` and ``ParentProcessName``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from ..events import FieldValue

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SECURITY = "Security"
PS_OPERATIONAL = ("Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational")
PS_CLASSIC = "Windows PowerShell"

FieldMap = dict[str, str | Callable[[Any], FieldValue | None]]


@dataclass(frozen=True)
class Target:
    channels: frozenset[str] | None  # lower-cased; None = any channel
    event_ids: frozenset[int] | None  # None = any event ID
    field_map: FieldMap | None = field(default=None, compare=False, hash=False)
    label: str = ""

    def accepts(self, channel: str, event_id: int) -> bool:
        if self.channels is not None and channel.lower() not in self.channels:
            return False
        return self.event_ids is None or event_id in self.event_ids


def _t(
    channels: str | tuple[str, ...] | None,
    event_ids: tuple[int, ...] | None = None,
    field_map: FieldMap | None = None,
    label: str = "",
) -> Target:
    if isinstance(channels, str):
        channels = (channels,)
    return Target(
        frozenset(c.lower() for c in channels) if channels is not None else None,
        frozenset(event_ids) if event_ids is not None else None,
        field_map,
        label,
    )


# --- Security 4688 field mapping for process_creation ---------------------------------
_INTEGRITY = {
    "S-1-16-0": "Untrusted",
    "S-1-16-4096": "Low",
    "S-1-16-8192": "Medium",
    "S-1-16-8448": "Medium",
    "S-1-16-12288": "High",
    "S-1-16-16384": "System",
    "S-1-16-20480": "Protected",
}


def _user_4688(event: Any) -> FieldValue | None:
    name = event.lookup("SubjectUserName")
    if name is None:
        return None
    domain = event.lookup("SubjectDomainName") or ""
    return f"{domain}\\{name}" if domain and domain != "-" else name


def _integrity_4688(event: Any) -> FieldValue | None:
    label = event.lookup("MandatoryLabel")
    if label is None or isinstance(label, list):
        return label
    return _INTEGRITY.get(label.upper(), label)


def _hex_to_dec(source_field: str) -> Callable[[Any], FieldValue | None]:
    def convert(event: Any) -> FieldValue | None:
        raw = event.lookup(source_field)
        if raw is None or isinstance(raw, list):
            return raw
        try:
            return str(int(raw, 16)) if raw.lower().startswith("0x") else raw
        except ValueError:
            return raw

    return convert


PROCESS_CREATION_4688: FieldMap = {
    "Image": "NewProcessName",
    "ParentImage": "ParentProcessName",
    "CommandLine": "CommandLine",
    "User": _user_4688,
    "LogonId": "SubjectLogonId",
    "IntegrityLevel": _integrity_4688,
    "ProcessId": _hex_to_dec("NewProcessId"),
    "ParentProcessId": _hex_to_dec("ProcessId"),
}


# --- Taxonomy --------------------------------------------------------------------------
SYSMON_CATEGORIES: dict[str, tuple[int, ...]] = {
    "process_creation": (1,),
    "file_change": (2,),
    "network_connection": (3,),
    "sysmon_status": (4, 16),
    "process_termination": (5,),
    "driver_load": (6,),
    "image_load": (7,),
    "create_remote_thread": (8,),
    "raw_access_thread": (9,),
    "process_access": (10,),
    "file_event": (11,),
    "registry_event": (12, 13, 14),
    "registry_add": (12,),
    "registry_delete": (12,),
    "registry_set": (13,),
    "registry_rename": (14,),
    "create_stream_hash": (15,),
    "pipe_created": (17, 18),
    "wmi_event": (19, 20, 21),
    "dns_query": (22,),
    "file_delete": (23,),
    "clipboard_capture": (24,),
    "process_tampering": (25,),
    "file_delete_detected": (26,),
    "file_block_executable": (27,),
    "file_block_shredding": (28,),
    "file_executable_detected": (29,),
    "sysmon_error": (255,),
}

CATEGORIES: dict[str, tuple[Target, ...]] = {
    name: (_t(SYSMON, ids, label=f"Sysmon {'/'.join(map(str, ids))}"),) for name, ids in SYSMON_CATEGORIES.items()
}
CATEGORIES["process_creation"] = (
    _t(SYSMON, (1,), label="Sysmon 1"),
    _t(SECURITY, (4688,), PROCESS_CREATION_4688, label="Security 4688"),
)
CATEGORIES.update(
    {
        "ps_classic_start": (_t(PS_CLASSIC, (400,), label="Windows PowerShell 400"),),
        "ps_classic_provider_start": (_t(PS_CLASSIC, (600,), label="Windows PowerShell 600"),),
        "ps_classic_script": (_t(PS_CLASSIC, (800,), label="Windows PowerShell 800"),),
        "ps_module": (_t(PS_OPERATIONAL, (4103,), label="PowerShell 4103"),),
        "ps_script": (_t(PS_OPERATIONAL, (4104,), label="PowerShell 4104"),),
    }
)

SERVICES: dict[str, tuple[str, ...]] = {
    "application": ("Application",),
    "application-experience": (
        "Microsoft-Windows-Application-Experience/Program-Telemetry",
        "Microsoft-Windows-Application-Experience/Program-Compatibility-Assistant",
    ),
    "applocker": (
        "Microsoft-Windows-AppLocker/MSI and Script",
        "Microsoft-Windows-AppLocker/EXE and DLL",
        "Microsoft-Windows-AppLocker/Packaged app-Deployment",
        "Microsoft-Windows-AppLocker/Packaged app-Execution",
    ),
    "appmodel-runtime": ("Microsoft-Windows-AppModel-Runtime/Admin",),
    "appxdeployment-server": ("Microsoft-Windows-AppXDeploymentServer/Operational",),
    "appxpackaging-om": ("Microsoft-Windows-AppxPackaging/Operational",),
    "bitlocker": ("Microsoft-Windows-BitLocker/BitLocker Management",),
    "bits-client": ("Microsoft-Windows-Bits-Client/Operational",),
    "capi2": ("Microsoft-Windows-CAPI2/Operational",),
    "certificateservicesclient-lifecycle-system": (
        "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational",
    ),
    "codeintegrity-operational": ("Microsoft-Windows-CodeIntegrity/Operational",),
    "dhcp": ("Microsoft-Windows-DHCP-Server/Operational",),
    "diagnosis-scripted": ("Microsoft-Windows-Diagnosis-Scripted/Operational",),
    "dns-client": ("Microsoft-Windows-DNS Client Events/Operational", "Microsoft-Windows-DNS-Client/Operational"),
    "dns-server": ("DNS Server",),
    "dns-server-analytic": ("Microsoft-Windows-DNS-Server/Analytical",),
    "dns-server-audit": ("Microsoft-Windows-DNS-Server/Audit",),
    "driver-framework": ("Microsoft-Windows-DriverFrameworks-UserMode/Operational",),
    "firewall-as": ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",),
    "hyper-v-worker": ("Microsoft-Windows-Hyper-V-Worker", "Microsoft-Windows-Hyper-V-Worker-Admin"),
    "iis-configuration": ("Microsoft-IIS-Configuration/Operational",),
    "kernel-event-tracing": ("Microsoft-Windows-Kernel-EventTracing", "Microsoft-Windows-Kernel-EventTracing/Admin"),
    "kernel-shimengine": (
        "Microsoft-Windows-Kernel-ShimEngine/Operational",
        "Microsoft-Windows-Kernel-ShimEngine/Diagnostic",
    ),
    "ldap": ("Microsoft-Windows-LDAP-Client/Debug",),
    "lsa-server": ("Microsoft-Windows-LSA/Operational",),
    "msexchange-management": ("MSExchange Management",),
    "ntfs": ("Microsoft-Windows-Ntfs/Operational",),
    "ntlm": ("Microsoft-Windows-NTLM/Operational",),
    "openssh": ("OpenSSH/Operational",),
    "powershell": ("Microsoft-Windows-PowerShell/Operational",),
    "powershell-classic": ("Windows PowerShell",),
    "printservice-admin": ("Microsoft-Windows-PrintService/Admin",),
    "printservice-operational": ("Microsoft-Windows-PrintService/Operational",),
    "security": ("Security",),
    "security-mitigations": (
        "Microsoft-Windows-Security-Mitigations/Kernel Mode",
        "Microsoft-Windows-Security-Mitigations/User Mode",
    ),
    "sense": ("Microsoft-Windows-SENSE/Operational",),
    "servicebus-client": ("Microsoft-ServiceBus-Client/Operational", "Microsoft-ServiceBus-Client/Admin"),
    "shell-core": ("Microsoft-Windows-Shell-Core/Operational",),
    "smbclient-connectivity": ("Microsoft-Windows-SmbClient/Connectivity",),
    "smbclient-security": ("Microsoft-Windows-SmbClient/Security",),
    "smbserver-connectivity": ("Microsoft-Windows-SMBServer/Connectivity",),
    "sysmon": (SYSMON,),
    "system": ("System",),
    "taskscheduler": ("Microsoft-Windows-TaskScheduler/Operational",),
    "terminalservices-localsessionmanager": ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",),
    "vhdmp": ("Microsoft-Windows-VHDMP/Operational",),
    "windefend": ("Microsoft-Windows-Windows Defender/Operational",),
    "wmi": ("Microsoft-Windows-WMI-Activity/Operational",),
}


class LogsourceError(ValueError):
    """The logsource cannot be evaluated against Windows event logs."""


def resolve(logsource: dict[str, Any]) -> tuple[Target, ...]:
    """Return the targets for a rule's ``logsource`` block.

    Raises :class:`LogsourceError` for non-Windows products and for categories or
    services that have no EVTX equivalent (for example ETW-only sources).
    """
    product = str(logsource.get("product") or "windows").lower()
    category = logsource.get("category")
    service = logsource.get("service")
    if product != "windows":
        raise LogsourceError(f"product '{product}' is not Windows event logs")
    if category:
        category = str(category).lower()
        if category not in CATEGORIES:
            raise LogsourceError(f"category '{category}' has no EVTX mapping")
        targets = CATEGORIES[category]
        if service:  # a category narrowed by service: keep the targets on that service's channels
            channels = {c.lower() for c in SERVICES.get(str(service).lower(), ())}
            targets = tuple(t for t in targets if t.channels is None or t.channels & channels) or targets
        return targets
    if service:
        service = str(service).lower()
        if service not in SERVICES:
            raise LogsourceError(f"service '{service}' has no EVTX mapping")
        return (_t(SERVICES[service], label=", ".join(SERVICES[service])),)
    return (_t(None, label="any Windows log"),)


class MappedEvent:
    """A view of an event through a target's field mapping."""

    __slots__ = ("event", "field_map")

    def __init__(self, event: Any, field_map: FieldMap):
        self.event = event
        self.field_map = field_map

    def lookup(self, name: str) -> FieldValue | None:
        mapped = self.field_map.get(name)
        if mapped is None:
            return self.event.lookup(name)
        if callable(mapped):
            return mapped(self.event)
        return self.event.lookup(mapped)

    def lookup_lower(self, name: str | None) -> list[str] | None:
        if name is None or name not in self.field_map:
            return self.event.lookup_lower(name)
        raw = self.lookup(name)
        return None if raw is None else [v.lower() for v in (raw if isinstance(raw, list) else [raw])]

    def values(self) -> Iterator[str]:
        return self.event.values()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.event, name)
