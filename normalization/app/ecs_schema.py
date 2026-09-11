"""
Canonical event schema for the platform.

Every log source (Sysmon, Zeek, cloud logs, CTI feeds) gets mapped into this
shape before it touches OpenSearch, Neo4j, or any detector. This is loosely
based on Elastic Common Schema (ECS) - https://www.elastic.co/guide/en/ecs/current/index.html
We don't implement the full ECS spec, just the subset the platform needs.
Every downstream component (detection, graph, risk, RAG) depends on this
shape being stable, so changes here should be deliberate and versioned.
"""

import uuid
from datetime import datetime, timezone
from typing import Optional
from pydantic import BaseModel, Field


class NormalizedEvent(BaseModel):
    # --- required core fields ---
    event_id: str
    timestamp: datetime
    source_type: str          # e.g. "sysmon", "zeek", "cloudtrail", "cti_feed"
    event_category: str       # ECS-style: "process", "network", "authentication", "file", "threat"
    event_action: str         # e.g. "process_creation", "network_connection", "logon"

    # --- host / actor context ---
    host_name: Optional[str] = None
    user_name: Optional[str] = None

    # --- process context (populated when event_category == "process") ---
    process_name: Optional[str] = None
    process_command_line: Optional[str] = None
    process_pid: Optional[int] = None
    parent_process_name: Optional[str] = None
    parent_process_command_line: Optional[str] = None
    parent_process_pid: Optional[int] = None

    # --- network context (populated when event_category == "network") ---
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None

    # --- file context ---
    file_hash_sha256: Optional[str] = None
    file_path: Optional[str] = None

    # --- CTI / enrichment (filled in by enrichment step, not the raw source) ---
    ioc_match: Optional[bool] = None
    ioc_source: Optional[str] = None
    mitre_technique_id: Optional[str] = None

    # --- raw payload, kept for traceability / re-processing ---
    raw: dict = Field(default_factory=dict)

    class Config:
        json_encoders = {datetime: lambda v: v.isoformat()}


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def parse_sysmon_hashes(hashes_field) -> Optional[str]:
    """
    Real Sysmon events (as shipped in datasets like Mordor/Security-Datasets)
    encode the Hashes field as a single comma-separated string, e.g.
    "SHA1=8F1F...,MD5=2EEE...,SHA256=A8A4...", NOT as a nested dict.
    Our own fake producer (scripts/produce_fake_logs.py) used a dict shape
    for convenience, so this helper accepts either form.
    """
    if isinstance(hashes_field, dict):
        return hashes_field.get("SHA256")
    if isinstance(hashes_field, str):
        for part in hashes_field.split(","):
            if part.startswith("SHA256="):
                return part.split("=", 1)[1]
    return None


def map_sysmon_event(raw: dict) -> NormalizedEvent:
    """
    Maps a (simplified) Sysmon-style JSON event into the canonical schema.
    Real Sysmon events are XML via Windows Event Log; assume an upstream
    collector (Winlogbeat) has already converted to JSON before this point.
    """
    event_type = raw.get("EventID")
    category = "process" if event_type == 1 else "network" if event_type == 3 else "other"
    action = "process_creation" if event_type == 1 else "network_connection" if event_type == 3 else "unknown"

    return NormalizedEvent(
        event_id=str(raw.get("RecordId", raw.get("id", ""))),
        timestamp=raw.get("UtcTime", now_utc()),
        source_type="sysmon",
        event_category=category,
        event_action=action,
        host_name=raw.get("Computer"),
        user_name=raw.get("User"),
        process_name=raw.get("Image"),
        process_command_line=raw.get("CommandLine"),
        process_pid=raw.get("ProcessId"),
        parent_process_name=raw.get("ParentImage"),
        parent_process_command_line=raw.get("ParentCommandLine"),
        parent_process_pid=raw.get("ParentProcessId"),
        source_ip=raw.get("SourceIp"),
        destination_ip=raw.get("DestinationIp"),
        destination_port=raw.get("DestinationPort"),
        protocol=raw.get("Protocol"),
        file_hash_sha256=parse_sysmon_hashes(raw.get("Hashes")),
        raw=raw,
    )


def map_mordor_event(raw: dict) -> Optional[NormalizedEvent]:
    """
    Maps a real Mordor/Security-Datasets event (OTRF project - real adversary
    emulation logs, e.g. Empire/Mimikatz sessions replayed against a lab AD
    environment) into the canonical schema.

    Handles EventID 1 (process creation) and EventID 3 (network connection)
    only - the two categories our current schema/rules already support.
    Other event IDs present in these datasets (e.g. 4103 PowerShell script
    block logging, which is actually very rich here) don't map cleanly onto
    this schema yet and are intentionally skipped rather than force-fit -
    a good Phase 2+ schema extension, not a Phase 1 concern.

    Real-world quirks this handles, found by inspecting actual dataset
    records (not assumed from documentation):
    - "Computer" is null in these datasets; the real hostname is in "Hostname".
    - "Hashes" is a comma-separated string ("SHA1=...,MD5=...,SHA256=..."),
      not a nested dict - see parse_sysmon_hashes().
    - There's no "RecordId" field like our fake producer used; we fall back
      to ProcessGuid or a generated id so every event still gets a stable id.

    Returns None for event types we don't map, so the caller can skip them
    rather than indexing a mostly-empty document.
    """
    event_type = raw.get("EventID")
    if event_type == 1:
        category, action = "process", "process_creation"
    elif event_type == 3:
        category, action = "network", "network_connection"
    else:
        return None  # not one of the two event types this mapper handles

    host_name = raw.get("Hostname") or raw.get("Computer")
    event_id = str(raw.get("ProcessGuid") or raw.get("RecordNumber") or uuid.uuid4())
    timestamp = raw.get("UtcTime") or raw.get("@timestamp") or now_utc()

    return NormalizedEvent(
        event_id=event_id,
        timestamp=timestamp,
        source_type="mordor",
        event_category=category,
        event_action=action,
        host_name=host_name,
        user_name=raw.get("User"),
        process_name=raw.get("Image"),
        process_command_line=raw.get("CommandLine"),
        process_pid=int(raw["ProcessId"]) if raw.get("ProcessId") not in (None, "") else None,
        parent_process_name=raw.get("ParentImage"),
        parent_process_command_line=raw.get("ParentCommandLine"),
        parent_process_pid=int(raw["ParentProcessId"]) if raw.get("ParentProcessId") not in (None, "") else None,
        source_ip=raw.get("SourceIp"),
        destination_ip=raw.get("DestinationIp"),
        destination_port=int(raw["DestinationPort"]) if raw.get("DestinationPort") not in (None, "") else None,
        protocol=raw.get("Protocol"),
        file_hash_sha256=parse_sysmon_hashes(raw.get("Hashes")),
        raw=raw,
    )