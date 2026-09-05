"""
Canonical event schema for the platform.

Every log source (Sysmon, Zeek, cloud logs, CTI feeds) gets mapped into this
shape before it touches OpenSearch, Neo4j, or any detector. This is loosely
based on Elastic Common Schema (ECS) - https://www.elastic.co/guide/en/ecs/current/index.html
We don't implement the full ECS spec, just the subset the platform needs.
Every downstream component (detection, graph, risk, RAG) depends on this
shape being stable, so changes here should be deliberate and versioned.
"""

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
        source_ip=raw.get("SourceIp"),
        destination_ip=raw.get("DestinationIp"),
        destination_port=raw.get("DestinationPort"),
        protocol=raw.get("Protocol"),
        file_hash_sha256=raw.get("Hashes", {}).get("SHA256") if isinstance(raw.get("Hashes"), dict) else None,
        raw=raw,
    )
