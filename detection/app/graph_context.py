"""
Enriches a detection alert with graph context pulled from Neo4j: the
process's ancestry chain (what launched it, and what launched that) and its
network activity (what it connected to). This is what turns "mimikatz.exe
ran" into "mimikatz.exe ran, launched by an encoded PowerShell command,
which itself was launched by explorer.exe, and the process also connected
to 3 external IPs" - the actual attack story, not one isolated fact.

KNOWN LIMITATION - timing/race condition
------------------------------------------
The detection engine (this service) and the graph builder (graph/app/)
poll OpenSearch independently, on different intervals (15s vs 20s by
default). It's possible for a detection alert to fire before the graph
builder has processed that same event yet, in which case enrichment
below returns empty lists rather than an error - the graph context is
"best effort," not guaranteed. This is a reasonable Phase 2 limitation;
if it matters later, the fix is coordinating the two services (e.g. the
detection engine triggering enrichment on a delay, or a shared processed
queue) rather than tightly coupling their polling loops.
"""

import logging

log = logging.getLogger("graph-context")


def get_process_ancestry(driver, event_id: str, max_depth: int = 5) -> list[dict]:
    """
    Walks the SPAWNED_BY chain from this process up to max_depth ancestors,
    ordered from the process itself outward to its earliest known ancestor.
    """
    query = """
        MATCH path = (p:Process {event_id: $event_id})-[:SPAWNED_BY*0..%d]->(ancestor:Process)
        RETURN ancestor.name AS name,
               ancestor.command_line AS command_line,
               ancestor.pid AS pid,
               ancestor.host_name AS host_name,
               ancestor.is_inferred AS is_inferred,
               length(path) AS depth
        ORDER BY depth
    """ % max_depth

    try:
        with driver.session() as session:
            result = session.run(query, event_id=event_id)
            return [dict(record) for record in result]
    except Exception as e:  # noqa: BLE001 - enrichment is best-effort, never blocks the alert
        log.warning("Failed to fetch process ancestry for %s: %s", event_id, e)
        return []


def get_network_activity(driver, event_id: str) -> list[dict]:
    """Returns this process's known network connections from the graph."""
    query = """
        MATCH (p:Process {event_id: $event_id})-[r:CONNECTED_TO]->(ip:IP)
        RETURN ip.address AS destination_ip, r.port AS port, r.protocol AS protocol
    """
    try:
        with driver.session() as session:
            result = session.run(query, event_id=event_id)
            return [dict(record) for record in result]
    except Exception as e:  # noqa: BLE001
        log.warning("Failed to fetch network activity for %s: %s", event_id, e)
        return []


def get_graph_context(driver, event_id: str) -> dict:
    return {
        "ancestry": get_process_ancestry(driver, event_id),
        "network_activity": get_network_activity(driver, event_id),
    }