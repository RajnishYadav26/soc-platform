"""
Graph builder for the SOC platform's entity/relationship graph.

Polls the `logs-normalized` OpenSearch index (same polling pattern as the
detection engine in detection/app/rule_engine.py) and MERGEs each event into
Neo4j as nodes and relationships. Like the detection engine, this is a
polling loop for Phase 2 - moving to a Kafka-consumer-based graph writer is
a reasonable Phase 3+ upgrade once this simpler version is proven correct.

GRAPH SCHEMA
------------
Nodes:
    (:Host {name})
    (:User {name})
    (:IP {address})
    (:Process {event_id, name, command_line, pid, host_name, timestamp,
               source_type, is_inferred})

Relationships:
    (:Process)-[:RAN_ON]->(:Host)
    (:Process)-[:RAN_AS]->(:User)
    (:Process)-[:SPAWNED_BY]->(:Process)      child -> parent
    (:Process)-[:CONNECTED_TO {port, protocol}]->(:IP)

KNOWN MODELING LIMITATION - process identity
---------------------------------------------
A "child" process gets a real, unique node keyed by its own event_id (we
directly observed its creation event). Its parent is usually NOT something
we've directly observed a creation event for in the same dataset window, so
we create an "inferred" placeholder Process node keyed by
"inferred:{host}:{pid}" instead. If we later DO ingest that parent's own
real creation event, it will get its OWN separate event_id-keyed node - i.e.
the same physical process can end up as two different nodes in the graph
(one real, one inferred) until they're reconciled.

This is a real, well-known problem in EDR/graph-based detection (process
correlation / entity resolution across partial visibility), not something
to hack around with a superficial fix. Documenting it honestly here rather
than silently merging on a fragile heuristic (e.g. assuming inferred and
real nodes with the same host+pid are the same process, which breaks under
PID reuse) is the correct engineering choice for a Phase 2 MVP. A real fix
(e.g. correlating via ProcessGuid/LogonGuid chains when available, or a
reconciliation pass) is reasonable future work, not a Phase 2 blocker.
"""

import logging
import os
import time
from datetime import datetime, timezone

from opensearchpy import OpenSearch

from .neo4j_client import get_driver, ensure_constraints

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("graph-builder")

OPENSEARCH_HOST = os.getenv("OPENSEARCH_HOST", "http://localhost:9200")
LOGS_INDEX = "logs-normalized"
POLL_INTERVAL_SECONDS = int(os.getenv("POLL_INTERVAL_SECONDS", "20"))
BATCH_SIZE = int(os.getenv("BATCH_SIZE", "200"))

_last_processed_timestamp = None  # in-memory checkpoint, like the detection engine


def get_opensearch_client() -> OpenSearch:
    return OpenSearch(hosts=[OPENSEARCH_HOST], use_ssl=False, verify_certs=False)


def fetch_new_events(client: OpenSearch) -> list[dict]:
    query = {"match_all": {}}
    if _last_processed_timestamp:
        query = {"range": {"timestamp": {"gt": _last_processed_timestamp}}}

    response = client.search(
        index=LOGS_INDEX,
        body={"query": query, "size": BATCH_SIZE, "sort": [{"timestamp": "asc"}]},
    )
    return [hit["_source"] for hit in response["hits"]["hits"]]


def write_event_to_graph(session, event: dict) -> None:
    host_name = event.get("host_name")
    if not host_name:
        return  # can't place this event in the graph without a host

    # --- Host + Process (this event's own process) ---
    session.run(
        """
        MERGE (h:Host {name: $host_name})
        MERGE (p:Process {event_id: $event_id})
          ON CREATE SET p.name = $process_name,
                        p.command_line = $process_command_line,
                        p.pid = $pid,
                        p.host_name = $host_name,
                        p.timestamp = $timestamp,
                        p.source_type = $source_type,
                        p.event_category = $event_category,
                        p.is_inferred = false
        MERGE (p)-[:RAN_ON]->(h)
        """,
        host_name=host_name,
        event_id=event["event_id"],
        process_name=event.get("process_name"),
        process_command_line=event.get("process_command_line"),
        pid=event.get("process_pid"),
        timestamp=event.get("timestamp"),
        source_type=event.get("source_type"),
        event_category=event.get("event_category"),
    )

    # --- User (if present) ---
    if event.get("user_name"):
        session.run(
            """
            MATCH (p:Process {event_id: $event_id})
            MERGE (u:User {name: $user_name})
            MERGE (p)-[:RAN_AS]->(u)
            """,
            event_id=event["event_id"],
            user_name=event["user_name"],
        )

    # --- Parent process (inferred node - see module docstring) ---
    if event.get("parent_process_name") and event.get("parent_process_pid") is not None:
        inferred_id = f"inferred:{host_name}:{event['parent_process_pid']}"
        session.run(
            """
            MATCH (child:Process {event_id: $child_event_id})
            MERGE (h:Host {name: $host_name})
            MERGE (parent:Process {event_id: $inferred_id})
              ON CREATE SET parent.name = $parent_name,
                            parent.command_line = $parent_command_line,
                            parent.pid = $parent_pid,
                            parent.host_name = $host_name,
                            parent.is_inferred = true
            MERGE (parent)-[:RAN_ON]->(h)
            MERGE (child)-[:SPAWNED_BY]->(parent)
            """,
            child_event_id=event["event_id"],
            host_name=host_name,
            inferred_id=inferred_id,
            parent_name=event["parent_process_name"],
            parent_command_line=event.get("parent_process_command_line"),
            parent_pid=event["parent_process_pid"],
        )

    # --- Network connection (if this event has one) ---
    if event.get("event_category") == "network" and event.get("destination_ip"):
        session.run(
            """
            MATCH (p:Process {event_id: $event_id})
            MERGE (ip:IP {address: $destination_ip})
            MERGE (p)-[:CONNECTED_TO {port: $port, protocol: $protocol}]->(ip)
            """,
            event_id=event["event_id"],
            destination_ip=event["destination_ip"],
            port=event.get("destination_port"),
            protocol=event.get("protocol"),
        )


def wait_for_neo4j(driver, retries: int = 20, delay: float = 3.0):
    """
    Neo4j's container can report 'Started' well before its Bolt port is
    actually accepting connections. Without this retry, a cold start (or
    any restart where graph comes up before neo4j is ready) permanently
    kills the background thread on the very first connection attempt, with
    no automatic recovery - the same class of race condition already
    solved for Kafka in normalization/app/consumer.py's wait_for_kafka().
    """
    last_err = None
    for attempt in range(retries):
        try:
            ensure_constraints(driver)
            return
        except Exception as e:  # noqa: BLE001 - Neo4j not ready yet
            last_err = e
            log.info("Neo4j not ready yet (attempt %s/%s): %s", attempt + 1, retries, e)
            time.sleep(delay)
    raise RuntimeError("Could not connect to Neo4j after retries") from last_err


def wait_for_neo4j(driver, retries: int = 20, delay: float = 3.0):
    """
    Neo4j's container can report 'Started' well before its Bolt port is
    actually accepting connections. Without this retry, a cold start (or
    any restart where graph comes up before neo4j is ready) permanently
    kills the background thread on the very first connection attempt, with
    no automatic recovery - the same class of race condition already
    solved for Kafka in normalization/app/consumer.py's wait_for_kafka().
    """
    last_err = None
    for attempt in range(retries):
        try:
            ensure_constraints(driver)
            return
        except Exception as e:  # noqa: BLE001 - Neo4j not ready yet
            last_err = e
            log.info("Neo4j not ready yet (attempt %s/%s): %s", attempt + 1, retries, e)
            time.sleep(delay)
    raise RuntimeError("Could not connect to Neo4j after retries") from last_err


def wait_for_neo4j(driver, retries: int = 20, delay: float = 3.0):
    """
    Neo4j's container can report 'Started' well before its Bolt port is
    actually accepting connections. Without this retry, a cold start (or
    any restart where graph comes up before neo4j is ready) permanently
    kills the background thread on the very first connection attempt, with
    no automatic recovery - the same class of race condition already
    solved for Kafka in normalization/app/consumer.py's wait_for_kafka().
    """
    last_err = None
    for attempt in range(retries):
        try:
            ensure_constraints(driver)
            return
        except Exception as e:  # noqa: BLE001 - Neo4j not ready yet
            last_err = e
            log.info("Neo4j not ready yet (attempt %s/%s): %s", attempt + 1, retries, e)
            time.sleep(delay)
    raise RuntimeError("Could not connect to Neo4j after retries") from last_err


def run():
    global _last_processed_timestamp

    log.info("Connecting to Neo4j...")
    driver = get_driver()
    wait_for_neo4j(driver)
    log.info("Constraints ensured. Graph builder running.")
    os_client = get_opensearch_client()

    while True:
        try:
            events = fetch_new_events(os_client)
        except Exception as e:  # noqa: BLE001
            log.error("Failed to fetch events from OpenSearch: %s", e)
            time.sleep(POLL_INTERVAL_SECONDS)
            continue

        if events:
            with driver.session() as session:
                for event in events:
                    try:
                        write_event_to_graph(session, event)
                    except Exception as e:  # noqa: BLE001 - one bad event shouldn't stop the batch
                        log.error("Failed to write event %s to graph: %s", event.get("event_id"), e)
            _last_processed_timestamp = events[-1]["timestamp"]
            log.info("Wrote %d event(s) to graph. Checkpoint: %s", len(events), _last_processed_timestamp)

        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()