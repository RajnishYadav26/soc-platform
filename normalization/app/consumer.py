"""
Consumes raw log events from Kafka/Redpanda, maps them to the canonical
NormalizedEvent schema, and indexes them into OpenSearch.

This is intentionally simple in Phase 0: one source type (Sysmon-style JSON),
one topic, no enrichment yet. Enrichment (GeoIP, IOC tagging, ATT&CK mapping)
gets added in Phase 3 without changing this consumer's structure.
"""

import json
import logging
import os
import time

from kafka import KafkaConsumer
from opensearchpy import OpenSearch

from .ecs_schema import map_sysmon_event, map_mordor_event

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("normalization-consumer")

KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP", "localhost:9092")
OPENSEARCH_HOST = os.getenv("OPENSEARCH_HOST", "http://localhost:9200")
RAW_TOPIC = os.getenv("RAW_TOPIC", "raw-logs")
NORMALIZED_INDEX = "logs-normalized"

SOURCE_MAPPERS = {
    "sysmon": map_sysmon_event,
    "mordor": map_mordor_event,
    # add "zeek": map_zeek_event, "cloudtrail": map_cloudtrail_event, etc. as sources are added
}


def get_opensearch_client() -> OpenSearch:
    return OpenSearch(hosts=[OPENSEARCH_HOST], use_ssl=False, verify_certs=False)


def wait_for_kafka(bootstrap: str, retries: int = 20, delay: float = 3.0) -> KafkaConsumer:
    last_err = None
    for attempt in range(retries):
        try:
            return KafkaConsumer(
                RAW_TOPIC,
                bootstrap_servers=bootstrap,
                value_deserializer=lambda m: json.loads(m.decode("utf-8")),
                auto_offset_reset="earliest",
                group_id="normalization-service",
            )
        except Exception as e:  # noqa: BLE001 - broker not up yet during compose startup
            last_err = e
            log.info("Kafka not ready yet (attempt %s/%s): %s", attempt + 1, retries, e)
            time.sleep(delay)
    raise RuntimeError(f"Could not connect to Kafka at {bootstrap}") from last_err


def run():
    log.info("Connecting to Kafka at %s, topic=%s", KAFKA_BOOTSTRAP, RAW_TOPIC)
    consumer = wait_for_kafka(KAFKA_BOOTSTRAP)
    os_client = get_opensearch_client()

    log.info("Normalization service running. Waiting for events...")
    for message in consumer:
        raw = message.value
        source_type = raw.get("_source_type", "sysmon")  # producer tags the source type
        mapper = SOURCE_MAPPERS.get(source_type)

        if mapper is None:
            log.warning("No mapper registered for source_type=%s, skipping event", source_type)
            continue

        try:
            event = mapper(raw)
        except Exception as e:  # noqa: BLE001
            log.error("Failed to normalize event: %s | raw=%s", e, raw)
            continue

        if event is None:
            # mapper explicitly declined this event (e.g. an EventID it doesn't
            # handle yet, like Mordor's EventID 4103) - not an error, just skip
            continue

        try:
            doc = json.loads(event.json())
            os_client.index(index=NORMALIZED_INDEX, body=doc)
            log.info("Indexed event %s (%s/%s)", event.event_id, event.event_category, event.event_action)
        except Exception as e:  # noqa: BLE001 - one bad document must not kill the whole consumer
            log.error("Failed to index event %s: %s", event.event_id, e)


if __name__ == "__main__":
    run()