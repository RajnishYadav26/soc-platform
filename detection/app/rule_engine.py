"""
Sigma-rule detection engine.

Loads all .yml rules from detection/rules/, compiles each to an OpenSearch
(Lucene) query using pySigma + our field-mapping pipeline, then polls the
logs-normalized index on an interval. Any newly-matched event since the
rule's last run gets written to the `alerts` index with the rule's metadata
attached (title, ATT&CK tags, severity) and, when available, graph context
(process ancestry + network activity) pulled from Neo4j.

This is intentionally a polling loop, not a streaming detector, for Phase 1.
Real-time/streaming detection (consuming directly off Kafka) is a reasonable
Phase 2+ upgrade once this loop is proven correct - don't add that complexity
before the simpler version is trustworthy.
"""

import glob
import logging
import os
import re
import time
from datetime import datetime, timezone

from opensearchpy import OpenSearch
from sigma.collection import SigmaCollection
from sigma.backends.elasticsearch import LuceneBackend

from .field_mapping import get_pipeline
from .neo4j_client import get_driver
from .graph_context import get_graph_context
from .risk_engine import score_alert
from .cti_enrichment import enrich_tags

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("detection-engine")

OPENSEARCH_HOST = os.getenv("OPENSEARCH_HOST", "http://localhost:9200")
LOGS_INDEX = "logs-normalized"
ALERTS_INDEX = "alerts"
RULES_DIR = os.getenv("RULES_DIR", "/srv/rules")
POLL_INTERVAL_SECONDS = int(os.getenv("POLL_INTERVAL_SECONDS", "15"))


def get_client() -> OpenSearch:
    return OpenSearch(hosts=[OPENSEARCH_HOST], use_ssl=False, verify_certs=False)


def sanitize_query(query: str) -> str:
    """
    Defensive fix: in this environment, pySigma-backend-elasticsearch has
    been observed to occasionally omit whitespace before a boolean operator
    when joining multiple Sigma conditions - e.g. producing
    "...exeAND parent_process..." instead of "...exe AND parent_process...".
    This was confirmed reproducible in Docker but not in other environments
    with byte-identical code and pinned dependency versions, so rather than
    depend on upstream string-formatting behavior we don't control, we
    guarantee correct spacing ourselves before the query is ever used.
    """
    query = re.sub(r'(?<=\S)(AND|OR|NOT)\b', r' \1', query)
    query = re.sub(r'\b(AND|OR|NOT)(?=\S)', r'\1 ', query)
    query = re.sub(r' {2,}', ' ', query)
    return query


def load_compiled_rules() -> list[dict]:
    """
    Returns a list of dicts: {rule_id, title, level, tags, lucene_query, last_run}
    One entry per Sigma rule found in RULES_DIR. Each rule is compiled independently
    so a single broken rule file doesn't take down the others.
    """
    backend = LuceneBackend(processing_pipeline=get_pipeline())
    compiled = []

    for path in sorted(glob.glob(os.path.join(RULES_DIR, "*.yml"))):
        try:
            with open(path) as f:
                rule_yaml = f.read()
            collection = SigmaCollection.from_yaml(rule_yaml)
            queries = backend.convert(collection)
            rule_obj = collection.rules[0]  # one rule per file, by convention in this project

            compiled.append({
                "rule_id": str(rule_obj.id),
                "title": rule_obj.title,
                "level": str(rule_obj.level) if rule_obj.level else "unknown",
                "tags": [str(t) for t in rule_obj.tags] if rule_obj.tags else [],
                "lucene_query": sanitize_query(queries[0]),
                "source_file": os.path.basename(path),
                "last_run": None,  # populated as events are processed
            })
            log.info("Loaded rule '%s' (%s) -> query: %s", rule_obj.title, rule_obj.id, compiled[-1]["lucene_query"])
        except Exception as e:  # noqa: BLE001 - one bad rule file shouldn't crash the engine
            log.error("Failed to compile rule at %s: %s", path, e)

    return compiled


def run_rule_once(client: OpenSearch, graph_driver, rule: dict) -> int:
    """
    Runs a single compiled rule against events newer than its last_run
    timestamp. Returns the number of alerts written.
    """
    time_filter = ""
    if rule["last_run"]:
        time_filter = f' AND timestamp:>"{rule["last_run"]}"'

    full_query = rule["lucene_query"] + time_filter

    response = client.search(
        index=LOGS_INDEX,
        body={
            "query": {"query_string": {"query": full_query}},
            "size": 100,
            "sort": [{"timestamp": "asc"}],
        },
    )

    hits = response["hits"]["hits"]
    for hit in hits:
        event = hit["_source"]
        event_id = event.get("event_id")

        graph_context = get_graph_context(graph_driver, event_id) if event_id else {"ancestry": [], "network_activity": []}
        risk_score, risk_breakdown = score_alert(rule["level"], graph_context)
        mitre_techniques = enrich_tags(rule["tags"])

        alert_doc = {
            "alert_id": f"{rule['rule_id']}-{hit['_id']}",
            "rule_id": rule["rule_id"],
            "rule_title": rule["title"],
            "severity": rule["level"],
            "mitre_tags": rule["tags"],
            "mitre_techniques": mitre_techniques,
            "detected_at": datetime.now(timezone.utc).isoformat(),
            "matched_event": event,
            "matched_event_id": hit["_id"],
            "graph_context": graph_context,
            "risk_score": risk_score,
            "risk_breakdown": risk_breakdown,
        }
        client.index(index=ALERTS_INDEX, body=alert_doc)

        ancestry_summary = " -> ".join(
            a["name"].split("\\")[-1] for a in graph_context["ancestry"] if a.get("name")
        ) or "(no ancestry found in graph yet)"
        log.info("ALERT [%s] risk=%d %s matched event %s on host %s | chain: %s",
                  rule["level"].upper(), risk_score, rule["title"], event_id, event.get("host_name"), ancestry_summary)

    if hits:
        rule["last_run"] = hits[-1]["_source"]["timestamp"]

    return len(hits)


def run():
    log.info("Loading Sigma rules from %s", RULES_DIR)
    rules = load_compiled_rules()
    log.info("Loaded %d rule(s)", len(rules))

    client = get_client()
    graph_driver = get_driver()
    log.info("Detection engine running. Polling every %ss...", POLL_INTERVAL_SECONDS)

    while True:
        for rule in rules:
            try:
                count = run_rule_once(client, graph_driver, rule)
                if count:
                    log.info("Rule '%s' produced %d new alert(s)", rule["title"], count)
            except Exception as e:  # noqa: BLE001 - keep the loop alive across transient errors
                log.error("Error running rule '%s': %s", rule["title"], e)
        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()