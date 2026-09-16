"""
Read-only API layer for the analyst dashboard.

Exists because browsers can't query OpenSearch directly (no CORS headers
configured on it, and we don't want to expose the raw OpenSearch port to
a frontend anyway - even in local dev, "the browser talks directly to your
data store" is a bad habit to build). This is a thin, deliberately minimal
proxy: list alerts, get one alert's full detail, and pass through graph
stats from the graph service. No auth yet - that's real Phase 5 scope
(RBAC, sessions, the Postgres users/cases schema already sitting unused in
docker-compose) and adding it now, before there's even a UI to protect,
would be solving a problem that doesn't exist yet.
"""

import os

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from opensearchpy import OpenSearch
import requests

OPENSEARCH_HOST = os.getenv("OPENSEARCH_HOST", "http://localhost:9200")
GRAPH_SERVICE_URL = os.getenv("GRAPH_SERVICE_URL", "http://localhost:8002")

app = FastAPI(title="SOC Dashboard API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # local dev only - restrict this before any real deployment
    allow_methods=["GET"],
    allow_headers=["*"],
)


def get_client() -> OpenSearch:
    return OpenSearch(hosts=[OPENSEARCH_HOST], use_ssl=False, verify_certs=False)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/alerts")
def list_alerts(size: int = 50):
    """Returns recent alerts, newest first, trimmed to what the dashboard list view needs."""
    client = get_client()
    response = client.search(
        index="alerts",
        body={
            "query": {"match_all": {}},
            "sort": [{"detected_at": "desc"}],
            "size": size,
            "_source": [
                "rule_title", "severity", "risk_score", "detected_at",
                "matched_event.host_name", "matched_event.process_name",
                "mitre_techniques", "llm_analysis.summary",
            ],
        },
    )
    return [{"id": hit["_id"], **hit["_source"]} for hit in response["hits"]["hits"]]


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str):
    """Returns one alert's full detail - everything the detail panel needs."""
    client = get_client()
    try:
        response = client.get(index="alerts", id=alert_id)
    except Exception:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"id": response["_id"], **response["_source"]}


@app.get("/api/graph/stats")
def graph_stats():
    """Passes through the graph service's own stats endpoint - no duplicate logic here."""
    try:
        resp = requests.get(f"{GRAPH_SERVICE_URL}/graph/stats", timeout=5)
        resp.raise_for_status()
        return resp.json()
    except requests.RequestException:
        return {"nodes": [], "relationships": [], "note": "graph service unavailable"}