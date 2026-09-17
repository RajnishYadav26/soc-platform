"""
Read-only API layer for the analyst dashboard.
"""

import os
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from opensearchpy import OpenSearch
import requests

OPENSEARCH_HOST = os.getenv("OPENSEARCH_HOST", "http://localhost:9200")
GRAPH_SERVICE_URL = os.getenv("GRAPH_SERVICE_URL", "http://localhost:8002")

app = FastAPI(title="SOC Dashboard API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "PATCH"],
    allow_headers=["*"],
)


def get_client() -> OpenSearch:
    return OpenSearch(hosts=[OPENSEARCH_HOST], use_ssl=False, verify_certs=False)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/alerts")
def list_alerts(size: int = 50):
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
                "analyst_action",
            ],
        },
    )
    return [{"id": hit["_id"], **hit["_source"]} for hit in response["hits"]["hits"]]


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str):
    client = get_client()
    try:
        response = client.get(index="alerts", id=alert_id)
    except Exception:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"id": response["_id"], **response["_source"]}


class AnalystActionUpdate(BaseModel):
    action: str  # "approved" | "rejected" | "handled"
    note: str | None = None


VALID_ACTIONS = {"approved", "rejected", "handled"}


@app.patch("/api/alerts/{alert_id}/action")
def update_analyst_action(alert_id: str, update: AnalystActionUpdate):
    """
    Records a human analyst's decision on an alert. This is the actual
    human-in-the-loop step: the LLM in agents/summarize_alert.py only ever
    SUGGESTS a playbook action, it never executes one - a real analyst
    approving, rejecting, or marking an alert handled through this endpoint
    is what turns a suggestion into a recorded decision. Nothing downstream
    of this endpoint actually performs the action itself (e.g. isolating a
    host) - that's real SOAR-executor scope, deliberately out of bounds for
    this project per the same "no autonomous action" principle used
    throughout.
    """
    if update.action not in VALID_ACTIONS:
        raise HTTPException(status_code=400, detail=f"action must be one of {VALID_ACTIONS}")

    client = get_client()
    try:
        client.get(index="alerts", id=alert_id)
    except Exception:
        raise HTTPException(status_code=404, detail="Alert not found")

    doc_update = {
        "analyst_action": update.action,
        "analyst_note": update.note,
        "analyst_action_at": datetime.now(timezone.utc).isoformat(),
    }
    client.update(index="alerts", id=alert_id, body={"doc": doc_update})
    return {"id": alert_id, **doc_update}


@app.get("/api/graph/stats")
def graph_stats():
    try:
        resp = requests.get(f"{GRAPH_SERVICE_URL}/graph/stats", timeout=5)
        resp.raise_for_status()
        return resp.json()
    except requests.RequestException:
        return {"nodes": [], "relationships": [], "note": "graph service unavailable"}