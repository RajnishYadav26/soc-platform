"""
FastAPI wrapper around the graph builder, same pattern as normalization and
detection services: real work runs in a background thread, FastAPI exposes
health/stats for monitoring and manual verification.
"""

import threading
import logging

from fastapi import FastAPI

from . import graph_builder
from .neo4j_client import get_driver

log = logging.getLogger("graph-api")
app = FastAPI(title="SOC Graph Builder")

_builder_thread: threading.Thread | None = None


@app.on_event("startup")
def start_builder():
    global _builder_thread
    _builder_thread = threading.Thread(target=graph_builder.run, daemon=True)
    _builder_thread.start()
    log.info("Graph builder thread started")


@app.get("/health")
def health():
    alive = _builder_thread.is_alive() if _builder_thread else False
    return {"status": "ok" if alive else "degraded", "builder_thread_alive": alive}


@app.get("/graph/stats")
def graph_stats():
    """Quick counts to verify the graph is actually populating - not a full API."""
    driver = get_driver()
    with driver.session() as session:
        node_counts = session.run(
            """
            MATCH (n)
            RETURN labels(n)[0] AS label, count(*) AS count
            ORDER BY label
            """
        ).data()
        rel_counts = session.run(
            """
            MATCH ()-[r]->()
            RETURN type(r) AS type, count(*) AS count
            ORDER BY type
            """
        ).data()
    return {"nodes": node_counts, "relationships": rel_counts}