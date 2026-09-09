"""
FastAPI wrapper around the detection engine, same pattern as the
normalization service: the real work runs in a background thread,
FastAPI just exposes health/status for monitoring and k8s probes later.
"""

import threading
import logging

from fastapi import FastAPI

from . import rule_engine

log = logging.getLogger("detection-api")
app = FastAPI(title="SOC Detection Engine")

_engine_thread: threading.Thread | None = None


@app.on_event("startup")
def start_engine():
    global _engine_thread
    _engine_thread = threading.Thread(target=rule_engine.run, daemon=True)
    _engine_thread.start()
    log.info("Detection engine thread started")


@app.get("/health")
def health():
    alive = _engine_thread.is_alive() if _engine_thread else False
    return {"status": "ok" if alive else "degraded", "engine_thread_alive": alive}


@app.get("/rules")
def list_rules():
    """Returns the currently loaded/compiled rules and their last-run state."""
    rules = rule_engine.load_compiled_rules()
    return {"count": len(rules), "rules": [
        {"title": r["title"], "rule_id": r["rule_id"], "level": r["level"], "tags": r["tags"]}
        for r in rules
    ]}
