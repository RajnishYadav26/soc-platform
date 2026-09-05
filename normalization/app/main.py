"""
FastAPI wrapper around the normalization service.

The actual work (Kafka -> OpenSearch) happens in consumer.py, running in a
background thread. FastAPI's job here is just health/readiness endpoints,
which matter later for k8s liveness probes and for Prometheus scraping.
"""

import threading
import logging

from fastapi import FastAPI

from . import consumer

log = logging.getLogger("normalization-api")
app = FastAPI(title="SOC Normalization Service")

_consumer_thread: threading.Thread | None = None


@app.on_event("startup")
def start_consumer():
    global _consumer_thread
    _consumer_thread = threading.Thread(target=consumer.run, daemon=True)
    _consumer_thread.start()
    log.info("Kafka consumer thread started")


@app.get("/health")
def health():
    alive = _consumer_thread.is_alive() if _consumer_thread else False
    return {"status": "ok" if alive else "degraded", "consumer_thread_alive": alive}
