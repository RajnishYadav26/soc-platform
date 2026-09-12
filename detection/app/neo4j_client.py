"""
Minimal read-only Neo4j client for the detection engine's alert-enrichment
step. Deliberately separate from graph/app/neo4j_client.py - the detection
service only ever reads from the graph, never writes to it, so it doesn't
need constraint-management logic, just a driver connection.
"""

import os
from neo4j import GraphDatabase

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "soc_dev_password")


def get_driver():
    return GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))