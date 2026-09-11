"""
Thin wrapper around the Neo4j Python driver. Kept separate from
graph_builder.py so the Cypher/graph-modeling logic isn't tangled up with
connection/session management.
"""

import os
from neo4j import GraphDatabase

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "soc_dev_password")


def get_driver():
    return GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))


def ensure_constraints(driver):
    """
    Uniqueness constraints double as indexes in Neo4j, so these both prevent
    duplicate nodes AND make the MERGE calls in graph_builder.py fast - without
    them, every MERGE would do a full label scan as the graph grows.
    """
    statements = [
        "CREATE CONSTRAINT host_name IF NOT EXISTS FOR (h:Host) REQUIRE h.name IS UNIQUE",
        "CREATE CONSTRAINT user_name IF NOT EXISTS FOR (u:User) REQUIRE u.name IS UNIQUE",
        "CREATE CONSTRAINT ip_address IF NOT EXISTS FOR (i:IP) REQUIRE i.address IS UNIQUE",
        "CREATE CONSTRAINT process_event_id IF NOT EXISTS FOR (p:Process) REQUIRE p.event_id IS UNIQUE",
    ]
    with driver.session() as session:
        for stmt in statements:
            session.run(stmt)