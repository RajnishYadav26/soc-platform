# AI SOC / CTI Platform — Phase 0 Skeleton

This is the Phase 0 scaffold from the build plan: get the pipeline skeleton
running before writing any detection logic.

```
producer -> Redpanda (Kafka API) -> normalization service -> OpenSearch
```

Repo layout mirrors the architecture's service boundaries. Most folders
(`detection/`, `ml/`, `cti/`, `graph/`, `risk/`, `rag/`, `agents/`, `api/`,
`frontend/`) are empty placeholders for later phases — only
`normalization/` and `scripts/` have real code in Phase 0.

## Prerequisites

- Docker + Docker Compose
- Python 3.10+ (for running the test producer from your host machine)

## 1. Start the stack

```bash
docker compose up -d --build
```

This brings up: Redpanda (Kafka-compatible broker), OpenSearch + OpenSearch
Dashboards, PostgreSQL, Neo4j, and the normalization service.

Give it ~30-60 seconds on first run for OpenSearch and Redpanda to pass
their health checks.

Check everything is up:

```bash
docker compose ps
curl http://localhost:9200/_cluster/health   # OpenSearch
curl http://localhost:8000/health            # normalization service
```

## 2. Create the Kafka topic

Redpanda auto-creates topics on first publish by default, but it's cleaner
to create it explicitly:

```bash
docker exec -it soc-redpanda rpk topic create raw-logs
```

## 3. Send test events through the pipeline

From your host machine:

```bash
pip install kafka-python
python scripts/produce_fake_logs.py --count 20 --bootstrap localhost:9092
```

Watch the normalization service pick them up:

```bash
docker compose logs -f normalization
```

## 4. Verify in OpenSearch

```bash
curl "http://localhost:9200/logs-normalized/_search?pretty&size=5"
```

You should see normalized events with the canonical schema fields
(`event_category`, `event_action`, `host_name`, `process_name`, etc.) — not
the raw Sysmon JSON shape. That transformation is the whole point of Phase 0.

Or browse visually at OpenSearch Dashboards: http://localhost:5601
(Stack Management → Index Patterns → create one for `logs-normalized`).

## Phase 0 exit criteria (from the build plan)

- [ ] `docker compose up` brings up all services healthy
- [ ] Fake events sent via `produce_fake_logs.py` land in Kafka
- [ ] Normalization service consumes them and maps to `NormalizedEvent`
- [ ] Normalized docs are queryable in OpenSearch under `logs-normalized`

Once all four are checked, move to Phase 1: ingest a real dataset (Mordor
recommended) instead of fake events, and start writing Sigma-rule detections
against the `logs-normalized` index.

## Other services already running (used starting Phase 2+)

- **Neo4j browser**: http://localhost:7474 (user: `neo4j`, password:
  `soc_dev_password`) — not used yet, running now so you can start
  experimenting with the graph schema early if you want.
- **PostgreSQL**: `localhost:5432` (user: `soc`, password:
  `soc_dev_password`, db: `soc_platform`) — will hold users/cases/audit
  logs starting in Phase 5.

## Notes / things deliberately simplified for Phase 0

- `DISABLE_SECURITY_PLUGIN=true` on OpenSearch is dev-only. Before any
  real/shared deployment, re-enable security and set real credentials.
- Only one source mapper (`sysmon`) is registered in
  `normalization/app/consumer.py`. Add new source types by writing a
  `map_x_event()` function in `ecs_schema.py` and registering it in
  `SOURCE_MAPPERS` — don't change the consumer's control flow.
- No enrichment (GeoIP, IOC tagging, ATT&CK mapping) yet — that's Phase 3.
