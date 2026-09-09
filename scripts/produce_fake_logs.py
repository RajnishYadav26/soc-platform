"""
Phase 0 exit-criteria script: pushes fake Sysmon-style JSON events onto the
raw-logs Kafka topic so you can verify the full path:

    producer -> Kafka -> normalization consumer -> OpenSearch

Once you have real Winlogbeat/Sysmon or Mordor dataset events, replace this
script's event generation with a file reader over that dataset, keeping the
same "_source_type": "sysmon" tag so the existing mapper picks it up.

Usage:
    pip install kafka-python
    python scripts/produce_fake_logs.py --count 20 --bootstrap localhost:9092
"""

import argparse
import json
import random
import time
import uuid
from datetime import datetime, timezone

from kafka import KafkaProducer

PROCESSES = [
    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    r"C:\Windows\System32\cmd.exe",
    r"C:\Windows\explorer.exe",
    r"C:\Windows\System32\svchost.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Users\Public\mimikatz.exe",
]
PARENTS = [r"C:\Windows\explorer.exe", r"C:\Windows\System32\services.exe", r"C:\Windows\System32\wininit.exe"]
USERS = ["alice", "bob", "svc_backup", "admin"]
HOSTS = ["WKSTN-01", "WKSTN-02", "SRV-DC01"]


def make_process_event() -> dict:
    return {
        "_source_type": "sysmon",
        "EventID": 1,
        "RecordId": str(uuid.uuid4()),
        "UtcTime": datetime.now(timezone.utc).isoformat(),
        "Computer": random.choice(HOSTS),
        "User": random.choice(USERS),
        "Image": random.choice(PROCESSES),
        "CommandLine": "-nop -w hidden -enc <base64>" if random.random() < 0.1 else "",
        "ProcessId": random.randint(1000, 9000),
        "ParentImage": random.choice(PARENTS),
        "Hashes": {"SHA256": uuid.uuid4().hex + uuid.uuid4().hex},
    }


def make_network_event() -> dict:
    return {
        "_source_type": "sysmon",
        "EventID": 3,
        "RecordId": str(uuid.uuid4()),
        "UtcTime": datetime.now(timezone.utc).isoformat(),
        "Computer": random.choice(HOSTS),
        "User": random.choice(USERS),
        "SourceIp": f"10.0.0.{random.randint(2, 250)}",
        "DestinationIp": f"185.220.{random.randint(0,255)}.{random.randint(2,250)}",
        "DestinationPort": random.choice([443, 8080, 4444, 53]),
        "Protocol": "tcp",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument("--bootstrap", default="localhost:9092")
    parser.add_argument("--delay", type=float, default=0.5, help="seconds between events")
    args = parser.parse_args()

    producer = KafkaProducer(
        bootstrap_servers=args.bootstrap,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
    )

    print(f"Producing {args.count} fake events to topic 'raw-logs' at {args.bootstrap}...")
    for i in range(args.count):
        event = make_process_event() if random.random() < 0.6 else make_network_event()
        producer.send("raw-logs", event)
        print(f"  [{i+1}/{args.count}] sent {event['EventID']=} host={event['Computer']}")
        time.sleep(args.delay)

    producer.flush()
    print("Done. Check OpenSearch index 'logs-normalized' or the normalization service logs.")


if __name__ == "__main__":
    main()
