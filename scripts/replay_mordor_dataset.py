"""
Replays a real Mordor/Security-Datasets JSON dataset onto the raw-logs Kafka
topic. Unlike scripts/produce_fake_logs.py, this pushes genuine adversary
emulation data (real Empire/Mimikatz sessions run against a lab Active
Directory environment) rather than synthetic fake events.

Usage:
    pip install kafka-python-ng
    python scripts/replay_mordor_dataset.py --file path/to/dataset.json --bootstrap localhost:9092
"""

import argparse
import json
import time

from kafka import KafkaProducer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True, help="Path to the extracted Mordor .json dataset file")
    parser.add_argument("--bootstrap", default="localhost:9092")
    parser.add_argument("--delay", type=float, default=0.01, help="seconds between events (real datasets are large)")
    parser.add_argument("--limit", type=int, default=None, help="only send the first N lines (for quick testing)")
    args = parser.parse_args()

    producer = KafkaProducer(
        bootstrap_servers=args.bootstrap,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
    )

    sent = 0
    skipped = 0
    print(f"Replaying {args.file} to topic 'raw-logs' at {args.bootstrap}...")

    with open(args.file, encoding="utf-8") as f:
        for i, line in enumerate(f):
            if args.limit and i >= args.limit:
                break
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue

            event["_source_type"] = "mordor"
            producer.send("raw-logs", event)
            sent += 1

            if sent % 500 == 0:
                print(f"  sent {sent} events so far...")
            if args.delay:
                time.sleep(args.delay)

    producer.flush()
    print(f"Done. Sent {sent} events, skipped {skipped} malformed lines.")
    print("Note: most events will be filtered out downstream by the normalization")
    print("service since only EventID 1 (process) and EventID 3 (network) are mapped.")


if __name__ == "__main__":
    main()