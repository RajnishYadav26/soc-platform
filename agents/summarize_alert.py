"""
LLM triage agent - Phase 4.

Deliberately a STANDALONE SCRIPT, not an always-running service like
normalization/detection/graph. Those three form the core pipeline and must
stay up; this doesn't need to, and making it a required always-on container
would mean the whole stack breaks for anyone without an API key configured.
Run it manually against any alert whenever you want an LLM-generated
triage summary.

Uses Google's Gemini API (free tier - no credit card required, ~1,500
requests/day on Flash models as of 2026). Swap to a different provider by
changing call_llm() and the API key/URL constants below; the rest of the
script (fetching alerts, building the prompt, write-back) is provider-
agnostic.

Does exactly three narrow, well-defined jobs - resisting the urge to make
this "autonomous" (per the project's own design principles):
    1. Summarize the alert into a human-readable narrative
    2. Justify the ATT&CK technique mapping in plain language
    3. Suggest ONE playbook action from a fixed, small list - never execute
       anything. A human analyst approves or rejects the suggestion; this
       script has no ability to act on its own recommendation.

Every fact in the prompt comes directly from the alert document already
built by the detection/graph/risk pipeline (Phases 1-3) - this script adds
no new data of its own, only narrates what's already been computed and
verified elsewhere. If the LLM's summary contradicts the structured data
alongside it, trust the structured data; the summary is a convenience, not
a new source of truth.

Setup:
    pip install requests
    Get a free API key at https://aistudio.google.com (no credit card needed)
    export GEMINI_API_KEY=AIza...

Usage:
    python agents/summarize_alert.py                    # summarizes the most recent alert
    python agents/summarize_alert.py --alert-id <id>     # summarizes a specific alert
"""

import argparse
import json
import os
import sys

import requests

OPENSEARCH_HOST = os.getenv("OPENSEARCH_HOST", "http://localhost:9200")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.6-flash")  # free tier model; check https://ai.google.dev/gemini-api/docs/models if this changes
GEMINI_API_URL = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"

# Fixed playbook library - the LLM must pick exactly one of these, never invent
# its own action. This is what keeps "suggest a response" safely bounded rather
# than open-ended: the analyst reviewing the suggestion knows the full space of
# possible outputs ahead of time.
PLAYBOOK_ACTIONS = [
    "isolate_host",       # disconnect the affected host from the network
    "disable_account",    # disable the user account involved
    "block_indicator",    # block an IP/domain/hash at the firewall or EDR
    "monitor_only",       # not enough evidence yet to act; keep watching
    "escalate_to_analyst",  # ambiguous or high-stakes; needs human judgment before any action
]


def fetch_alert(alert_id: str | None) -> dict:
    if alert_id:
        resp = requests.get(f"{OPENSEARCH_HOST}/alerts/_doc/{alert_id}")
        resp.raise_for_status()
        return resp.json()["_source"]

    resp = requests.get(
        f"{OPENSEARCH_HOST}/alerts/_search",
        params={"sort": "detected_at:desc", "size": 1},
    )
    resp.raise_for_status()
    hits = resp.json()["hits"]["hits"]
    if not hits:
        raise RuntimeError("No alerts found in the 'alerts' index. Run the detection pipeline first.")
    return hits[0]["_source"]


def build_prompt(alert: dict) -> str:
    ancestry_lines = []
    for node in alert.get("graph_context", {}).get("ancestry", []):
        name = (node.get("name") or "?").split("\\")[-1]
        cmd = (node.get("command_line") or "")[:200]
        ancestry_lines.append(f"  depth {node.get('depth')}: {name} | command_line: {cmd}")
    ancestry_block = "\n".join(ancestry_lines) or "  (no ancestry data available)"

    net = alert.get("graph_context", {}).get("network_activity", [])
    net_block = "\n".join(
        f"  -> {n.get('destination_ip')}:{n.get('port')} ({n.get('protocol')})" for n in net
    ) or "  (no network activity observed)"

    techniques = alert.get("mitre_techniques", [])
    tech_block = "\n".join(
        f"  {t['id']} - {t['name']}: {t['short_description']}" for t in techniques
    ) or "  (no technique mapping available)"

    risk_block = "\n".join(f"  +{b['points']}: {b['factor']}" for b in alert.get("risk_breakdown", []))

    return f"""ALERT: {alert['rule_title']} (severity: {alert['severity']}, risk score: {alert['risk_score']}/100)

RISK SCORE BREAKDOWN:
{risk_block}

PROCESS ANCESTRY (from graph, depth 0 = the alerted process itself):
{ancestry_block}

NETWORK ACTIVITY:
{net_block}

MITRE ATT&CK TECHNIQUES MATCHED:
{tech_block}
"""


def call_llm(prompt: str) -> dict:
    if not GEMINI_API_KEY:
        raise RuntimeError("GEMINI_API_KEY environment variable is not set.")

    system_prompt = f"""You are a SOC triage assistant. You are given a structured security alert and must respond with ONLY a JSON object (no other text, no markdown code fences) with these exact keys:

- "summary": 2-3 plain-English sentences describing what happened, based ONLY on the data given. Do not invent facts not present in the alert.
- "attack_mapping_justification": 1-2 sentences explaining why the matched MITRE technique(s) fit this specific alert's evidence.
- "suggested_playbook": exactly one of {PLAYBOOK_ACTIONS}
- "playbook_justification": 1 sentence explaining why that specific action, not another one from the list.

Ground every claim in the provided data. If evidence is thin (e.g. no network activity, single-hop ancestry), say so explicitly rather than overstating confidence."""

    response = requests.post(
        f"{GEMINI_API_URL}?key={GEMINI_API_KEY}",
        headers={"content-type": "application/json"},
        json={
            "contents": [{"parts": [{"text": prompt}]}],
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "generationConfig": {
                "maxOutputTokens": 2048,  # generous budget - this model spends real tokens on internal "thinking" (confirmed ~100+ tokens even for trivial prompts) before writing the visible answer, on top of the actual JSON output
            },
        },        
        
        timeout=30,
    )
    if response.status_code != 200:
        print("--- API error response ---")
        print(response.text)
    response.raise_for_status()
    data = response.json()
    text = data["candidates"][0]["content"]["parts"][0]["text"]

    # Gemini sometimes wraps JSON in markdown code fences despite instructions - strip them defensively
    text = text.strip()
    if text.startswith("```"):
        text = text.split("```")[1]
        if text.startswith("json"):
            text = text[4:]
        text = text.strip()

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"raw_response": text, "parse_error": True}


def write_back(alert_doc_id: str, llm_analysis: dict) -> None:
    requests.post(
        f"{OPENSEARCH_HOST}/alerts/_update/{alert_doc_id}",
        json={"doc": {"llm_analysis": llm_analysis}},
    ).raise_for_status()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--alert-id", default=None, help="OpenSearch _id of the alert to summarize; defaults to the most recent alert")
    parser.add_argument("--no-write-back", action="store_true", help="Print the result but don't save it back to OpenSearch")
    args = parser.parse_args()

    if args.alert_id:
        alert = fetch_alert(args.alert_id)
        doc_id = args.alert_id
    else:
        resp = requests.get(f"{OPENSEARCH_HOST}/alerts/_search", params={"sort": "detected_at:desc", "size": 1})
        resp.raise_for_status()
        hits = resp.json()["hits"]["hits"]
        if not hits:
            print("No alerts found. Run the detection pipeline first.", file=sys.stderr)
            sys.exit(1)
        alert = hits[0]["_source"]
        doc_id = hits[0]["_id"]

    print(f"Summarizing alert {doc_id}: {alert['rule_title']}\n")

    prompt = build_prompt(alert)
    print("--- Prompt sent to LLM ---")
    print(prompt)

    print("--- Calling LLM ---")
    result = call_llm(prompt)
    print(json.dumps(result, indent=2))

    if not args.no_write_back and not result.get("parse_error"):
        write_back(doc_id, result)
        print(f"\nSaved to alert {doc_id} as 'llm_analysis'.")


if __name__ == "__main__":
    main()