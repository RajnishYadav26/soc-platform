"""
Risk scoring engine.

Deliberately a transparent, hand-written weighted formula - NOT a black-box
ML model. This is a considered design choice, not a limitation: a SOC
analyst needs to see WHY an alert scored high before acting on it (e.g.
isolating a host), and "the model said so" is not an acceptable answer in
that context. Every point in the final score traces back to a specific,
named factor in the returned breakdown.

The formula combines three genuinely independent signals, each already
proven to exist in this pipeline:
    1. The Sigma rule's own severity (from Phase 1)
    2. Process ancestry context (from Phase 2's graph)
    3. Network activity context (from Phase 2's graph)

Combining independent signals is the actual point of building a graph in
the first place - a flat detection (Phase 1 alone) can only ever say "this
one event matched a rule." This lets it say "this event matched a rule,
AND it has a suspicious parent chain, AND it has network activity" -
which is a meaningfully stronger basis for prioritization.

This is intentionally simple for a first version. A natural Phase 3+
upgrade (once there's a labeled outcome dataset to validate against) is
comparing this hand-tuned formula against a learned model (e.g. gradient
boosted trees) and reporting which does better - exactly the kind of
baseline-vs-ML comparison a research-quality project should have, per the
project's own design principles. Skipping straight to an ML risk score
without this baseline would be the actual mistake.
"""

SEVERITY_SCORES = {
    "critical": 80,
    "high": 60,
    "medium": 35,
    "low": 15,
    "unknown": 10,
}

# Substrings checked against ancestry command lines. Deliberately simple
# string matching, not regex/NLP - matches the "engineering quality over
# unnecessary sophistication" principle. Extend this list as new patterns
# are found in real data, the same way encoded_powershell_parent.yml's
# pattern was discovered from an actual Mordor record, not invented upfront.
SUSPICIOUS_COMMAND_MARKERS = [
    "-enc",
    "-encodedcommand",
    "downloadstring",
    "invoke-expression",
    "iex(",
    "frombase64string",
]

ANCESTRY_CHAIN_BONUS = 10
SUSPICIOUS_COMMAND_BONUS = 20
NETWORK_ACTIVITY_POINTS_PER_CONNECTION = 5
NETWORK_ACTIVITY_CAP = 20  # a chatty-but-benign process shouldn't dominate the score


def score_alert(severity: str, graph_context: dict) -> tuple[int, list[dict]]:
    """
    Returns (score, breakdown) where score is 0-100 and breakdown is an
    ordered list of {"factor": str, "points": int} dicts explaining exactly
    how the score was built - meant to be stored alongside the alert and
    shown directly to an analyst, not just logged.
    """
    breakdown = []

    base = SEVERITY_SCORES.get((severity or "unknown").lower(), SEVERITY_SCORES["unknown"])
    breakdown.append({"factor": f"base severity ({severity})", "points": base})
    score = base

    ancestry = graph_context.get("ancestry", [])

    if len(ancestry) > 1:
        breakdown.append({"factor": "process has a traceable parent chain", "points": ANCESTRY_CHAIN_BONUS})
        score += ANCESTRY_CHAIN_BONUS

    for node in ancestry:
        cmdline = (node.get("command_line") or "").lower()
        hits = [m for m in SUSPICIOUS_COMMAND_MARKERS if m in cmdline]
        if hits:
            name = (node.get("name") or "?").split("\\")[-1]
            breakdown.append({
                "factor": f"ancestor '{name}' command line contains suspicious marker(s): {hits}",
                "points": SUSPICIOUS_COMMAND_BONUS,
            })
            score += SUSPICIOUS_COMMAND_BONUS
            break  # count once even if multiple ancestors match, to avoid double-counting one payload

    network_activity = graph_context.get("network_activity", [])
    if network_activity:
        pts = min(len(network_activity) * NETWORK_ACTIVITY_POINTS_PER_CONNECTION, NETWORK_ACTIVITY_CAP)
        breakdown.append({
            "factor": f"{len(network_activity)} distinct network connection(s) observed",
            "points": pts,
        })
        score += pts

    score = max(0, min(score, 100))
    return score, breakdown