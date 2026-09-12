"""
Maps Sigma rule ATT&CK tags (e.g. "attack.t1059.001") to real MITRE ATT&CK
technique metadata (name, URL, description).

attack_techniques.json is a small, curated extract - NOT the full MITRE
dataset (which is ~50MB of STIX data covering 858+ techniques). It was
generated once by pulling the real, current MITRE ATT&CK Enterprise STIX
bundle (https://github.com/mitre-attack/attack-stix-data) and extracting
only the technique IDs our Sigma rules actually reference. This keeps the
service lean while still being grounded in real, current MITRE data rather
than hand-typed technique names.

To add a new technique when a new rule is written: find its T-code in the
rule's tags, look it up at https://attack.mitre.org/techniques/<code>, and
add an entry here following the existing format. Re-running the same
extraction against a fresh attack-stix-data download is the more rigorous
way to do this at scale, but for the handful of techniques a small project
like this needs, manual lookup against the canonical source is fine.
"""

import json
import os
import re

_LOOKUP_PATH = os.path.join(os.path.dirname(__file__), "attack_techniques.json")

with open(_LOOKUP_PATH) as f:
    _TECHNIQUE_LOOKUP = json.load(f)

_TECHNIQUE_TAG_PATTERN = re.compile(r"^attack\.t(\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def get_technique_info(tag: str) -> dict | None:
    """
    Given a single Sigma tag string (e.g. "attack.t1059.001"), returns the
    real MITRE technique info if it's a technique tag we have data for, or
    None if the tag isn't a technique ID (e.g. "attack.execution" is a
    tactic, not a technique) or isn't in our curated lookup.
    """
    match = _TECHNIQUE_TAG_PATTERN.match(tag)
    if not match:
        return None
    technique_id = "T" + match.group(1)
    info = _TECHNIQUE_LOOKUP.get(technique_id)
    if info is None:
        return None
    return {"id": technique_id, **info}


def enrich_tags(tags: list[str]) -> list[dict]:
    """Returns MITRE technique info for every tag that resolves to one, skipping tactics."""
    results = []
    for tag in tags:
        info = get_technique_info(tag)
        if info:
            results.append(info)
    return results