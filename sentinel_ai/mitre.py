"""Defensive mapping from simulated detection families to MITRE ATT&CK context."""
from __future__ import annotations

import pandas as pd

MITRE_MAP = {
    "brute_force": {
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique": "Brute Force",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "port_scan": {
        "tactic": "Discovery",
        "technique_id": "T1046",
        "technique": "Network Service Discovery",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "dos": {
        "tactic": "Impact",
        "technique_id": "T1498",
        "technique": "Network Denial of Service",
        "url": "https://attack.mitre.org/techniques/T1498/",
    },
    "c2_beaconing": {
        "tactic": "Command and Control",
        "technique_id": "T1071.001",
        "technique": "Web Protocols",
        "url": "https://attack.mitre.org/techniques/T1071/001/",
    },
    "data_exfiltration": {
        "tactic": "Exfiltration",
        "technique_id": "T1041",
        "technique": "Exfiltration Over C2 Channel",
        "url": "https://attack.mitre.org/techniques/T1041/",
    },
}


def enrich_mitre(events: pd.DataFrame) -> pd.DataFrame:
    result = events.copy()
    for column in ["tactic", "technique_id", "technique", "technique_url"]:
        result[column] = result["predicted_family"].map(
            {key: value[column.replace("technique_url", "url")] for key, value in MITRE_MAP.items()}
        )
    result[["tactic", "technique_id", "technique", "technique_url"]] = result[
        ["tactic", "technique_id", "technique", "technique_url"]
    ].fillna("Unmapped / likely benign")
    return result
