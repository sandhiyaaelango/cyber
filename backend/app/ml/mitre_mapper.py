import json, pathlib
from typing import Optional

_DB = None

def _load():
    global _DB
    if _DB is None:
        path = pathlib.Path(__file__).parent.parent.parent / "data" / "mitre_attack.json"
        _DB = json.loads(path.read_text())

def map_threat_to_mitre(threat_type: str) -> Optional[dict]:
    _load()
    threat_lower = threat_type.lower().replace(" ", "_")
    for technique in _DB:
        if any(kw in threat_lower for kw in technique["threat_keywords"]):
            return technique
    return None

def enrich_threat_with_mitre(threat_dict: dict) -> dict:
    mitre = map_threat_to_mitre(threat_dict.get("threat_type", ""))
    if mitre:
        threat_dict["mitre"] = {
            "technique_id": mitre["technique_id"],
            "technique_name": mitre["technique_name"],
            "tactic": mitre["tactic"],
            "mitigations": mitre["mitigations"],
            "detection_tips": mitre["detection_tips"]
        }
    return threat_dict

def get_mitre_summary(threats: list) -> dict:
    _load()
    tactic_counts = {}
    tech_counts = {}
    
    for t in threats:
        mitre = map_threat_to_mitre(t.get("threat_type", ""))
        if mitre:
            tactic = mitre["tactic"]
            tech_id = mitre["technique_id"]
            tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1
            tech_counts[tech_id] = tech_counts.get(tech_id, 0) + 1
            
    return {
        "by_tactic": tactic_counts,
        "by_technique": tech_counts
    }
