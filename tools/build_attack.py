#!/usr/bin/env python3
"""Validate the ARTEX ATT&CK mapping and build the Navigator layer and Markdown table.

Usage:
    python3 tools/build_attack.py <enterprise-attack.json> <attack-version>

The mapping targets the ATT&CK release loaded by Wazuh 4.14.10: the file
ruleset/mitre/enterprise-attack.json of wazuh/wazuh tag v4.14.10, which is
byte-identical to MITRE's own release (ATT&CK v13.1, STIX 2.0):
https://github.com/mitre/cti/blob/ATT%26CK-v13.1/enterprise-attack/enterprise-attack.json
That bundle has no x-mitre-collection object, so the version is passed as
<attack-version> (for example 13.1).

Inputs:  attack/mapeamento-attack.csv
Outputs: attack/artex-navigator-layer.json, attack/mapeamento-attack.md
Exit code 1 if any technique is unknown, revoked or deprecated.
"""
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAPPING = ROOT / "attack" / "mapeamento-attack.csv"
LAYER = ROOT / "attack" / "artex-navigator-layer.json"
TABLE = ROOT / "attack" / "mapeamento-attack.md"

SOURCES = {
    "FBI": "FBI FLASH-20261113-001 (13/11/2026)",
    "MS-1021": "Microsoft, Storm-0940 e ConnectWise (21/10/2026)",
    "MS-1125": "Microsoft, What defenders need to know about ARTEX (25/11/2026)",
    "CS-KR": "CrowdStrike, campanha contra finanças da Coreia do Sul (07/10/2026)",
    "CS-VP": "CrowdStrike, VAPOR PANDA (out/2026)",
    "HUN": "Huntress, Vendor credential enables unauthorized access (out/2026)",
}

TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "stealth", "defense-impairment",
    "credential-access", "discovery", "lateral-movement", "collection",
    "command-and-control", "exfiltration", "impact",
]


def load_attack(path):
    bundle = json.load(open(path, encoding="utf-8"))
    techniques, tactics, version = {}, {}, None
    for obj in bundle["objects"]:
        kind = obj.get("type")
        if kind == "x-mitre-collection":
            version = obj.get("x_mitre_version")
        elif kind == "x-mitre-tactic":
            tactics[obj["x_mitre_shortname"]] = obj["name"]
        elif kind == "attack-pattern":
            refs = [r for r in obj.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"]
            if not refs:
                continue
            techniques[refs[0]["external_id"]] = {
                "name": obj["name"],
                "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])],
                "invalid": obj.get("revoked", False) or obj.get("x_mitre_deprecated", False),
            }
    return techniques, tactics, version


def full_name(tid, techniques):
    name = techniques[tid]["name"]
    if "." in tid:
        return f"{techniques[tid.split('.')[0]]['name']}: {name}"
    return name


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    techniques, tactics, bundle_version = load_attack(sys.argv[1])
    version = sys.argv[2]
    if bundle_version and bundle_version != version:
        sys.exit(f"Bundle declares ATT&CK {bundle_version}, not {version}")
    rows = list(csv.DictReader(open(MAPPING, encoding="utf-8")))

    errors = []
    for row in rows:
        tid = row["technique_id"]
        if tid not in techniques:
            errors.append(f"{tid}: not found in ATT&CK {version}")
        elif techniques[tid]["invalid"]:
            errors.append(f"{tid}: revoked or deprecated in ATT&CK {version}")
        for src in row["sources"].split(";"):
            if src not in SOURCES:
                errors.append(f"{tid}: unknown source code {src}")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        sys.exit(1)

    layer = {
        "name": "ARTEX - técnicas observadas em campanhas reais",
        "versions": {"attack": version.split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Técnicas reportadas por FBI, Microsoft, CrowdStrike e Huntress em intrusões com ARTEX (ago-nov/2026), em ATT&CK v{version} (versão carregada pelo Wazuh 4.14.10). Score = número de fontes que citam a técnica.",
        "techniques": [],
        "gradient": {"colors": ["#fde0dd", "#c51b8a"], "minValue": 1, "maxValue": 4},
        "legendItems": [],
        "showTacticRowBackground": True,
        "selectTechniquesAcrossTactics": True,
    }
    for row in rows:
        srcs = row["sources"].split(";")
        layer["techniques"].append({
            "techniqueID": row["technique_id"],
            "score": len(srcs),
            "comment": f"{row['observed_activity_ptbr']} | Fontes: {', '.join(srcs)}"
                       + (f" | ID na fonte: {row['source_technique_id']}" if row["source_technique_id"] else ""),
            "enabled": True,
            "showSubtechniques": True,
        })
    LAYER.write_text(json.dumps(layer, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    by_tactic = {}
    for row in rows:
        for tac in techniques[row["technique_id"]]["tactics"]:
            by_tactic.setdefault(tac, []).append(row)

    out = [
        "# Mapeamento MITRE ATT&CK do ARTEX",
        "",
        f"Validado contra MITRE ATT&CK Enterprise v{version}, a versão carregada pelo Wazuh 4.14.10 "
        "(`ruleset/mitre/enterprise-attack.json`, idêntico ao release oficial `mitre/cti` ATT&CK-v13.1). "
        "Gerado por `tools/build_attack.py` a partir de `mapeamento-attack.csv`. "
        "Técnicas com mais de uma tática aparecem em cada tática. "
        "A coluna 'ID na fonte' mostra o ID citado pela fonte quando ele não existe na v13.1 "
        "e foi substituído pelo equivalente disponível.",
        "",
        "Códigos de fonte:",
        "",
    ]
    out += [f"- `{code}`: {desc}" for code, desc in SOURCES.items()]
    for tac in TACTIC_ORDER:
        if tac not in by_tactic:
            continue
        out += ["", f"## {tactics[tac]}", "",
                "| ID | Técnica | Atividade observada | Fontes | ID na fonte |", "|---|---|---|---|---|"]
        for row in sorted(by_tactic[tac], key=lambda r: r["technique_id"]):
            tid = row["technique_id"]
            url = "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"
            out.append(f"| [{tid}]({url}) | {full_name(tid, techniques)} | "
                       f"{row['observed_activity_ptbr']} | {row['sources'].replace(';', ', ')} | "
                       f"{row['source_technique_id'] or '-'} |")
    TABLE.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"OK: {len(rows)} techniques validated against ATT&CK {version}")


if __name__ == "__main__":
    main()
