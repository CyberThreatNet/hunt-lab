#!/usr/bin/env python3
"""Map Hunt Lab Sigma rules to MITRE ATT&CK techniques.

Reads every Sigma rule under hunts/*/*/ (any .yml with a logsource and a
detection block), takes its attack.tNNNN tags, and writes:

  attack/coverage.json   technique -> rules and hunt packs, plus pack -> techniques
  attack/README.md       the same as tables, grouped by tactic

Technique names and tactics come from attack/attack-techniques.json, a
compact copy of the MITRE ATT&CK Enterprise STIX bundle. Refresh it with
--refresh-techniques (needs network). Nothing is inferred: a pack with no
attack.t tags simply has no techniques.

Usage:
  python scripts/attack_coverage.py            write the files
  python scripts/attack_coverage.py --check    exit 1 if the files are stale or a tag
                                               is not a current ATT&CK technique
  python scripts/attack_coverage.py --refresh-techniques
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
REPO_URL = "https://github.com/CyberThreatNet/hunt-lab"
TECH_FILE = ROOT / "attack" / "attack-techniques.json"
OUT_JSON = ROOT / "attack" / "coverage.json"
OUT_MD = ROOT / "attack" / "README.md"
STIX_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
            "master/enterprise-attack/enterprise-attack.json")
TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)
SITE_RE = re.compile(r"https://cyber-threat\.net/[A-Za-z0-9/_.-]+")
TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact",
]


def technique_url(tid):
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def refresh_techniques():
    with urllib.request.urlopen(STIX_URL, timeout=120) as r:
        bundle = json.load(r)
    tactics, techs, version = {}, {}, None
    for o in bundle["objects"]:
        if o["type"] == "x-mitre-collection":
            version = o.get("x_mitre_version")
        elif o["type"] == "x-mitre-tactic":
            tactics[o["x_mitre_shortname"]] = [o["external_references"][0]["external_id"], o["name"]]
        elif o["type"] == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            ext = [x for x in o["external_references"] if x.get("source_name") == "mitre-attack"][0]
            techs[ext["external_id"]] = {
                "name": o["name"],
                "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])
                            if p["kill_chain_name"] == "mitre-attack"],
            }
    out = {
        "source": "MITRE ATT&CK Enterprise, STIX 2.1 bundle from https://github.com/mitre-attack/attack-stix-data",
        "attack_version": version,
        "notice": ("ATT&CK is a registered trademark of The MITRE Corporation. Technique names and IDs "
                   "are reproduced under the ATT&CK Terms of Use: "
                   "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"),
        "tactics": tactics,
        "techniques": dict(sorted(techs.items())),
    }
    TECH_FILE.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"techniques: ATT&CK v{version}, {len(techs)} techniques")


def pack_title(d):
    r = d / "README.md"
    if r.exists():
        for line in r.read_text(encoding="utf-8").splitlines():
            if line.startswith("# "):
                return line[2:].strip().removeprefix("Hunt: ").strip()
    return d.name


def pack_writeups(d):
    r = d / "README.md"
    if not r.exists():
        return []
    return sorted({u.rstrip("/") + "/" for u in SITE_RE.findall(r.read_text(encoding="utf-8"))})


def load_rules():
    rules = []
    for f in sorted(ROOT.glob("hunts/*/*/*.yml")):
        try:
            doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict) or "logsource" not in doc or "detection" not in doc:
            continue
        tags = [str(t) for t in doc.get("tags") or []]
        techs = sorted({m.group(1).upper() for t in tags if (m := TAG_RE.match(t))})
        cves = sorted({t[4:].upper() for t in tags if t.lower().startswith("cve.")})
        rules.append({
            "file": f.relative_to(ROOT).as_posix(),
            "pack": f.parent.relative_to(ROOT).as_posix(),
            "title": str(doc.get("title", f.stem)),
            "level": str(doc.get("level", "")),
            "techniques": techs,
            "cves": ["CVE-" + c for c in cves],
        })
    return rules


def build():
    tech = json.loads(TECH_FILE.read_text(encoding="utf-8"))
    rules = load_rules()
    unknown = sorted({t for r in rules for t in r["techniques"] if t not in tech["techniques"]})
    packs = {}
    for r in rules:
        p = packs.setdefault(r["pack"], {
            "pack": r["pack"], "url": f"{REPO_URL}/tree/main/{r['pack']}",
            "title": pack_title(ROOT / r["pack"]), "writeups": pack_writeups(ROOT / r["pack"]),
            "techniques": set(), "rules": 0})
        p["techniques"].update(r["techniques"])
        p["rules"] += 1
    by_tech = {}
    for r in rules:
        for t in r["techniques"]:
            e = by_tech.setdefault(t, {
                "id": t,
                "name": tech["techniques"].get(t, {}).get("name", ""),
                "url": technique_url(t),
                "tactics": tech["techniques"].get(t, {}).get("tactics", []),
                "rules": [], "packs": set()})
            e["rules"].append({"file": r["file"], "title": r["title"],
                               "url": f"{REPO_URL}/blob/main/{r['file']}"})
            e["packs"].add(r["pack"])
    techniques = []
    for t in sorted(by_tech):
        e = by_tech[t]
        e["packs"] = sorted(e["packs"])
        techniques.append(e)
    pack_list = []
    for k in sorted(packs):
        p = packs[k]
        p["techniques"] = sorted(p["techniques"])
        pack_list.append(p)
    data = {
        "generated_from": "Sigma rule tags in hunts/*/*/*.yml",
        "attack_version": tech["attack_version"],
        "attack_notice": tech["notice"],
        "rule_count": len(rules),
        "rules_with_techniques": sum(1 for r in rules if r["techniques"]),
        "pack_count": len(pack_list),
        "technique_count": len(techniques),
        "techniques": techniques,
        "packs": pack_list,
    }
    return data, unknown, tech


def render_md(data, tech):
    lines = [
        "# ATT&CK coverage",
        "",
        "Which MITRE ATT&CK techniques the Hunt Lab Sigma rules cover, taken from each rule's "
        "`attack.t` tags. Generated by `scripts/attack_coverage.py`; do not edit by hand.",
        "",
        f"ATT&CK Enterprise v{data['attack_version']}. {data['rule_count']} Sigma rules in "
        f"{data['pack_count']} hunt packs; {data['rules_with_techniques']} rules carry technique tags, "
        f"covering {data['technique_count']} techniques and sub-techniques.",
        "",
        "Coverage means at least one experimental rule exists. It does not mean the rule has been "
        "tested against your data. Check each rule's status and false positives before you rely on it.",
        "",
        "Machine-readable copy: [`coverage.json`](coverage.json).",
        "",
    ]
    for tac in TACTIC_ORDER:
        rows = [t for t in data["techniques"] if tac in t["tactics"]]
        if not rows:
            continue
        tid, tname = tech["tactics"].get(tac, ["", tac])
        lines += [f"## {tname} ({tid})", "", "| Technique | Name | Rules | Hunt packs |", "|---|---|---|---|"]
        for t in rows:
            packs = ", ".join(f"[{p.split('/')[-1]}](../{p}/)" for p in t["packs"])
            lines.append(f"| [{t['id']}]({t['url']}) | {t['name']} | {len(t['rules'])} | {packs} |")
        lines.append("")
    lines += ["## Packs without a tagged Sigma rule", ""]
    untagged = sorted({p.as_posix() for p in (ROOT / "hunts").glob("*/*") if p.is_dir()}
                      - {str(ROOT / p["pack"]) for p in data["packs"] if p["techniques"]})
    if untagged:
        for p in untagged:
            rel = Path(p).relative_to(ROOT).as_posix()
            lines.append(f"- [{rel.split('/')[-1]}](../{rel}/)")
    else:
        lines.append("None.")
    lines += ["", data["attack_notice"], ""]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--refresh-techniques", action="store_true")
    a = ap.parse_args(argv)
    if a.refresh_techniques:
        refresh_techniques()
    data, unknown, tech = build()
    js = json.dumps(data, indent=1, ensure_ascii=False) + "\n"
    md = render_md(data, tech)
    if unknown:
        print("Tags that are not current ATT&CK techniques: " + ", ".join(unknown))
    if a.check:
        stale = []
        if not OUT_JSON.exists() or OUT_JSON.read_text(encoding="utf-8") != js:
            stale.append(OUT_JSON.name)
        if not OUT_MD.exists() or OUT_MD.read_text(encoding="utf-8") != md:
            stale.append(OUT_MD.name)
        if stale:
            print("Out of date: " + ", ".join(stale) + ". Run python scripts/attack_coverage.py")
        ok = not stale and not unknown
        print("attack coverage: " + ("ok" if ok else "FAIL"))
        return 0 if ok else 1
    OUT_JSON.write_text(js, encoding="utf-8")
    OUT_MD.write_text(md, encoding="utf-8")
    print(f"written: {data['technique_count']} techniques, {data['rule_count']} rules, {data['pack_count']} packs")
    return 1 if unknown else 0


if __name__ == "__main__":
    sys.exit(main())
