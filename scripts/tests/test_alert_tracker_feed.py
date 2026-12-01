#!/usr/bin/env python3
"""Offline tests for scripts/alert_tracker_feed.py.

Builds the feed from fixtures (a frozen sample of the live sources taken on
30 November 2026) and checks the output against feed/alert-tracker.schema.json,
the CSV and STIX outputs, the blank-not-guessed rules and the validator itself.
Needs: pyyaml, jsonschema, stix2.
"""
import csv
import io
import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import alert_tracker_feed as atf  # noqa: E402

FIX = ROOT / "scripts" / "tests" / "fixtures" / "alert_tracker_feed"
SCHEMA = ROOT / "feed" / "alert-tracker.schema.json"
GEN = "2026-11-30T23:00:00Z"
fails = 0


def check(cond, msg):
    global fails
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails += 1


def build(out, extra=()):
    return atf.main(["--fixtures", str(FIX), "--out", str(out), "--repo", str(ROOT), "--generated-at", GEN, *extra])


def row(feed, slug):
    return next(r for r in feed["rows"] if slug in r["alert_url"])


tmp = Path(tempfile.mkdtemp())
try:
    out = tmp / "a"
    check(build(out) == 0, "build from fixtures exits 0")
    check(atf.validate(out, SCHEMA) == [], "output passes schema and consistency checks")
    feed = json.loads((out / "alert-tracker.json").read_text(encoding="utf-8"))
    check(feed["row_count"] == 6, "6 published Alerts, draft skipped")
    check(feed["licence"] == "CC BY 4.0" and "Cyber-Threat.net" in feed["attribution"], "licence and attribution present")
    check(feed["generated_at"] == GEN, "generated_at as given")
    check(feed["last_checked"] == GEN, "last_checked matches generated_at on a fresh build")

    geo = row(feed, "geoserver-flaws-under-active-attack")
    check(geo["in_kev"] and geo["kev_date_added"] == "2026-11-27" and geo["kev_due_date"] == "2026-11-30",
          "GeoServer: KEV dates from the CISA catalogue")
    check(sorted(k["cve"] for k in geo["kev"] if k["in_kev"]) == ["CVE-2026-120705", "CVE-2026-129243"],
          "GeoServer: only the two KEV listed CVEs are marked in KEV")
    check(all(k["date_added"] is None for k in geo["kev"] if not k["in_kev"]), "GeoServer: unlisted CVEs keep null KEV dates")
    check(geo["exploited"] is True and "cisa_kev" in geo["exploited_sources"], "GeoServer: exploited via KEV")

    dig = row(feed, "digit-core-sql-injection")
    check(dig["exploited"] is False and dig["exploited_sources"] == [], "DIGIT: not exploited per Alert status")
    check(dig["kev_date_added"] == "" and dig["kev_due_date"] == "" and dig["kev_ransomware_use"] == "",
          "DIGIT: KEV fields blank, not guessed")
    check(dig["severity"] == "Critical", "DIGIT: severity label as shown on the tracker page")

    az = row(feed, "azure-api-management")
    check(az["cve_ids"] == [] and az["kev"] == [] and not az["in_kev"], "Azure APIM: no CVEs, no KEV")
    for r in feed["rows"]:
        if r["affected_versions"] or r["fixed_versions"]:
            check(False, f"{r['id']}: versions must stay blank until WordPress has structured fields")
            break
    else:
        check(True, "affected and fixed versions blank (no structured source yet)")

    ngx = row(feed, "nginx-http2-cve-2026-123007")
    check(any(h["name"] == "2026-11-19-nginx-http2-cve-2026-123007-123633" for h in ngx["hunt_packs"]),
          "NGINX: linked to its Hunt Lab pack")

    nable = row(feed, "n-able-n-central")
    check(nable["in_kev"], "N-able: live KEV wins over the stale KEV state stored on the post")
    qa = json.loads((out / "qa.json").read_text(encoding="utf-8"))
    check(any(d["cve"] == "CVE-2026-90436" for d in qa["site_kev_differs_from_live_kev"]), "QA lists the stale post KEV state")

    rows = list(csv.DictReader(io.StringIO((out / "alert-tracker.csv").read_text(encoding="utf-8"))))
    check(list(rows[0].keys()) == atf.CSV_COLUMNS and len(rows) == 6, "CSV header and row count")
    g = next(r for r in rows if "geoserver" in r["alert_url"])
    check(g["in_kev"] == "yes" and g["kev_cves"] == "CVE-2026-120705; CVE-2026-129243", "CSV flattens KEV CVEs")

    bundle = json.loads((out / "alert-tracker.stix.json").read_text(encoding="utf-8"))
    types = [o["type"] for o in bundle["objects"]]
    check(types.count("report") == 6, "STIX: one report per Alert")
    check(types.count("vulnerability") == len({c for r in feed["rows"] for c in r["cve_ids"]}), "STIX: one vulnerability per CVE")
    check(types.count("marking-definition") == 1, "STIX: licence marking present")

    # Deterministic: same input, same files.
    out2 = tmp / "b"
    build(out2)
    same = all((out / n).read_bytes() == (out2 / n).read_bytes()
               for n in ("alert-tracker.json", "alert-tracker.csv", "alert-tracker.stix.json"))
    check(same, "deterministic output")

    # Unchanged rows keep generated_at and the CSV/STIX files; last_checked advances.
    out3 = tmp / "c"
    later = "2026-12-01T05:00:00Z"
    atf.main(["--fixtures", str(FIX), "--out", str(out3), "--repo", str(ROOT),
              "--generated-at", later, "--previous", str(out)])
    prev = json.loads((out3 / "alert-tracker.json").read_text())
    check(prev["generated_at"] == GEN, "--previous keeps generated_at when rows are unchanged")
    check(prev["last_checked"] == later, "--previous advances last_checked when rows are unchanged")
    check((out3 / "alert-tracker.csv").read_bytes() == (out / "alert-tracker.csv").read_bytes(),
          "--previous leaves CSV unchanged when rows are unchanged")
    check((out3 / "alert-tracker.stix.json").read_bytes() == (out / "alert-tracker.stix.json").read_bytes(),
          "--previous leaves STIX unchanged when rows are unchanged")

    # Exploited-status text rule.
    cases = {
        "Actively exploited": True, "Exploited in the wild (Drupal)": True,
        "Patch available. Not known to be exploited.": False, "No exploitation reported.": False,
        "Exploitation in the wild not confirmed (14 November 2026).": False,
        "No attacks reported. Not in CISA KEV.": False, "Patch available": None, "Active review": None,
        "": None, "Active malware campaign": True, "Exploitation attempts observed": True,
        "Critical, not yet seen exploited. Patch available.": False,
    }
    bad = {k: atf.exploited_from_status(k) for k, v in cases.items() if atf.exploited_from_status(k) is not v}
    check(not bad, f"exploited text rule {bad if bad else ''}")

    # The validator must catch broken output.
    t = tmp / "t"
    shutil.copytree(out, t)
    f = json.loads((t / "alert-tracker.json").read_text())
    r0 = next(r for r in f["rows"] if not r["in_kev"])
    r0["kev_date_added"] = "2026-11-01"
    f["data_sha256"] = atf.rows_hash(f["rows"])
    (t / "alert-tracker.json").write_text(json.dumps(f))
    check(any("KEV dates set without" in p for p in atf.validate(t, SCHEMA)), "validator rejects KEV date without listing")
    (t / "alert-tracker.csv").write_text((out / "alert-tracker.csv").read_text().replace("Critical", "Critical \u2014 x", 1))
    check(any("dash" in p for p in atf.validate(t, SCHEMA)), "validator rejects em dash")

    # A missing source writes nothing.
    empty = tmp / "empty"
    empty.mkdir()
    (empty / "posts.json").write_text("[]")
    (empty / "alert-tracker.html").write_text("")
    (empty / "kev.json").write_text("{}")
    out4 = tmp / "d"
    rc = atf.main(["--fixtures", str(empty), "--out", str(out4), "--repo", str(ROOT)])
    check(rc == 2 and not out4.exists(), "empty source exits 2 and writes nothing")
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{fails} failure(s)")
sys.exit(1 if fails else 0)
