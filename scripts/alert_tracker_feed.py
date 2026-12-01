#!/usr/bin/env python3
"""Build the machine-readable Cyber-Threat.net Alert Tracker feed.

Writes three files to --out (default: feed-build/):
  alert-tracker.json        one row per Alert, plus feed metadata
  alert-tracker.csv         the same rows, flattened (lists joined with "; ")
  alert-tracker.stix.json   a STIX 2.1 bundle (identity, licence marking,
                            one vulnerability per CVE, one report per Alert)
and qa.json (checks for the editors; not published).

Live sources only, read at run time:
  * Alert posts and their ct_alert_* fields: WordPress REST API,
    https://cyber-threat.net/wp-json/wp/v2/posts (category "alert")
  * Severity label exactly as shown on https://cyber-threat.net/alert-tracker/
  * CISA Known Exploited Vulnerabilities catalogue (JSON feed)
  * Hunt Lab packs: this repository (hunts/*/*/README.md, cve-context.yaml)

Rules: a field we have no source for stays blank (empty string in CSV,
null or [] in JSON). Nothing is inferred from article prose except the
documented exploited-status text rule (see feed/README.md).

Usage:
  python scripts/alert_tracker_feed.py [--out DIR] [--previous DIR]
  python scripts/alert_tracker_feed.py --fixtures DIR --out DIR   (offline, for tests)

--previous DIR: if the rows are unchanged since the feed in DIR, generated_at
and the CSV and STIX files are kept as they are. last_checked is set to now
so the published JSON shows the feed was checked, even when the rows did not
change.

Exit codes: 0 ok, 2 a live source failed (nothing written), 4 output failed validation.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import io
import json
import re
import shutil
import sys
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

import yaml

SITE = "https://cyber-threat.net"
REST = SITE + "/wp-json/wp/v2"
TRACKER_PAGE = SITE + "/alert-tracker/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
REPO_URL = "https://github.com/CyberThreatNet/hunt-lab"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/131.0.0.0 Safari/537.36")
SCHEMA_VERSION = "1.1"
LICENCE = "CC BY 4.0"
LICENCE_URL = "https://creativecommons.org/licenses/by/4.0/"
ATTRIBUTION = ("Source: Cyber-Threat.net Alert Tracker (https://cyber-threat.net/alert-tracker/), "
               "licensed under CC BY 4.0.")
STIX_NS = uuid.UUID("5d0c8a7e-3f4b-5c1e-9a6d-2b7c1e0f4a11")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

CSV_COLUMNS = [
    "id", "alert_post_id", "title", "alert_url", "published_date", "last_updated",
    "cve_ids", "vendor_product", "kev_vendor", "kev_product", "severity", "severity_note",
    "status", "exploited", "exploited_sources", "in_kev", "kev_cves", "kev_date_added",
    "kev_due_date", "kev_ransomware_use", "kev_catalogue_version", "affected_versions",
    "fixed_versions", "hunt_pack_urls", "post_modified",
]

# Exploited-status text rule (documented in feed/README.md).
NEG_RE = re.compile(
    r"no (?:known |reported |confirmed |public )?(?:exploitation|attacks?|in[- ]the[- ]wild exploitation)"
    r"(?: (?:reported|seen|known|observed|confirmed))?"
    r"|not (?:been |yet )?(?:reported|known|seen|observed|confirmed)(?: as| to be)?(?: being)? exploited"
    r"|not (?:yet )?exploited|no evidence of (?:active )?exploitation"
    r"|exploitation (?:in the wild )?(?:is )?not (?:yet )?(?:confirmed|reported|seen|observed)",
    re.I)
POS_RE = re.compile(
    r"actively exploited|exploited in the wild|in[- ]the[- ]wild exploitation|under active attack"
    r"|exploited as zero[- ]?days?|zero[- ]?day exploitation|exploitation attempts"
    r"|active exploitation|active (?:malware |ransomware |espionage )?campaign|active unauthori[sz]ed access"
    r"|\bexploited\b",
    re.I)


# ---------------------------------------------------------------- helpers

def scrub(s):
    """House style: no em or en dashes in published text."""
    if s is None:
        return ""
    s = str(s)
    for ch in ("\u2014", "\u2013", "\u2012", "\u2212"):
        s = s.replace(ch, "-")
    return s.strip()


def clean_title(rendered):
    t = re.sub(r"<[^>]+>", "", rendered or "")
    return scrub(html.unescape(t))


def cves_from(text):
    seen, out = set(), []
    for m in CVE_RE.findall(text or ""):
        c = m.upper()
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def iso_z(wp_gmt):
    """WordPress *_gmt ('2026-11-30T16:31:00') to RFC 3339 UTC with milliseconds."""
    if not wp_gmt:
        return ""
    dt = datetime.strptime(wp_gmt[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def exploited_from_status(status):
    """True / False / None from the Alert status text (see feed/README.md)."""
    s = status or ""
    has_neg = bool(NEG_RE.search(s))
    stripped = NEG_RE.sub(" ", s)
    if POS_RE.search(stripped):
        return True
    if has_neg:
        return False
    return None


def http_get(url, accept="application/json", timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if r.status != 200:
            raise RuntimeError(f"HTTP {r.status} for {url}")
        return r.read(), dict(r.headers)


# ---------------------------------------------------------------- sources

def fetch_live():
    cats = json.loads(http_get(REST + "/categories?slug=alert&_fields=id,slug")[0])
    if not cats:
        raise RuntimeError("category 'alert' not found")
    cat_id = cats[0]["id"]
    posts, page = [], 1
    fields = "id,date_gmt,modified_gmt,link,title,meta,status"
    while True:
        url = f"{REST}/posts?categories={cat_id}&per_page=100&page={page}&orderby=date&order=desc&_fields={fields}"
        body, headers = http_get(url)
        batch = json.loads(body)
        posts.extend(batch)
        total_pages = int({k.lower(): v for k, v in headers.items()}.get("x-wp-totalpages", "1"))
        if page >= total_pages or not batch:
            break
        page += 1
    page_html = http_get(TRACKER_PAGE, accept="text/html")[0].decode("utf-8", "replace")
    kev = json.loads(http_get(KEV_URL)[0])
    return {"posts": posts, "tracker_html": page_html, "kev": kev,
            "alerts_source": f"{REST}/posts?categories={cat_id}"}


def load_fixtures(d):
    d = Path(d)
    return {"posts": json.loads((d / "posts.json").read_text(encoding="utf-8")),
            "tracker_html": (d / "alert-tracker.html").read_text(encoding="utf-8"),
            "kev": json.loads((d / "kev.json").read_text(encoding="utf-8")),
            "alerts_source": "fixtures"}


def tracker_page_severity(page_html):
    """Map Alert URL -> severity label as displayed in the live tracker table."""
    out = {}
    for row in re.findall(r"<tr data-status.*?</tr>", page_html, re.S):
        link = re.search(r'class="c-alert"><a href="([^"]+)"', row)
        sev = re.search(r'class="c-sev"[^>]*><span class="sev[^"]*">([^<]*)<', row)
        if link:
            out[html.unescape(link.group(1))] = scrub(html.unescape(sev.group(1))) if sev else ""
    return out


def hunt_packs(repo_root):
    """List Hunt Lab packs with their CVEs and the cyber-threat.net pages they link to."""
    root = Path(repo_root)
    readme = (root / "README.md").read_text(encoding="utf-8") if (root / "README.md").exists() else ""
    packs = []
    for d in sorted(p for p in (root / "hunts").glob("*/*") if p.is_dir()):
        rel = d.relative_to(root).as_posix()
        links = set()
        r = d / "README.md"
        if r.exists():
            links.update(re.findall(r"https://cyber-threat\.net/[A-Za-z0-9/_.-]+", r.read_text(encoding="utf-8")))
        for line in readme.splitlines():
            if f"({rel}/)" in line or f"({rel})" in line:
                links.update(re.findall(r"https://cyber-threat\.net/[A-Za-z0-9/_.-]+", line))
        cves = []
        ctx = d / "cve-context.yaml"
        if ctx.exists():
            data = yaml.safe_load(ctx.read_text(encoding="utf-8")) or {}
            cves = [c.get("cve", "").upper() for c in data.get("cves") or [] if c.get("cve")]
        packs.append({"name": d.name, "url": f"{REPO_URL}/tree/main/{rel}",
                      "links": {u.rstrip("/") + "/" for u in links}, "cves": set(cves)})
    return packs


# ---------------------------------------------------------------- build

def build_rows(src, packs):
    kev = src["kev"]
    kev_by_cve = {v["cveID"].upper(): v for v in kev.get("vulnerabilities", [])}
    kev_version = kev.get("catalogVersion", "")
    sev_by_url = tracker_page_severity(src["tracker_html"])
    rows, qa = [], {"severity_missing_on_page": [], "site_kev_differs_from_live_kev": [],
                    "no_cves": [], "no_last_updated": [], "page_rows": len(sev_by_url)}
    for p in src["posts"]:
        if p.get("status", "publish") != "publish":
            continue
        meta = p.get("meta") or {}
        url = p.get("link", "")
        cves = cves_from(meta.get("ct_alert_cves", ""))
        kev_entries = []
        for c in cves:
            v = kev_by_cve.get(c)
            kev_entries.append({
                "cve": c,
                "in_kev": bool(v),
                "date_added": v.get("dateAdded", "") if v else None,
                "due_date": v.get("dueDate", "") if v else None,
                "ransomware_use": v.get("knownRansomwareCampaignUse", "") if v else None,
                "vendor": scrub(v.get("vendorProject")) if v else None,
                "product": scrub(v.get("product")) if v else None,
            })
        listed = [k for k in kev_entries if k["in_kev"]]
        status = scrub(meta.get("ct_alert_status"))
        text_exploited = exploited_from_status(status)
        sources = []
        if listed:
            sources.append("cisa_kev")
        if text_exploited is True:
            sources.append("alert_status")
        exploited = True if sources else (False if text_exploited is False else None)
        matched = []
        for pk in packs:
            how = []
            if url.rstrip("/") + "/" in pk["links"]:
                how.append("link")
            if set(cves) & pk["cves"]:
                how.append("cve")
            if how:
                matched.append({"name": pk["name"], "url": pk["url"], "match": how})
        sev = sev_by_url.get(url)
        if sev is None:
            qa["severity_missing_on_page"].append(url)
        # QA only: does the CVE KEV state stored on the post match the live catalogue?
        for site in meta.get("ct_alert_kev_epss") or []:
            c = (site.get("cve") or "").upper()
            live = kev_by_cve.get(c)
            if c and bool(site.get("kev_listed")) != bool(live):
                qa["site_kev_differs_from_live_kev"].append(
                    {"alert_url": url, "cve": c, "site_kev_listed": bool(site.get("kev_listed")),
                     "site_catalogue": site.get("kev_catalog_version"), "live_kev_listed": bool(live),
                     "live_date_added": live.get("dateAdded") if live else None})
        if not cves:
            qa["no_cves"].append(url)
        if not meta.get("ct_alert_updated"):
            qa["no_last_updated"].append(url)
        vendors = sorted({k["vendor"] for k in listed if k["vendor"]})
        products = sorted({k["product"] for k in listed if k["product"]})
        rows.append({
            "id": f"ctnet-alert-{p['id']}",
            "alert_post_id": p["id"],
            "title": clean_title((p.get("title") or {}).get("rendered", "")),
            "alert_url": url,
            "published_date": (p.get("date_gmt") or "")[:10],
            "last_updated": scrub(meta.get("ct_alert_updated")),
            "post_modified": iso_z(p.get("modified_gmt")),
            "cve_ids": cves,
            "vendor_product": scrub(meta.get("ct_alert_vendor")),
            "kev_vendor": vendors,
            "kev_product": products,
            "severity": sev or "",
            "severity_note": scrub(meta.get("ct_alert_severity")),
            "status": status,
            "exploited": exploited,
            "exploited_sources": sources,
            "in_kev": bool(listed),
            "kev": kev_entries,
            "kev_date_added": min((k["date_added"] for k in listed), default=""),
            "kev_due_date": min((k["due_date"] for k in listed), default=""),
            "kev_ransomware_use": "Known" if any(k["ransomware_use"] == "Known" for k in listed)
                                  else ("Unknown" if listed else ""),
            "kev_catalogue_version": kev_version,
            "affected_versions": scrub(meta.get("ct_alert_affected_versions")),
            "fixed_versions": scrub(meta.get("ct_alert_fixed_versions")),
            "hunt_packs": matched,
        })
    rows.sort(key=lambda r: (r["published_date"], r["alert_post_id"]), reverse=True)
    return rows, qa


def rows_hash(rows):
    return hashlib.sha256(json.dumps(rows, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def build_feed(rows, src, generated_at, last_checked):
    kev = src["kev"]
    return {
        "feed": "Cyber-Threat.net Alert Tracker",
        "schema_version": SCHEMA_VERSION,
        "schema": f"{REPO_URL}/blob/main/feed/alert-tracker.schema.json",
        "documentation": f"{REPO_URL}/blob/main/feed/README.md",
        "publisher": "Cyber-Threat.net",
        "homepage": TRACKER_PAGE,
        "licence": LICENCE,
        "licence_url": LICENCE_URL,
        "attribution": ATTRIBUTION,
        "generated_at": generated_at,
        "last_checked": last_checked,
        "data_sha256": rows_hash(rows),
        "sources": {
            "alerts": src["alerts_source"],
            "tracker_page": TRACKER_PAGE,
            "cisa_kev": KEV_URL,
            "cisa_kev_catalogue_version": kev.get("catalogVersion", ""),
            "cisa_kev_date_released": kev.get("dateReleased", ""),
            "hunt_lab": REPO_URL,
        },
        "row_count": len(rows),
        "rows": rows,
    }


def to_csv(rows):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
    w.writeheader()
    for r in rows:
        listed = [k for k in r["kev"] if k["in_kev"]]
        w.writerow({
            "id": r["id"], "alert_post_id": r["alert_post_id"], "title": r["title"],
            "alert_url": r["alert_url"], "published_date": r["published_date"],
            "last_updated": r["last_updated"], "cve_ids": "; ".join(r["cve_ids"]),
            "vendor_product": r["vendor_product"], "kev_vendor": "; ".join(r["kev_vendor"]),
            "kev_product": "; ".join(r["kev_product"]), "severity": r["severity"],
            "severity_note": r["severity_note"], "status": r["status"],
            "exploited": {True: "yes", False: "no", None: ""}[r["exploited"]],
            "exploited_sources": "; ".join(r["exploited_sources"]),
            "in_kev": "yes" if r["in_kev"] else "no",
            "kev_cves": "; ".join(k["cve"] for k in listed),
            "kev_date_added": r["kev_date_added"], "kev_due_date": r["kev_due_date"],
            "kev_ransomware_use": r["kev_ransomware_use"],
            "kev_catalogue_version": r["kev_catalogue_version"],
            "affected_versions": r["affected_versions"], "fixed_versions": r["fixed_versions"],
            "hunt_pack_urls": "; ".join(h["url"] for h in r["hunt_packs"]),
            "post_modified": r["post_modified"],
        })
    return buf.getvalue()


def sid(kind, key):
    return f"{kind}--{uuid.uuid5(STIX_NS, f'{kind}:{key}')}"


def to_stix(feed, posts_by_id):
    ident = sid("identity", "cyber-threat.net")
    base_ts = "2026-10-01T00:00:00.000Z"
    marking = {
        "type": "marking-definition", "spec_version": "2.1", "id": sid("marking-definition", "cc-by-4.0"),
        "created": base_ts, "created_by_ref": ident, "name": "CC BY 4.0, Cyber-Threat.net",
        "definition_type": "statement",
        "definition": {"statement": f"{LICENCE} ({LICENCE_URL}). {ATTRIBUTION}"},
    }
    objects = [{
        "type": "identity", "spec_version": "2.1", "id": ident, "created": base_ts, "modified": base_ts,
        "name": "Cyber-Threat.net", "identity_class": "organization", "contact_information": SITE + "/",
        "object_marking_refs": [marking["id"]],
    }, marking]
    vulns = {}
    for r in feed["rows"]:
        post = posts_by_id[r["alert_post_id"]]
        created = iso_z(post.get("date_gmt"))
        modified = max(created, iso_z(post.get("modified_gmt")) or created)
        for c in r["cve_ids"]:
            v = vulns.get(c)
            if v is None or created < v["created"]:
                vulns[c] = {"created": created}
        refs = [{"source_name": "Cyber-Threat.net", "url": r["alert_url"], "description": "Alert"}]
        for h in r["hunt_packs"]:
            refs.append({"source_name": "Cyber-Threat.net Hunt Lab", "url": h["url"], "description": "Hunt pack"})
        labels = [f"severity:{r['severity'].lower()}"] if r["severity"] else []
        if r["exploited"] is True:
            labels.append("exploited")
        if r["in_kev"]:
            labels.append("cisa-kev")
        rep = {
            "type": "report", "spec_version": "2.1", "id": sid("report", r["alert_post_id"]),
            "created": created, "modified": modified, "created_by_ref": ident,
            "name": r["title"], "published": created,
            "report_types": ["vulnerability"] if r["cve_ids"] else ["threat-report"],
            "object_refs": [sid("vulnerability", c) for c in r["cve_ids"]] or [ident],
            "external_references": refs, "object_marking_refs": [marking["id"]],
        }
        desc = "; ".join(x for x in (r["vendor_product"], r["status"]) if x)
        if desc:
            rep["description"] = desc
        if labels:
            rep["labels"] = labels
        objects.append(rep)
    for c, v in sorted(vulns.items()):
        objects.append({
            "type": "vulnerability", "spec_version": "2.1", "id": sid("vulnerability", c),
            "created": v["created"], "modified": v["created"], "created_by_ref": ident, "name": c,
            "external_references": [{"source_name": "cve", "external_id": c},
                                    {"source_name": "nvd", "url": f"https://nvd.nist.gov/vuln/detail/{c}"}],
            "object_marking_refs": [marking["id"]],
        })
    return {"type": "bundle", "id": sid("bundle", feed["data_sha256"]), "objects": objects}


# ---------------------------------------------------------------- validation

def validate(out_dir, schema_path):
    """Return a list of problems with the files in out_dir (empty list = valid)."""
    problems = []
    out = Path(out_dir)
    feed = json.loads((out / "alert-tracker.json").read_text(encoding="utf-8"))
    try:
        import jsonschema
        jsonschema.Draft202012Validator(json.loads(Path(schema_path).read_text(encoding="utf-8"))).validate(feed)
    except ImportError:
        problems.append("jsonschema not installed")
    except Exception as e:  # jsonschema.ValidationError
        problems.append(f"schema: {getattr(e, 'message', e)} at {list(getattr(e, 'absolute_path', []))}")
    if feed["row_count"] != len(feed["rows"]):
        problems.append("row_count does not match rows")
    if feed["data_sha256"] != rows_hash(feed["rows"]):
        problems.append("data_sha256 does not match rows")
    ids = [r["id"] for r in feed["rows"]]
    if len(ids) != len(set(ids)):
        problems.append("duplicate row ids")
    for r in feed["rows"]:
        listed = [k for k in r["kev"] if k["in_kev"]]
        if r["in_kev"] != bool(listed):
            problems.append(f"{r['id']}: in_kev disagrees with kev entries")
        if bool(listed) != ("cisa_kev" in r["exploited_sources"]):
            problems.append(f"{r['id']}: cisa_kev source disagrees with kev entries")
        if not listed and (r["kev_date_added"] or r["kev_due_date"] or r["kev_ransomware_use"]):
            problems.append(f"{r['id']}: KEV dates set without a KEV listing")
        if [k["cve"] for k in r["kev"]] != r["cve_ids"]:
            problems.append(f"{r['id']}: kev entries do not match cve_ids")
        for k in r["kev"]:
            if not k["in_kev"] and any(k[f] is not None for f in ("date_added", "due_date", "ransomware_use", "vendor", "product")):
                problems.append(f"{r['id']}: {k['cve']} has KEV values but is not in KEV")
    for name in ("alert-tracker.json", "alert-tracker.csv", "alert-tracker.stix.json"):
        text = (out / name).read_text(encoding="utf-8")
        if "\u2014" in text or "\u2013" in text:
            problems.append(f"{name}: contains an em or en dash")
    rows = list(csv.DictReader(io.StringIO((out / "alert-tracker.csv").read_text(encoding="utf-8"))))
    if rows and list(rows[0].keys()) != CSV_COLUMNS:
        problems.append("csv columns differ from CSV_COLUMNS")
    if len(rows) != len(feed["rows"]):
        problems.append("csv row count differs from json")
    for c, j in zip(rows, feed["rows"]):
        if c["id"] != j["id"] or c["cve_ids"] != "; ".join(j["cve_ids"]):
            problems.append(f"csv row {c['id']} differs from json")
            break
    try:
        import stix2
        stix2.parse((out / "alert-tracker.stix.json").read_text(encoding="utf-8"), allow_custom=False)
    except ImportError:
        problems.append("stix2 not installed")
    except Exception as e:
        problems.append(f"stix: {e}")
    return problems


# ---------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="feed-build")
    ap.add_argument("--previous", help="directory holding the last published feed")
    ap.add_argument("--fixtures", help="read sources from this directory instead of the network")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--generated-at", help="override generated_at (tests)")
    a = ap.parse_args(argv)

    repo = Path(a.repo)
    try:
        src = load_fixtures(a.fixtures) if a.fixtures else fetch_live()
    except Exception as e:
        print(f"ERROR: a live source failed, nothing written: {e}", file=sys.stderr)
        return 2
    if not src["posts"] or not src["kev"].get("vulnerabilities"):
        print("ERROR: empty Alert list or KEV catalogue, nothing written", file=sys.stderr)
        return 2

    rows, qa = build_rows(src, hunt_packs(repo))
    if qa["severity_missing_on_page"] and len(qa["severity_missing_on_page"]) == len(rows):
        print("ERROR: no Alert rows found on the tracker page; page layout may have changed", file=sys.stderr)
        return 2
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    now = a.generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    prev = Path(a.previous) if a.previous else None
    if prev and (prev / "alert-tracker.json").exists():
        try:
            old = json.loads((prev / "alert-tracker.json").read_text(encoding="utf-8"))
            if old.get("data_sha256") == rows_hash(rows):
                old["last_checked"] = now
                old["schema_version"] = SCHEMA_VERSION
                (out / "alert-tracker.json").write_text(
                    json.dumps(old, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                for n in ("alert-tracker.csv", "alert-tracker.stix.json"):
                    if (prev / n).exists():
                        shutil.copy2(prev / n, out / n)
                (out / "qa.json").write_text(json.dumps(qa, indent=2) + "\n", encoding="utf-8")
                problems = validate(out, repo / "feed" / "alert-tracker.schema.json")
                if problems:
                    print("ERROR: feed failed validation:\n  " + "\n  ".join(problems[:50]), file=sys.stderr)
                    return 4
                print(
                    f"rows unchanged: {len(rows)} rows, data_sha256 {old['data_sha256'][:12]}, "
                    f"generated_at {old.get('generated_at')}, last_checked {now}"
                )
                return 0
        except Exception as e:
            print(f"note: could not compare with previous feed ({e}); writing fresh files")

    feed = build_feed(rows, src, now, now)
    posts_by_id = {p["id"]: p for p in src["posts"]}
    (out / "alert-tracker.json").write_text(json.dumps(feed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "alert-tracker.csv").write_text(to_csv(rows), encoding="utf-8")
    (out / "alert-tracker.stix.json").write_text(
        json.dumps(to_stix(feed, posts_by_id), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "qa.json").write_text(json.dumps(qa, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    problems = validate(out, repo / "feed" / "alert-tracker.schema.json")
    if problems:
        print("ERROR: feed failed validation:\n  " + "\n  ".join(problems[:50]), file=sys.stderr)
        return 4
    print(f"written: {len(rows)} rows to {out} (KEV catalogue {feed['sources']['cisa_kev_catalogue_version']}); "
          f"QA: {len(qa['site_kev_differs_from_live_kev'])} KEV differences, "
          f"{len(qa['severity_missing_on_page'])} rows missing on tracker page, "
          f"{len(qa['no_cves'])} rows without CVEs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
