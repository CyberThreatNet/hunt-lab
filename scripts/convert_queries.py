#!/usr/bin/env python3
"""Generate ready-to-paste SIEM queries from every Sigma rule in hunts/.

For each rule YAML (any *.yml or *.yaml under hunts/ with a detection section) this writes
  <hunt folder>/queries/<rule file stem>.<platform>.<ext>
for four platforms, using pySigma back ends and pipelines only (nothing is hand written):

  defender  kusto   -p microsoft_xdr                     .kql   Microsoft Defender XDR advanced hunting
  sentinel  kusto   -p sentinel_asim                     .kql   Microsoft Sentinel (ASIM parsers)
  splunk    splunk  -p splunk_windows (product windows)  .spl   Splunk
            splunk  --without-pipeline (everything else)
  elastic   esql    -p pipelines/ecs-process-creation.yml  .esql  Elastic, when every field is mapped to ECS
            eql     -p ecs_windows (product windows)        .eql   Elastic Winlogbeat, otherwise

A conversion that a back end refuses, or that would not work on the platform (Elastic fields with
no ECS mapping, or regex Elastic cannot run), is not written. It is listed with its reason in
CONVERSIONS.md, which this script also writes.

Usage:
  python scripts/convert_queries.py          regenerate queries/ folders and CONVERSIONS.md
  python scripts/convert_queries.py --check  exit 1 if anything on disk differs from a fresh run

Output depends on the pinned sigma-cli, pySigma and back end versions in .github/workflows/validate.yml.
Cyber-Threat.net Hunt Lab - https://github.com/CyberThreatNet/hunt-lab - MIT
"""
import argparse
import pathlib
import re
import subprocess
import sys
from importlib import metadata

import yaml
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionOR
from sigma.exceptions import SigmaError
from sigma.plugins import InstalledSigmaPlugins
from sigma.processing.pipeline import ProcessingItem
from sigma.processing.conditions import RuleProcessingStateCondition
from sigma.processing.transformations import FieldMappingTransformation

ROOT = pathlib.Path(__file__).resolve().parent.parent
HUNTS = ROOT / "hunts"
REPORT = ROOT / "CONVERSIONS.md"
ECS_PIPELINE = "pipelines/ecs-process-creation.yml"
PLATFORMS = ("defender", "sentinel", "splunk", "elastic")
NEMESIIS_HUNT = "hunts/2026/2026-12-10-nemesiis-iis-aspnet-cve-2026-142748/"
APP_WEB_RULE = NEMESIIS_HUNT + "rule-iis-w3wp-loads-app-web-dll.yml"
DEFENDER_APP_WEB_OLD = r'''DeviceImageLoadEvents
| where InitiatingProcessFolderPath endswith "\\w3wp.exe" and (FolderPath contains "\\App_Web_" and FolderPath endswith ".dll")'''
DEFENDER_APP_WEB_NEW = r'''DeviceImageLoadEvents
| where InitiatingProcessFolderPath endswith "\\w3wp.exe" and (FileName startswith "App_Web_" and FileName endswith ".dll")'''
LABELS = {
    "defender": "Defender XDR (KQL)",
    "sentinel": "Sentinel ASIM (KQL)",
    "splunk": "Splunk (SPL)",
    "elastic": "Elastic (ES&#124;QL or EQL)",
}
PACKAGES = ("sigma-cli", "pysigma", "pysigma-backend-kusto", "pysigma-backend-splunk", "pysigma-backend-elasticsearch")

PLUGINS = InstalledSigmaPlugins.autodiscover()
RESOLVER = PLUGINS.get_pipeline_resolver()


def find_rules():
    rules = []
    for p in sorted(HUNTS.rglob("*.y*ml")):
        if p.suffix not in (".yml", ".yaml") or "queries" in p.parts:
            continue
        docs = list(yaml.safe_load_all(p.read_text(encoding="utf-8")))
        dets = [d for d in docs if isinstance(d, dict) and "detection" in d]
        if dets:
            rules.append((p, dets[0]))
    return rules


def _backend(target, pipeline, bracket_splunk_or=False):
    backend_cls = PLUGINS.backends[target]
    if target == "splunk" and bracket_splunk_or:
        class BracketedOrSplunkBackend(backend_cls):
            def compare_precedence(self, outer, inner):
                # Splunk search renders OR branches without grouping inside AND; add
                # parentheses so the parent check visibly applies to every branch.
                if isinstance(outer, ConditionAND) and isinstance(inner, ConditionOR):
                    return False
                return super().compare_precedence(outer, inner)
        backend_cls = BracketedOrSplunkBackend
    return backend_cls() if pipeline is None else backend_cls(processing_pipeline=pipeline)


def fix_defender_app_web(rel, query):
    """Correct the Defender App_Web image-load query for the NemesIIS hunt."""
    if rel != APP_WEB_RULE:
        return query
    if DEFENDER_APP_WEB_OLD not in query:
        raise SystemExit(f"expected Defender App_Web query text not found for {rel}")
    return query.replace(DEFENDER_APP_WEB_OLD, DEFENDER_APP_WEB_NEW)


def convert(rule_path, target, pipelines, *, bracket_splunk_or=False):
    """Return the converted query text; raise SigmaError (or another exception) on failure."""
    pipeline = RESOLVER.resolve(pipelines, target) if pipelines else None
    if pipeline is None:
        backend = _backend(target, None, bracket_splunk_or)
    else:
        if target == "kusto" and pipelines == ["sentinel_asim"]:
            # The stock pipeline maps file-event Image to TargetFilePath, the affected file.
            # ProcessName maps to ActingProcessName, the process that performed the operation.
            new_item = ProcessingItem(
                identifier="hunt_lab_sentinel_file_event_image",
                transformation=FieldMappingTransformation(
                    {"Image": "ProcessName", "TargetFilename": "TargetFilePath"}
                ),
                rule_conditions=[RuleProcessingStateCondition(key="query_table", val="imFileEvent")],
            )
            anchor_index = None
            for index, item in enumerate(pipeline.items):
                if item.identifier == "sentinel_asim_table_fieldmappings":
                    anchor_index = index
                    break
            if anchor_index is None:
                raise SystemExit(
                    "sentinel_asim_table_fieldmappings item not found in sentinel_asim pipeline"
                )
            pipeline.items.insert(anchor_index, new_item)
            new_item.set_pipeline(pipeline)
        backend = _backend(target, pipeline, bracket_splunk_or)
    collection = SigmaCollection.from_yaml(rule_path.read_text(encoding="utf-8"))
    out = backend.convert(collection)
    if isinstance(out, str):
        out = [out]
    out = [str(q).strip() for q in out if str(q).strip()]
    if not out:
        raise SigmaError("back end returned no query")
    return "\n\n".join(out)


def run_check(script, *args):
    """Run a repository checker; return (exit code, last output line)."""
    res = subprocess.run([sys.executable, str(ROOT / "scripts" / script), *args],
                         cwd=ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    lines = [ln.strip() for ln in (res.stdout + res.stderr).splitlines() if ln.strip()]
    msg = lines[-1] if lines else ""
    msg = msg.rsplit("::", 1)[-1] if msg.startswith("::") else msg
    # Keep the finding, drop the checker's advice about ci-targets.txt.
    msg = re.split(r"(?<=\.) (?:The Elastic output|Elastic's Lucene regex engine)", msg)[0].rstrip(". ")
    return res.returncode, msg


def first_line(exc):
    msg = " ".join(str(exc).split())
    msg = msg.split(" Please use valid fields")[0]
    msg = msg.split(" The query table is determined")[0]
    msg = msg.replace("Unable to determine table name from rule.", "no table for this log source in the pipeline.")
    msg = msg.replace(str(ROOT) + "/", "").replace(" (while converting rule None)", "")
    return (msg[:220] + "...") if len(msg) > 220 else msg


def plans(platform, rule):
    """Ordered list of (target, pipelines, ext, label) attempts for a platform."""
    product = (rule.get("logsource") or {}).get("product")
    if platform == "defender":
        return [("kusto", ["microsoft_xdr"], "kql", "kusto -p microsoft_xdr")]
    if platform == "sentinel":
        return [("kusto", ["sentinel_asim"], "kql", "kusto -p sentinel_asim")]
    if platform == "splunk":
        if product == "windows":
            return [("splunk", ["splunk_windows"], "spl", "splunk -p splunk_windows")]
        return [("splunk", [], "spl", "splunk --without-pipeline")]
    attempts = [("esql", [ECS_PIPELINE], "esql", f"esql -p {ECS_PIPELINE}")]
    if product == "windows":
        attempts.append(("eql", ["ecs_windows"], "eql", "eql -p ecs_windows"))
    return attempts


def comment(ext, lines):
    if ext == "spl":
        return "".join(f"``` {ln} ```\n" for ln in lines)
    return "".join(f"// {ln}\n" for ln in lines)


def build():
    """Return ({relative path: content}, results) for the whole repository."""
    files, results = {}, []
    for rule_path, rule in find_rules():
        rel = rule_path.relative_to(ROOT).as_posix()
        regex_rc = None
        for platform in PLATFORMS:
            reasons, done = [], False
            for target, pipes, ext, label in plans(platform, rule):
                if target in ("esql", "eql"):
                    if regex_rc is None:
                        regex_rc, regex_msg = run_check("check_elastic_regex.py", rel)
                    if regex_rc != 0:
                        reasons.append(f"`{label}`: regex not usable on Elastic ({regex_msg})")
                        continue
                    if pipes[0] == ECS_PIPELINE:
                        rc, msg = run_check("check_elastic_fields.py", ECS_PIPELINE, rel)
                        if rc != 0:
                            reasons.append(f"`{label}`: fields not mapped to ECS ({msg})")
                            continue
                try:
                    query = convert(
                        rule_path,
                        target,
                        pipes,
                        bracket_splunk_or=(platform == "splunk" and rel.startswith(NEMESIIS_HUNT)),
                    )
                except Exception as exc:  # noqa: BLE001 - any back end failure is recorded, not fatal
                    reasons.append(f"`{label}`: {first_line(exc)}")
                    continue
                if platform == "defender":
                    query = fix_defender_app_web(rel, query)
                logsource = rule.get('logsource') or {}
                if platform == 'sentinel' and logsource.get('category') == 'webserver' and logsource.get('product') == 'forgejo':
                    # ASIM HttpStatusCode is a string alias available only through imWebSession.
                    # Url may be a full URL or a path.
                    if not query.startswith('imWebSession' + chr(10)):
                        raise SystemExit(f'unexpected Sentinel conversion for {rel}')
                    query = re.sub(r'\bHttpStatusCode\s*(==|=~)\s*"?(\d+)"?', r'toint(HttpStatusCode) == \2', query)
                    normalise = '''| extend Url = tostring(split(tostring(split(Url, "?")[0]), "#")[0])
| extend Url = iff(Url matches regex @"^https?://", extract(@"^https?://[^/]+(/.*)$", 1, Url), Url)'''
                    query = 'imWebSession' + chr(10) + normalise + chr(10) + query[len('imWebSession') + 1:]
                header = [
                    f"{rule.get('title', rule_path.stem)}",
                    f"Sigma rule: {rel} (id {rule.get('id', 'none')})",
                    f"Generated by scripts/convert_queries.py with sigma convert -t {label.split(' ', 1)[0]} "
                    f"{label.split(' ', 1)[1]}. Do not edit: change the Sigma rule and regenerate.",
                    "Review field names and the log source before use. See CONVERSIONS.md and README.md.",
                ]
                out = rule_path.parent / "queries" / f"{rule_path.stem}.{platform}.{ext}"
                files[out.relative_to(ROOT).as_posix()] = comment(ext, header) + query + "\n"
                results.append((rel, platform, label, None, rule))
                done = True
                break
            if not done:
                results.append((rel, platform, None, "; ".join(reasons), rule))
    return files, results


def report(results):
    rules = sorted({r[0] for r in results})
    versions = ", ".join(f"{p} {metadata.version(p)}" for p in PACKAGES)
    lines = [
        "# Generated SIEM queries",
        "",
        "This file is written by `scripts/convert_queries.py`. Do not edit it by hand; CI fails if it is stale.",
        "",
        f"Converted with {versions}.",
        "",
        "## Coverage",
        "",
        "| Platform | Converted | Not converted |",
        "| --- | --- | --- |",
    ]
    for platform in PLATFORMS:
        ok = sum(1 for r in results if r[1] == platform and r[3] is None)
        lines.append(f"| {LABELS[platform]} | {ok} of {len(rules)} | {len(rules) - ok} |")
    lines += ["", "Pipelines used for the converted queries:", ""]
    used = {}
    for _, platform, label, err, _ in results:
        if err is None:
            used[(platform, label)] = used.get((platform, label), 0) + 1
    for (platform, label), n in sorted(used.items()):
        lines.append(f"- {LABELS[platform]}: `sigma convert -t {label}` for {n} rules")
    lines += [
        "",
        "## Conversions not produced",
        "",
        "Each row is a rule and platform where the back end refused the rule or the result could not",
        "work on that platform. No query was written for these, and none has been written by hand.",
        "",
        "| Rule | Log source | Platform | Reason |",
        "| --- | --- | --- | --- |",
    ]
    for rel, platform, _, err, rule in results:
        if err is not None:
            ls = rule.get("logsource") or {}
            src = " ".join(f"{k}:{ls[k]}" for k in ("product", "category", "service") if ls.get(k))
            lines.append(f"| `{rel}` | {src} | {LABELS[platform]} | {err.replace('|', '&#124;')} |")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="fail if generated files are stale")
    args = ap.parse_args()
    files, results = build()
    files[REPORT.relative_to(ROOT).as_posix()] = report(results)
    on_disk = {p.relative_to(ROOT).as_posix() for p in HUNTS.rglob("queries/*") if p.is_file()}
    if REPORT.exists():
        on_disk.add(REPORT.relative_to(ROOT).as_posix())
    stale = sorted(p for p in files if not (ROOT / p).exists()
                   or (ROOT / p).read_text(encoding="utf-8") != files[p])
    extra = sorted(on_disk - set(files))
    if args.check:
        for p in stale:
            print(f"::error file={p}::generated query missing or out of date")
        for p in extra:
            print(f"::error file={p}::file in a queries/ folder that the generator no longer produces")
        if stale or extra:
            print("Run: python scripts/convert_queries.py  (with the pinned versions from validate.yml) and commit the result.")
            return 1
        print(f"ok   {len(files) - 1} generated queries and CONVERSIONS.md are up to date")
        return 0
    for p in extra:
        (ROOT / p).unlink()
    for p in stale:
        (ROOT / p).parent.mkdir(parents=True, exist_ok=True)
        (ROOT / p).write_text(files[p], encoding="utf-8")
    print(f"wrote {len(stale)}, removed {len(extra)}, {len(files) - 1} queries in total")
    return 0


if __name__ == "__main__":
    sys.exit(main())
