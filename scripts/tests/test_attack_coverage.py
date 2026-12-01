"""Offline tests for scripts/attack_coverage.py."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import attack_coverage as ac  # noqa: E402


def test_tag_regex():
    assert ac.TAG_RE.match("attack.t1190").group(1).upper() == "T1190"
    assert ac.TAG_RE.match("attack.T1021.004").group(1).upper() == "T1021.004"
    assert ac.TAG_RE.match("attack.initial-access") is None
    assert ac.TAG_RE.match("attack.t119") is None


def test_technique_url():
    assert ac.technique_url("T1021.004") == "https://attack.mitre.org/techniques/T1021/004/"
    assert ac.technique_url("T1190") == "https://attack.mitre.org/techniques/T1190/"


def test_build_is_consistent():
    data, unknown, tech = ac.build()
    assert unknown == [], unknown
    assert data["rule_count"] > 0
    ids = [t["id"] for t in data["techniques"]]
    assert ids == sorted(ids)
    for t in data["techniques"]:
        assert t["name"], t["id"]
        assert t["rules"], t["id"]
        for r in t["rules"]:
            assert (ac.ROOT / r["file"]).exists(), r["file"]
    for p in data["packs"]:
        assert (ac.ROOT / p["pack"]).is_dir(), p["pack"]


def test_committed_files_are_current():
    assert ac.main(["--check"]) == 0


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
