#!/usr/bin/env python3
"""Regression tests for Sentinel ASIM file-event field mapping.

Run: python scripts/tests/test_convert_queries.py
"""
import tempfile
import unittest
from pathlib import Path

import yaml

from sigma.collection import SigmaCollection

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from convert_queries import convert, RESOLVER, PLUGINS

FIXED_UUID = "2c8d4c7e-6f3a-4b8e-9a51-0f4e8d3c2b10"


def _write_rule(tmpdir, name, logsource, selection):
    rule = {
        "title": name,
        "id": FIXED_UUID,
        "status": "test",
        "logsource": logsource,
        "detection": {"selection": selection, "condition": "selection"},
    }
    path = Path(tmpdir) / f"{name}.yml"
    path.write_text(yaml.safe_dump(rule, sort_keys=False), encoding="utf-8")
    return path


def _stock_convert(rule_path, target, pipelines):
    pipeline = RESOLVER.resolve(pipelines, target) if pipelines else None
    if pipeline is None:
        backend = PLUGINS.backends[target]()
    else:
        backend = PLUGINS.backends[target](processing_pipeline=pipeline)
    collection = SigmaCollection.from_yaml(rule_path.read_text(encoding="utf-8"))
    out = backend.convert(collection)
    if isinstance(out, str):
        out = [out]
    out = [str(q).strip() for q in out if str(q).strip()]
    return "\n\n".join(out)


class TestConvertQueries(unittest.TestCase):
    def test_image_endswith_linux_file_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_rule(
                tmp,
                "img_endswith",
                {"category": "file_event", "product": "linux"},
                {"Image|endswith": "/bin/sh"},
            )
            query = convert(path, "kusto", ["sentinel_asim"])
            self.assertIn("ActingProcessName", query)
            self.assertNotIn("TargetFilePath", query)

    def test_image_contains_windows_file_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_rule(
                tmp,
                "img_contains",
                {"category": "file_event", "product": "windows"},
                {"Image|contains": "powershell"},
            )
            query = convert(path, "kusto", ["sentinel_asim"])
            self.assertIn("ActingProcessName", query)
            self.assertNotIn("TargetFilePath", query)

    def test_image_startswith_windows_file_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_rule(
                tmp,
                "img_startswith",
                {"category": "file_delete", "product": "windows"},
                {"Image|startswith": "C:\\Windows\\"},
            )
            query = convert(path, "kusto", ["sentinel_asim"])
            self.assertIn("ActingProcessName", query)
            self.assertNotIn("TargetFilePath", query)

    def test_image_regex_linux_file_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_rule(
                tmp,
                "img_re",
                {"category": "file_change", "product": "linux"},
                {"Image|re": ".*/bin/.*"},
            )
            query = convert(path, "kusto", ["sentinel_asim"])
            self.assertIn("ActingProcessName", query)
            self.assertNotIn("TargetFilePath", query)

    def test_image_exact_match_windows_file_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_rule(
                tmp,
                "img_exact",
                {"category": "file_event", "product": "windows"},
                {"Image": "C:\\Windows\\System32\\cmd.exe"},
            )
            query = convert(path, "kusto", ["sentinel_asim"])
            self.assertIn("ActingProcessName", query)
            self.assertNotIn("TargetFilePath", query)

    def test_image_exact_list_in_windows_file_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_rule(
                tmp,
                "img_list",
                {"category": "file_event", "product": "windows"},
                {"Image": ["C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\powershell.exe"]},
            )
            query = convert(path, "kusto", ["sentinel_asim"])
            self.assertIn("ActingProcessName", query)
            self.assertIn("in~", query)
            self.assertNotIn("TargetFilePath", query)

    def test_mixed_rule_retains_target_file_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_rule(
                tmp,
                "mixed",
                {"category": "file_event", "product": "windows"},
                {
                    "Image": "C:\\Windows\\System32\\cmd.exe",
                    "TargetObject": "C:\\Temp\\a.txt",
                    "ObjectName": "C:\\Temp\\b.txt",
                    "NewFilePath": "C:\\Temp\\c.txt",
                    "Details": "some detail",
                },
            )
            query = convert(path, "kusto", ["sentinel_asim"])
            self.assertEqual(query.count("ActingProcessName"), 1)
            self.assertEqual(query.count("TargetFilePath"), 4)

    def test_sentinel_process_creation_matches_stock(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_rule(
                tmp,
                "proc_creation",
                {"category": "process_creation", "product": "windows"},
                {"Image|endswith": "\\cmd.exe"},
            )
            expected = _stock_convert(path, "kusto", ["sentinel_asim"])
            actual = convert(path, "kusto", ["sentinel_asim"])
            self.assertEqual(actual, expected)

    def test_defender_file_event_matches_stock(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_rule(
                tmp,
                "defender_file_event",
                {"category": "file_event", "product": "windows"},
                {"Image|endswith": "\\cmd.exe"},
            )
            expected = _stock_convert(path, "kusto", ["microsoft_xdr"])
            actual = convert(path, "kusto", ["microsoft_xdr"])
            self.assertEqual(actual, expected)


class SentinelFileEventMappingTests(unittest.TestCase):
    def test_target_filename_maps_to_target_file_path_with_image(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rule_path = _write_rule(
                tmpdir,
                "file_event.yml",
                {"category": "file_event", "product": "linux"},
                {"Image|endswith": "/bin/sh", "TargetFilename|contains": "/srv/example/"},
            )
            out = convert(rule_path, "kusto", ["sentinel_asim"])
            self.assertIn("imFileEvent", out)
            self.assertIn('ActingProcessName endswith "/bin/sh"', out)
            self.assertIn('TargetFilePath contains "/srv/example/"', out)
            self.assertNotIn("TargetFilePath endswith", out)
            self.assertNotIn("TargetFileName contains", out)

    def test_file_name_field_unchanged(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rule_path = _write_rule(
                tmpdir,
                "file_name.yml",
                {"category": "file_event", "product": "linux"},
                {"FileName": "example.txt", "TargetFilename": "/tmp/example"},
            )
            out = convert(rule_path, "kusto", ["sentinel_asim"])
            self.assertIn("FileName", out)
            self.assertIn("TargetFilePath", out)
            self.assertNotIn("TargetFileName", out)

    def test_other_platforms_unchanged(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rule_path = _write_rule(
                tmpdir,
                "file_event.yml",
                {"category": "file_event", "product": "linux"},
                {"Image|endswith": "/bin/sh", "TargetFilename|contains": "/srv/example/"},
            )
            cases = [
                ("kusto", ["microsoft_xdr"]),
                ("splunk", None),
                ("esql", ["pipelines/ecs-process-creation.yml"]),
            ]
            for target, pipelines in cases:
                with self.subTest(target=target):
                    self.assertEqual(
                        convert(rule_path, target, pipelines),
                        _stock_convert(rule_path, target, pipelines),
                    )

    def test_non_file_event_sentinel_unchanged(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rule_path = _write_rule(
                tmpdir,
                "process_creation.yml",
                {"category": "process_creation", "product": "windows"},
                {"Image|endswith": "\\cmd.exe"},
            )
            self.assertEqual(
                convert(rule_path, "kusto", ["sentinel_asim"]),
                _stock_convert(rule_path, "kusto", ["sentinel_asim"]),
            )


if __name__ == "__main__":
    unittest.main()
