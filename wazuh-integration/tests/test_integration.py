"""Tests hors ligne. Ils ne remplacent PAS le test des regles dans un vrai Wazuh."""
import re
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "integration"))

from build_windows import aggregate, aggregate_aws   # noqa: E402
from configure_wazuh import patch_conf, patch_filebeat  # noqa: E402
from export_alerts import deduplicate                # noqa: E402

RULES = {r.get("id"): r for r in ET.parse(BASE / "wazuh" / "local_rules.xml").getroot().iter("rule")}


def matches(rule_id, value):
    return bool(re.search(RULES[rule_id].findall("field")[0].text, str(value)))


def event(i, status="success", size=1):
    return {"event_id": f"d_{i}", "timestamp": "2026-12-17T09:36:13.6Z", "user": "u",
            "operation": "GetObject", "bucket": "finance", "object": "a", "status": status,
            "bytes_transferred": size}


class Tests(unittest.TestCase):
    def test_window(self):
        [w] = aggregate([event(1), event(1), event(2, "failure", 0)])
        self.assertEqual(w["window_id"], "20261217T093500Z__u")
        self.assertEqual((w["request_count"], w["failed_requests"], w["event_ids"]), (2, 1, "d_1 d_2"))
        self.assertNotIn("label", w)

    def test_aws_window(self):
        e = {"event_id": "a", "utc": "2026-12-27T10:01:00+00:00", "actor": "x", "obj": "o",
             "op": "GetObject", "error": False, "nbytes": None}
        [w] = aggregate_aws([e, dict(e, event_id="b"), dict(e, event_id="c", error=True)])
        self.assertEqual((w["requests"], w["distinct_objects"], w["max_repeats"], w["known_bytes"],
                          w["missing_bytes"]), (2, 1, 2, None, 2))
        self.assertFalse(matches("100104", 4))
        self.assertTrue(matches("100104", 5))

    def test_thresholds(self):
        for rule, no, yes in [("100101", [0, 2], [3, 9, 10]), ("100102", [3, 9], [10, 120]),
                              ("100103", [0, 9999999], [10000000, 28000000])]:
            self.assertFalse(any(matches(rule, v) for v in no), rule)
            self.assertTrue(all(matches(rule, v) for v in yes), rule)
        self.assertTrue(matches("100111", "suspicious"))
        self.assertFalse(matches("100111", "normal"))

    def test_dedup(self):
        data = {"window_id": "w"}
        [r] = deduplicate([{"rule": {"id": i}, "data": data} for i in ("100102", "100102", "100111")])
        self.assertEqual((r["baseline"], r["ml"], r["enriched"], r["rule_ids"]), (1, 1, 1, "100102 100111"))

    def test_config_patch_is_idempotent(self):
        conf = "<ossec_config><global><logall_json>no</logall_json></global></ossec_config>\n"
        once = patch_conf(conf)
        self.assertEqual(once, patch_conf(once))
        self.assertEqual(once.count("<localfile>"), 5)
        self.assertIn("enabled: true", patch_filebeat("archives:\n    enabled: false\n"))


if __name__ == "__main__":
    unittest.main()
