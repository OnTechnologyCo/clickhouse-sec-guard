import unittest
from pathlib import Path

from cli.clickhouse_sec_guard import audit_clickhouse_xml, main


SAMPLES = Path(__file__).parent / "samples"


class TestClickhouseSecGuard(unittest.TestCase):
    def test_hardened_xml_scores_100(self) -> None:
        text = (SAMPLES / "hardened_clickhouse.xml").read_text(encoding="utf-8")
        report = audit_clickhouse_xml(text)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "CLICKHOUSE_HARDENED")
        self.assertEqual(report["findingCount"], 0)
        self.assertEqual(main([str(SAMPLES / "hardened_clickhouse.xml")]), 0)

    def test_vulnerable_xml_catches_all_8_rules(self) -> None:
        text = (SAMPLES / "vulnerable_clickhouse.xml").read_text(encoding="utf-8")
        report = audit_clickhouse_xml(text)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {f"CHK-00{i}" for i in range(1, 9)}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "AT_RISK")
        self.assertEqual(main([str(SAMPLES / "vulnerable_clickhouse.xml")]), 1)


if __name__ == "__main__":
    unittest.main()
