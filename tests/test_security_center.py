import unittest

from security_center import analyze_website_observation, risk_summary, build_report


class SecurityCenterTests(unittest.TestCase):
    def test_invalid_asset_rejected(self):
        with self.assertRaises(ValueError):
            analyze_website_observation("not a url with spaces", {})

    def test_whitespace_in_host_is_rejected(self):
        with self.assertRaises(ValueError):
            analyze_website_observation("https://bad host.example", {})

    def test_missing_headers_create_explainable_findings(self):
        findings = analyze_website_observation(
            "https://example.com",
            {"https": True, "tls_valid": True, "hsts": False, "csp": False},
        )
        self.assertEqual({f.title for f in findings}, {"HSTS missing", "Content Security Policy missing"})
        self.assertEqual(risk_summary(findings)["score"], 20)

    def test_critical_debug_exposure_is_highest_risk(self):
        findings = analyze_website_observation("https://example.com", {"exposed_debug": True})
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(risk_summary(findings)["level"], "high")

    def test_report_discloses_limits(self):
        report = build_report("https://example.com", [])
        self.assertEqual(report["summary"]["level"], "low")
        self.assertTrue(report["limitations"])


if __name__ == "__main__":
    unittest.main()
