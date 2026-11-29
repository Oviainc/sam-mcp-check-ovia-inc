#!/usr/bin/env python3
"""Offline unit tests for sam_mcp_check.

Run with: python3 -m unittest test_sam_mcp_check -v
Standard library only. No network access.
"""

import os
import unittest

import sam_mcp_check as checker

HERE = os.path.dirname(os.path.abspath(__file__))


def version_status(version):
    """Return {cve_id: status} for a version string."""
    return {f["id"]: f["status"] for f in checker.check_version(version)}


def config_status(data):
    """Return {check_name: status} for a parsed config dict."""
    return {r["check"]: r["status"] for r in checker.check_config(data)}


class VersionModeTests(unittest.TestCase):
    def test_alpha2_flagged_for_both_cves(self):
        status = version_status("0.1.0-alpha.2")
        self.assertEqual(status["CVE-2026-102503"], "FLAG")
        self.assertEqual(status["CVE-2026-103091"], "FLAG")

    def test_alpha1_flagged_for_both_cves(self):
        status = version_status("0.1.0-alpha.1")
        self.assertEqual(status["CVE-2026-102503"], "FLAG")
        self.assertEqual(status["CVE-2026-103091"], "FLAG")

    def test_alpha5_flagged_for_103091_only(self):
        status = version_status("0.1.0-alpha.5")
        self.assertEqual(status["CVE-2026-102503"], "PASS")
        self.assertEqual(status["CVE-2026-103091"], "FLAG")

    def test_alpha3_flagged_for_103091_only(self):
        # alpha.3 fixed the ingress flaw, not the enrollment flaw.
        status = version_status("0.1.0-alpha.3")
        self.assertEqual(status["CVE-2026-102503"], "PASS")
        self.assertEqual(status["CVE-2026-103091"], "FLAG")

    def test_alpha8_flagged_for_103091_only(self):
        status = version_status("0.1.0-alpha.8")
        self.assertEqual(status["CVE-2026-102503"], "PASS")
        self.assertEqual(status["CVE-2026-103091"], "FLAG")

    def test_alpha9_clean(self):
        status = version_status("0.1.0-alpha.9")
        self.assertEqual(status["CVE-2026-102503"], "PASS")
        self.assertEqual(status["CVE-2026-103091"], "PASS")

    def test_alpha10_clean(self):
        status = version_status("0.1.0-alpha.10")
        self.assertEqual(status["CVE-2026-102503"], "PASS")
        self.assertEqual(status["CVE-2026-103091"], "PASS")

    def test_v_prefixed_alpha9_clean(self):
        status = version_status("v0.1.0-alpha.9")
        self.assertEqual(status["CVE-2026-102503"], "PASS")
        self.assertEqual(status["CVE-2026-103091"], "PASS")

    def test_plain_release_clean(self):
        status = version_status("0.1.1")
        self.assertEqual(status["CVE-2026-102503"], "PASS")
        self.assertEqual(status["CVE-2026-103091"], "PASS")

    def test_recommended_target_for_alpha2(self):
        findings = checker.check_version("0.1.0-alpha.2")
        self.assertEqual(
            checker.recommended_target(findings), "0.1.0-alpha.9"
        )

    def test_recommended_target_clean_is_none(self):
        findings = checker.check_version("0.1.0-alpha.9")
        self.assertIsNone(checker.recommended_target(findings))

    def test_bad_version_rejected(self):
        with self.assertRaises(ValueError):
            checker.check_version("not-a-version")


class ConfigAuditTests(unittest.TestCase):
    def test_wildcard_sample_file_flagged(self):
        data = checker.load_config_file(
            os.path.join(HERE, "samples", "wildcard-config.json")
        )
        status = config_status(data)
        self.assertEqual(status["Wildcard service binding"], "FLAG")
        self.assertEqual(status["Wildcard target binding"], "FLAG")
        self.assertEqual(
            status["Auto-enrollment claim filtering"], "FLAG"
        )
        self.assertEqual(status["Enrollment ban check"], "FLAG")
        self.assertEqual(status["Default policy posture"], "FLAG")
        self.assertEqual(
            status["Unauthenticated /info disclosure"], "FLAG"
        )

    def test_fail_closed_sample_file_clean(self):
        data = checker.load_config_file(
            os.path.join(HERE, "samples", "fail-closed-config.json")
        )
        status = config_status(data)
        for name, value in status.items():
            self.assertEqual(value, "PASS", "check failed: %s" % name)

    def test_wildcard_config_dict_flagged(self):
        data = {
            "default_policy": "allow",
            "enrollment": {"auto_enroll": True},
            "policy_bindings": [
                {
                    "principal": "sam:system:authenticated",
                    "services": ["*"],
                    "targets": ["*"],
                }
            ],
        }
        status = config_status(data)
        self.assertEqual(status["Wildcard service binding"], "FLAG")
        self.assertEqual(status["Wildcard target binding"], "FLAG")
        self.assertEqual(status["Default policy posture"], "FLAG")

    def test_fail_closed_config_dict_clean(self):
        data = {
            "default_policy": "deny",
            "enrollment": {
                "auto_enroll": True,
                "claim_filter": ["approved-tenant"],
                "ban_check": True,
            },
            "info_endpoint": {"oidc_info_public": False},
            "policy_bindings": [
                {
                    "principal": "sam:system:authenticated",
                    "services": ["inference"],
                    "targets": ["node-a"],
                }
            ],
        }
        status = config_status(data)
        for name, value in status.items():
            self.assertEqual(value, "PASS", "check failed: %s" % name)

    def test_missing_default_policy_flagged(self):
        data = {"enrollment": {"auto_enroll": False, "ban_check": True}}
        status = config_status(data)
        self.assertEqual(status["Default policy posture"], "FLAG")

    def test_simple_yaml_wildcard_flagged(self):
        text = (
            "default_policy: allow\n"
            "enrollment:\n"
            "  auto_enroll: true\n"
            "policy_bindings:\n"
            "  principal: sam:system:authenticated\n"
            "  services: [*]\n"
            "  targets: [*]\n"
        )
        data = checker.load_config_text(text)
        status = config_status(data)
        self.assertEqual(status["Wildcard service binding"], "FLAG")
        self.assertEqual(status["Wildcard target binding"], "FLAG")
        self.assertEqual(status["Default policy posture"], "FLAG")

    def test_simple_yaml_fail_closed_clean(self):
        text = (
            "default_policy: fail_closed\n"
            "enrollment:\n"
            "  auto_enroll: true\n"
            "  ban_check: true\n"
            "  claim_filter: [approved-tenant]\n"
            "info_endpoint:\n"
            "  oidc_info_public: false\n"
        )
        data = checker.load_config_text(text)
        status = config_status(data)
        for name, value in status.items():
            self.assertEqual(value, "PASS", "check failed: %s" % name)


class CliTests(unittest.TestCase):
    def test_cli_version_flagged_exit_1(self):
        code = checker.main(["--version", "0.1.0-alpha.2"])
        self.assertEqual(code, 1)

    def test_cli_version_clean_exit_0(self):
        code = checker.main(["--version", "0.1.0-alpha.9"])
        self.assertEqual(code, 0)

    def test_cli_no_args_exit_2(self):
        code = checker.main([])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
