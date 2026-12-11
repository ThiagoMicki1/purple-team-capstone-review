import importlib.util
import json
import subprocess
import tarfile
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import yaml


ROOT = Path(__file__).resolve().parents[1]


def load_module(name, path):
    import sys
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


SECURE_CI = load_module("secure_ci_template", ROOT / "templates/secure-ci/ci/security_ci.py")
SECURE_RELEASE = load_module("secure_release_template", ROOT / "templates/secure-ci/ci/secure_release.py")


class SecureCIPolicyTests(unittest.TestCase):
    def test_aggregate_requires_every_required_job_to_succeed(self):
        self.assertEqual(SECURE_CI.aggregate({name: "success" for name in SECURE_CI.REQUIRED_JOBS})["result"], "passed")
        for results in (
            {"unit": "success", "semgrep": "success", "secrets": "success"},
            {"unit": "success", "semgrep": "success", "secrets": "success", "compose": "skipped"},
            {"unit": "success", "semgrep": "failure", "secrets": "success", "compose": "success"},
            {"unit": "success", "semgrep": "success", "secrets": "success", "compose": "success", "extra": "success"},
        ):
            with self.assertRaises(ValueError):
                SECURE_CI.aggregate(results)

    def test_secret_and_semgrep_reports_redact_synthetic_values(self):
        marker = "SYNTHETIC_ONLY_DO_NOT_STORE"
        secret_report = SECURE_CI.redact_secret_payload({"results": {"app.mjs": [
            {"type": "Secret Keyword", "line_number": 9, "hashed_secret": marker}]}})
        semgrep_report, errors = SECURE_CI.redact_semgrep_payload({"results": [{
            "check_id": "rule.id", "path": "app.mjs", "start": {"line": 4},
            "extra": {"severity": "ERROR", "lines": marker}}], "errors": []})
        self.assertEqual(errors, 0)
        self.assertEqual(semgrep_report[0]["disposition"], "blocking")
        serialized = json.dumps({"secrets": secret_report, "semgrep": semgrep_report})
        self.assertNotIn(marker, serialized)
        self.assertNotIn("hashed_secret", serialized)
        with self.assertRaisesRegex(ValueError, "schema"):
            SECURE_CI.redact_secret_payload({"results": []})

    def test_secret_scan_uses_git_tracked_files_by_default(self):
        with tempfile.TemporaryDirectory() as temporary:
            policy_path = Path(temporary) / "security-policy.json"
            policy_path.write_text("{}\n", encoding="utf-8")
            calls = []

            def fake_run(argv, **kwargs):
                calls.append(argv)
                stdout = json.dumps({"results": {}}) if argv == ["detect-secrets", "scan"] else "1.5.0\n"
                return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

            with patch.object(SECURE_CI, "POLICY_PATH", policy_path), \
                    patch.object(SECURE_CI, "run", side_effect=fake_run):
                report = SECURE_CI.secrets_report({"dockerfile": "Dockerfile"})
            self.assertEqual(report["result"], "passed")
            self.assertEqual(calls[0], ["detect-secrets", "scan"])

    def test_secret_scan_suppresses_only_reviewed_tool_checksums(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workflow = root / ".github/workflows/security-ci.yml"
            policy_path = root / "ci/security-policy.json"
            workflow.parent.mkdir(parents=True)
            policy_path.parent.mkdir(parents=True)
            workflow.write_text("env:\n  SECRETS_RESULT: ${{ needs.secrets.result }}\n", encoding="utf-8")
            checksum = "a" * 64
            dockerfile = root / "Dockerfile"
            dockerfile.write_text(f"FROM node:22.23.4-alpine3.24@sha256:{checksum}\n{checksum}\n", encoding="utf-8")
            policy = {"dockerfile": "Dockerfile",
                      "release_tools": {"linux-amd64": {"syft": {"sha256": checksum}}}}
            policy_path.write_text(json.dumps(policy, indent=2, sort_keys=True), encoding="utf-8")
            checksum_line = next(index for index, line in enumerate(policy_path.read_text().splitlines(), 1)
                                 if '"sha256"' in line)
            policy_candidates = [{"path": "ci/security-policy.json", "type": "Hex High Entropy String",
                                  "line": checksum_line}]
            base_digest_candidate = {"path": "Dockerfile", "type": "Hex High Entropy String", "line": 1}
            blocking_candidates = [{"path": "app.mjs", "type": "Secret Keyword", "line": 8},
                                   {"path": ".github/workflows/security-ci.yml",
                                    "type": "Secret Keyword", "line": 2},
                                   {"path": "Dockerfile", "type": "Hex High Entropy String", "line": 2}]
            blocked, reviewed = SECURE_CI.separate_reviewed_secret_candidates(
                policy_candidates + [base_digest_candidate] + blocking_candidates, policy, root)
            self.assertEqual(reviewed, policy_candidates + [base_digest_candidate])
            self.assertEqual(blocked, blocking_candidates)

    def test_reviewed_django_fixture_secret_candidates_require_exact_file_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = root / "app.py"
            fixture.write_text("AUTH_MATERIAL = 'synthetic fixture value'\n", encoding="utf-8")
            policy = {"reviewed_fixture_files": [{
                "path": "app.py", "sha256": __import__("hashlib").sha256(fixture.read_bytes()).hexdigest()}]}
            candidate = {"path": "app.py", "type": "Secret Keyword", "line": 1}
            blocked, reviewed = SECURE_CI.separate_reviewed_secret_candidates([candidate], policy, root)
            self.assertEqual(blocked, [])
            self.assertEqual(reviewed, [candidate])
            fixture.write_text("AUTH_MATERIAL = 'changed fixture value'\n", encoding="utf-8")
            blocked, reviewed = SECURE_CI.separate_reviewed_secret_candidates([candidate], policy, root)
            self.assertEqual(blocked, [candidate])
            self.assertEqual(reviewed, [])

    def test_compose_policy_rejects_unsafe_local_configuration(self):
        policy = {"test_service": "defensive"}
        safe = {"services": {"defensive": {"network_mode": "none"}, "web": {"ports": []}}}
        self.assertEqual(SECURE_CI.compose_issues(safe, policy), [])
        unsafe = {"services": {"defensive": {"network_mode": "host", "privileged": True,
                                               "ports": [{"published": "3000"}],
                                               "volumes": [{"type": "bind"}]}}}
        issues = SECURE_CI.compose_issues(unsafe, policy)
        self.assertEqual({row["check"] for row in issues},
                         {"host_network", "privileged", "published_port", "host_bind_mount"})

    def test_compose_policy_uses_the_configured_django_app_service(self):
        policy = {"test_service": "defensive", "compose_test_service": "web"}
        self.assertEqual(SECURE_CI.compose_issues({"services": {"web": {}, "defensive": {}}}, policy), [])
        issues = SECURE_CI.compose_issues({"services": {"defensive": {}}}, policy)
        self.assertEqual(issues, [{"check": "test_service", "reason": "configured service missing"}])

    def test_django_test_helper_image_is_removed_when_the_test_throws(self):
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(argv)
            if argv[:2] == ["docker", "build"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            if argv[:2] == ["docker", "run"]:
                raise RuntimeError("test runner timed out")
            if argv[:3] == ["docker", "image", "inspect"]:
                return subprocess.CompletedProcess(argv, 0, stdout="sha256:fixture", stderr="")
            if argv[:3] == ["docker", "image", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            raise AssertionError(f"unexpected command: {argv}")

        with patch.object(SECURE_CI, "django_fixture_environment", return_value={"DB_PASSWORD": "synthetic",
                                                                                   "PURPLE_FIXTURE_AUTH_MATERIAL": "synthetic"}), \
                patch.object(SECURE_CI, "run", side_effect=fake_run):
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                SECURE_CI.django_image_test({"compose_files": ["compose.yaml"], "app_service": "web"},
                                            "fixture-app:local", "fixture-test:unique")
        self.assertTrue(any(argv[:3] == ["docker", "image", "rm"] for argv in calls))

    def test_release_policy_holds_blockers_stale_db_and_missing_evidence(self):
        now = datetime.now(timezone.utc)
        fresh = (now - timedelta(hours=1)).isoformat()
        base = {"scan": {"matches": []}, "db_built": fresh, "now": now,
                "max_db_age_hours": 168, "evidence_ok": True, "artifact_ok": True,
                "test_ok": True, "source_checks_ok": True}
        self.assertEqual(SECURE_RELEASE.evaluate_release(**base)[0], "eligible")
        critical = {**base, "scan": {"matches": [{"vulnerability": {"severity": "Critical"}}]}}
        self.assertEqual(SECURE_RELEASE.evaluate_release(**critical)[0], "held")
        unknown = {**base, "scan": {"matches": [{"vulnerability": {}}]}}
        self.assertEqual(SECURE_RELEASE.evaluate_release(**unknown)[0], "held")
        artifact_mismatch = {**base, "artifact_ok": False}
        self.assertIn("scanned artifact identity does not match the release artifact",
                      SECURE_RELEASE.evaluate_release(**artifact_mismatch)[1])
        stale = {**base, "db_built": (now - timedelta(hours=169)).isoformat()}
        self.assertIn("advisory database is outside the freshness window",
                      SECURE_RELEASE.evaluate_release(**stale)[1])
        missing = {**base, "evidence_ok": False, "artifact_ok": False}
        self.assertEqual(SECURE_RELEASE.evaluate_release(**missing)[0], "held")

    def test_grype_database_metadata_parses_current_status_and_requires_validity(self):
        built, version, schema = SECURE_RELEASE.db_built_at(
            {}, {"built": "2026-12-03T06:27:31Z", "schemaVersion": "v6.1.10", "valid": True})
        self.assertEqual(built, "2026-12-03T06:27:31+00:00")
        self.assertEqual(version, "v6.1.10")
        self.assertEqual(schema, 6)
        self.assertTrue(SECURE_RELEASE.db_status_valid({"valid": True}))
        self.assertFalse(SECURE_RELEASE.db_status_valid({"valid": False}))

    def test_failure_diagnostics_are_sanitized_and_keep_only_safe_build_step(self):
        marker = "SYNTHETIC_SECRET_DO_NOT_STORE"
        result = subprocess.CompletedProcess(
            ["docker", "buildx"], 1,
            stdout="#3 [2/7] RUN npm ci\n#3 ERROR: too many requests " + marker,
            stderr="")
        diagnostic = SECURE_RELEASE.failure_diagnostic(result, fallback="build_failed")
        self.assertEqual(diagnostic, {"exit_code": 1, "failure_class": "registry_rate_limited", "build_step": "2/7"})
        self.assertNotIn(marker, json.dumps(diagnostic))

        db = subprocess.CompletedProcess(["grype", "db"], 1, stdout="", stderr="db unavailable " + marker)
        db_diagnostic = SECURE_RELEASE.failure_diagnostic(db, fallback="database_metadata_unavailable")
        self.assertEqual(db_diagnostic["failure_class"], "database_metadata_unavailable")
        self.assertNotIn(marker, json.dumps(db_diagnostic))

    def test_approval_binds_exact_release_and_simulation_is_explicit(self):
        release = {"schema_version": "secure-ci-release/v1", "decision": "eligible",
                   "repository_id": "local:fixture", "source_revision": "revision-a",
                   "image": {"manifest_digest": "sha256:" + "a" * 64}}
        release["release_digest"] = SECURE_RELEASE.canonical_digest(release)
        approval = {"schema_version": "secure-ci-promotion-approval/v1", "decision": "approve",
                    "approved_by": "Fixture owner", "approved_at_utc": "2026-12-03T00:00:00Z",
                    "repository_id": release["repository_id"], "source_revision": release["source_revision"],
                    "release_digest": release["release_digest"],
                    "image_manifest_digest": release["image"]["manifest_digest"], "simulation": False}
        with self.assertRaisesRegex(ValueError, "schema"):
            SECURE_RELEASE.validate_approval(release, {})
        rejected = {**approval, "decision": "reject"}
        with self.assertRaisesRegex(ValueError, "affirmative"):
            SECURE_RELEASE.validate_approval(release, rejected)
        SECURE_RELEASE.validate_approval(release, approval)
        approval["image_manifest_digest"] = "sha256:" + "b" * 64
        with self.assertRaisesRegex(ValueError, "scanned image digest"):
            SECURE_RELEASE.validate_approval(release, approval)
        approval["image_manifest_digest"] = release["image"]["manifest_digest"]
        approval["simulation"] = True
        with self.assertRaisesRegex(ValueError, "simulated approval"):
            SECURE_RELEASE.validate_approval(release, approval)
        SECURE_RELEASE.validate_approval(release, approval, allow_simulation=True)

    def test_staging_waits_for_app_then_runs_defensive_test(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            release_dir = root / "release"
            release_dir.mkdir()
            archive = release_dir / "candidate.oci.tar"
            archive.write_bytes(b"fixture OCI archive")
            manifest_digest = "sha256:" + "a" * 64
            config_digest = "sha256:" + "b" * 64
            release = {"schema_version": "secure-ci-release/v1", "decision": "eligible",
                       "repository_id": "local:fixture", "source_revision": "revision-a",
                       "image": {"reference": "fixture:release", "manifest_digest": manifest_digest,
                                 "config_digest": config_digest,
                                 "archive_sha256": SECURE_RELEASE.sha256_file(archive)}}
            checkout = root / "checkout"
            (checkout / "ci").mkdir(parents=True)
            policy_path = checkout / "ci/security-policy.json"
            policy_path.write_text("{}\n", encoding="utf-8")
            release["policy_sha256"] = SECURE_RELEASE.sha256_file(policy_path)
            release["release_digest"] = SECURE_RELEASE.canonical_digest(release)
            approval = {"schema_version": "secure-ci-promotion-approval/v1", "decision": "approve",
                        "approved_by": "Fixture owner", "approved_at_utc": "2026-12-03T00:00:00Z",
                        "repository_id": release["repository_id"], "source_revision": release["source_revision"],
                        "release_digest": release["release_digest"], "image_manifest_digest": manifest_digest,
                        "simulation": False}
            record_path = release_dir / "release-record.json"
            approval_path = root / "approval.json"
            SECURE_RELEASE.write_json(record_path, release)
            SECURE_RELEASE.write_json(approval_path, approval)
            calls = []

            def fake_command(argv, **kwargs):
                calls.append(argv)
                if argv[-3:] == ["ps", "-q", "app"]:
                    stdout = "fixture-container"
                elif argv[:2] == ["docker", "load"] or "config" in argv or "exec" in argv or "run" in argv or "down" in argv:
                    stdout = ""
                elif argv[:3] == ["docker", "image", "inspect"] or argv[:3] == ["docker", "container", "inspect"]:
                    stdout = config_digest
                elif argv[-2:] == ["ps", "-q"]:
                    stdout = ""
                elif "up" in argv:
                    stdout = ""
                else:
                    raise AssertionError(f"unexpected stage command: {argv}")
                return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

            output = root / "staging"
            with patch.object(SECURE_RELEASE, "ROOT", checkout), \
                    patch.object(SECURE_RELEASE, "archive_identity", return_value={"manifest_digest": manifest_digest,
                                                                                  "config_digest": config_digest}), \
                    patch.object(SECURE_RELEASE, "read_policy", return_value={"test_file": "tests/health.test.cjs"}), \
                    patch.object(SECURE_RELEASE, "command", side_effect=fake_command):
                result = SECURE_RELEASE.stage(record_path, approval_path, output)

            up = next(argv for argv in calls if "up" in argv)
            defensive = next(argv for argv in calls if "run" in argv)
            self.assertEqual(up[-1], "app")
            self.assertIn("defensive", defensive)
            self.assertEqual(result["image_manifest_digest"], manifest_digest)
            self.assertEqual(result["running_image_id"], config_digest)
            self.assertTrue((output / "staging-record.json").is_file())

            def failed_up(argv, **kwargs):
                if "up" in argv:
                    return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
                return fake_command(argv, **kwargs)

            calls.clear()
            with patch.object(SECURE_RELEASE, "ROOT", checkout), \
                    patch.object(SECURE_RELEASE, "archive_identity", return_value={"manifest_digest": manifest_digest,
                                                                                  "config_digest": config_digest}), \
                    patch.object(SECURE_RELEASE, "read_policy", return_value={"test_file": "tests/health.test.cjs"}), \
                    patch.object(SECURE_RELEASE, "command", side_effect=failed_up):
                with self.assertRaisesRegex(RuntimeError, "did not become healthy"):
                    SECURE_RELEASE.stage(record_path, approval_path, root / "failed-staging")
            self.assertTrue(any("down" in argv for argv in calls))

    def test_django_staging_compose_is_internal_and_binds_its_test_harness(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "candidate.oci.tar"
            archive.write_bytes(b"fixture OCI archive")
            manifest_digest = "sha256:" + "b" * 64
            config_digest = "sha256:" + "c" * 64
            release = {"image": {"reference": "purple-onboarding-django:release-deadbeef",
                                  "manifest_digest": manifest_digest,
                                  "config_digest": config_digest,
                                  "archive_sha256": SECURE_RELEASE.sha256_file(archive)},
                       "test_harness": {
                           "script": {"path": "ci/django_defensive_test.py",
                                      "sha256": SECURE_RELEASE.sha256_file(SECURE_RELEASE.ROOT / "ci/django_defensive_test.py")},
                           "dockerfile": {"path": "ci/Dockerfile.test",
                                          "sha256": SECURE_RELEASE.sha256_file(SECURE_RELEASE.ROOT / "ci/Dockerfile.test")}}}
            output = root / "staging"
            output.mkdir()
            with patch.object(SECURE_RELEASE, "archive_identity", return_value={"manifest_digest": manifest_digest,
                                                                                 "config_digest": config_digest}), \
                    patch.object(SECURE_RELEASE, "read_policy", return_value={"test_mode": "django-client"}):
                compose_path = SECURE_RELEASE.stage_compose(release, archive, output, "fixture-test:unique")
            compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
            self.assertEqual(set(compose["services"]), {"app", "db", "defensive"})
            self.assertTrue(compose["networks"]["staging"]["internal"])
            self.assertNotIn("ports", compose["services"]["app"])
            self.assertEqual(compose["services"]["defensive"]["network_mode"], "none")
            self.assertEqual(compose["services"]["defensive"]["build"]["args"]["APP_IMAGE"],
                             release["image"]["reference"])

    def test_oci_archive_identity_reads_manifest_and_config_digests(self):
        config = b'{"architecture":"amd64","os":"linux"}'
        config_hash = __import__("hashlib").sha256(config).hexdigest()
        manifest = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                               "config": {"digest": f"sha256:{config_hash}"}, "layers": []},
                              separators=(",", ":")).encode()
        manifest_hash = __import__("hashlib").sha256(manifest).hexdigest()
        index = json.dumps({"schemaVersion": 2, "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": f"sha256:{manifest_hash}"}]}, separators=(",", ":")).encode()
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "fixture.oci.tar"
            with tarfile.open(archive, "w") as package:
                for name, data in (("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
                                   ("index.json", index), (f"blobs/sha256/{manifest_hash}", manifest),
                                   (f"blobs/sha256/{config_hash}", config)):
                    item = tarfile.TarInfo(name)
                    item.size = len(data)
                    package.addfile(item, BytesIO(data))
            identity = SECURE_RELEASE.archive_identity(archive)
        self.assertEqual(identity["manifest_digest"], f"sha256:{manifest_hash}")
        self.assertEqual(identity["config_digest"], f"sha256:{config_hash}")
        self.assertTrue(SECURE_RELEASE.image_matches_scanned_image_id(identity["config_digest"], identity))
        self.assertTrue(SECURE_RELEASE.image_matches_scanned_image_id(identity["manifest_digest"], identity))
        self.assertFalse(SECURE_RELEASE.image_matches_scanned_image_id("sha256:" + "f" * 64, identity))

    def test_image_scan_requires_matching_config_fresh_database_and_no_blockers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = [root / name for name in ("image.oci.tar", "sbom.json", "scan.json", "db.json")]
            paths[0].write_bytes(b"synthetic OCI archive")
            paths[1].write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
            built = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
            paths[2].write_text(json.dumps({"matches": [], "descriptor": {"db": {
                "built": built, "version": "v6.1.10", "schemaVersion": 6}}}), encoding="utf-8")
            paths[3].write_text(json.dumps({"valid": True, "built": built,
                                             "version": "v6.1.10", "schemaVersion": 6}), encoding="utf-8")
            identity = {"manifest_digest": "sha256:" + "a" * 64,
                        "config_digest": "sha256:" + "b" * 64}
            with patch.object(SECURE_RELEASE, "archive_identity", return_value=identity):
                report = SECURE_RELEASE.verify_image_scan(*paths, identity["manifest_digest"])
                self.assertEqual(report["decision"], "eligible")
                self.assertEqual(report["image"]["loaded_image_id"], identity["manifest_digest"])
                mismatch = SECURE_RELEASE.verify_image_scan(*paths, "sha256:" + "c" * 64)
                self.assertEqual(mismatch["decision"], "held")
                paths[2].write_text(json.dumps({"matches": [{"vulnerability": {
                    "severity": "Unknown"}}], "descriptor": {"db": {"built": built,
                    "version": "v6.1.10", "schemaVersion": 6}}}), encoding="utf-8")
                blocked = SECURE_RELEASE.verify_image_scan(*paths, identity["config_digest"])
                self.assertEqual(blocked["decision"], "held")
                self.assertEqual(blocked["severity_counts"]["Unknown"], 1)

    def test_workflows_are_pinned_unprivileged_and_separated(self):
        ci_path = ROOT / "templates/secure-ci/.github/workflows/security-ci.yml"
        release_path = ROOT / "templates/secure-ci/.github/workflows/security-release.yml"
        ci = yaml.load(ci_path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        release = yaml.load(release_path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        self.assertIn("pull_request", ci["on"])
        self.assertIn("push", ci["on"])
        self.assertEqual(set(ci["jobs"]), {"unit", "semgrep", "secrets", "compose", "required"})
        self.assertEqual(ci["jobs"]["required"]["needs"], ["unit", "semgrep", "secrets", "compose"])
        self.assertEqual(set(release["on"]), {"push"})
        self.assertNotIn("pull_request", release["on"])
        for path in (ci_path, release_path):
            for action in __import__("re").findall(r"uses:\s*([^\s]+)", path.read_text(encoding="utf-8")):
                self.assertRegex(action, r"@[0-9a-f]{40}$")
        self.assertNotIn("pull_request_target", ci_path.read_text(encoding="utf-8"))
        self.assertNotIn("${{ secrets.", ci_path.read_text(encoding="utf-8"))
        self.assertIn("detect-secrets==1.5.0", ci_path.read_text(encoding="utf-8"))
        self.assertIn("detect-secrets==1.5.0", release_path.read_text(encoding="utf-8"))
        self.assertIn("python3 -B ci/secure_release.py install-tools", release_path.read_text(encoding="utf-8"))
        self.assertIn("python3 -B ci/secure_release.py run", release_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
