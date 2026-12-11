import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import secure_ci_onboard
from scripts.secure_ci_onboard import (
    OnboardingError,
    build_proposal,
    install,
    render_files,
    rollback,
    validate_approval,
)


APP = '''import express from "express";
const app = express();
app.get("/health", (_request, response) => response.json({ ready: true }));
export { app };
'''
TEST = '''import assert from "node:assert/strict";
import { test } from "node:test";
test("fixture", () => assert.equal(true, true));
'''
COMPOSE = '''services:
  web:
    image: fixture:local
    expose: ["3000"]
    labels:
      com.purple-team.http.health: /health
  defensive:
    image: fixture:local
    command: ["node", "--test", "health.test.mjs"]
'''


def run_git(root, *args):
    result = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=False)
    if result.returncode:
        raise AssertionError(result.stderr)
    return result.stdout.strip()


def fixture(root, *, compose=COMPOSE):
    root.mkdir(parents=True)
    (root / "app.mjs").write_text(APP, encoding="utf-8")
    (root / "health.test.mjs").write_text(TEST, encoding="utf-8")
    (root / "Dockerfile").write_text("FROM node:22-bookworm-slim\n", encoding="utf-8")
    (root / "compose.yaml").write_text(compose, encoding="utf-8")
    run_git(root, "init", "-b", "main")
    run_git(root, "config", "user.name", "Fixture Owner")
    run_git(root, "config", "user.email", "fixture@example.invalid")
    run_git(root, "add", "app.mjs", "health.test.mjs", "Dockerfile", "compose.yaml")
    run_git(root, "commit", "-m", "fixture baseline")


def owner_approval(proposal, *, simulation=True):
    return {
        "schema_version": "secure-ci-owner-approval/v1",
        "decision": "approve",
        "approved_by": "Disposable fixture owner",
        "approved_at_utc": "2026-12-03T00:00:00Z",
        "repository_id": proposal["target"]["repository_id"],
        "target_root": proposal["target"]["root"],
        "base_revision": proposal["target"]["base_revision"],
        "proposal_digest": proposal["proposal_digest"],
        "scope": proposal["approval_scope"],
        "simulation": simulation,
    }


class SecureCIOnboardingTests(unittest.TestCase):
    def test_generated_policy_and_workflows_pin_available_detect_secrets_release(self):
        files = render_files("local:express", {"test_service": "defensive", "test_file": "health.test.mjs"}, "main")
        policy = json.loads(files["ci/security-policy.json"])
        self.assertEqual(policy["tool_versions"]["detect-secrets"], "1.5.0")
        self.assertEqual(policy["compose_files"], ["compose.yaml", "ci/compose.ci.yaml"])
        self.assertNotIn("ci/Dockerfile.test", files)
        self.assertIn("detect-secrets==1.5.0", files[".github/workflows/security-ci.yml"].decode())
        self.assertIn("detect-secrets==1.5.0", files[".github/workflows/security-release.yml"].decode())

    def test_django_fixture_proposal_round_trips_only_its_approved_ci_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "django"
            source = Path(__file__).resolve().parent / "compose-onboarding" / "django"
            shutil.copytree(source, root)
            run_git(root, "init", "-b", "main")
            run_git(root, "config", "user.name", "Fixture Owner")
            run_git(root, "config", "user.email", "fixture@example.invalid")
            run_git(root, "add", ".")
            run_git(root, "commit", "-m", "checked-in Django fixture")

            proposal, _ = build_proposal(root)
            inventory = proposal["inventory"]
            self.assertTrue(proposal["installable"])
            self.assertEqual(inventory["app_profile"], "django-compose")
            self.assertEqual(inventory["test_mode"], "django-client")
            self.assertEqual(inventory["existing_test"], "isolated Django Client PT-BAC-001 test")
            self.assertEqual({item["path"] for item in inventory["reviewed_fixture_files"]},
                             {"app.py", "compose.yaml"})
            profile = {"app_profile": inventory["app_profile"],
                       "test_service": inventory["compose_test_service"],
                       "test_file": inventory["compose_test_file"],
                       "test_mode": inventory["test_mode"],
                       "compose_test_service": inventory["compose_test_service_for_check"],
                       "reviewed_fixture_files": inventory["reviewed_fixture_files"],
                       "release_branch": "main"}
            files = render_files(proposal["target"]["repository_id"], profile, "main")
            generated_policy = json.loads(files["ci/security-policy.json"])
            self.assertEqual(generated_policy["app_profile"], "django-compose")
            self.assertEqual(generated_policy["compose_files"], ["compose.yaml"])
            self.assertEqual(generated_policy["test_mode"], "django-client")
            self.assertIn("ci/Dockerfile.test", files)
            self.assertIn("ci/django_defensive_test.py", files)
            self.assertEqual(install(root, proposal, owner_approval(proposal), Path(temporary) / "record.json",
                                     apply=False, allow_simulation=True)["files_to_add"],
                             proposal["approval_scope"])

    def test_fresh_fixture_proposal_is_repeatable_and_reports_gaps(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "express"
            fixture(root)
            first, diff = build_proposal(root)
            second, _ = build_proposal(root)
            self.assertTrue(first["installable"])
            self.assertEqual(first["proposal_digest"], second["proposal_digest"])
            self.assertEqual(first["inventory"]["existing_test"], "docker compose run --rm -T defensive")
            self.assertEqual(first["github_settings"]["branch_protection"], "unknown")
            self.assertTrue(any("lock" in item["item"].lower() for item in first["gaps"]))
            self.assertTrue(any("base image" in item["item"].lower() for item in first["gaps"]))
            self.assertIn("required:", diff)
            self.assertIn("ci/secure_release.py", diff)

    def test_compatible_workflow_is_reused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "express"
            fixture(root)
            files = render_files("local:express", {"test_service": "defensive", "test_file": "health.test.mjs"}, "main")
            for name, content in files.items():
                target = root / Path(name)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
            proposal, _ = build_proposal(root)
            self.assertEqual(proposal["inventory"]["existing_decisions"]["security_ci"]["status"], "reused")
            self.assertNotIn(".github/workflows/security-ci.yml", proposal["approval_scope"])
            self.assertTrue(proposal["installable"])

    def test_reusable_workflow_under_different_name_stays_read_only_and_matches_approval_scope(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "express"
            fixture(root)
            files = render_files("local:express", {"test_service": "defensive", "test_file": "health.test.mjs",
                                                   "release_branch": "main"}, "main")
            workflow = files.pop(".github/workflows/security-ci.yml")
            existing = root / ".github/workflows/reviewed-ci.yml"
            existing.parent.mkdir(parents=True)
            existing.write_bytes(workflow)
            proposal, _ = build_proposal(root)
            self.assertEqual(proposal["inventory"]["existing_decisions"]["security_ci"]["path"],
                             ".github/workflows/reviewed-ci.yml")
            self.assertEqual(proposal["inventory"]["existing_decisions"]["security_ci"]["sha256"],
                             secure_ci_onboard.digest_bytes(workflow))
            self.assertNotIn(".github/workflows/security-ci.yml", proposal["approval_scope"])
            approval = owner_approval(proposal)
            record = base / "install-record.json"
            preview = install(root, proposal, approval, record, apply=False, allow_simulation=True)
            self.assertEqual(preview["files_to_add"], proposal["approval_scope"])
            self.assertNotIn(".github/workflows/security-ci.yml", preview["files_to_add"])
            self.assertIn(".github/workflows/reviewed-ci.yml", preview["files_reused"])
            installed = install(root, proposal, approval, record, apply=True, allow_simulation=True)
            self.assertEqual(installed["files_added"], len(proposal["approval_scope"]))
            self.assertFalse((root / ".github/workflows/security-ci.yml").exists())
            self.assertEqual(existing.read_bytes(), workflow)
            self.assertEqual(install(root, proposal, approval, record, apply=True, allow_simulation=True)["files_added"], 0)
            rollback(root, record, apply=True)
            self.assertEqual(existing.read_bytes(), workflow)

    def test_marker_only_workflow_is_not_reused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "express"
            fixture(root)
            marker_only = root / ".github/workflows/owner.yml"
            marker_only.parent.mkdir(parents=True)
            marker_only.write_text(
                "# purple-team-secure-ci: v1\n"
                "name: misleading\non:\n  push:\n  pull_request:\njobs:\n"
                "  unit:\n  semgrep:\n  secrets:\n  compose:\n  required:\n",
                encoding="utf-8",
            )
            proposal, _ = build_proposal(root)
            self.assertFalse(next(item for item in proposal["inventory"]["workflows"]
                                  if item["path"] == ".github/workflows/owner.yml")["compatible_security_ci"])
            self.assertEqual(proposal["inventory"]["existing_decisions"]["security_ci"]["status"], "managed addition")

    def test_symlink_workflow_is_not_read_or_reused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "express"
            fixture(root)
            link = root / ".github/workflows/reviewed-ci.yml"
            link.parent.mkdir(parents=True)
            link.write_bytes(render_files("local:express", {"test_service": "defensive",
                                                             "test_file": "health.test.mjs",
                                                             "release_branch": "main"}, "main")
                             [".github/workflows/security-ci.yml"])
            path_type = type(link)
            original_read_bytes = path_type.read_bytes
            original_is_symlink = path_type.is_symlink

            def report_link(candidate):
                return candidate.name == link.name or original_is_symlink(candidate)

            def reject_link_read(candidate):
                if candidate.name == link.name:
                    raise AssertionError("workflow symlink target was read")
                return original_read_bytes(candidate)

            with patch.object(path_type, "is_symlink", report_link), patch.object(path_type, "read_bytes", reject_link_read):
                proposal, _ = build_proposal(root)
            row = next(item for item in proposal["inventory"]["workflows"]
                       if item["path"] == ".github/workflows/reviewed-ci.yml")
            self.assertFalse(row["compatible_security_ci"])
            self.assertIsNone(row["sha256"])

    def test_changed_reused_workflow_is_rejected_even_if_snapshot_excludes_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "express"
            fixture(root)
            workflow = render_files("local:express", {"test_service": "defensive", "test_file": "health.test.mjs",
                                                       "release_branch": "main"}, "main")[".github/workflows/security-ci.yml"]
            target = root / ".github/workflows/security-ci.yml"
            target.parent.mkdir(parents=True)
            target.write_bytes(workflow)
            proposal, _ = build_proposal(root)
            target.write_bytes(workflow + b"# changed after review\n")
            with self.assertRaisesRegex(OnboardingError, "reused workflow changed"):
                install(root, proposal, owner_approval(proposal), base / "record.json",
                        apply=True, allow_simulation=True)

    def test_normal_onboarding_recommends_then_installs_exact_approved_scope(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "express"
            fixture(root)
            output = base / "secure-ci-review"
            onboard_script = Path(__file__).resolve().parents[1] / "scripts" / "onboard_compose.py"
            ci_script = Path(__file__).resolve().parents[1] / "scripts" / "secure_ci_onboard.py"
            inspect = [sys.executable, "-B", str(onboard_script), "inspect", "--compose", "compose.yaml",
                       "--status", "prelaunch", "--service", "web", "--port", "3000", "--health", "/health",
                       "--defensive-service", "defensive", "--secure-ci-output", str(output)]
            before = run_git(root, "status", "--porcelain=v1", "--untracked-files=all")
            review = subprocess.run(inspect, cwd=root, capture_output=True, text=True, check=False)
            self.assertEqual(review.returncode, 0, review.stderr)
            report = json.loads(review.stdout)["secure_ci"]
            proposal = secure_ci_onboard.read_proposal(output / "proposal.json")
            expected_proposal, expected_diff = secure_ci_onboard.build_proposal(root)
            self.assertEqual(proposal, expected_proposal)
            self.assertEqual(report["status"], "awaiting approval")
            self.assertEqual(report["support_status"], "supported")
            self.assertTrue(report["target_unchanged"])
            self.assertEqual(report["proposal_digest"], proposal["proposal_digest"])
            self.assertEqual(report["proposal_scope"], proposal["approval_scope"])
            self.assertEqual((output / "proposal.diff").read_text(encoding="utf-8"), expected_diff)
            self.assertIn("required:", expected_diff)
            self.assertEqual(run_git(root, "status", "--porcelain=v1", "--untracked-files=all"), before)

            plain = subprocess.run(inspect[:-2], cwd=root, capture_output=True, text=True, check=False)
            self.assertEqual(plain.returncode, 0, plain.stderr)
            plain_ci = json.loads(plain.stdout)["secure_ci"]
            self.assertEqual(plain_ci["status"], "awaiting approval")
            self.assertIn("required:", plain_ci["diff_preview"])
            self.assertIsNone(plain_ci["proposal_path"])
            self.assertEqual(run_git(root, "status", "--porcelain=v1", "--untracked-files=all"), before)

            approval_path = output / "approval.json"
            secure_ci_onboard.write_json(approval_path, owner_approval(proposal))
            record = output / "install-record.json"
            install = [sys.executable, "-B", str(ci_script), "install", "--repo", str(root),
                       "--proposal", str(output / "proposal.json"), "--approval", str(approval_path),
                       "--record", str(record), "--allow-simulated-approval"]
            preview = subprocess.run(install, cwd=root, capture_output=True, text=True, check=False)
            self.assertEqual(preview.returncode, 0, preview.stderr)
            preview_result = json.loads(preview.stdout)
            self.assertEqual(preview_result["files_to_add"], proposal["approval_scope"])
            self.assertEqual(run_git(root, "status", "--porcelain=v1", "--untracked-files=all"), before)

            applied = subprocess.run(install + ["--apply"], cwd=root, capture_output=True, text=True, check=False)
            self.assertEqual(applied.returncode, 0, applied.stderr)
            self.assertEqual(json.loads(applied.stdout)["files_added"], len(proposal["approval_scope"]))
            created = run_git(root, "ls-files", "--others", "--exclude-standard").splitlines()
            self.assertEqual(sorted(created), proposal["approval_scope"])
            repeated = subprocess.run(install + ["--apply"], cwd=root, capture_output=True, text=True, check=False)
            self.assertEqual(repeated.returncode, 0, repeated.stderr)
            self.assertEqual(json.loads(repeated.stdout)["files_added"], 0)

            rolled_back = subprocess.run([sys.executable, "-B", str(ci_script), "rollback", "--repo", str(root),
                                          "--record", str(record), "--apply"],
                                         cwd=root, capture_output=True, text=True, check=False)
            self.assertEqual(rolled_back.returncode, 0, rolled_back.stderr)
            self.assertEqual(sorted(json.loads(rolled_back.stdout)["removed"]), proposal["approval_scope"])
            self.assertEqual(run_git(root, "status", "--porcelain=v1", "--untracked-files=all"), before)

    def test_normal_onboarding_reports_installed_and_already_covered_states(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "express"
            fixture(root)
            files = render_files("local:express", {"test_service": "defensive", "test_file": "health.test.mjs",
                                                   "release_branch": "main"}, "main")
            for name, content in files.items():
                target = root / Path(name)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
            run_git(root, "add", ".")
            run_git(root, "commit", "-m", "already-installed secure CI")
            script = Path(__file__).resolve().parents[1] / "scripts" / "onboard_compose.py"
            command = [sys.executable, "-B", str(script), "inspect", "--compose", "compose.yaml",
                       "--status", "prelaunch", "--service", "web", "--port", "3000", "--health", "/health",
                       "--defensive-service", "defensive"]
            installed = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)
            self.assertEqual(installed.returncode, 0, installed.stderr)
            installed_ci = json.loads(installed.stdout)["secure_ci"]
            self.assertEqual(installed_ci["status"], "installed")
            self.assertEqual(installed_ci["proposal_scope"], [])

            default_workflow = root / ".github/workflows/security-ci.yml"
            reused_workflow = root / ".github/workflows/reviewed-security.yml"
            default_workflow.rename(reused_workflow)
            run_git(root, "add", "-A")
            run_git(root, "commit", "-m", "reuse reviewed workflow under its owner name")
            reused = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)
            self.assertEqual(reused.returncode, 0, reused.stderr)
            reused_ci = json.loads(reused.stdout)["secure_ci"]
            self.assertEqual(reused_ci["status"], "already covered")
            self.assertEqual(reused_ci["reused_workflow"]["path"],
                             ".github/workflows/reviewed-security.yml")
            self.assertEqual(reused_ci["proposal_scope"], [])

    def test_normal_onboarding_keeps_unsupported_repo_usable(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "unsupported"
            fixture(root)
            (root / "app.mjs").unlink()
            (root / "app.py").write_text("app = True\\n", encoding="utf-8")
            run_git(root, "add", "app.mjs", "app.py")
            run_git(root, "commit", "-m", "unsupported secure CI profile")
            script = Path(__file__).resolve().parents[1] / "scripts" / "onboard_compose.py"
            result = subprocess.run([sys.executable, "-B", str(script), "inspect", "--compose", "compose.yaml",
                                     "--status", "prelaunch", "--secure-ci-output", str(base / "review")],
                                    cwd=root, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            secure_ci = json.loads(result.stdout)["secure_ci"]
            self.assertEqual(secure_ci["status"], "unsupported")
            self.assertEqual(secure_ci["support_status"], "unsupported")
            self.assertTrue(secure_ci["gaps"])
            self.assertTrue(secure_ci["target_unchanged"])

    def test_missing_test_command_is_explicit_and_not_installable(self):
        compose = "services:\n  web:\n    image: fixture:local\n"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "express"
            fixture(root, compose=compose)
            proposal, _ = build_proposal(root)
            self.assertFalse(proposal["installable"])
            self.assertTrue(any(item["item"] == "test command" for item in proposal["gaps"]))

    def test_approval_is_bound_to_exact_target_base_scope_and_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "express"
            fixture(root)
            proposal, _ = build_proposal(root)
            approval = owner_approval(proposal)
            with self.assertRaisesRegex(OnboardingError, "simulated approval"):
                validate_approval(proposal, approval, allow_simulation=False)
            validate_approval(proposal, approval, allow_simulation=True)
            approval["repository_id"] = "local:other"
            with self.assertRaisesRegex(OnboardingError, "different repository"):
                validate_approval(proposal, approval, allow_simulation=True)

    def test_install_reapply_and_rollback_preserve_unrelated_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "express"
            fixture(root)
            proposal, _ = build_proposal(root)
            approval = owner_approval(proposal)
            record = base / "install-record.json"
            preview = install(root, proposal, approval, record, apply=False, allow_simulation=True)
            self.assertEqual(preview["result"], "preview")
            first = install(root, proposal, approval, record, apply=True, allow_simulation=True)
            self.assertGreater(first["files_added"], 0)
            second = install(root, proposal, approval, record, apply=True, allow_simulation=True)
            self.assertEqual(second["files_added"], 0)
            (root / "owner-notes.txt").write_text("keep", encoding="utf-8")
            result = rollback(root, record, apply=True)
            self.assertEqual(result["result"], "rolled_back")
            self.assertEqual((root / "owner-notes.txt").read_text(encoding="utf-8"), "keep")
            self.assertFalse((root / ".github/workflows/security-ci.yml").exists())

    def test_rollback_preserves_preexisting_workflow_and_refuses_changed_managed_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "express"
            fixture(root)
            unrelated = root / ".github/workflows/owner.yml"
            unrelated.parent.mkdir(parents=True)
            unrelated.write_text("name: owner-owned workflow\n", encoding="utf-8")
            proposal, _ = build_proposal(root)
            approval = owner_approval(proposal)
            record = base / "install-record.json"
            install(root, proposal, approval, record, apply=True, allow_simulation=True)
            managed = root / ".github/workflows/security-ci.yml"
            managed.write_text("changed after installation\n", encoding="utf-8")
            with self.assertRaisesRegex(OnboardingError, "changed"):
                rollback(root, record, apply=True)
            self.assertTrue(managed.exists())
            managed.write_bytes(render_files("local:express", {"test_service": "defensive", "test_file": "health.test.mjs",
                                                                   "release_branch": "main"}, "main")[".github/workflows/security-ci.yml"])
            rollback(root, record, apply=True)
            self.assertEqual(unrelated.read_text(encoding="utf-8"), "name: owner-owned workflow\n")

    def test_stale_proposal_is_rejected_before_writing(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "express"
            fixture(root)
            proposal, _ = build_proposal(root)
            approval = owner_approval(proposal)
            (root / "compose.yaml").write_text(COMPOSE + "# reviewed input changed\n", encoding="utf-8")
            with self.assertRaisesRegex(OnboardingError, "stale"):
                install(root, proposal, approval, base / "record.json", apply=True, allow_simulation=True)
            self.assertFalse((root / ".github/workflows/security-ci.yml").exists())

    def test_dependency_change_makes_proposal_stale(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "express"
            fixture(root)
            manifest = root / "package.json"
            manifest.write_text('{"dependencies":{"express":"4.18.2"}}\n', encoding="utf-8")
            proposal, _ = build_proposal(root)
            approval = owner_approval(proposal)
            manifest.write_text('{"dependencies":{"express":"4.19.0"}}\n', encoding="utf-8")
            with self.assertRaisesRegex(OnboardingError, "proposal is stale"):
                install(root, proposal, approval, base / "record.json", apply=True, allow_simulation=True)
            self.assertFalse((root / "ci/security_ci.py").exists())

    def test_changed_template_is_rejected_before_writing(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "express"
            fixture(root)
            template_copy = base / "templates"
            shutil.copytree(secure_ci_onboard.TEMPLATES, template_copy,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            with patch.object(secure_ci_onboard, "TEMPLATES", template_copy):
                proposal, _ = build_proposal(root)
                approval = owner_approval(proposal)
                semgrep = template_copy / "ci/semgrep.yml"
                semgrep.write_bytes(semgrep.read_bytes() + b"\n# changed after review\n")
                with self.assertRaisesRegex(OnboardingError, "templates changed"):
                    install(root, proposal, approval, base / "record.json", apply=True,
                            allow_simulation=True)
                self.assertFalse((root / "ci/security_ci.py").exists())

    def test_conflict_prevents_partial_install(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "express"
            fixture(root)
            target = root / ".github/workflows/security-ci.yml"
            target.parent.mkdir(parents=True)
            target.write_text("name: owner workflow\n", encoding="utf-8")
            proposal, _ = build_proposal(root)
            self.assertFalse(proposal["installable"])
            with self.assertRaisesRegex(OnboardingError, "unsupported or conflicting"):
                install(root, proposal, owner_approval(proposal), base / "record.json",
                        apply=True, allow_simulation=True)
            self.assertEqual(target.read_text(encoding="utf-8"), "name: owner workflow\n")
            self.assertFalse((root / "ci/security_ci.py").exists())

    def test_partial_write_failure_removes_only_files_written_by_attempt(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "express"
            fixture(root)
            proposal, _ = build_proposal(root)
            approval = owner_approval(proposal)
            original_open = Path.open
            write_count = [0]

            def fail_second(path, mode="r", *args, **kwargs):
                if mode == "xb":
                    write_count[0] += 1
                    if write_count[0] == 2:
                        raise OSError("synthetic write failure")
                return original_open(path, mode, *args, **kwargs)

            with patch.object(type(root), "open", fail_second):
                with self.assertRaisesRegex(OnboardingError, "rolled back"):
                    install(root, proposal, approval, base / "record.json", apply=True, allow_simulation=True)
            self.assertFalse((root / ".github/workflows/security-ci.yml").exists())
            self.assertFalse((root / "ci/security_ci.py").exists())
            self.assertFalse((base / "record.json").exists())


if __name__ == "__main__":
    unittest.main()
