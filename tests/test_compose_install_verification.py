import json
import tempfile
import unittest
from contextlib import chdir
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from scripts import onboard_compose


class ComposeInstallVerificationTests(unittest.TestCase):
    def test_default_plan_downloads_the_published_release_lock_asset(self):
        repo = "ThiagoMicki1/PurpleTeamWeb"
        references = {
            name: f"ghcr.io/thiagomicki1/purpleteamweb/{name}@sha256:" + digit * 64
            for name, digit in (("http", "a"), ("flow", "b"))
        }

        def github(*args):
            if args == ("gh", "api", f"repos/{repo}/releases/latest"):
                return CompletedProcess(args, 0, '{"tag_name":"v1.0.0"}')
            self.assertEqual(args[:-1], (
                "gh", "release", "download", "v1.0.0", "--repo", repo,
                "--pattern", "purpleteam-release-lock.json", "--dir",
            ))
            (Path(args[-1]) / "purpleteam-release-lock.json").write_text(json.dumps({
                "schema_version": 1,
                "repository": repo,
                "images": {name: {"reference": reference} for name, reference in references.items()},
            }), encoding="utf-8")
            return CompletedProcess(args, 0)

        with tempfile.TemporaryDirectory() as temporary, patch.object(
            onboard_compose, "PRODUCT_ROOT", Path(temporary)
        ), patch.dict(onboard_compose.os.environ, clear=True), patch.object(
            onboard_compose, "call", side_effect=github
        ) as gh:
            self.assertEqual(onboard_compose.release_images(), references)
            self.assertEqual(gh.call_count, 2)

    def test_detector_state_volume_is_seeded_for_non_root_runtime(self):
        dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(encoding="utf-8")
        state_permissions = "RUN mkdir /state && chown 65532:65532 /state"
        self.assertIn(state_permissions, dockerfile)
        self.assertLess(dockerfile.index(state_permissions), dockerfile.index("USER 65532:65532"))

    def test_local_detector_uses_a_full_image_id(self):
        image_id = "sha256:" + "a" * 64
        with patch.dict(onboard_compose.os.environ, {"PURPLE_TEAM_LOCAL_HTTP_IMAGE_ID": image_id}):
            with patch.object(onboard_compose, "release_images") as release:
                self.assertEqual(onboard_compose.http_detector_image(), image_id)
                release.assert_not_called()
        with patch.dict(onboard_compose.os.environ, {"PURPLE_TEAM_LOCAL_HTTP_IMAGE_ID": "example:latest"}):
            with self.assertRaises(onboard_compose.LabError):
                onboard_compose.http_detector_image()

    def test_status_works_without_an_ids_profile(self):
        with tempfile.TemporaryDirectory() as temporary, chdir(temporary):
            onboard_compose.install({onboard_compose.LAB / "onboarding.json": '{"ids":null}\n'}, write=True)
            report = onboard_compose.installation_status()
            self.assertEqual(report["status"], "healthy")
            self.assertIsNone(report["http_model"])

    def test_read_only_check_keeps_additional_managed_files_in_record(self):
        with tempfile.TemporaryDirectory() as temporary, chdir(temporary):
            onboarding = Path(".purple-team/onboarding.json")
            secure_ci = Path(".github/workflows/security-ci.yml")
            files = {onboarding: '{"app":"fixture"}\n', secure_ci: "name: Security CI\n"}
            onboard_compose.install(files, write=True)
            record_path = Path(".purple-team/install-record.json")
            before = json.loads(record_path.read_text(encoding="utf-8"))

            self.assertEqual(onboard_compose.install({onboarding: files[onboarding]}, write=False), 0)
            self.assertEqual(json.loads(record_path.read_text(encoding="utf-8")), before)

            secure_ci.write_text("name: changed\n", encoding="utf-8")
            with self.assertRaises(onboard_compose.LabError):
                onboard_compose.install({onboarding: files[onboarding]}, write=False)

    def test_pinned_image_digest_accepts_alias_and_rejects_mismatch(self):
        digest = "sha256:" + "a" * 64
        reference = f"docker.io/library/nginx@{digest}"
        self.assertTrue(onboard_compose.repo_digest_matches([f"nginx@{digest}"], reference))
        self.assertFalse(onboard_compose.repo_digest_matches([f"nginx@sha256:{'b' * 64}"], reference))
        self.assertFalse(onboard_compose.repo_digest_matches([f"other/nginx@{digest}"], reference))
        self.assertFalse(onboard_compose.repo_digest_matches(None, reference))


    def test_configured_profile_overrides_image_entrypoint_before_command(self):
        profile = {"id": "form_search_sqli", "method": "POST", "route": "/lookup",
                   "field": "q", "input_type": "form", "detector": "sqli", "max_bytes": 2048}
        config = {"profile": None, "input_profiles": [profile], "routes": [],
                  "http_model": "shared", "test_route": None}
        images = {"http": "ghcr.io/thiagomicki1/purpleteamweb/http@sha256:" + "a" * 64,
                  "flow": "ghcr.io/thiagomicki1/purpleteamweb/flow@sha256:" + "b" * 64}
        with patch.object(onboard_compose, "release_images", return_value=images):
            files = onboard_compose.ids_files(
                "web", 3000, config, "web-fixture", "isolated-lab", "purple-onboarding-express:local",
                app_spec={"image": "purple-onboarding-express:local"}, health="/health")

        compose = json.loads(files[onboard_compose.LAB / "compose.ids.json"])
        detector = compose["services"]["detector"]
        self.assertEqual(detector["entrypoint"], ["python", "-B", "/app/lab/protection/ids.py"])
        self.assertEqual(detector["command"], ["serve-configured-profiles"])


if __name__ == "__main__":
    unittest.main()
