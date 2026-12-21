"""Regression tests for host-compatible, revision-pinned Docker deployment."""

from __future__ import annotations

import unittest
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from scripts import docker_deploy


ROOT = Path(__file__).resolve().parents[2]


class DockerDeployContractTests(unittest.TestCase):
    def test_readiness_waits_for_real_http_success_or_redirect(self) -> None:
        source = (ROOT / '.cursor/skills/agtsmith-docker-build/scripts/deploy.sh').read_text()
        readiness = 'ready=0\n' + source.split('ready=0\n', 1)[1].split('\nif [[ "$ready"', 1)[0]
        for final_code, expected_ready, expected_calls in [('302', '1', 3), ('503', '0', 45)]:
            with self.subTest(final_code=final_code), tempfile.TemporaryDirectory() as directory:
                counter = Path(directory) / 'calls'
                counter.write_text('0')
                # Execute the actual script loop with controlled curl outcomes.
                # Failed curl already writes 000 before returning nonzero.
                harness = '''set -euo pipefail
curl() {
  n=$(cat "$COUNTER")
  n=$((n+1))
  echo "$n" > "$COUNTER"
  if [[ "$n" -lt 3 ]]; then printf 000; return 7; fi
  printf '%s' "$FINAL_CODE"
}
sleep() { :; }
''' + readiness + '\nprintf "%s %s %s" "$ready" "$code" "$(cat "$COUNTER")"\n'
                result = subprocess.run(['bash', '-c', harness], check=True, capture_output=True, text=True,
                    env={'COUNTER': str(counter), 'FINAL_CODE': final_code, 'PATH': '/usr/bin:/bin'})
                self.assertEqual(result.stdout, f'{expected_ready} {final_code} {expected_calls}')

    def test_protected_evaluation_paths_are_excluded_from_build_context(self) -> None:
        dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        for pattern in (
            "**/*[Hh][Oo][Ll][Dd][Oo][Uu][Tt]*",
            "**/*[Ee][Vv][Aa][Ll]21*",
            "**/*[Aa][Dd][Vv]24*",
        ):
            self.assertIn(pattern, dockerignore)
        self.assertIn("!scripts/holdout_firewall.py", dockerignore)
        self.assertTrue(docker_deploy._is_protected_build_path("benchmarks/private_holdout/cases.json"))
        self.assertTrue(docker_deploy._is_protected_build_path("artifacts/EVAL21/results.json"))
        self.assertTrue(docker_deploy._is_protected_build_path("benchmarks/ADV24_confirmation.json"))
        self.assertFalse(docker_deploy._is_protected_build_path("scripts/holdout_firewall.py"))

    def test_source_identity_never_requests_protected_diff_content(self) -> None:
        calls: list[tuple[str, ...]] = []

        def git_output(*args: str) -> bytes:
            calls.append(args)
            if args[0] == "rev-parse":
                return b"a" * 40 + b"\n"
            if args[:3] == ("diff", "--name-only", "-z"):
                return b"scripts/safe.py\0benchmarks/private_holdout/cases.json\0"
            if args[:3] == ("diff", "--binary", "HEAD"):
                self.assertIn("scripts/safe.py", args)
                self.assertNotIn("benchmarks/private_holdout/cases.json", args)
                return b"safe diff"
            if args[:3] == ("ls-files", "--others", "--exclude-standard"):
                return b"scripts/private_eval21.json\0"
            raise AssertionError(args)

        with patch.object(docker_deploy, "_git_output", side_effect=git_output):
            identity = docker_deploy.source_identity()

        self.assertIn("-dirty-", identity.build_id)
        self.assertFalse(
            any("private_holdout" in arg or "eval21" in arg for call in calls for arg in call)
        )

    def test_model_lab_bridge_credentials_are_server_environment_only(self) -> None:
        compose = (ROOT / "docker-compose.deploy.yml").read_text(encoding="utf-8")
        self.assertIn('MODEL_LAB_URL: "${MODEL_LAB_URL:-http://127.0.0.1:8798}"', compose)
        self.assertNotIn('MODEL_LAB_TOKEN: "${MODEL_LAB_TOKEN:-}"', compose)
        self.assertIn('MODEL_LAB_BRIDGE_ENV_FILE', compose)
        self.assertNotIn("MODEL_LAB_TOKEN=", (ROOT / "Dockerfile.deploy").read_text())

    @unittest.skipUnless(shutil.which("docker"), "Docker Compose is unavailable")
    def test_model_lab_bridge_uses_same_protected_credential_and_existing_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            credential = Path(directory) / "bridge.env"
            credential.write_text("MODEL_LAB_TOKEN=fixture-only-bridge-credential-24\n")
            credential.chmod(0o600)
            env = dict(os.environ, AGTSMITH_SOURCE_REVISION="fixture", AGTSMITH_BUILD_ID="fixture",
                       AGTSMITH_DEPLOY_IMAGE="fixture:local", MODEL_LAB_BRIDGE_ENV_FILE=str(credential))
            # Parse in memory: config output can contain real deployment secrets.
            result = subprocess.run(docker_deploy.compose_command("--profile", "model-lab", "config", "--format", "json"),
                                    env=env, capture_output=True, text=True, check=True)
            services = json.loads(result.stdout)["services"]
            ui, api = services["agtsmith-ui-deploy"], services["agtsmith-model-lab"]
            self.assertEqual(ui["environment"]["MODEL_LAB_TOKEN"], "fixture-only-bridge-credential-24")
            self.assertEqual(ui["environment"]["MODEL_LAB_TOKEN"], api["environment"]["MODEL_LAB_TOKEN"])
            self.assertEqual(api["command"], ["python", "-m", "spl_qlora_model_lab", "--db",
                                             "/app/artifacts/model_lab/ledger.sqlite3", "serve", "--port", "8798"])
            self.assertEqual(api["network_mode"], "host")
            ui_artifacts = next(v["source"] for v in ui["volumes"] if v["target"] == "/app/artifacts")
            api_artifacts = next(v["source"] for v in api["volumes"] if v["target"] == "/app/artifacts")
            self.assertEqual(ui_artifacts, api_artifacts)

    def test_base_compose_is_host_compatible_and_gpu_is_opt_in(self) -> None:
        base = (ROOT / "docker-compose.deploy.yml").read_text(encoding="utf-8")
        nvidia = (ROOT / "docker-compose.deploy.nvidia.yml").read_text(
            encoding="utf-8"
        )

        self.assertNotIn("/dev/nvidia", base)
        self.assertNotIn("/usr/bin/nvidia-smi", base)
        self.assertIn("/dev/nvidiactl", nvidia)
        self.assertIn("/usr/bin/nvidia-smi", nvidia)

    def test_compose_preserves_private_volumes_and_requires_build_identity(self) -> None:
        compose = (ROOT / "docker-compose.deploy.yml").read_text(encoding="utf-8")

        self.assertIn("agtsmith_deploy_config:/app/config", compose)
        self.assertIn("agtsmith_deploy_artifacts:/app/artifacts", compose)
        self.assertIn("AGTSMITH_DEPLOY_IMAGE:?", compose)
        self.assertIn("AGTSMITH_SOURCE_REVISION:?", compose)
        self.assertIn("AGTSMITH_BUILD_ID:?", compose)
        self.assertIn("pull_policy: never", compose)
        self.assertNotIn("agtsmith-ui-deploy:local", compose)

    def test_deployment_image_carries_revision_and_build_identity(self) -> None:
        dockerfile = (ROOT / "Dockerfile.deploy").read_text(encoding="utf-8")

        self.assertIn("ARG AGTSMITH_SOURCE_REVISION", dockerfile)
        self.assertIn("ARG AGTSMITH_BUILD_ID", dockerfile)
        self.assertIn("org.opencontainers.image.revision", dockerfile)
        self.assertIn("io.agtsmith.build-id", dockerfile)

    def test_image_verification_rejects_stale_revision(self) -> None:
        identity = docker_deploy.SourceIdentity(
            revision="a" * 40,
            build_id="a" * 40,
        )
        stale = {
            "Id": "sha256:stale",
            "Config": {
                "Labels": {
                    docker_deploy.REVISION_LABEL: "b" * 40,
                    docker_deploy.BUILD_ID_LABEL: identity.build_id,
                }
            },
        }

        with patch.object(docker_deploy, "_inspect", return_value=stale):
            with self.assertRaisesRegex(RuntimeError, "image revision mismatch"):
                docker_deploy.verify_image(identity)

    def test_running_mismatch_is_removed_instead_of_left_serving(self) -> None:
        identity = docker_deploy.SourceIdentity(
            revision="a" * 40,
            build_id="a" * 40,
        )
        stale = {
            "Id": "container-stale",
            "Image": "sha256:stale",
            "State": {"Running": True},
            "Config": {"Labels": {}},
        }

        with patch.object(
            docker_deploy, "_inspect", return_value=stale
        ), patch.object(
            docker_deploy.time, "sleep"
        ), patch.object(
            docker_deploy.subprocess, "run"
        ) as run:
            with self.assertRaisesRegex(RuntimeError, "verification failed"):
                docker_deploy.verify_running(identity, "sha256:current")

        self.assertEqual(
            run.call_args.args[0],
            ["docker", "rm", "-f", docker_deploy.CONTAINER_NAME],
        )

    def test_normal_deploy_builds_before_compose_up_and_verifies(self) -> None:
        identity = docker_deploy.SourceIdentity(
            revision="a" * 40,
            build_id="a" * 40,
        )
        with patch.object(
            docker_deploy, "build", return_value="sha256:current"
        ) as build, patch.object(
            docker_deploy, "_remove_unmanaged_container"
        ) as remove_unmanaged, patch.object(
            docker_deploy.subprocess, "run"
        ) as run, patch.object(
            docker_deploy, "verify_running"
        ) as verify, patch.object(docker_deploy, "verify_http"), patch.object(docker_deploy, "cleanup_storage", return_value={}):
            docker_deploy.deploy(identity)

        build.assert_called_once_with(identity, nvidia=False)
        remove_unmanaged.assert_called_once_with()
        self.assertIn("--no-build", run.call_args.args[0])
        verify.assert_called_once_with(identity, "sha256:current")

    def test_no_direct_run_or_hotpatch_fallback_remains(self) -> None:
        deploy_script = (ROOT / "scripts" / "docker_deploy.py").read_text(
            encoding="utf-8"
        )
        manual_script = (ROOT / "scripts" / "docker-deploy-manual.sh").read_text(
            encoding="utf-8"
        )
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")

        self.assertNotIn('"docker", "run"', deploy_script)
        self.assertNotIn("docker run", manual_script)
        hotpatch = makefile.split("\ndocker-deploy-hotpatch:\n", 1)[1].split(
            "\ndocker-deploy-down:\n", 1
        )[0]
        self.assertIn("disabled", hotpatch)
        self.assertNotIn("docker cp", hotpatch)


class DockerStorageTests(unittest.TestCase):
    @staticmethod
    def image(ident, created, tags=None):
        return dict(Id=ident, Created=created, RepoTags=tags or ["agtsmith-ui-deploy:"+ident], Size=100)

    def test_retains_all_container_images_and_two_unused_rollbacks(self):
        images=[self.image(str(n),str(n)) for n in range(8)]
        images.append(self.image("foreign","9",["another-project:old"]))
        images.append(self.image("alias","9",["agtsmith-ui-deploy:a","agtsmith-ui-deploy:b"]))
        plan=docker_deploy.retention_plan(images,{"0","7","stopped-container"})
        self.assertEqual(plan['rollback'],['5','6'])
        self.assertEqual({x['id'] for x in plan['remove']},{'1','2','3','4'})
        self.assertEqual(plan['retained_aliases'],['alias'])

    def test_foreign_fixture_ancestors_remain_protected_through_untagged_layers(self):
        images=[self.image(str(n),str(n)) for n in range(5)]
        images += [dict(self.image('middle','6'),RepoTags=[],Parent='0'),
                   dict(self.image('fixture','7',['legion-lifecycle-restart-fixture:old']),Parent='middle')]
        plan=docker_deploy.retention_plan(images,set())
        self.assertTrue({'0','middle','fixture'}.issubset(plan['protected']))
        self.assertEqual({x['id'] for x in plan['remove']},{'1','2'})
        self.assertEqual(plan['rollback'],['3','4'])

    def test_read_only_plan_never_mutates_docker(self):
        with patch.object(docker_deploy,'deployment_images',return_value=[self.image(str(n),str(n)) for n in range(4)]), patch.object(docker_deploy,'container_image_ids',return_value=set()), patch.object(docker_deploy.subprocess,'run') as run:
            result=docker_deploy.cleanup_storage()
        self.assertFalse(result['apply'])
        run.assert_not_called()

    def test_rechecks_late_container_reference_and_docker_refusal(self):
        from types import SimpleNamespace
        images=[self.image(str(n),str(n)) for n in range(5)]
        with patch.object(docker_deploy,'deployment_images',return_value=images), patch.object(docker_deploy,'container_image_ids',side_effect=[set(),{'0'},{'0'},{'0'}]), patch.object(docker_deploy,'_inspect',side_effect=lambda kind,ident:next(i for i in images if i['Id']==ident)), patch.object(docker_deploy.subprocess,'run',side_effect=[SimpleNamespace(returncode=1),SimpleNamespace(returncode=0),SimpleNamespace(stdout='cache reclaimed')]) as run:
            result=docker_deploy.cleanup_storage(apply=True)
        self.assertEqual(result['removed'],['1'])
        self.assertEqual({x['id'] for x in result['skipped']},{'0','2'})
        calls=[x.args[0] for x in run.call_args_list]
        self.assertEqual(calls[0],['docker','image','rm','--no-prune','2'])
        self.assertEqual(calls[-1],['docker','builder','prune','--all','--force','--keep-storage','4GB'])
        self.assertTrue(all('--force' not in c for c in calls if 'image' in c))

    def test_changed_tags_are_preserved(self):
        images=[self.image(str(n),str(n)) for n in range(3)]
        with patch.object(docker_deploy,'deployment_images',return_value=images), patch.object(docker_deploy,'container_image_ids',return_value=set()), patch.object(docker_deploy,'_inspect',return_value=self.image('0','0',['foreign:new'])), patch.object(docker_deploy.subprocess,'run',return_value=type('Cache',(),{'stdout':''})()) as run:
            result=docker_deploy.cleanup_storage(apply=True)
        self.assertEqual(len(result['skipped']),1)
        self.assertEqual(run.call_count,1)  # cache only

    def test_http_failure_prevents_cleanup(self):
        identity=docker_deploy.SourceIdentity('a'*40,'a'*40)
        with patch.object(docker_deploy,'build',return_value='new'),patch.object(docker_deploy,'_remove_unmanaged_container'),patch.object(docker_deploy.subprocess,'run'),patch.object(docker_deploy,'verify_running'),patch.object(docker_deploy,'verify_http',side_effect=RuntimeError('not ready')),patch.object(docker_deploy,'cleanup_storage') as cleanup:
            with self.assertRaisesRegex(RuntimeError,'not ready'):
                docker_deploy.deploy(identity)
        cleanup.assert_not_called()

    def test_ui_only_deploy_preserves_workers_and_cleans_after_readiness(self):
        identity=docker_deploy.SourceIdentity('a'*40,'a'*40);order=[]
        with patch.object(docker_deploy,'build',return_value='new'),patch.object(docker_deploy,'_remove_unmanaged_container'),patch.object(docker_deploy.subprocess,'run') as run,patch.object(docker_deploy,'verify_running',side_effect=lambda *args:order.append('identity')),patch.object(docker_deploy,'verify_http',side_effect=lambda:order.append('http')),patch.object(docker_deploy,'cleanup_storage',side_effect=lambda **kw:order.append('cleanup') or {}):
            docker_deploy.deploy(identity,ui_only=True)
        self.assertEqual(run.call_args.args[0][-5:],['up','-d','--no-build','--no-deps','agtsmith-ui-deploy'])
        self.assertEqual(order,['identity','http','cleanup'])

    def test_inspection_never_reads_container_environment(self):
        with patch.object(docker_deploy.subprocess,'check_output',return_value='{}') as read:
            docker_deploy._inspect('container','target')
        self.assertNotIn('Env',read.call_args.args[0][-2])
        self.assertIn('"Labels"',read.call_args.args[0][-2])

    def test_worktrees_share_an_exclusive_deploy_cleanup_lock(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(docker_deploy,'_git_output',return_value=directory.encode()):
            with docker_deploy.deployment_lock():
                self.assertEqual((Path(directory)/"docker-deploy.lock").stat().st_mode & 0o777, 0o660)
                with self.assertRaisesRegex(RuntimeError,'another deployment'):
                    with docker_deploy.deployment_lock():
                        self.fail('competing cleanup acquired lock')
            with docker_deploy.deployment_lock():
                pass

    def test_unlabelled_intermediate_metadata_uses_optional_label_lookup(self):
        with patch.object(docker_deploy.subprocess,'check_output',return_value='{"Id":"base","Config":{"Labels":null}}') as read:
            image=docker_deploy._inspect('image','base')
        self.assertIsNone(image['Config']['Labels'])
        self.assertIn('index .Config "Labels"',read.call_args.args[0][-2])

    def test_resources_are_separate_from_changing_code_and_history_is_excluded(self):
        dockerfile=(ROOT/'Dockerfile.deploy').read_text();ignore=(ROOT/'.dockerignore').read_text()
        self.assertNotIn('COPY . /app',dockerfile)
        self.assertIn('COPY docs/images /app/docs/images',dockerfile)
        self.assertIn('COPY scripts /app/scripts',dockerfile)
        self.assertIn('docs/migration',ignore)
        self.assertIn('docs/training-control/studio',ignore)
        self.assertTrue((ROOT/'docs/model-lab/contracts/SCENARIO_V1.schema.json').is_file())


if __name__ == "__main__":
    unittest.main()
