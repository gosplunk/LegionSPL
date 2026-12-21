#!/usr/bin/env python3
"""Select the real QUALITY profile for the deployed Agent Smith sidecar."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from runtime_config import (
    MODEL_PROFILE_ENV_KEY,
    MODEL_PROFILE_QUALITY,
    PROJECT_ROOT,
    QUALITY_MODEL_QUERY_WRITER,
    UI_ENV_PATH,
    write_env_file,
)

DEFAULT_OLLAMA_HOST = "http://192.0.2.173:11434"
DEFAULT_CONTAINER = "agtsmith-ui-deploy"


def _container_running(name: str) -> bool:
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", name],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        if "No such object" in proc.stderr:
            return False
        raise RuntimeError("docker_access_required")
    return proc.stdout.strip().lower() == "true"


def _write_container_config(container: str, updates: dict[str, str]) -> None:
    code = (
        "import json,sys;"
        "sys.path[:0]=['/app','/app/scripts'];"
        "from runtime_config import write_env_file;"
        "write_env_file(json.loads(sys.argv[1]))"
    )
    proc = subprocess.run(
        [
            "docker",
            "exec",
            container,
            "env",
            "PYTHONPATH=/app:/app/scripts",
            "python",
            "-c",
            code,
            json.dumps(updates, separators=(",", ":")),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError("container_config_update_failed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ollama-host", default=DEFAULT_OLLAMA_HOST)
    parser.add_argument("--container", default=DEFAULT_CONTAINER)
    parser.add_argument("--host-config", type=Path, default=UI_ENV_PATH)
    parser.add_argument("--container-only", action="store_true")
    args = parser.parse_args()
    updates = {
        MODEL_PROFILE_ENV_KEY: MODEL_PROFILE_QUALITY,
        "AGTSMITH_REQUIRE_ENVIRONMENT_PROFILE": "1",
        "OLLAMA_HOST": str(args.ollama_host).strip().rstrip("/"),
    }
    if not args.container_only:
        write_env_file(updates, args.host_config)
        print(f"Host profile: {args.host_config.relative_to(PROJECT_ROOT) if args.host_config.is_relative_to(PROJECT_ROOT) else args.host_config}")
    try:
        if _container_running(args.container):
            _write_container_config(args.container, updates)
            restart = subprocess.run(
                ["docker", "restart", args.container],
                capture_output=True,
                text=True,
                check=False,
            )
            if restart.returncode != 0:
                raise RuntimeError("container_restart_failed")
            print(f"Deployed profile: {MODEL_PROFILE_QUALITY} ({QUALITY_MODEL_QUERY_WRITER})")
            print(f"Inference endpoint: {updates['OLLAMA_HOST']}")
            print(f"Restarted: {args.container}")
        else:
            print(f"Container {args.container} is not running; host configuration is ready for the next start.")
    except RuntimeError as exc:
        print(f"Quality profile was not deployed: {exc}")
        print("Run this command as an account with Docker access, then rerun demo preflight.")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
