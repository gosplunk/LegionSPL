#!/usr/bin/env python3
"""Build and run the revision-pinned Docker deployment."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request
import urllib.error
from dataclasses import dataclass
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
BASE_COMPOSE = ROOT / "docker-compose.deploy.yml"
NVIDIA_COMPOSE = ROOT / "docker-compose.deploy.nvidia.yml"
CONTAINER_NAME = "agtsmith-ui-deploy"
ROLLBACK_IMAGES = 2
BUILD_CACHE_LIMIT = "4GB"
REVISION_LABEL = "org.opencontainers.image.revision"
BUILD_ID_LABEL = "io.agtsmith.build-id"
PROTECTED_BUILD_PATH_MARKERS = ("holdout", "eval21", "adv24")
PROTECTED_BUILD_PATH_ALLOWLIST = {"scripts/holdout_firewall.py"}


@dataclass(frozen=True)
class SourceIdentity:
    revision: str
    build_id: str

    @property
    def image(self) -> str:
        return f"agtsmith-ui-deploy:{self.build_id}"

    def environment(self) -> dict[str, str]:
        env = os.environ.copy()
        env.update(
            {
                "AGTSMITH_SOURCE_REVISION": self.revision,
                "AGTSMITH_BUILD_ID": self.build_id,
                "AGTSMITH_DEPLOY_IMAGE": self.image,
            }
        )
        return env


def _git_output(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=ROOT)


def _is_protected_build_path(path: str | Path) -> bool:
    normalized = Path(path).as_posix().lstrip("./")
    if normalized in PROTECTED_BUILD_PATH_ALLOWLIST:
        return False
    lowered = normalized.casefold()
    return any(marker in lowered for marker in PROTECTED_BUILD_PATH_MARKERS)


def source_identity() -> SourceIdentity:
    revision = _git_output("rev-parse", "HEAD").decode("ascii").strip()
    tracked_names_raw = _git_output("diff", "--name-only", "-z", "HEAD", "--", ".")
    tracked_names = sorted(
        item
        for item in tracked_names_raw.split(b"\0")
        if item and not _is_protected_build_path(os.fsdecode(item))
    )
    tracked_diff = (
        _git_output("diff", "--binary", "HEAD", "--", *(os.fsdecode(item) for item in tracked_names))
        if tracked_names
        else b""
    )
    untracked_raw = _git_output("ls-files", "--others", "--exclude-standard", "-z")
    untracked = sorted(
        item
        for item in untracked_raw.split(b"\0")
        if item and not _is_protected_build_path(os.fsdecode(item))
    )
    if not tracked_diff and not untracked:
        return SourceIdentity(revision=revision, build_id=revision)

    digest = hashlib.sha256()
    digest.update(b"tracked-diff\0")
    digest.update(tracked_diff)
    for raw_path in untracked:
        relative = Path(os.fsdecode(raw_path))
        if relative.is_absolute() or ".." in relative.parts:
            raise RuntimeError("git returned an unsafe untracked path")
        path = ROOT / relative
        digest.update(b"\0untracked\0")
        digest.update(raw_path)
        digest.update(b"\0")
        if path.is_symlink():
            digest.update(b"symlink\0")
            digest.update(os.fsencode(os.readlink(path)))
        else:
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
    return SourceIdentity(
        revision=revision,
        build_id=f"{revision}-dirty-{digest.hexdigest()[:12]}",
    )


def compose_command(*args: str, nvidia: bool = False) -> list[str]:
    command = ["docker", "compose", "-f", str(BASE_COMPOSE)]
    if nvidia:
        command.extend(["-f", str(NVIDIA_COMPOSE)])
    command.extend(args)
    return command


def _inspect(kind: str, name: str) -> dict[str, Any]:
    # Inspect only public identity/state fields, never container environment values.
    fields = ('"Id":{{json .Id}},"Config":{"Labels":{{json (index .Config "Labels")}}}')
    if kind == "container":
        fields += ',"Image":{{json .Image}},"State":{"Running":{{json .State.Running}}}'
    else:
        fields += ',"Created":{{json .Created}},"RepoTags":{{json .RepoTags}},"Size":{{json .Size}},"Parent":{{json .Parent}}'
    output = subprocess.check_output(
        ["docker", kind, "inspect", "--format", "{" + fields + "}", name],
        cwd=ROOT, text=True,
    )
    return json.loads(output)


@contextmanager
def deployment_lock():
    # All related worktrees use this common Git directory. No service/daemon added.
    common = Path(_git_output("rev-parse", "--git-common-dir").decode().strip())
    common = common if common.is_absolute() else ROOT / common
    fd = os.open(common / "docker-deploy.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o660)
    try:
        if os.fstat(fd).st_uid == os.geteuid():
            os.fchmod(fd, 0o660)  # preserve access for the shared repository group
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("another deployment or storage cleanup is active") from None
        yield
    finally:
        os.close(fd)


def container_image_ids() -> set[str]:
    identifiers = subprocess.check_output(
        ["docker", "container", "ls", "-aq", "--no-trunc"], text=True
    ).split()
    if not identifiers:
        return set()
    # Include stopped containers; never inspect their configuration or credentials.
    values = subprocess.check_output(
        ["docker", "container", "inspect", "--format", "{{.Image}}", *identifiers], text=True
    ).split()
    return set(values)


def deployment_images() -> list[dict[str, Any]]:
    identifiers = sorted(set(subprocess.check_output(
        ["docker", "image", "ls", "--all", "--no-trunc", "--format", "{{.ID}}"], text=True
    ).split()))
    return [_inspect("image", ident) for ident in identifiers]


def retention_plan(images: list[dict[str, Any]], protected: set[str]) -> dict[str, Any]:
    # Only single-tagged images in this exact family can be removed by immutable
    # ID without force. Foreign/multiple aliases require separate review.
    # A separately owned tagged image can depend on an old deployment image.
    # Preserve those ancestors too, including through untagged legacy layers.
    protected = set(protected)
    by_id = {image["Id"]: image for image in images}
    protected.update(image["Id"] for image in images if image.get("RepoTags") and
        (len(image["RepoTags"]) != 1 or not image["RepoTags"][0].startswith(CONTAINER_NAME + ":")))
    pending = list(protected)
    while pending:
        parent = by_id.get(pending.pop(), {}).get("Parent")
        if parent and parent not in protected:
            protected.add(parent)
            pending.append(parent)
    eligible = sorted((image for image in images
        if len(image.get("RepoTags") or []) == 1
        and image["RepoTags"][0].startswith(CONTAINER_NAME + ":")
        and image["Id"] not in protected), key=lambda image: (image["Created"], image["Id"]), reverse=True)
    rollback = {image["Id"] for image in eligible[:ROLLBACK_IMAGES]}
    return dict(protected=sorted(protected), rollback=sorted(rollback),
        remove=[dict(id=image["Id"], tag=image["RepoTags"][0], bytes=image["Size"])
                for image in eligible[ROLLBACK_IMAGES:]],
        retained_aliases=[image["Id"] for image in images if len(image.get("RepoTags") or []) != 1])


def cleanup_storage(*, apply: bool = False, protect: tuple[str, ...] = ()) -> dict[str, Any]:
    plan = retention_plan(deployment_images(), container_image_ids() | set(protect))
    result = dict(apply=apply, plan=plan, removed=[], skipped=[], build_cache_limit=BUILD_CACHE_LIMIT)
    if not apply:
        return result
    for image in plan["remove"]:
        # Recheck each immutable ID immediately before removal. Docker independently
        # refuses an in-use image; --force, container and volume pruning are absent.
        if image["id"] in container_image_ids() | set(protect):
            result["skipped"].append(dict(id=image["id"], reason="container reference appeared"))
            continue
        current = _inspect("image", image["id"])
        if current.get("RepoTags") != [image["tag"]]:
            result["skipped"].append(dict(id=image["id"], reason="image tags changed"))
            continue
        removed = subprocess.run(["docker", "image", "rm", "--no-prune", image["id"]],
            capture_output=True, text=True, check=False)
        if removed.returncode:
            result["skipped"].append(dict(id=image["id"], reason="Docker refused removal"))
        else:
            result["removed"].append(image["id"])
    # Shared default-builder cache is disposable. Docker excludes active records;
    # named volumes, container layers and running images are not pruned.
    cache = subprocess.run(["docker", "builder", "prune", "--all", "--force",
        "--keep-storage", BUILD_CACHE_LIMIT], capture_output=True, text=True, check=True)
    result["cache_result"] = cache.stdout.strip()
    return result


def verify_http() -> None:
    for _ in range(30):
        try:
            with urllib.request.urlopen("http://127.0.0.1:8787/", timeout=3) as response:
                if 200 <= response.status < 400:
                    return
        except (OSError, urllib.error.HTTPError):
            pass
        time.sleep(1)
    raise RuntimeError("deployed UI did not pass HTTP readiness; storage cleanup skipped")


def verify_image(identity: SourceIdentity) -> str:
    image = _inspect("image", identity.image)
    labels = image.get("Config", {}).get("Labels") or {}
    if labels.get(REVISION_LABEL) != identity.revision:
        raise RuntimeError(
            f"image revision mismatch: expected {identity.revision}, "
            f"got {labels.get(REVISION_LABEL, 'missing')}"
        )
    if labels.get(BUILD_ID_LABEL) != identity.build_id:
        raise RuntimeError(
            f"image build identity mismatch: expected {identity.build_id}, "
            f"got {labels.get(BUILD_ID_LABEL, 'missing')}"
        )
    return str(image["Id"])


def verify_running(identity: SourceIdentity, expected_image_id: str) -> None:
    last_error = "container did not appear"
    for _ in range(15):
        try:
            container = _inspect("container", CONTAINER_NAME)
        except subprocess.CalledProcessError:
            time.sleep(1)
            continue
        labels = container.get("Config", {}).get("Labels") or {}
        state = container.get("State", {})
        checks = {
            "running state": state.get("Running") is True,
            "image id": container.get("Image") == expected_image_id,
            "revision label": labels.get(REVISION_LABEL) == identity.revision,
            "build identity label": labels.get(BUILD_ID_LABEL) == identity.build_id,
        }
        failed = [name for name, ok in checks.items() if not ok]
        if not failed:
            print(
                "[docker-deploy] verified "
                f"container={str(container['Id'])[:12]} "
                f"image={expected_image_id[:19]} "
                f"build_id={identity.build_id}"
            )
            return
        last_error = ", ".join(failed)
        time.sleep(1)
    subprocess.run(
        ["docker", "rm", "-f", CONTAINER_NAME],
        cwd=ROOT,
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    raise RuntimeError(f"running deployment verification failed: {last_error}")


def build(identity: SourceIdentity, *, nvidia: bool = False) -> str:
    print(
        "[docker-deploy] building current source "
        f"revision={identity.revision} build_id={identity.build_id}"
    )
    subprocess.run(
        compose_command("build", nvidia=nvidia),
        cwd=ROOT,
        env=identity.environment(),
        check=True,
    )
    if source_identity() != identity:
        raise RuntimeError("source changed during image build; rerun deployment")
    image_id = verify_image(identity)
    print(f"[docker-deploy] verified image={image_id[:19]}")
    return image_id


def _remove_unmanaged_container() -> None:
    try:
        container = _inspect("container", CONTAINER_NAME)
    except subprocess.CalledProcessError:
        return
    labels = container.get("Config", {}).get("Labels") or {}
    is_compose_service = (
        labels.get("com.docker.compose.service") == CONTAINER_NAME
        and labels.get("com.docker.compose.project") == "agtsmith"
    )
    if is_compose_service:
        return
    print(
        "[docker-deploy] replacing unmanaged UI container; "
        "named volumes are preserved"
    )
    subprocess.run(
        ["docker", "rm", "-f", CONTAINER_NAME],
        cwd=ROOT,
        check=True,
        stdout=subprocess.DEVNULL,
    )


def deploy(identity: SourceIdentity, *, nvidia: bool = False, ui_only: bool = False) -> None:
    image_id = build(identity, nvidia=nvidia)
    _remove_unmanaged_container()
    subprocess.run(
        compose_command("up", "-d", "--no-build", *(("--no-deps", CONTAINER_NAME) if ui_only else ()), nvidia=nvidia),
        cwd=ROOT,
        env=identity.environment(),
        check=True,
    )
    verify_running(identity, image_id)
    verify_http()
    result = cleanup_storage(apply=True, protect=(image_id,))
    print("[docker-deploy] storage " + json.dumps(result))


def run_compose_action(
    identity: SourceIdentity,
    action: str,
    *,
    nvidia: bool = False,
) -> None:
    extra = ("--tail=200", "-f") if action == "logs" else ()
    subprocess.run(
        compose_command(action, *extra, nvidia=nvidia),
        cwd=ROOT,
        env=identity.environment(),
        check=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("build", "up", "down", "logs", "config", "cleanup"))
    parser.add_argument(
        "--nvidia",
        action="store_true",
        help="add the explicit NVIDIA host-device overlay",
    )
    parser.add_argument("--ui-only", action="store_true", help="replace only the UI; preserve running worker containers")
    parser.add_argument("--apply", action="store_true", help="apply cleanup (cleanup defaults to a read-only plan)")
    args = parser.parse_args()
    if args.ui_only and args.action != "up":
        parser.error("--ui-only requires up")
    if args.apply and args.action != "cleanup":
        parser.error("--apply requires cleanup")
    if args.action == "cleanup":
        with deployment_lock():
            print(json.dumps(cleanup_storage(apply=args.apply), indent=2))
        return 0
    identity = source_identity()
    try:
        if args.action == "build":
            with deployment_lock():
                image_id = build(identity, nvidia=args.nvidia)
                print(json.dumps(cleanup_storage(apply=True, protect=(image_id,))))
        elif args.action == "up":
            with deployment_lock():
                deploy(identity, nvidia=args.nvidia, ui_only=args.ui_only)
        elif args.action == "config":
            run_compose_action(identity, "config", nvidia=args.nvidia)
        else:
            run_compose_action(identity, args.action, nvidia=args.nvidia)
    except (RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"[docker-deploy] failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
