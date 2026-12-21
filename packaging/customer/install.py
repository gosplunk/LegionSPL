#!/usr/bin/env python3
"""Install a staged, verified LegionSPL investigation image on this Docker engine."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def sha256(path):
    value = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def platform_name(os_name, architecture):
    arches = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
    if os_name != "linux" or architecture not in arches:
        raise ValueError(f"Unsupported Docker engine platform {os_name}/{architecture}.")
    return f"linux/{arches[architecture]}"


def load_manifest(directory):
    manifest = json.loads((directory / "manifest.json").read_text())
    revision = manifest["revision"]
    if (manifest.get("format") != 1 or not re.fullmatch("[a-f0-9]{40}", revision)
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", manifest["image_id"])
            or manifest["platform"] not in {"linux/arm64", "linux/amd64"}
            or manifest.get("image") != f"legionspl-investigation:{revision}-{manifest['platform'].split('/')[1]}"):
        raise ValueError("Unrecognized or incomplete customer release manifest.")
    filenames = {"image.tar.gz", "install.py", "compose.yaml", "START_HERE.md"}
    if set(manifest["sha256"]) != filenames:
        raise ValueError("The release manifest does not list the expected files.")
    for name in sorted(filenames):
        if sha256(directory / name) != manifest["sha256"][name]:
            raise ValueError(f"Integrity check failed for {name}. Copy the full release directory again.")
    return manifest


def capture(*args, env=None):
    return subprocess.check_output(list(args), text=True, env=env).strip()


def verify_image(manifest):
    cfg = json.loads(capture("docker", "image", "inspect", manifest["image"]))[0]
    labels = cfg["Config"].get("Labels") or {}
    if (cfg["Id"] != manifest["image_id"] or labels.get("org.opencontainers.image.revision") != manifest["revision"]
            or labels.get("io.legionspl.edition") != "investigation"
            or platform_name(cfg["Os"], cfg["Architecture"]) != manifest["platform"]):
        raise ValueError("The Docker image identity does not match the release manifest.")


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", default="legionspl-customer", help="Compose project and persistent volume prefix")
    parser.add_argument("--bind", default="127.0.0.1", help="IPv4 host listener address")
    parser.add_argument("--port", type=int, default=8787, help="Published browser port")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", args.site) or not 1 <= args.port <= 65535:
        parser.error("Choose a lowercase site name of at most 48 characters and a valid TCP port.")
    ipaddress.IPv4Address(args.bind)
    return args


def main():
    args = parse_args()
    directory = Path(__file__).resolve().parent
    release = load_manifest(directory)
    os_name, arch = capture("docker", "info", "--format", "{{.OSType}} {{.Architecture}}").split()
    if platform_name(os_name, arch) != release["platform"]:
        raise ValueError(f"This kit requires {release['platform']}. The Docker engine reports {os_name}/{arch}.")
    capture("docker", "compose", "version")
    if not capture("docker", "image", "ls", "--no-trunc", "--quiet", release["image"]):
        subprocess.run(["docker", "image", "load", "-i", str(directory / "image.tar.gz")], check=True)
    verify_image(release)
    env = {**os.environ, "LEGION_SITE_IMAGE": release["image"], "LEGION_SITE_BIND": args.bind,
           "LEGION_SITE_PORT": str(args.port)}
    compose = ["docker", "compose", "--env-file", os.devnull, "--project-name", args.site,
               "-f", str(directory / "compose.yaml")]
    subprocess.run([*compose, "up", "-d", "--no-build", "--pull", "never", "--wait",
                    "--wait-timeout", "100", "investigation"], env=env, check=True)
    container = capture(*compose, "ps", "-q", "investigation", env=env)
    if not container or capture("docker", "inspect", "--format", "{{.Image}}", container) != release["image_id"]:
        raise ValueError("The running investigation service is not using the verified image.")
    print(f"LegionSPL {release['revision'][:12]} is running at http://{args.bind}:{args.port}/login")
    print(f"Site: {args.site}. Startup log: docker logs {container[:12]}.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Installation stopped. {exc}", file=sys.stderr)
        raise SystemExit(1)
