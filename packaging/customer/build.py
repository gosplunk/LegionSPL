#!/usr/bin/env python3
"""Build a transferable, single-platform investigation kit from a clean LegionSPL release image."""
import argparse
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from install import capture, platform_name, sha256, verify_image


INPUTS = ("LICENSE", "packaging/customer/Dockerfile", "packaging/customer/prepare.py",
          "packaging/customer/START_HERE.md", "packaging/customer/compose.yaml",
          "packaging/customer/install.py", "packaging/customer/build.py")


def verify_release_checkout(repo, revision):
    if capture("git", "-C", str(repo), "rev-parse", "HEAD") != revision:
        raise ValueError("Build from the release checkout matching the staged source image.")
    # Check membership and bytes. Bare revision labels alone cannot detect a modified installer.
    for path in INPUTS:
        expected = capture("git", "-C", str(repo), "rev-parse", "--verify", f"{revision}:{path}")
        if (repo / path).is_symlink() or capture("git", "-C", str(repo), "hash-object", "--no-filters",
                                                 str(repo / path)) != expected:
            raise ValueError(f"Release input differs from its committed version: {path}")


def verify_contents(image, source):
    meta = json.loads(capture("docker", "image", "inspect", image))[0]
    if set(meta["RootFS"]["Layers"]) & set(source["RootFS"]["Layers"]):
        raise ValueError("Customer archive inherited layers from the private source image.")
    check = r"""
from pathlib import Path
import re, sqlite3
root = Path('/app')
if sorted(x.name for x in (root / 'config').iterdir()) != ['windows_event_code_catalog.yaml']:
    raise ValueError('unexpected customer configuration')
if list((root / 'artifacts').iterdir()) or list(Path('/root').iterdir()):
    raise ValueError('customer image contains saved site state')
for part in ['private_workers', 'docs/images', 'benchmarks', 'docs/training-control', '.git']:
    if (root / part).exists():
        raise ValueError('unexpected development input: ' + part)
patterns = [rb'-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----',
            rb'eyJ[A-Za-z_0-9=-]{8,}\.[A-Za-z0-9=_-]{15,}\.[A-Za-z0-9=_-]{15,}',
            rb'(?:sk-[a-zA-Z0-9_-]{35,}|gh[pousr]_[a-zA-Z0-9]{36,})']
for p in root.rglob('*'):
    if p.is_file() and p.suffix in ('.json', '.md', '.py', '.yaml', '.env', '.js', '.txt'):
        data = p.read_bytes()
        if any(re.search(pattern, data) for pattern in patterns):
            raise ValueError('credential-shaped material in ' + str(p))
db = sqlite3.connect(':memory:')
db.execute('CREATE VIRTUAL TABLE fields USING fts5(name)')
import web_ui_server, domain_field_catalog, scalar_average_binding
import integrations.legion_companion
"""
    subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp",
                    "--entrypoint", "python", image, "-c", check], check=True)
    # Some required imports occur only after main() enters first-run setup.
    startup = """
import subprocess, sys, time, urllib.request
server = subprocess.Popen([sys.executable, 'scripts/web_ui_server.py', '--host', '127.0.0.1', '--port', '8787'])
try:
    for _ in range(100):
        if server.poll() is not None:
            raise RuntimeError('First-run server exited during startup.')
        try:
            with urllib.request.urlopen('http://127.0.0.1:8787/login', timeout=2) as response:
                if response.geturl().endswith('/setup/first-run') and b'Create first login' in response.read():
                    break
        except OSError:
            pass
        time.sleep(.25)
    else:
        raise RuntimeError('First-run setup did not become available.')
finally:
    server.terminate()
    server.wait(timeout=10)
"""
    subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp",
                    "--tmpfs", "/app/config", "--tmpfs", "/app/artifacts", "--entrypoint", "python",
                    image, "-c", startup], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_image", help="Existing immutable revision-tagged deployment image")
    parser.add_argument("destination", type=Path, help="New bundle directory on private release storage")
    args = parser.parse_args()
    directory = Path(__file__).resolve().parent
    repo = directory.parents[1]
    target = args.destination.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        raise ValueError("The output directory already exists. Choose a new release path.")
    cfg = json.loads(capture("docker", "image", "inspect", args.source_image))[0]
    labels = cfg["Config"].get("Labels") or {}
    revision = labels.get("org.opencontainers.image.revision", "")
    if not re.fullmatch("[a-f0-9]{40}", revision) or labels.get("io.agtsmith.build-id") != revision:
        raise ValueError("A clean source revision with a matching build label is required.")
    verify_release_checkout(repo, revision)
    platform = platform_name(cfg["Os"], cfg["Architecture"])
    tag = f"legionspl-investigation:{revision}-{cfg['Architecture']}"
    with tempfile.TemporaryDirectory() as context, tempfile.TemporaryDirectory(dir=target.parent) as staging:
        context = Path(context)
        for name in ("Dockerfile", "prepare.py", "START_HERE.md"):
            shutil.copy2(directory / name, context / name)
        shutil.copy2(repo / "LICENSE", context / "LICENSE")
        subprocess.run(["docker", "build", "--network", "none", "--pull=false", "--force-rm",
                        "--build-arg", "SOURCE_IMAGE=" + args.source_image,
                        "--build-arg", "LEGION_REVISION=" + revision, "-t", tag, str(context)], check=True)
        manifest = {"format": 1, "revision": revision, "image": tag, "platform": platform,
                    "image_id": capture("docker", "image", "inspect", "--format", "{{.Id}}", tag)}
        verify_image(manifest)
        verify_contents(tag, cfg)
        if capture("docker", "image", "inspect", "--format", "{{.Id}}", args.source_image) != cfg["Id"]:
            raise ValueError("The source tag changed during packaging.")
        bundle = Path(staging) / "release"
        bundle.mkdir()
        for name in ("compose.yaml", "install.py", "START_HERE.md"):
            shutil.copy2(directory / name, bundle / name)
        with subprocess.Popen(["docker", "image", "save", tag], stdout=subprocess.PIPE) as export:
            with gzip.open(bundle / "image.tar.gz", "wb", compresslevel=1) as archive:
                shutil.copyfileobj(export.stdout, archive, length=1024 * 1024)
            if export.wait():
                raise ValueError("Docker could not export the customer image.")
        manifest["sha256"] = {p.name: sha256(p) for p in sorted(bundle.iterdir())}
        (bundle / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
        os.rename(bundle, target)
    print(f"Prepared {target} for {platform}")
    print(f"Manifest SHA-256 {sha256(target / 'manifest.json')}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        print(f"Packaging stopped. {exc}", file=sys.stderr)
        raise SystemExit(1)
