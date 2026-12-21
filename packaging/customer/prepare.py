"""Construct the customer filesystem only from release code, static assets and OS defaults."""
from pathlib import Path
import shutil


def prepare():
    release = Path("/app")
    root = Path("/customer-root")
    app = root / "app"
    app.mkdir(parents=True)

    # Only the runtime's Unix links and explicitly needed system configuration are transferred.
    for location in ("bin", "sbin", "lib", "lib64"):
        path = Path("/") / location
        if path.is_symlink():
            (root / location).symlink_to(path.readlink())
    for name in ("tmp", "run", "root", "var/tmp", "var/log", "etc"):
        (root / name).mkdir(parents=True, exist_ok=True)
    (root / "tmp").chmod(0o1777)
    (root / "var/tmp").chmod(0o1777)
    (root / "root").chmod(0o700)
    for name in ("ssl/certs", "ssl/openssl.cnf", "alternatives", "passwd", "group", "nsswitch.conf",
                 "os-release", "ld.so.cache", "ld.so.conf", "ld.so.conf.d", "localtime", "timezone",
                 "mime.types", "services", "protocols", "networks", "hosts.allow", "hosts.deny"):
        src = Path("/etc") / name
        dst = root / "etc" / name
        if src.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_dir():
                shutil.copytree(src, dst, symlinks=True)
            else:
                shutil.copy2(src, dst, follow_symlinks=False)

    def copy(relative):
        source = release / relative
        if not source.is_file() or source.is_symlink():
            raise ValueError(f"Expected a regular release file: {relative}")
        destination = app / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)

    for name in ("Makefile", "VERSION", "sitecustomize.py", "ollama_client.py",
                 "config/windows_event_code_catalog.yaml", "docs/runbooks/initial_setup.md",
                 "docs/runbooks/customer_domain_grounding.md"):
        copy(name)
    for directory in ("scripts", "core", "integrations", "services", "spl_qlora_model_lab",
                      "splunk_app/agent_smith/bin/vendor/rfc8785", "splunk_app/agent_smith/bin/legion_companion"):
        for source in sorted((release / directory).rglob("*.py")):
            if not {"tests", "__pycache__"}.intersection(source.parts):
                copy(source.relative_to(release))
    for directory in ("data", "assets/legion", "docs/reference/rag_sources"):
        for source in sorted((release / directory).rglob("*")):
            if source.is_file() and source.name != "mockup.png":
                copy(source.relative_to(release))
    for path in (release / "splunk_app/agent_smith/bin/vendor").glob("rfc8785-*.dist-info/LICENSE"):
        if path.is_file():
            copy(path.relative_to(release))
    (app / "artifacts").mkdir(mode=0o700)


if __name__ == "__main__":
    prepare()
