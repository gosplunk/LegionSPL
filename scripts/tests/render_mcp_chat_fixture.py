#!/usr/bin/env python3
"""Export the real page templates without a server or application actions.

The existing layout-test import stubs prevent model, Splunk, and job imports
from reaching their real implementations. Browser fixtures intercept every
request separately; these files never enter application conversation history.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))
from scripts.tests.test_web_ui_layout import wus  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    user = {"username": "synthetic-review", "role": "admin", "onboarding_seen": True}
    handler = object.__new__(wus.Handler)
    handler.wfile = io.BytesIO()
    handler._authenticated_user = lambda: user
    handler.send_response = lambda *_: None
    handler.send_header = lambda *_: None
    handler.end_headers = lambda: None
    handler._html(200, wus._mcp_page_body(), title="Splunk MCP Chat", nav_active="mcp")
    (args.out / "mcp.html").write_bytes(handler.wfile.getvalue())
    (args.out / "investigation.html").write_text(wus._investigation_page_html(user))
    shutil.copytree(ROOT / "assets" / "legion", args.out / "brand", dirs_exist_ok=True)
    source_paths = [ROOT / "scripts" / name for name in ("web_ui_server.py", "playbook_topology.py", "investigation_progress.py", "langgraph_multi_model_soc.py")]
    assets = [path for path in sorted((ROOT / "assets" / "legion").iterdir()) if path.is_file()]
    source_paths.extend(assets)
    (args.out / "render-metadata.json").write_text(json.dumps({
        "source": "real Handler._html/_mcp_page_body and _investigation_page_html",
        "identity": "synthetic-review, isolated admin role",
        "production_network": False,
        "model_or_splunk_calls": False,
        "legion_public_assets": dict(wus.LEGION_PUBLIC_ASSETS),
        "fixture_asset_sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in assets},
        "template_sha256": {name: hashlib.sha256((args.out / name).read_bytes()).hexdigest()
                            for name in ("mcp.html", "investigation.html")},
        "source_sha256": {
            str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in dict.fromkeys(source_paths) if path.exists()
        },
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
