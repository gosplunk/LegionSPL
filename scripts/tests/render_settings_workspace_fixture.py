#!/usr/bin/env python3
"""Export real authenticated templates for fully intercepted browser tests.

Uses the established layout-test import stubs. Does not start a server, read
saved credentials, or run any model, Splunk, discovery, or deployment action.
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
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT)]
from scripts.tests.test_web_ui_layout import wus  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    user = {"username": "synthetic-review", "role": "admin", "onboarding_seen": True}
    for page, body, active in (
        ("configure", wus._configure_page_body_rendered(), "settings"),
        ("mcp", wus._mcp_page_body(), "mcp"),
        ("inference_ops", wus._inference_nodes_ops_page_body(), "ops"),
    ):
        handler = object.__new__(wus.Handler)
        handler.wfile = io.BytesIO()
        handler._authenticated_user = lambda: user
        handler.send_response = lambda *_: None
        handler.send_header = lambda *_: None
        handler.end_headers = lambda: None
        handler._html(200, body, title="Settings" if page == "configure" else "Splunk MCP Chat",
                      nav_active=active, nav_active_href="/" + page)
        (out / (page + ".html")).write_bytes(handler.wfile.getvalue())
    (out / "investigation.html").write_text(wus._investigation_page_html(user))
    shutil.copytree(ROOT / "assets/legion", out / "brand", dirs_exist_ok=True)
    sources = [ROOT / "scripts/web_ui_server.py"] + sorted(
        p for p in (ROOT / "assets/legion").iterdir() if p.is_file()
    )
    metadata = {
        "scope": "Actual authenticated templates; layout-test stubs only; every browser request must be intercepted.",
        "production_network": False,
        "legion_public_assets": wus.LEGION_PUBLIC_ASSETS,
        "model_role_families": wus.MODEL_ROLE_FAMILIES,
        "recommended_model_assignments": dict(wus.DEFAULT_MODEL_ASSIGNMENTS),
        "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
    }
    (out / "render-metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(json.dumps({"fixture": str(out), "pages": ["configure", "mcp", "investigation", "inference_ops"], "production_network": False}))


if __name__ == "__main__":
    main()
