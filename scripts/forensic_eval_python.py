#!/usr/bin/env python3
"""Run offline evaluations with an explicit, empty host-config fixture.

This engineering-only launcher does not alter runtime defaults or credentials.
Use it as a Python launcher: ``python scripts/forensic_eval_python.py -m unittest``
or ``python scripts/forensic_eval_python.py scripts/run_example.py ...``.
"""

from __future__ import annotations

import os
import runpy
import sys
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(root))
    sys.path.insert(0, str(root / "scripts"))
    import runtime_config
    from scripts import runtime_config as packaged_runtime_config

    fixture = Path(os.environ.get("AGTSMITH_FORENSIC_ENV_FILE", "/dev/null"))
    if not fixture.is_file() and fixture != Path("/dev/null"):
        raise SystemExit(f"forensic_env_fixture_missing:{fixture}")
    runtime_config.UI_ENV_PATH = fixture
    packaged_runtime_config.UI_ENV_PATH = fixture
    args = sys.argv[1:]
    if not args:
        raise SystemExit("usage: forensic_eval_python.py [-m module | script.py] [args]")
    if args[0] == "-m":
        if len(args) < 2:
            raise SystemExit("missing module name")
        sys.argv = args[1:]
        runpy.run_module(args[1], run_name="__main__", alter_sys=True)
    else:
        sys.argv = args
        runpy.run_path(args[0], run_name="__main__")


if __name__ == "__main__":
    main()
