#!/usr/bin/env python3
"""Host-gated entry point for the Ornith native-SFT feasibility probe.

On the project Raspberry Pi this command can only report preflight metadata.  A
weight-level stage is refused until an explicit suitable training host inventory
is placed in the versioned configuration and the command executes on that host.
"""
from __future__ import annotations

import argparse
import json
import socket
from pathlib import Path
from typing import Any

from ornith_native_sft_feasibility import (
    CONFIG_PATH,
    ProbeSafetyError,
    assert_download_gate,
    classify_training_host,
    discover_training_host,
    load_probe_config,
)


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser()
    value.add_argument("--config", type=Path, default=CONFIG_PATH)
    value.add_argument("--stage", choices=("preflight", "weight-gate"), default="preflight")
    value.add_argument("--license-status", default="LICENSE_DECLARATION_ONLY")
    return value


def main() -> int:
    args = parser().parse_args()
    config = load_probe_config(args.config)
    discovery = discover_training_host(config)
    configured = discovery.configuration
    inventory: dict[str, Any] | None = None
    if isinstance(configured, dict) and isinstance(configured.get("inventory"), dict):
        inventory = configured["inventory"]
    result = {
        "stage": args.stage,
        "executing_hostname": socket.gethostname(),
        "training_host_discovery": {
            "status": discovery.status,
            "source": discovery.source,
            "hostname": discovery.hostname,
        },
        "hardware_classification": classify_training_host(inventory or {}),
        "full_weight_download_attempted": False,
        "optimizer_instances": 0,
        "optimizer_steps": 0,
        "backward_calls": 0,
    }
    if args.stage == "preflight":
        result["verdict"] = (
            "READY_FOR_WEIGHT_GATE"
            if discovery.status == "CONFIGURED" and classify_training_host(inventory or {}) == "TRAINING_HOST_SUITABLE"
            else "PROVISION_MULTI_GPU_TRAINING_HOST"
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    destination = Path(str((config.get("storage_layout") or {}).get("base", "")))
    try:
        assert_download_gate(config, discovery, inventory, args.license_status, destination)
    except ProbeSafetyError as exc:
        result["verdict"] = "BLOCKED"
        result["reason"] = str(exc)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 3
    # Deliberately stop at the download gate. The weight-level runner is installed
    # only after the target host-specific wheelhouse and topology are known.
    result["verdict"] = "HOST_GATE_PASSED_WEIGHT_RUNNER_NOT_INVOKED"
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
