"""python -m spl_qlora_model_lab --help"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import threading

from .controller import Controller
from .intake import load_qualified_manifest
from .service import make_server
from .store import Ledger
from .transports import FrozenWorker, JsonTransport, NativeSplunk, SplJudge


def configured_controller(args):
    ledger = Ledger(args.db)
    allowed = tuple(filter(None, os.environ.get("MODEL_LAB_INDEXES", "").split(",")))
    worker, native, judge = None, None, None
    if os.environ.get("MODEL_LAB_WORKER_URL"):
        worker = FrozenWorker(JsonTransport(os.environ["MODEL_LAB_WORKER_URL"], os.environ["MODEL_LAB_WORKER_TOKEN"],
                            ca_file=os.environ.get("MODEL_LAB_WORKER_CA"), timeout=90,
                            allow_loopback_http=True))
    if os.environ.get("MODEL_LAB_SPLUNK_URL"):
        # Explicit endpoint, trusted CA and purpose-scoped token. Never import
        # production runtime credentials automatically or turn off TLS checks.
        native = NativeSplunk(JsonTransport(os.environ["MODEL_LAB_SPLUNK_URL"], os.environ["MODEL_LAB_SPLUNK_TOKEN"],
                              ca_file=os.environ.get("MODEL_LAB_SPLUNK_CA")),
                              job_started=lambda sid: ledger.put("owned_native_job", sid, {"sid": sid, "owner": "model-lab"}))
    if os.environ.get("MODEL_LAB_JUDGE_URL"):
        judge = SplJudge(JsonTransport(os.environ["MODEL_LAB_JUDGE_URL"], os.environ["MODEL_LAB_JUDGE_TOKEN"],
                         ca_file=os.environ.get("MODEL_LAB_JUDGE_CA"), allow_loopback_http=True))
    return Controller(ledger, worker=worker, native=native, judge=judge, allowed_indexes=allowed)


def main():
    parser = argparse.ArgumentParser(description="Isolated SPL QLoRA model lab. No local GPU/model loading.")
    parser.add_argument("--db", default="artifacts/model_lab/ledger.sqlite3")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status")
    sub.add_parser("recover")
    for kind in ("inference", "checkpoint"):
        item = sub.add_parser("register-" + kind)
        item.add_argument("file")
    item = sub.add_parser("register-health")
    item.add_argument("file")
    item = sub.add_parser("register-coverage-policy")
    item.add_argument("file")
    item = sub.add_parser("import-pool")
    item.add_argument("file")
    item.add_argument("--trusted-sha256", required=True)
    item.add_argument("--trusted-issuer", required=True)
    item.add_argument("--audience", choices=("training", "development"), default="development")
    item = sub.add_parser("create-campaign")
    item.add_argument("file")
    item = sub.add_parser("create-run")
    item.add_argument("file")
    item = sub.add_parser("report")
    item.add_argument("run_id")
    item = sub.add_parser("serve")
    item.add_argument("--port", type=int, default=8798)
    item.add_argument("--execute", action="store_true", help="enable one bounded evaluation worker")
    item = sub.add_parser("work-once")
    args = parser.parse_args()
    controller = configured_controller(args)
    if args.command == "status":
        result = controller.workspace()
    elif args.command == "recover":
        controller.ledger.recover()
        result = controller.workspace()
    elif args.command.startswith("register-"):
        result = getattr(controller, args.command.replace("-", "_"))(json.loads(Path(args.file).read_text()))
        if hasattr(result, "to_dict"):
            result = result.to_dict()
    elif args.command == "import-pool":
        cases, mappings = load_qualified_manifest(args.file, trusted_sha256=args.trusted_sha256,
                            trusted_issuer=args.trusted_issuer, audience=args.audience)
        controller.admit_cases(cases, manifest_hash=args.trusted_sha256, issuer=args.trusted_issuer,
                              evidence_source="native", judge_contracts=mappings)
        result = {"admitted": len(cases), "audience": args.audience}
    elif args.command in ("create-campaign", "create-run"):
        result = getattr(controller, args.command.replace("-", "_"))(json.loads(Path(args.file).read_text()))
    elif args.command == "report":
        result = controller.report(args.run_id)
    elif args.command == "work-once":
        if not controller.worker:
            parser.error("verified inference worker is required")
        result = {"processed": controller.run_once()}
    else:
        if args.execute and not controller.worker:
            parser.error("--execute requires a verified external inference worker")
        server = make_server(controller, os.environ.get("MODEL_LAB_TOKEN", ""), port=args.port)
        stop = threading.Event()
        def shutdown(*unused):
            stop.set()
            threading.Thread(target=server.shutdown, daemon=True).start()
        signal.signal(signal.SIGTERM, shutdown)
        signal.signal(signal.SIGINT, shutdown)
        controller.ledger.recover()
        def work():
            while not stop.is_set():
                try:
                    controller.run_once()
                except OSError:
                    # Capacity fault stops new evaluations, keeps API/readiness
                    # available. Never delete artifacts or checkpoints.
                    pass
                stop.wait(.5)
        worker_thread = None
        if args.execute:
            worker_thread = threading.Thread(target=work, daemon=True)
            worker_thread.start()
        print(json.dumps({"status": "LISTENING", "pid": os.getpid(), "host": "127.0.0.1", "port": server.server_port,
                          "execution_enabled": args.execute}), flush=True)
        try:
            server.serve_forever(poll_interval=.2)
        finally:
            stop.set()
            server.server_close()
            if worker_thread:
                worker_thread.join(timeout=2)
        return
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
