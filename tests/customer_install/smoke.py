"""Exercise a staged Legion image on two clean sites with local protocol fixtures.

Run with: python3 tests/customer_install/smoke.py --image <local-image-tag>
A real Splunk service and a real local model need separate native acceptance.
"""
from __future__ import annotations

import argparse
from http.cookiejar import CookieJar
import json
import math
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from urllib import error, parse, request
import uuid


CASES = {
    "ceramics": {
        "question": "What density did our ceramics kilns report on average in the last hour?",
        "unknown": "What was the average alabaster reported by our ceramics kilns in the last hour?",
        "dataset": {"index": "ceramics", "sourcetype": "ridge:kiln"},
        "field": "Density", "expected": 5.0, "populated": 3,
    },
    "orchard": {
        "question": "For our orchard probes, what was the mean moisture in the last hour?",
        "unknown": "For our orchard probes, what was the mean alabaster in the last hour?",
        "dataset": {"index": "orchard", "sourcetype": "soil:probe"},
        "field": "Moisture", "expected": 17.0, "populated": 4,
    },
}
HTTP_ROOT = "http://127.0.0.1:8787"
FIXTURE_ROOT = "/run/legion-customer-tests"
LEDGER = Path("/tmp/customer-smoke-requests.jsonl")


def check(condition, message):
    if not condition:
        raise ValueError(message)


def ask(opener, question):
    body = json.dumps({"message": question, "mode": "live", "pipeline": "assisted"}).encode()
    http_req = request.Request(HTTP_ROOT + "/api/mcp/chat", data=body, headers={"Content-Type": "application/json"})
    with opener.open(http_req, timeout=150) as response:
        payload = json.load(response)
    return payload.get("result", payload)


def wait_for_login(opener):
    for _ in range(100):
        try:
            with opener.open(HTTP_ROOT + "/login", timeout=3) as response:
                return parse.urlsplit(response.geturl()).path
        except (error.URLError, ConnectionError, TimeoutError):
            time.sleep(.25)
    raise RuntimeError("Fresh Legion application did not reach the login screen")


def send_form(opener, endpoint, values):
    data = parse.urlencode(values).encode()
    with opener.open(HTTP_ROOT + endpoint, data=data, timeout=20) as response:
        return parse.urlsplit(response.geturl()).path


def verified_answer(public, case, model_ledger):
    rows = public.get("spl_results_preview") or []
    proof = public.get("scalar_average") or {}
    reproduction = public.get("execution_reproduction") or {}
    check(public.get("execution_status") == "complete" and public.get("results_complete"), "Answer did not complete")
    check(len(rows) == 1 and math.isclose(float(rows[0]["average"]), case["expected"], rel_tol=0, abs_tol=1e-12),
          "Answer failed the independent fixture score")
    check(proof.get("dataset") == case["dataset"] and proof.get("field") == case["field"], "Wrong source or measure")
    check(proof.get("counts", {}).get("events") == 4 and proof["counts"].get("numeric") == case["populated"],
          "Wrong denominator, time bounds or missing-value treatment")
    choices = (public.get("domain_field_grounding") or {}).get("choices", [])
    check(any(row.get("status") == "proposed" and row.get("field") == case["field"] for row in choices),
          "No eligible fixture planner nomination")
    check(any(row["kind"] == "fixture_nomination" for row in model_ledger), "Fixture model was never called")
    dispatched = [r for r in model_ledger if r.get("step") == "answer"]
    check(len(dispatched) == 1 and dispatched[0]["sha256"] == reproduction.get("query_sha256"),
          "Final search receipt differs from dispatched query")
    check(int(dispatched[0]["latest"]) - int(dispatched[0]["earliest"]) == 3600, "Wrong search interval")
    return {"question": case["question"], "average": rows[0]["average"], "events": 4,
            "numeric": case["populated"], "field": case["field"], "source": case["dataset"],
            "investigation_id": public.get("investigation_id"), "query_sha256": dispatched[0]["sha256"]}


def read_ledger():
    return [json.loads(line) for line in LEDGER.read_text().splitlines()] if LEDGER.exists() else []


def validate_unknown(public):
    check(public.get("execution_status") != "complete" and not public.get("results_complete"),
          "Reported a completed answer for an unsupported request")
    check(not public.get("spl_results_preview"), "Showed answer rows for an unsupported request")
    check(not (public.get("execution_reproduction") or {}).get("query_sha256"),
          "Reported a completed search for an unsupported request")


def client(phase):
    login = json.load(sys.stdin)
    case = CASES[os.environ["CUSTOMER_SMOKE_SITE"]]
    op = request.build_opener(request.HTTPCookieProcessor(CookieJar()))
    path = wait_for_login(op)
    if phase == "first":
        check(path == "/setup/first-run", "The site inherited a preconfigured login")
        dest = send_form(op, "/setup/first-run", {**login, "role": "admin", "confirm_password": login["password"]})
        check(dest == "/configure", "First-run administrator was not sent to configuration")
        with op.open(HTTP_ROOT + "/api/environment/domain-settings", timeout=5) as reply:
            data = json.load(reply)
        check(data["can_edit"] and not data["domains"], "The site inherited old domain settings")
        out = verified_answer(ask(op, case["question"]), case, read_ledger())
        position = len(read_ledger())
        validate_unknown(ask(op, case["unknown"]))
        check(not any(r.get("step") == "answer" for r in read_ledger()[position:]),
              "An unknown field ran an answer search")
        out["unknown_measure"] = "unresolved"
    else:
        check(path == "/login", "The initial account did not survive restart")
        check(send_form(op, "/login", login) != "/login", "Initial account could not log in after restart")
        # The warm site has a previously answered question for the same user. Its
        # old result must not masquerade as a new result during a connector outage.
        check(not LEDGER.exists(), "Unexpected preexisting fixture ledger after restart")
        Path("/tmp/customer-smoke-connector-offline").touch()
        failure = ask(op, case["question"])
        validate_unknown(failure)
        calls = read_ledger()
        check(any(r["kind"] == "connector_unavailable" for r in calls), "Missing connector was not exercised")
        check(not any(r.get("step") == "answer" for r in calls), "An offline connector dispatched an answer")
        out = {"restart_login": "passed", "disconnected_search": failure.get("execution_status"),
               "stale_rows": len(failure.get("spl_results_preview") or [])}
    print(json.dumps(out))


def docker(*args, stdin=None):
    p = subprocess.run(["docker", *args], input=stdin, text=True, capture_output=True, timeout=200)
    if p.returncode:
        raise RuntimeError((p.stderr.strip() or p.stdout.strip())[-1800:] or f"Docker {args[0]} exited {p.returncode}")
    return p.stdout.strip()


def run_site(image, site):
    name = "legion-customer-smoke-" + uuid.uuid4().hex
    config, artifacts = name + "-config", name + "-artifacts"
    root = Path(__file__).resolve().parent
    login = {"username": "site-operator-" + secrets.token_hex(3), "password": secrets.token_urlsafe(32)}
    env = {
        "SPLUNK_MCP_URL": "http://127.0.0.1:11434/services/mcp", "SPLUNK_LAB_BEARER_TOKEN": "test-fixture-only",
        "OLLAMA_HOST": "http://127.0.0.1:11434", "AGTSMITH_CASE_BACKEND": "sqlite",
        "CUSTOMER_SMOKE_SITE": site, "ENV_PROFILE_AUTO_REFRESH_ENABLED": "0",
        "OLLAMA_RAG_ENABLED": "1", "SPL_DOMAIN_FIELD_GROUNDING_ENABLED": "1",
    }
    for role in ("QUERY_PLANNER", "QUERY_PLANNER_FALLBACK", "QUERY_WRITER", "AGENTIC_CONTINUATION_REVIEWER",
                 "EVIDENCE_REVIEWER", "FINAL_SUMMARY"):
        env["OLLAMA_MODEL_" + role] = "site-test:1"
    flags = [item for key, value in env.items() for item in ("-e", key + "=" + value)]
    created_volumes = []
    created_container = False
    try:
        for volume in (config, artifacts):
            docker("volume", "create", volume)
            created_volumes.append(volume)
        docker("run", "--detach", "--name", name, "--pull=never", "--network", "none", "--read-only", "--tmpfs", "/tmp",
               "--volume", config + ":/app/config", "--volume", artifacts + ":/app/artifacts",
               "--volume", f"{root}:{FIXTURE_ROOT}:ro", *flags, image)
        created_container = True
        check(docker("inspect", "--format", "{{.HostConfig.NetworkMode}}", name) == "none", "External network enabled")
        result = {}
        for phase in ("first", "restart"):
            if phase == "restart":
                docker("restart", "--time", "2", name)
            docker("exec", "--detach", name, "python", FIXTURE_ROOT + "/fixture_services.py")
            client_result = docker("exec", "-i", name, "python", FIXTURE_ROOT + "/smoke.py", "--client-phase", phase,
                                   stdin=json.dumps(login))
            result[phase] = json.loads(client_result)
        return result
    except Exception as exc:
        if created_container:
            diagnostic = subprocess.run(["docker", "logs", "--tail", "25", name], text=True, capture_output=True)
            failures = [line for line in (diagnostic.stderr + diagnostic.stdout).splitlines()
                        if line.startswith(("ModuleNotFoundError", "ImportError", "FileNotFoundError", "PermissionError", "RuntimeError"))]
            if failures:
                raise RuntimeError(f"Customer image failed during {site} smoke: {failures[-1]}") from exc
        raise
    finally:
        if created_container:
            docker("rm", "--force", name)
        for volume in created_volumes:
            docker("volume", "rm", volume)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--image", help="Exact preloaded customer image tag or image ID")
    group.add_argument("--client-phase", choices=["first", "restart"], help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.client_phase:
        client(args.client_phase)
    else:
        image_id = docker("image", "inspect", "--format", "{{.Id}}", args.image)
        report = {"image": args.image, "image_id": image_id, "network": "none",
                  "services": "deterministic MCP and Ollama protocol fixtures", "sites": {}}
        for site in CASES:
            report["sites"][site] = run_site(args.image, site)
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
