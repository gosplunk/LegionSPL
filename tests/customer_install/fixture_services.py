"""Small in-process MCP and Ollama protocol doubles for customer-install smoke tests.

The fixture interprets only the query shapes used by the two scalar cases.
The release test is not an SPL engine or a learned-model quality benchmark.
"""

import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import time


CASES = {
    "ceramics": ("ridge:kiln", "Density", [2, 4, 9, None]),
    "orchard": ("soil:probe", "Moisture", [10, 15, 20, 23]),
}
SITE = os.environ["CUSTOMER_SMOKE_SITE"]
SOURCETYPE, FIELD, READINGS = CASES[SITE]
STARTED_AT = int(time.time())
LEDGER = Path("/tmp/customer-smoke-requests.jsonl")
DISCONNECTED = Path("/tmp/customer-smoke-connector-offline")


def record(kind, **fields):
    with LEDGER.open("a", encoding="utf-8") as log:
        log.write(json.dumps({"kind": kind, **fields}) + "\n")


def epoch(value):
    if value == "now":
        return int(time.time())
    if re.fullmatch(r"-\d+[sdh]", str(value)):
        return int(time.time()) + int(value[:-1]) * {"s": 1, "h": 3600, "d": 86400}[value[-1]]
    return int(value)


def evaluate_fixture_request(args):
    query = args["query"]
    earliest, latest = epoch(args["earliest_time"]), epoch(args["latest_time"])
    events = [(SITE, SOURCETYPE, STARTED_AT - 15 - i, value) for i, value in enumerate(READINGS)]
    events.extend(((SITE, SOURCETYPE, STARTED_AT - 7200, 9481), ("decoys", "spare:sender", STARTED_AT - 30, 9071)))
    in_window = [event for event in events if earliest <= event[2] < latest]

    if query.startswith("| tstats ") and "inventory_cards" in query:
        pairs = sorted({(row[0], row[1]) for row in in_window})
        cards = [json.dumps({"index": idx, "sourcetype": st, "sources": ["local input"]}) for idx, st in pairs]
        return "visible_sources", [{"inventory_cards": cards, "source_pair_count": str(len(cards))}]

    scope = re.match(r'search index="([^"]+)" sourcetype="([^"]+)"', query)
    if not scope:
        raise ValueError("Unsupported source selector")
    matched = [row for row in in_window if row[:2] == scope.groups()]
    field_names = [FIELD, "Serial", "PumpDemand"] if matched else []
    if "fieldsummary maxvals=1" in query and "lg_avg_marker" in query:
        return "complete_field_names", [{"names": field_names, "n": len(field_names), "inspected": len(matched)}]
    if "fieldsummary maxvals=1" in query and "| fields field |" in query:
        return "domain_field_probe", [{"field": name} for name in field_names]

    operands = set(re.findall(r"(?:mvcount|mvindex|isnotnull)\('([^']+)'", query))
    if operands != {FIELD}:
        raise ValueError("Unsupported physical operand")
    numeric = [row[3] for row in matched if row[3] is not None]
    if "count AS n " in query and " AS duplicates" in query:
        return "numeric_census", [{
            "n": len(matched), "present": len(numeric), "numeric": len(numeric),
            "multi": 0, "duplicates": 0, "min_cardinality": 1, "max_cardinality": 1,
        }]
    if "avg(eval" in query and query.endswith("| table average") and "counted_present=counted_numeric" in query:
        return "answer", [{"average": sum(numeric) / len(numeric)}] if numeric else []
    raise ValueError("Unsupported query shape")


def fixture_review(schema):
    if "enum" in schema:
        return schema["enum"][0]
    typ = schema.get("type")
    if typ == "object":
        return {name: fixture_review(schema["properties"][name]) for name in schema.get("required", [])}
    if typ == "array":
        return []
    if typ in {"integer", "number"}:
        return 0
    if typ == "boolean":
        return False
    return ""


class FixtureHandler(BaseHTTPRequestHandler):
    def respond(self, data, status=200):
        encoded = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path == "/api/version":
            self.respond({"version": "0.12.9"})
        elif self.path == "/api/tags":
            self.respond({"models": [{"name": "site-test:1", "digest": "a" * 64, "size": 45000}]})
        elif self.path == "/api/ps":
            self.respond({"models": []})
        else:
            self.respond({}, 404)

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/services/mcp":
            self.handle_mcp(payload)
        elif self.path == "/api/show":
            self.respond({
                "capabilities": ["completion"], "model_info": {"general.architecture": "llama", "llama.context_length": 32768},
                "details": {"family": "llama", "quantization_level": "Q4_K_M", "parameter_size": "1B"},
            })
        elif self.path == "/api/chat":
            self.handle_chat(payload)
        else:
            self.respond({}, 404)

    def handle_mcp(self, data):
        ident = data.get("id", 1)
        if DISCONNECTED.exists():
            record("connector_unavailable")
            self.respond({"error": "Fixture connector is offline"}, 503)
            return
        if data["method"] == "initialize":
            result = {
                "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                "serverInfo": {"name": "customer-install-fixture", "version": "1"},
            }
        elif data["method"] == "tools/list":
            result = {"tools": [{"name": "splunk_run_query", "inputSchema": {"type": "object"}}]}
        elif data["method"] == "tools/call" and data["params"]["name"] == "splunk_run_query":
            try:
                args = data["params"]["arguments"]
                kind, rows = evaluate_fixture_request(args)
            except (ValueError, KeyError, TypeError):
                record("unsupported_query")
                self.respond({"id": ident, "jsonrpc": "2.0", "error": {"code": -32602, "message": "Unsupported fixture search"}})
                return
            record("query", step=kind, earliest=args["earliest_time"], latest=args["latest_time"],
                   sha256=hashlib.sha256(args["query"].encode()).hexdigest())
            structured = {"results": rows, "total_rows": len(rows), "truncated": False}
            result = {"structuredContent": structured, "content": [{"type": "text", "text": json.dumps(structured)}]}
        else:
            self.respond({"id": ident, "jsonrpc": "2.0", "error": {"code": -32601, "message": "Unsupported fixture operation"}})
            return
        self.respond({"jsonrpc": "2.0", "id": ident, "result": result})

    def handle_chat(self, body):
        prompt = body["messages"][-1]["content"]
        packet = {}
        if "INPUT:\n" in prompt:
            packet = json.loads(prompt.split("INPUT:\n")[-1])
        if "sources_to_assess" in packet:
            decisions = {}
            measure = packet.get("requested_scalar_average", {}).get("measure", "")
            for source_ref, source in packet["sources_to_assess"].items():
                cards = packet["domain_fields"]
                matches = [ref for ref in source["refs"] if cards[ref]["field"].casefold() == measure.casefold()]
                chosen = matches[0] if len(matches) == 1 else ""
                decisions[source_ref] = {"status": "proposed" if chosen else "abstained", "ref": chosen,
                                         "rival": "", "reason": "A deterministic fixture compared the offered field names."}
            answer = {"source_decisions": decisions}
            record("fixture_nomination", measure=measure)
        else:
            schema = body.get("format") if isinstance(body.get("format"), dict) else {}
            answer = fixture_review(schema)
            record("fixture_review")
        self.respond({"model": body["model"], "message": {"role": "assistant", "content": json.dumps(answer)},
                      "done": True, "done_reason": "stop", "prompt_eval_count": 20, "eval_count": 16})


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 11434), FixtureHandler).serve_forever()
