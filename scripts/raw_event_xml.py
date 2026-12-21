"""A source-owned Windows XML operand for a raw event-frequency request."""

import hashlib
import json
import re

POPULATION = "windows_raw_xml_event_log"
PATH = "Event.System.EventID"
DEFAULT_COMMAND = f"spath input=_raw path={PATH} output=lg_xml_id"
# Validate the namespace on the document's Event root. An unsupported prefix on
# a Windows Event document becomes a coverage gap even on an unfamiliar source.
_NAMESPACE = r"http://schemas[.]microsoft[.]com/win/2004/08/events/event"
_PROLOG = r"(?s)^\s*(?:<[?]xml[^>]*[?]>\s*)?"
ROOT = _PROLOG + r"<Event(?=\s)[^>]*?\sxmlns\s*=\s*[\x22\x27]" + _NAMESPACE + r"[\x22\x27]"
WINDOWS_DOCUMENT = (_PROLOG + r"<(?:[A-Za-z_][\w.-]*:)?Event(?=\s)[^>]*?\sxmlns(?::[A-Za-z_][\w.-]*)?"
                    r"\s*=\s*[\x22\x27]" + _NAMESPACE + r"[\x22\x27]")
# Root producer identity and the native System/EventID hierarchy are required.
# Existing fields cannot satisfy this contract.
def census_parsing(*, distinguish_missing=False):
    # A root match alone cannot establish that Splunk could traverse the document.
    # A sibling extracted by the same XML parser witnesses successful System traversal.
    sibling = " | spath input=_raw path=Event.System.Computer output=lg_xml_computer" if distinguish_missing else ""
    missing = ('match(_raw,' + json.dumps(ROOT) + ') AND isnull(lg_xml_id) AND '
               'mvcount(lg_xml_computer)=1 AND len(trim(lg_xml_computer))>0,"missing_id",'
               if distinguish_missing else "")

    return (" | fields - lg_* | spath input=_raw path=" + PATH + " output=lg_xml_id" + sibling
            + " | eval lg_format=case(match(_raw," + json.dumps(ROOT) + ") AND "
            'mvcount(lg_xml_id)=1 AND match(lg_xml_id,"^[0-9]+$"),"xml",' + missing + 'match(_raw,'
            + json.dumps(WINDOWS_DOCUMENT) + '),"invalid",true(),"other")'
            ' | eval lg_native=if(lg_format="xml",tonumber(lg_xml_id),null())')


def mentions_raw_xml(text):
    return bool(re.search(r"\b(?:raw|original)\s+(?:(?:windows|event)\s+){0,2}xml\b"
                          r"|\bxml\s+(?:in|from)\s+(?:the\s+)?raw\b", text))


def extraction(command):
    """Parse exactly one structural SPL command, returning a safe result field."""
    if not isinstance(command, str) or len(command) > 220 or not command.isascii():
        return None
    # Keep the writer's actual argument order and spelling once accepted.
    command = command.strip().removeprefix("|").strip()
    value = r'(?:[A-Za-z0-9_.]+|"[A-Za-z0-9_.]+")'
    if not re.fullmatch(r"spath(?: +(?:input|path|output)=" + value + r"){2,3}", command):
        return None
    tokens = [arg.split("=", 1) for arg in command.split()[1:]]
    args = {key: value.strip('"') for key, value in tokens}
    field = args.get("output", "")
    if (len(args) != len(tokens) or args.get("input", "_raw") != "_raw" or args.get("path") != PATH
            or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,47}", field)
            or field.casefold() in {"host", "source", "sourcetype", "index", "splunk_server",
                                    "eventcode", "eventid", "channel", "provider", "linecount"}):
        return None
    return command, field


def propose(question, model, call):
    from scripts.investigation_context import InvestigationCancelled
    from scripts.runtime_config import InvestigationTimeout

    record = {"model": model, "status": "fallback", "source": "controller"}
    try:
        reply = call(
            model=model, call_role="writer", timeout=35,
            system_prompt=("Write the SPL extraction step requested by the analyst. Return JSON with one "
                           "command string. Use the SPL syntax spath input=_raw path=<dot-delimited XML path> "
                           "output=<new field>. Choose the producer's exact "
                           "XML element path, and a simple new output field. The controller handles source "
                           "scope, time window, numeric checks, sorting and counts."),
            user_payload={"question": question, "producer": "Microsoft Windows Event XML"},
            response_schema={"type": "object", "properties": {"command": {"type": "string", "maxLength": 220}},
                             "required": ["command"], "additionalProperties": False},
            generation_options={"num_predict": 128}, strict_response=True,
        )
        raw = reply.get("command") if isinstance(reply, dict) else None
        if isinstance(raw, str):
            record["candidate_sha256"] = hashlib.sha256(raw.encode()).hexdigest()
        selected = extraction(raw)
        if selected:
            record.update(source="writer", status="accepted", command=selected[0])
        else:
            record["reason"] = "unsupported_extractor"
    except (InvestigationCancelled, InvestigationTimeout):
        raise
    except Exception as exc:
        # Network, provider schema or truncated output: keep the verified
        # producer parser, and expose only the exception type in the receipt.
        record["reason"] = type(exc).__name__
    return record


def answer_prefix(base, receipt):
    if receipt and receipt.get("status") == "accepted":
        selected = extraction(receipt.get("command"))
        if not selected:
            raise ValueError("Invalid raw XML extraction command.")
        command, field = selected
    else:
        command, field = DEFAULT_COMMAND, "lg_xml_id"
    return (base + " | fields - " + field + " | " + command
            + " | where match(_raw," + json.dumps(ROOT) + ") AND mvcount(" + field + ")=1"
            + ' AND match(' + field + ',"^[0-9]+$") | eval event_id=tonumber(' + field + ")")
