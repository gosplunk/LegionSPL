"""Synthetic analogues and configurable physical schemas. No vendor samples."""
import re
from .models import Environment, Field, LabError

# id -> fictional product, entity field, measurement, family-specific attributes
FAMILIES = {
    "windows_security": ("CedarAuth", "AccountName", "LogonCost", {"EventCode": 4625, "LogonType": 3, "Computer": "cedar-01"}),
    "sysmon": ("PineTrace", "ImageUser", "ProcessBytes", {"EventID": 1, "Image": "C:\\Synthetic\\agent.exe", "ParentImage": "C:\\Synthetic\\shell.exe"}),
    "linux_auth": ("BirchLogin", "principal", "elapsed_ms", {"service": "sshd", "method": "publickey", "tty": "pts/2"}),
    "firewall": ("AsterGate", "src_ip", "bytes_sent", {"dst_ip": "198.51.100.7", "dst_port": 443, "action": "allow"}),
    "dns": ("NimbusDNS", "client", "latency_ms", {"query": "service.example.test", "rrtype": "A", "rcode": "NOERROR"}),
    "web_proxy": ("QuartzProxy", "user", "response_bytes", {"url": "https://portal.example.test/health", "http_method": "GET", "http_status": 200}),
    "edr": ("SilverEndpoint", "device", "cpu_ticks", {"process": "worker", "parent": "service", "pid": 107}),
    "aws_cloudtrail": ("AuroraTrail", "principalId", "requestCost", {"eventName": "ReadObject", "region": "synthetic-east-1", "resources": ["lab-bucket"]}),
    "vpc_flow": ("RiverFlow", "srcaddr", "bytes", {"dstaddr": "198.51.100.8", "protocol": 6, "packets": 12, "action": "ACCEPT"}),
    "azure": ("CirrusActivity", "caller", "durationMs", {"operationName": "Synthetic.Compute.Read", "subscription": "lab-subscription"}),
    "okta": ("WillowIdentity", "actorId", "riskPoints", {"eventType": "session.start", "outcome": "SUCCESS", "application": "lab-console"}),
    "m365": ("MapleOffice", "UserId", "ItemBytes", {"Operation": "DocumentRead", "Workload": "SyntheticDocs", "Site": "lab"}),
    "kubernetes": ("FernCluster", "namespace", "memoryMiB", {"verb": "create", "pod": "worker-1", "container": "app", "resource": "pods"}),
    "web_application": ("MarigoldWeb", "client_id", "duration", {"method": "GET", "path": "/api/items", "http_status": 200}),
    "json_application": ("JuniperQueue", "tenant", "charge", {"service": "queue", "operation": "consume", "payload": {"kind": "fixture"}}),
    "vulnerability": ("TopazScan", "asset", "severityScore", {"finding": "SYN-2026-0001", "plugin": "synthetic-check", "state": "open"}),
    "network_transaction": ("DeltaSpan", "connection", "duration_ms", {"src": "192.0.2.4", "dst": "198.51.100.9", "transaction": "tls"}),
    "metrics": ("MossMeter", "instance", "sample", {"metric_name": "synthetic.queue.depth", "unit": "items", "dimensions": ["region-lab", "tier-app"]}),
    "fictional_vendor": ("VelunoxOrbital", "xel_actor", "qev_flux", {"xel_phase": "unfurl", "orbital": {"quanta": [3, 7], "enabled": True}}),
}
LAYOUTS = ("flat", "nested", "capitalized", "aliases")
KINDS = {"entity": "string", "amount": "decimal", "status": "string", "item": "string", "partition": "string", "seq": "integer", "time": "integer", "nullable": "string", "tags": "string", "enabled": "boolean", "display_time": "string"}


def environment(family: str, layout: str, index: str = "legionbench_campaign_a", profile: dict | None = None) -> Environment:
    if family not in FAMILIES or layout not in LAYOUTS:
        raise LabError("Unsupported family or layout")
    vendor, actor, measure, _ = FAMILIES[family]
    paths = {"entity": actor, "amount": measure, "status": "outcome", "item": "object_id", "partition": "zone", "seq": "ordinal", "time": "epoch", "nullable": "optional_note", "tags": "labels", "enabled": "enabled", "display_time": "timestamp"}
    if layout == "nested": paths = {k: "telemetry." + v for k, v in paths.items()}
    if layout == "capitalized": paths = {k: v.swapcase() for k, v in paths.items()}
    if layout == "aliases": paths = {k: f"v_{i:02d}" for i, k in enumerate(paths)}
    profile = profile or {}
    unknown=set(profile)-{"paths", "vendor", "sourcetype", "population", "timezone", "time_format", "duplicate_stride"}
    if unknown: raise LabError(f"Unknown profile properties: {sorted(unknown)}")
    if set(profile.get("paths",{}))-set(KINDS):raise LabError("Unknown semantic field in profile")
    paths.update(profile.get("paths", {}))
    if any(not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)*", v) for v in paths.values()):
        raise LabError("Unsafe extraction path")
    if len(set(paths.values()))!=len(paths) or any(a!=b and b.startswith(a+'.') for a in paths.values() for b in paths.values()):
        raise LabError("Field paths collide")
    st=profile.get("sourcetype", f"legionbench:{family}:{layout}:v1")
    if not re.fullmatch(r"[A-Za-z0-9_:-]+",st):raise LabError("Unsafe sourcetype")
    pop=profile.get("population",4)
    if type(pop) is not int or not 4<=pop<=20:raise LabError("Population must be 4..20")
    stride=profile.get('duplicate_stride',0)
    if type(stride) is not int or stride not in (0,5,10,20):raise LabError('duplicate_stride must be 0,5,10,20')
    if not re.fullmatch(r'[+-](?:0[0-9]|1[0-9]|2[0-3]):[0-5][0-9]',profile.get('timezone','+00:00')):raise LabError('Timezone must be ±HH:MM')
    return Environment(family, layout, index, st,
        {k: Field(v, KINDS[k], k=="nullable", k=="nullable", k=="tags") for k,v in paths.items()},
        profile.get("vendor",vendor),pop,profile.get("timezone","+00:00"),profile.get("time_format","iso8601"),stride)


def put(event: dict, path: str, value: object) -> None:
    components=path.split(".")
    for part in components[:-1]:event=event.setdefault(part,{})
    event[components[-1]]=value


def get(event: dict, path: str, default: object = None) -> object:
    value=event
    for part in path.split("."):
        if not isinstance(value,dict) or part not in value:return default
        value=value[part]
    return value
