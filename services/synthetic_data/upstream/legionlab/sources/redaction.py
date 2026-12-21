"""Redaction before serialization, including UUID-shaped HEC credential values."""
import re
SENSITIVE=re.compile(r'(?i)(?:password|passwd|secret|credential|token|pass4symmkey|private.?key|authorization|access.?key|client.?key|sslpassword)')
def text(value):
 value=re.sub(r'(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b','[REDACTED_UUID]',str(value))
 value=re.sub(r'(?i)((?:password|secret|token|api_key|authorization)\s*[=:]\s*)[^\s,;]+',r'\1[REDACTED]',value)
 return value
def redact(value,key=''):
 if SENSITIVE.search(key):return '[REDACTED]'
 if isinstance(value,dict):return {k:redact(v,str(k)) for k,v in value.items()}
 if isinstance(value,list):return [redact(v) for v in value]
 if isinstance(value,str):return text(value)
 return value
