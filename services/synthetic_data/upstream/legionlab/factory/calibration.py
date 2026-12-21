"""Configuration identity, not field-injection or answer-derived calibration."""
import hashlib,json
from ..sources.admin import remote
SCRIPT=r'''
import json,pathlib,hashlib,sys
apps=pathlib.Path('/opt/splunk/etc/apps');rows=[]
for base in [apps,pathlib.Path('/opt/splunk/etc/system')]:
 for p in base.rglob('*'):
  if not p.is_file():continue
  if p.name in ('props.conf','transforms.conf','fields.conf','eventtypes.conf','tags.conf','app.conf') or (p.suffix=='.meta' and 'metadata' in p.parts) or (p.suffix=='.csv' and 'lookups' in p.parts and p.stat().st_size<10485760):
   h=hashlib.sha256()
   with p.open('rb') as f:
    for chunk in iter(lambda:f.read(65536),b''):h.update(chunk)
   rows.append((str(p),h.hexdigest()))
v=pathlib.Path('/opt/splunk/etc/splunk.version').read_text()
print(json.dumps({'sha256':hashlib.sha256(json.dumps([v,sorted(rows)],separators=(',',':')).encode()).hexdigest(),'files':len(rows),'scope':'Search-head parsing/search knowledge, app versions, CSV lookups and metadata; secret values never returned'}))
'''
def fingerprint():return remote('searchhead',SCRIPT,{})
