#!/usr/bin/env python3
"""Static package checks and an actual installed-interpreter import/decode smoke."""
import configparser
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET

archive=Path(sys.argv[1]).resolve();checks=[]
def check(value,label):
 if not value:raise AssertionError(label)
 checks.append(label)
with tempfile.TemporaryDirectory(prefix='legion-package-check-') as directory:
 root=Path(directory)
 with tarfile.open(archive) as tar:
  members=tar.getmembers()
  check(all(m.isfile() and m.name.startswith('agent_smith/') and not m.name.startswith('/') and '..' not in Path(m.name).parts and not m.issym() and not m.islnk() for m in members),'Archive contains only regular files under agent_smith')
  check(all('local' not in Path(m.name).parts and '__pycache__' not in Path(m.name).parts and not m.name.endswith('.pyc') for m in members),'No local configuration, caches or compiled bytecode packaged')
  tar.extractall(root)
 app=root/'agent_smith';build=json.loads((app/'COMPANION_BUILD.json').read_text())
 check(all(hashlib.sha256((app/name).read_bytes()).hexdigest()==sha for name,sha in build['files'].items()),'Every archived source/dependency asset matches content manifest')
 for path in (app/'default/data/ui').rglob('*.xml'):ET.parse(path)
 checks.append('All native navigation and dashboard XML parses')
 configs={}
 for name in ['app','authorize','collections','restmap','web','legion_companion']:
  cfg=configparser.ConfigParser(interpolation=None);cfg.read(app/'default'/(name+'.conf'));configs[name]=cfg
 check(configs['app']['package']['id']=='agent_smith','Existing app identity preserved')
 check(configs['legion_companion']['companion']['enabled']=='false','New integration defaults disabled pending explicit setup')
 rest=configs['restmap']['script:legion_companion_v1']
 check(rest['requireAuthentication']=='true' and rest['capability']=='legion_case_read' and rest['passSystemAuth']=='true','Native REST requires login/capability and keeps system auth server-side')
 metadata=configparser.ConfigParser(interpolation=None);metadata.read_string((app/'metadata/default.meta').read_text().replace('[]','[global]'))
 check(all(metadata['collections/'+name]['access']=='read : [ admin ], write : [ admin ]' for name in ['legion_cases_v1','legion_evidence_v1','legion_activity_v1']),'Versioned collections have restrictive direct-access metadata')
 check(not (app/'default/transforms.conf').exists() and not (app/'lookups').exists(),'No lookup/search bypass is shipped')
 code='\n'.join(p.read_text() for p in (app/'bin/legion_companion').glob('*.py'))
 check(not any(marker in code for marker in ['CERT_NONE','_create_unverified_context','verify=False','verify = False']),'Companion code contains no TLS-verification bypass')
 script='''import sys,io
sys.path[:0]=[sys.argv[1],sys.argv[1]+'/vendor']
from legion_companion import contracts,api,service,storage,transport
from legion_companion.images import validate_image
from PIL import Image
buf=io.BytesIO();Image.new('RGB',(16,16),'blue').save(buf,format='PNG')
info,thumb=validate_image(buf.getvalue(),'image/png')
assert info['width']==16 and thumb.startswith(b'\\x89PNG')
print('Splunk Python import and bounded image decoder passed')
'''
 result=subprocess.run(['/opt/splunk/bin/splunk','cmd','python3','-c',script,str(app/'bin')],capture_output=True,text=True,check=False)
 if result.returncode:raise RuntimeError(result.stderr[-4000:])
 checks.append(result.stdout.strip())
 report=dict(package=str(archive),sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),checks=checks,appinspect='Not run; these checks do not constitute AppInspect certification or native UI installation.')
 print(json.dumps(report,indent=2))
