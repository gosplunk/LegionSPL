#!/usr/bin/env python3
"""Reproducible native app archive, content manifest and SHA-256."""
import argparse
import configparser
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
ROOT=Path(__file__).resolve().parents[2]
APP=ROOT/'splunk_app/agent_smith'


def package(output,requested_version=None):
 cfg=configparser.ConfigParser();cfg.read(APP/'default/app.conf');version=cfg['launcher']['version']
 if requested_version and requested_version!=version:raise ValueError('Requested version differs from app.conf')
 commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
 files=[]
 for path in sorted(APP.rglob('*')):
  if not path.is_file():continue
  rel=path.relative_to(APP)
  if any(part in ['local','__pycache__','.git'] for part in rel.parts) or path.suffix in ['.pyc','.pyo']:continue
  if path.is_symlink():raise ValueError('Package contains a symlink')
  files.append((str(rel),path.read_bytes()))
 manifest={name:hashlib.sha256(data).hexdigest() for name,data in files}
 build=dict(version=version,source_commit=commit,platform='Splunk Enterprise 10.0.1 / Linux x86_64 / CPython 3.9',
            qualified='Package integrity is not live qualification; see docs/runbooks/splunk_companion_design.md and versioned release evidence',files=manifest)
 files.append(('COMPANION_BUILD.json',(json.dumps(build,sort_keys=True,indent=2)+'\n').encode()))
 output=Path(output);output.mkdir(parents=True,exist_ok=True)
 target=output/('agent_smith-'+version+'.tgz')
 temporary=target.with_suffix('.tgz.building')
 with temporary.open('wb') as raw:
  with gzip.GzipFile(filename='',mode='wb',fileobj=raw,mtime=0) as zipped:
   with tarfile.open(fileobj=zipped,mode='w',format=tarfile.PAX_FORMAT) as tar:
    for name,data in sorted(files):
     info=tarfile.TarInfo('agent_smith/'+name);info.size=len(data);info.mtime=0;info.mode=0o644;info.uid=info.gid=0
     tar.addfile(info,io.BytesIO(data))
 sha=hashlib.sha256(temporary.read_bytes()).hexdigest()
 if target.exists():
  same=hashlib.sha256(target.read_bytes()).hexdigest()==sha
  temporary.unlink()
  if not same:raise ValueError('A different package already exists for this version; increment the release version.')
 else:os.replace(temporary,target)
 target.with_suffix(target.suffix+'.sha256').write_text(sha+'  '+target.name+'\n')
 target.with_suffix(target.suffix+'.manifest.json').write_text(json.dumps(dict(build,package_sha256=sha),indent=2)+'\n')
 print(json.dumps(dict(package=str(target),version=version,sha256=sha,source_commit=commit,files=len(files)),indent=2))
 return target

if __name__=='__main__':
 parser=argparse.ArgumentParser();parser.add_argument('--output',default=str(ROOT/'dist'));parser.add_argument('--version');args=parser.parse_args();package(args.output,args.version)
