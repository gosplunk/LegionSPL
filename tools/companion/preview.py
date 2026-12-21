#!/usr/bin/env python3
"""Isolated browser/HTTP qualification harness, never installed into Splunk."""
import argparse
import base64
import copy
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
import io
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit,parse_qs
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'splunk_app/agent_smith/bin'),str(ROOT/'splunk_app/agent_smith/bin/vendor'),str(ROOT/'tests/companion')]
from conftest import ALICE,BOB,publication,configuration,base
from legion_companion.service import Companion
from legion_companion.storage import SQLiteObjects,ProtectedFiles
from legion_companion.api import route
from legion_companion import contracts as c
from PIL import Image,ImageDraw


def make_service(directory):
 directory=Path(directory);directory.mkdir(parents=True,exist_ok=True,mode=0o700)
 service=Companion(SQLiteObjects(directory/'objects.sqlite3'),ProtectedFiles(directory/'protected'),configuration())
 if not service.list_cases(ALICE)['total']:
  titles=['Failed authentication on lab-host','Unusual PowerShell activity','New administrative account','Repeated VPN failures','Unexpected DNS requests','Privileged group change']
  for i,title in enumerate(titles):
   item=publication('case-fixture-'+str(1042-i),shared=i%2==0);item['manifest']['title']=title
   item['manifest']['status']=['open','in_progress','open','in_progress','closed','open'][i]
   item['manifest']['owner']['subject']=['Alice Morgan','Priya Desai','Jordan Lee','Taylor Kim','Casey Nguyen','Morgan Patel'][i]
   result=service.publish(ALICE,item);key=result['case_key']
   service.note(ALICE,key,base(service,key,text='Fixture analyst note: check whether the same account later succeeded.'))
   if i==0:
    service.intake(ALICE,key,base(service,key,kind='text',caption='Analyst-provided auth log excerpt (fixture)',text='Oct 26 09:14:31 lab-host authd: account=svc-backup result=failed\nOct 26 09:14:32 lab-host authd: account=svc-backup result=failed\n'))
    image=Image.new('RGB',(960,440),'#101a26');draw=ImageDraw.Draw(image)
    draw.text((30,30),'ISOLATED FIXTURE / analyst-provided screenshot',fill='#49d9f9')
    draw.text((30,95),'lab-host authentication event\n\naccount: svc-backup\nresult: failed\n\nThis is retained evidence, not an execution instruction.',fill='#f1f7fc')
    output=io.BytesIO();image.save(output,format='PNG')
    service.intake(ALICE,key,base(service,key,kind='image',caption='Authentication event screenshot — isolated fixture',mime='image/png',data_base64=base64.b64encode(output.getvalue()).decode()))
 return service


def make_handler(service):
 class Handler(BaseHTTPRequestHandler):
  def log_message(self,*args):pass
  def send(self,value,status=200,mime='application/json'):
   data=value if isinstance(value,bytes) else json.dumps(value).encode()
   self.send_response(status);self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(data)
  def handle_request(self):
   token=self.headers.get('Authorization','');actor=None
   for principal in [ALICE,BOB]:
    if token=='Basic '+base64.b64encode((principal.subject+':preview-only').encode()).decode():actor=principal
   if not actor:
    self.send_response(401);self.send_header('WWW-Authenticate','Basic realm="Isolated companion fixture"');self.end_headers();return
   url=urlsplit(self.path);query={k:v[-1] for k,v in parse_qs(url.query).items()}
   try:
    if url.path.startswith('/api/'):
     length=int(self.headers.get('Content-Length','0'))
     c.require(length<=c.MAX_BODY,'Request too large.','too_large',413)
     if self.command=='POST':
      c.require(self.headers.get('Content-Type','').startswith('application/json'),'JSON body required.',status=415)
      origin=self.headers.get('Origin')
      c.require(not origin or origin=='http://'+self.headers.get('Host'),'Invalid origin.','forbidden',403)
     body=c.parse(self.rfile.read(length)) if length else {}
     self.send(route(service,actor,self.command,url.path[4:],query,body));return
    if url.path.startswith('/static/'):
     name=url.path.rsplit('/',1)[-1]
     c.require(name in ['companion.js','companion.css'],'Asset not found.','not_found',404)
     self.send((ROOT/'splunk_app/agent_smith/appserver/static'/name).read_bytes(),mime='text/javascript' if name.endswith('.js') else 'text/css');return
    pages={'/':'cases','/cases':'cases','/agents':'agents','/activity':'activity','/status':'status'}
    page=pages.get(url.path);c.require(page,'Page not found.','not_found',404)
    nav=''.join('<a href="'+path+'" '+('aria-current="page"' if page==key else '')+'>'+label+'</a>' for path,key,label in [('/cases','cases','Cases'),('/activity','activity','Activity'),('/agents','agents','Agents'),('/status','status','Status')])
    html='''<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><title>Legion Cases — isolated preview</title><link rel="stylesheet" href="/static/companion.css"/><style>body{margin:0;background:#0b1016;font-family:system-ui;color:#f1f7fc}.preview-global{height:48px;background:#101820;display:flex;justify-content:space-between;align-items:center;padding:0 24px;border-bottom:1px solid #354b60}.preview-global strong{font-size:24px}.preview-global span{font-size:12px;color:#bdccdb}.preview-nav{display:flex;align-items:center;gap:10px;background:#192b3b;padding:0 20px;flex-wrap:wrap}.preview-nav strong{padding:14px;margin-right:24px}.preview-nav a{color:#bdccdb;text-decoration:none;padding:15px;border-bottom:3px solid transparent}.preview-nav a[aria-current]{color:#49d9f9;border-bottom-color:#49d9f9}.fixture-label{padding:5px 24px;background:#322a1c;color:#ffd17b;font-size:11px;letter-spacing:.3px}@media(max-width:600px){.preview-global{padding:0 14px}.preview-nav{padding:0 8px;gap:0}.preview-nav strong{width:100%;padding:10px 8px;margin:0}.preview-nav a{padding:10px}.fixture-label{padding:6px 14px}}</style></head><body><div class="preview-global"><strong>splunk&gt;</strong><span>Isolated browser harness</span></div><nav class="preview-nav" aria-label="Companion navigation"><strong>◉ &nbsp; Legion Cases</strong>'''+nav+'''</nav><div class="fixture-label">ISOLATED CONTRACT PREVIEW · SYNTHETIC EVIDENCE · NOT INSTALLED IN SPLUNK</div><main class="legion-companion" data-page="'''+page+'''" data-api="/api" aria-label="Legion Cases workspace"><p class="lc-loading">Loading workspace…</p></main><script src="/static/companion.js"></script></body></html>'''
    self.send(html.encode(),mime='text/html; charset=utf-8')
   except c.Error as exc:self.send(exc.body(),exc.status)
  do_GET=handle_request
  do_POST=handle_request
 return Handler

if __name__=='__main__':
 parser=argparse.ArgumentParser();parser.add_argument('--directory',required=True);parser.add_argument('--port',type=int,default=18948);args=parser.parse_args()
 server=ThreadingHTTPServer(('127.0.0.1',args.port),make_handler(make_service(args.directory)))
 print('Isolated companion harness on loopback port',args.port,flush=True);server.serve_forever()
