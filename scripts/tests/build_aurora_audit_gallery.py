#!/usr/bin/env python3
"""Create reviewable before/after and approved-reference comparison sheets."""
from __future__ import annotations
import argparse, html, json
from PIL import ImageChops, ImageStat
from pathlib import Path
from PIL import Image, ImageDraw, ImageOps
ROOT=Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=ROOT/'docs/images/screenshots/aurora-system-20261021');a=p.parse_args();out=a.out
pairs=[('Investigation · completed','investigation-completed-1440','legion_investigate.png'),('Playbook · selected path','investigation-playbook-1440','Langgraph_graph.png'),('Connections','settings-connections-1440','config.png'),('Models','settings-models-1440','models.png')]
for title,name,ref in pairs:
 paths=[ROOT/'assets'/ref,out/('before-'+name+'.png'),out/('after-'+name+'.png')]
 if not all(x.exists() for x in paths):continue
 w,h=900,650;sheet=Image.new('RGB',(w*3,h+44),'#11101d');d=ImageDraw.Draw(sheet)
 for i,(label,file) in enumerate(zip(['APPROVED REFERENCE','BEFORE · ISOLATED FIXTURE','AFTER · ISOLATED FIXTURE'],paths)):
  d.text((i*w+14,12),label+' — '+title,fill='#e8e6fa');img=Image.open(file).convert('RGB');img.thumbnail((w-16,h-8));sheet.paste(img,(i*w+8,44))
 sheet.save(out/('comparison-'+name+'.png'))
# The deliberately restored Runtime rail is a separate approved exception.
rail_before=out/'before-investigation-runtime-expanded-1440.png';rail_after=out/'after-investigation-runtime-expanded-1440.png'
if rail_before.exists() and rail_after.exists():
 bounds=(1202,2,1411,898);before=Image.open(rail_before).convert('RGB').crop(bounds);after=Image.open(rail_after).convert('RGB').crop(bounds);difference=ImageChops.difference(before,after);pixels=sum(1 for p in difference.get_flattened_data() if p!=(0,0,0));before.save(out/'runtime-exception-before.png');after.save(out/'runtime-exception-after.png');difference.save(out/'runtime-exception-difference.png');(out/'runtime-exception-comparison.json').write_text(json.dumps({'scope':'Interior of restored Runtime panel; matching isolated idle fixture and viewport. Excludes curved outer boundary and main canvas. Pixel comparison supplements source/runtime tests.','crop_bounds':bounds,'changed_pixels':pixels,'total_pixels':before.width*before.height,'maximum_channel_difference':max(v[1] for v in difference.getextrema())},indent=2)+'\n')
sections={}
for file in sorted(out.glob('after-*.png')):
 before=out/file.name.replace('after-','before-',1)
 if before.exists():sections[file.stem[6:]]=(before.name,file.name)
rows=[]
for name,(before,after) in sections.items():rows.append('<section><h2>'+html.escape(name)+'</h2><div><figure><a href="'+before+'"><img loading="lazy" src="'+before+'"></a><figcaption>Before · isolated fixture</figcaption></figure><figure><a href="'+after+'"><img loading="lazy" src="'+after+'"></a><figcaption>After · isolated fixture</figcaption></figure></div></section>')
(out/'index.html').write_text('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Aurora visual audit</title><style>body{background:#100d1b;color:#eee9fa;font:15px system-ui;margin:24px}h1{margin:0 0 8px}p{color:#bdb6d1}section{margin:26px 0;border-top:1px solid #4f4268}section>div{display:flex;gap:16px}figure{margin:0;min-width:0;flex:1}img{width:100%;border:1px solid #4f4268}figcaption{margin:6px 0;color:#c9c1dc}@media(max-width:700px){section>div{display:block}}</style><h1>Aurora visual audit · 2026-10-21</h1><p>Actual application templates with intercepted synthetic receipts. No live searches, model work, or configuration writes. Matching viewport sizes and states; click each image for full resolution.</p>'+''.join(rows)+'</html>')
print(f'Gallery: {len(rows)} matched states')
