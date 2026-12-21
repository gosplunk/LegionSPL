#!/usr/bin/env python3
"""Render an offline identity contact sheet, explicitly illustrative, not telemetry."""
from __future__ import annotations
import argparse
import html
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.visual_identity_assets import asset_manifest


def render(out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    manifest = asset_manifest()
    def card(key, title, badges=(), note=""):
        asset = manifest["assets"][key]
        relative = Path(__import__('os').path.relpath(ROOT / asset["local_path"], out)).as_posix()
        return '<article data-asset-key="'+html.escape(key, quote=True)+'"><div class="art '+asset['presentation_surface']+'"><img src="'+html.escape(relative, quote=True)+'" alt="'+html.escape(asset['association'], quote=True)+'"></div><h3>'+html.escape(title)+'</h3><div class="badges">'+''.join('<span>'+html.escape(b)+'</span>' for b in badges)+'</div><p>'+html.escape(note or asset['association'])+'</p><small>'+html.escape(key)+' · '+html.escape(asset['classification'])+'</small></article>'
    hardware = [
        ('gpu','NVIDIA discrete GPU',['NVIDIA','Dedicated VRAM'],'Original GPU pictogram; manufacturer is a separate word label.'),
        ('gpu','AMD discrete GPU',['AMD','Dedicated VRAM'],''),
        ('gpu','Intel discrete GPU',['Intel','Dedicated VRAM'],''),
        ('integrated','Integrated GPU',['Shared memory'],''),
        ('unified','Apple Silicon',['Apple Silicon','Unified memory'],'Architecture pictogram, not an Apple logo.'),
        ('unified','Other unified system',['Unified memory'],'No assumption of manufacturer or runtime support.'),
        ('cpu','CPU-only inference',['CPU execution'],''),
        ('npu','NPU accelerator',['Only when supported'],'Illustration does not establish that the configured runtime can use an NPU.'),
        ('gpu','Multiple GPUs · one host',['2 GPUs','Per-device VRAM'],'Count badge does not sum memory or establish tensor parallelism.'),
        ('host','Remote inference host',['Remote host'],'Locality comes from configured host/evidence; never from this icon.'),
        ('endpoints','Independent endpoints',['3 endpoints','Separate hosts'],'No cross-host memory pooling is implied.'),
        ('hybrid','CPU + GPU offload',['Hybrid execution'],'Show only when runtime evidence or explicit manual configuration establishes it.'),
        ('memory','Shared system memory',['Shared / unified'],'Memory type stays separate from provider and physical device manufacturer.'),
        ('unknown','Unknown hardware',['Source: unknown'],'No detection or performance claim.'),
        ('unknown','Manually specified',['Source: manual'],'An explicit source badge prevents manual data appearing detected.'),
        ('gpu','Remote multi-GPU host',['2 GPUs','Remote','Dedicated VRAM'],'Composition reuses the same GPU asset; capacities stay per device.'),
    ]
    providers=[('ollama','Ollama'),('vllm','vLLM'),('llama_cpp','llama.cpp'),('lm_studio','LM Studio'),('localai','LocalAI'),('openai_compatible','Other compatible')]
    models=[(key, asset) for key, asset in manifest['assets'].items() if key.startswith('model.')]
    sections='<section><h2>Composable hardware vocabulary</h2><div class="grid">'+''.join(card('hardware.'+k,t,b,n) for k,t,b,n in hardware)+'</div></section>'
    sections+='<section><h2>Supported provider presets</h2><p class="lead">Identity does not establish successful connection, generation, schema qualification or live compatibility.</p><div class="grid providers">'+''.join(card('provider.'+k,t,[],'' if k!='openai_compatible' else 'Original neutral endpoint icon; configured name remains authoritative.') for k,t in providers)+'</div></section>'
    sections+='<section><h2>Model families, publisher identity and deliberate fallbacks</h2><p class="lead">Every bundled model identity appears below. Publisher artwork identifies the publishing organization; it is not a fabricated model-family mark.</p><div class="grid models">'+''.join(card(key, asset['association'], [], 'Original neutral fallback; no official artwork or publisher is inferred.' if asset['classification']=='original-fallback' else asset.get('notes', '')) for key,asset in models)+'</div></section>'
    classifications={name:sum(asset['classification']==name for asset in manifest['assets'].values()) for name in ['official-provider','official-family','official-publisher','original-fallback']}
    css='''*{box-sizing:border-box}html{color-scheme:dark}body{margin:0;padding:42px;background:#0d0d1b;color:#f3f4ff;font:15px/1.5 system-ui,sans-serif}main{max-width:1360px;margin:auto}header{border-bottom:1px solid #4e5077;padding-bottom:24px}h1{font-size:30px;letter-spacing:-.7px;margin:0 0 8px}h2{font-size:20px;margin:34px 0 18px;color:#ccd1eb}h3{font-size:15px;margin:14px 0 8px}p{color:#ccd1eb;font-size:13px;margin:8px 0}small{color:#a8b0d2;font-size:10px;overflow-wrap:anywhere}header p,.lead{max-width:850px}.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px}article{padding:18px;border:1px solid #4e5077;border-radius:14px;background:linear-gradient(145deg,#232441,#17182e);min-width:0}.art{height:84px;display:flex;align-items:center;justify-content:flex-start}.art img{height:80px;max-width:140px;object-fit:contain}.art.light{background:#f3f4ff;border-radius:9px;padding:8px;width:140px}.art.light img{height:68px;max-width:124px}.providers .art img{max-width:165px}.badges{display:flex;gap:5px;flex-wrap:wrap;min-height:24px}.badges span{font-size:10px;padding:2px 7px;color:#8ce8fc;border:1px solid #4e5077;border-radius:20px;background:#17182e}footer{border-top:1px solid #4e5077;margin-top:32px;padding-top:18px;color:#a8b0d2;font-size:12px}@media(max-width:700px){body{padding:20px}.grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}article{padding:12px}.art img{max-width:110px}h1{font-size:25px}.art.light{width:120px}.art.light img{max-width:104px}.providers .art img{max-width:120px}}'''
    counts=f"{classifications['official-provider']} official provider assets · {classifications['official-family']} official family assets · {classifications['official-publisher']} official publisher assets · {classifications['original-fallback']} original model fallbacks"
    doc='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Legion inference identities · illustrative contact sheet</title><style>'+css+'</style><main><header><h1>Inference visual identities</h1><p>Illustrative asset contact sheet · 21 October 2026. Hardware combinations and count badges below are examples, <strong>not live telemetry or installed inventory</strong>. All image assets are bundled locally. Brand colors remain independent of Aurora role colors.</p></header>'+sections+'<footer>'+html.escape(counts)+'. Original hardware vocabulary is composed separately. Provenance: assets/legion/identities/manifest.json. No model weights downloaded.</footer></main></html>'
    target=out/'contact-sheet.html';target.write_text(doc,encoding='utf-8');return target


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',type=Path,default=ROOT/'docs/images/screenshots/inference-identities-20261021')
    args=parser.parse_args();print(render(args.out.resolve()))
