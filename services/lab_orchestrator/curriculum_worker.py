"""Verify frozen training-only bytes and stage a packet while a worker is absent."""
import base64
import hashlib
import json
import os
from pathlib import Path
from . import transport
from .adapters import CURRICULUM_BASE,PIN,blocked
from .contracts import RELEASE

FETCH = r'''
import json,hashlib,base64,sys
from pathlib import Path
p=json.load(sys.stdin);base=Path('/srv/ai-storage/data/legionspl/curriculum');r=base/'exports'/p['release']/p['export']
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
release=base/'releases'/p['release'];assert sha(release/'release.json')==p['pin'],'release pin differs'
manifest=r/'export.json';data=r/'train.jsonl'
assert not manifest.is_symlink() and not data.is_symlink() and r.resolve().is_relative_to((base/'exports'/p['release']).resolve()),'unsafe export path'
assert data.stat().st_size<=1500000 and manifest.stat().st_size<=256000,'export packet exceeds bound'
m=json.loads(manifest.read_text());assert m['release_manifest_sha256']==p['pin'] and m['release_id']==p['release'],'export release differs'
assert m['files']['train.jsonl']==sha(data),'export bytes differ'
print(json.dumps({'manifest':base64.b64encode(manifest.read_bytes()).decode(),'data':base64.b64encode(data.read_bytes()).decode(),'manifest_sha256':sha(manifest),'data_sha256':sha(data)}))
'''


def validate_packet(manifest,data):
    if manifest.get('release_id')!=RELEASE or manifest.get('release_manifest_sha256')!=PIN:
        raise ValueError('Frozen release identity mismatch')
    if manifest.get('protected_answers_in_training') is not False or set(manifest['selection']['splits'].values())!={'train'}:
        raise ValueError('Training packet contains evaluation split')
    if hashlib.sha256(data).hexdigest()!=manifest['files']['train.jsonl']:raise ValueError('Training file checksum differs')
    rows=[json.loads(l) for l in data.splitlines() if l]
    if [r['id'] for r in rows]!=manifest['selection']['selected_ids']:raise ValueError('Population/order differs')
    lengths={r['id']:r['total_tokens'] for r in manifest['token_lengths']}
    cap=manifest['sequence_profile']['max_complete_tokens']
    for r in rows:
        if set(r)!={'id','messages','text','input_ids','completion_start'}:raise ValueError('Unexpected training data fields')
        if len(r['input_ids'])!=lengths[r['id']] or len(r['input_ids'])>cap or not 0<r['completion_start']<len(r['input_ids']):
            raise ValueError('Truncation or completion boundary mismatch')
        if [m['role'] for m in r['messages']]!=['system','user','assistant']:
            raise ValueError('Chat role contract differs')
    return {'examples':len(rows),'sequence_cap':cap,'maximum_complete_tokens':max(len(r['input_ids']) for r in rows),
            'split':'train','truncated_examples':0,'completion_boundaries_checked':len(rows)}


def prepare(controller,args,*,job_id=None):
    packet=transport.python('curriculum',FETCH,payload={'release':RELEASE,'export':args['export'],'pin':PIN},timeout=35)
    manifest_bytes=base64.b64decode(packet['manifest'],validate=True);data=base64.b64decode(packet['data'],validate=True)
    if hashlib.sha256(manifest_bytes).hexdigest()!=packet['manifest_sha256'] or hashlib.sha256(data).hexdigest()!=packet['data_sha256']:
        raise ValueError('Staging transfer hash differs')
    manifest=json.loads(manifest_bytes);checks=validate_packet(manifest,data)
    root=controller.ledger.path.parent/'worker_staging'/args['worker']/packet['manifest_sha256']
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    for name,content in [('export.json',manifest_bytes),('train.jsonl',data)]:
        path=root/name
        try:fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        except FileExistsError:
            if path.is_symlink() or path.read_bytes()!=content:raise ValueError('Immutable staging packet differs')
        else:
            with os.fdopen(fd,'wb') as stream:stream.write(content);stream.flush();os.fsync(stream.fileno())
    if args['worker']=='granite-amd':
        from .amd_worker import check
        result=check(packet,job_id=job_id)
        return {**result,'worker':args['worker'],'export':args['export'],'controller_staging':str(root),
                'verified_preparation':checks}
    return blocked('ACTUAL_WORKER_TOKENIZER_AND_DATA_LOADER_UNAVAILABLE',worker=args['worker'],export=args['export'],
                   controller_staging=str(root),manifest_sha256=packet['manifest_sha256'],train_sha256=packet['data_sha256'],
                   verified_preparation=checks,tokenizer_revision=manifest['model_config']['tokenizer_revision'],
                   chat_template_sha256=manifest['model_config']['chat_template_sha256'],
                   actual_worker_checks='NOT_RUN',worker_staging='BLOCKED_CURRENT_WORKER_ROUTE_UNKNOWN',
                   remaining_checks=['actual tokenizer and chat-template reconstruction','actual data-loader and collator',
                                     'EOS/padding and loss masks','worker-specific sequence limit; no silent truncation'],
                   optimizer_steps=0,training_started=False,
                   scope='Verified controller staging only; this is not actual worker compatibility')
