"""Read-only interpretation of per-response evidence, including the retained1.0 failure."""
import re
from .studio_execution import redact
TERMINAL={'completed','failed','cancelled','stopped'}

def responses(config,raw):
 lookup={(a['question_id'],a['side']):dict(a) for a in raw.get('answers',[])}
 active=(raw.get('current_question_id'),raw.get('current_side'))
 # Version1.0 persisted the selected response immediately before generation, but
 # no per-response start event. This identifies the interrupted slot only.
 if not active[0]:
  match=re.fullmatch(r'Generating (before|after)-training answer (\d+) of (\d+)',raw.get('activity',''))
  if match and 1<=int(match[2])<=len(config['questions']):active=(config['questions'][int(match[2])-1]['id'],match[1])
 started={(e.get('question_id'),e.get('side')) for e in raw.get('events',[]) if e.get('event')=='response_started'}
 rows=[]
 for q in config['questions']:
  row={'id':q['id'],'input':q['input']['request'],'context':q['input'].get('environment'),'expected':q['target'],'comparable':True}
  for side in ['before','after']:
   key=(q['id'],side);x=lookup.get(key)
   if x:
    if x.get('truncated'):x.update(state='output_limit',correct=None)
    elif x.get('state')=='failed':x.update(state='execution_failed',correct=None)
   elif raw['state'] in TERMINAL:
    attempted=key in started or key==active;x={'state':'execution_failed' if attempted else 'not_attempted','answer':'','correct':None,'grading_reason':'Execution ended during this response; no text was retained.' if attempted else 'The comparison ended before this response began.'}
   else:x={'state':'generating' if key==active else 'pending','answer':'','correct':None}
   row[side]=x
  rows.append(row)
 return rows

def coverage(rows):
 all_answers=[r[s] for r in rows for s in ['before','after']]
 complete=[a for a in all_answers if a.get('state')=='completed']
 return {'planned':len(all_answers),'attempted':sum(a.get('state') not in {'not_attempted','pending'} for a in all_answers),'complete':len(complete),'partial':sum(bool(a.get('answer')) and a.get('state')!='completed' for a in all_answers),'output_limit':sum(a.get('state')=='output_limit' for a in all_answers),'execution_failed':sum(a.get('state')=='execution_failed' for a in all_answers),'not_attempted':sum(a.get('state')=='not_attempted' for a in all_answers),'awaiting_grading':sum(type(a.get('correct')) is not bool for a in complete)}

def failure(config,raw):
 if raw['state'] not in {'failed','cancelled','stopped'}:return None
 receipt=next((a['receipt'] for a in reversed(raw.get('attempts',[])) if a.get('receipt')),{});breach=receipt.get('resource_breach') or raw.get('resource_breach');elapsed=receipt.get('wall_seconds');stage=raw.get('activity') or 'recorded execution'
 cause=(f"The {config.get('limits',{}).get('wall_seconds','recorded')}-second comparison limit stopped the process. Last recorded activity: {stage}." if breach=='WALL_LIMIT' else 'The response time limit stopped the process.' if breach=='RESPONSE_LIMIT' else 'The operator cancelled this comparison.' if breach=='CANCELLED' or raw['state']=='cancelled' else 'The '+str(breach).replace('_',' ').lower()+' guard stopped the process.' if breach else redact(raw.get('error')) or f"The evaluation process exited with code {receipt.get('exit_code',raw.get('exit_code','not recorded'))}.")
 return {'summary':'Comparison incomplete. We cannot tell whether answers improved yet.','cause':cause,'next_action':'Review and start the corrected comparison; the original attempt is preserved.' if not config.get('supersedes') else 'Review the retained error before preparing another comparison. No automatic retry.','details':{'supervisor_receipt':receipt,'last_activity':stage,'trainer_error':redact(raw.get('error')),'limits':config.get('limits',{}),'elapsed_seconds':elapsed}}
