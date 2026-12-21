"""Separately versioned, sealed replacement candidate; never correction input.

This is new material, not recovery of the missing historical exam. Preparation
is CPU-only. Native admission is a separate explicit eight-search authorization.
No model exam is dispatched by this module.
"""
import hashlib,json,time
from pathlib import Path
from spl_qlora_model_lab.store import digest
from private_workers.curriculum_native_v1.harness import raw_inline
from private_workers.curriculum_native_v1.safety import safe
VERSION='studio-protected-inline-candidate-v1'
CONSENT='Run eight bounded read-only native admission checks for the new protected exam candidate on isolated inline fixtures. No model loading, answer generation, training or ingestion. This validates reference tasks, not model quality.'

def prepare(c,actor):
 existing=[p for p in c.ledger.list('protected_exam_candidate_summary') if p['version']==VERSION]
 if existing:return existing[0]
 # Independently authored inline cases. None comes from a failed development
 # question. Contents are sealed in this ledger kind, excluded from projections.
 cases=[
 ('filtering','Return names with amount at least 7, ordered by name.',[{'name':'cedar','amount':7},{'name':'birch','amount':6},{'name':'elm','amount':9}], 'where amount>=7 | sort 0 name | table name',[{'name':'cedar'},{'name':'elm'}],{'name':'string'}),
 ('extraction','Extract payload.code and return it as code.',[{'payload':{'code':'q4'}},{'payload':{'code':'r8'}}], 'spath path=payload.code output=code | sort 0 code | table code',[{'code':'q4'},{'code':'r8'}],{'code':'string'}),
 ('boolean','Return names where zone is east or west, and enabled equals 1.',[{'name':'ash','zone':'east','enabled':1},{'name':'oak','zone':'west','enabled':0},{'name':'pine','zone':'north','enabled':1}], 'where (zone="east" OR zone="west") AND enabled=1 | sort 0 name | table name',[{'name':'ash'}],{'name':'string'}),
 ('aggregation','Sum amount by team, ordered by team.',[{'team':'amber','amount':3},{'team':'amber','amount':5},{'team':'violet','amount':2}], 'stats sum(amount) as total by team | sort 0 team | table team total',[{'team':'amber','total':8},{'team':'violet','total':2}],{'team':'string','total':'integer'}),
 ('time','Return names in the half-open epoch interval [200,300).',[{'name':'early','epoch':199},{'name':'start','epoch':200},{'name':'end','epoch':300}], 'where _time>=200 AND _time<300 | sort 0 name | table name',[{'name':'start'}],{'name':'string'}),
 ('nulls','Return names whose tag is absent; an empty string is present.',[{'name':'absent'},{'name':'blank','tag':''},{'name':'set','tag':'x'}], 'where isnull(tag) | sort 0 name | table name',[{'name':'absent'}],{'name':'string'}),
 ('combination','Keep enabled records, sum amount by team, and return teams with total above 5.',[{'team':'moss','enabled':1,'amount':4},{'team':'moss','enabled':1,'amount':3},{'team':'sand','enabled':0,'amount':20}], 'where enabled=1 | stats sum(amount) as total by team | where total>5 | sort 0 team | table team total',[{'team':'moss','total':7}],{'team':'string','total':'integer'}),
 ('ordering','Return the two highest amounts, breaking ties by ascending name.',[{'name':'c','amount':8},{'name':'a','amount':8},{'name':'b','amount':3}], 'sort 0 - amount name | head 2 | table name amount',[{'name':'a','amount':8},{'name':'c','amount':8}],{'name':'string','amount':'integer'})]
 records=[];questions=[]
 # Compare content against the existing development catalog; canonical training
 # and release identities are retained, never changed or relabeled.
 dev=json.loads((Path(__file__).resolve().parents[2]/'private_workers/curriculum_native_v1/development-benchmarks.json').read_text())
 exposed=[q['model']['input']['request'] for source in dev for q in source['questions']]
 for i,(subject,request,events,suffix,expected,contract) in enumerate(cases):
  if request in exposed:raise ValueError('Replacement candidate duplicates an exposed development question')
  qid=VERSION+':'+str(i+1);prefix=raw_inline(events);query=prefix+' | spath | '+suffix;safe(query,prefix)
  questions.append({'id':qid,'subject':subject,'request':request,'environment':{'source':'Pinned isolated inline events; no indexed-data claim','events':events},'expected':expected,'reference_spl':query,'contract':contract,'split':'protected_candidate','exposure_to_correction':0})
  records.append({'question_id':qid,'side':'reference','answer_sha256':hashlib.sha256(query.encode()).hexdigest(),'completion':'completed','raw_answer':query,'expected':expected,'contract':contract,'ordered':True,'prefix':prefix,'extra_prefixes':[],'status':'ready','reason':'Independently authored candidate reference, not a model answer. Native admission remains unverified.','query':query,'query_sha256':hashlib.sha256(query.encode()).hexdigest()})
 identity={'version':VERSION,'questions':questions};eid='exam_'+digest(identity)[:32]
 sealed={'id':eid,**identity,'provenance':'Independent implementation-authored replacement; missing historical exam is not relabeled or superseded. No generated model answer used.','native_admission':'pending','model_exam':'not authorized','training_admission':False}
 c.ledger.put('protected_exam_candidate',eid,sealed)
 bundle={'schema':'LEGION_PROTECTED_ADMISSION_V1','comparison_id':eid,'configuration_sha256':digest(identity),'worker':'rpi3','campaign_id':None,'records':records,'searches_max':8,'questions':8,'response_slots':8,'scope':'Candidate reference admission on isolated inline fixtures only; not a model score or current indexed-data validation.','protected_exam':True,'model_loads':0,'training_updates':0,'new_responses':0}
 plan={'schema':'LEGION_PROTECTED_ADMISSION_PLAN_V1','benchmark_id':eid,'version':VERSION,'bundle':bundle,'bundle_sha256':digest(bundle),'consent':CONSENT,'deadline_seconds':150,'purpose':'Validate eight candidate reference tasks before a separately authorized protected model exam.','does_not_establish':'No model answers or model quality measured.'};pid='benchmark_'+digest(plan)
 c.ledger.put('studio_benchmark_plan',pid,{'id':pid,**plan})
 summary={'id':eid,'prepared_by':actor,'prepared_at':time.time(),'version':VERSION,'plan_id':pid,'questions':8,'subjects':[q['subject'] for q in questions],'contents_sha256':digest(identity),'status':'Candidate prepared · native admission pending','next_action':'Review eight native admission checks','protection':'Candidate contents are excluded from campaign reviewers, correction planning and training. Model-specific token fit and a separate model exam authorization are still required.','leakage_checks':'Distinct IDs and exact question text versus the eight selected diagnostic questions; broader semantic overlap and canonical 188-record checks remain required before protected use.','missing_sources':['benchmarks/holdout_eval21_cases.json','artifacts/benchmark/spl_domain_specialization_v1_1/spl_domain_specialization_v1_1_manifest.json','artifacts/benchmark/spl_domain_specialization_v1_1_parser_validation/spl_domain_specialization_v1_1_parser_validation_manifest.json']}
 c.ledger.put('protected_exam_candidate_summary',eid,summary)
 return summary

def project(c):return c.ledger.list('protected_exam_candidate_summary')
