"""Finite SFT hypotheses inside the existing school owner, grant and ledger."""
import collections,copy,hashlib,json,time
from pathlib import Path
from spl_qlora_model_lab.store import digest,Conflict
from .school_campaign_policy import PROGRAM
ASSET=Path(__file__).resolve().parents[2]/'private_workers/jupiter_school_1_3/training-contract.json'
ASSET_SHA='15767a19e08ee15a79f33ac0b621ff2227dad73f0390b244199bbe43c95e617f'
STAGES=[
 {'id':'balanced-128','mode':'balanced','examples':128,'rate':.0001,'qualification':'Full 768-token profile, longest complete admitted examples, optimizer/RNG/cursor restore','factor':'Full-example coverage and a larger measured SFT dose after two small-segment failures'},
 {'id':'balanced-256','mode':'balanced','examples':256,'rate':.0001,'factor':'Training dose only: two passes over the same admitted bank plus recorded replay'},
 {'id':'balanced-lower-rate','mode':'balanced','examples':256,'rate':.00005,'qualification':'New supported learning rate, same complete optimizer/RNG/cursor restore','factor':'Learning rate only; lower-rate hypothesis after the larger-dose comparison'},
 {'id':'weak-replay-256','mode':'weak','examples':256,'rate':.00005,'factor':'Weakest sufficiently measured subject emphasis with deliberate replay'},
 {'id':'weak-replay-128','mode':'weak','examples':128,'rate':.00005,'factor':'Training dose only on the weak-subject/replay hypothesis'},
 {'id':'task-contract-focus','mode':'task','examples':256,'rate':.00005,'factor':'Query writing, repair and necessary clarification emphasis, with explanation/interpretation replay'}
]
DELTA={'loads':16,'updates':320,'exposures':1280,'responses':72,'native_searches':144,'recoveries':4}
PROTOCOL={'version':'jupiter-full768-sft-hypotheses-v1','asset_sha256':ASSET_SHA,'stages':STAGES,'delta':DELTA,
          'selection':'unchanged frozen native task-completion policy; no final-set consultation',
          'stop':'All frozen diagnostic tasks correct, supported hypotheses exhausted, unsafe health/storage, or essential evaluation unavailable',
          'no_new_service':True,'no_model_agents':True}
COURSE_SHA=digest(PROTOCOL)
def asset():
    if hashlib.sha256(ASSET.read_bytes()).hexdigest()!=ASSET_SHA:raise Conflict('Full-example admission changed')
    v=json.loads(ASSET.read_text());m=v['training_metadata']
    if len(m)!=126 or any(x['split']!='train'or x['source_use_class']!='TRAINING_GENERATION'for x in m.values()):raise Conflict('Full-example split differs')
    return v
def authority(c,s):
    if s['id']!=PROGRAM or not s.get('campaign_course_sha256'):return None
    r=c.ledger.get('training_program_campaign_course',PROGRAM)
    if s['campaign_course_sha256']!=COURSE_SHA or r['protocol_sha256']!=COURSE_SHA or r['original_authorization']!=s['authorization']or r['original_syllabus_sha256']!=s['syllabus_sha256']or r['delta']!=DELTA:
        raise Conflict('Campaign course authority differs')
    return r
def effective(c,s,plan):
    if not authority(c,s):return plan
    p=copy.deepcopy(plan);p['original_envelope']=dict(p.get('original_envelope',p['envelope']))
    for k,n in DELTA.items():p['envelope'][k]+=n
    p['assessment_settings']['module_assessment_seconds']=3000
    p['campaign_course_sha256']=COURSE_SHA;p['modules']=[]
    p['name']='Jupiter full-example SFT / six bounded hypotheses'
    p['planned']={'baseline_responses':12,'baseline_responses_reused':12,'exposures':1280,'module_responses':72,'modules':6,'reviewer_jobs':0,'unique_training_records':126,'updates':320}
    p['recipe']={'epochs_over_selected':1,'gradient_accumulation':4,'microbatch':1,'numerical_recipe':'Retained rank-8 NF4 BF16 SDPA math; supported 1e-4/5e-5 variants; explicit schedule','records_per_module':256,'records_per_module_options':[128,256],'sequence_length':768,'updates_per_module':64,'updates_per_module_options':[32,64]}
    p['coverage_gaps']=[x for x in p['coverage_gaps']if x['id']not in asset()['training_metadata']]
    p['resource_basis']='Full-example CPU masks/tokenizer qualification covers all 126 training records. First physical 768-profile update pauses and fully restores before the long remainder; first lower-rate segment repeats that restore check. Native course/archive/deadline guards remain bounded; no historical four-update bound is claimed as longer-course qualification.'
    for index,stage in enumerate(STAGES):
        try:chosen=c.ledger.get('school_campaign_course_selection',PROGRAM+':'+str(index))
        except KeyError:chosen=None
        p['modules'].append({'id':stage['id'],'index':index,'name':stage['id']+' / '+(chosen['objective']if chosen else 'next measured objective'),
            'subjects':sorted({x['pack']for x in asset()['training_metadata'].values()}),'objectives':[chosen['objective']]if chosen else [],
            'prerequisite_modules':[],'assessment_ids':p['baseline_question_ids'],'new_assessment_ids':[],
            'record_ids':chosen['record_ids']if chosen else [],'updates':stage['examples']//4,'exposures':stage['examples'],
            'epochs_over_selected':1,'microbatch':1,'gradient_accumulation':4,
            'course':{'index':index,'protocol_sha256':COURSE_SHA,**stage}})
    return p
def weakest(s):
    rows=(s.get('decision')or{}).get('questions',[])
    groups=collections.defaultdict(list)
    for q in rows:groups[q['subject']].append(q)
    priority={'fields':0,'syntax':1,'boolean':2,'extraction':3,'calculations':4,'aggregation':5,'time':6,'nulls':7,'multivalue':8,'trends':9,'combining':10,'efficiency':11}
    return min(groups,key=lambda k:(sum(q['after']=='correct'for q in groups[k])/len(groups[k]),priority.get(k,99),k))if groups else 'fields'
def selection(c,s,index):
    from . import school
    v=asset();meta=v['training_metadata'];stage=STAGES[index];exposure=collections.Counter()
    for op in c.ledger.list('school_operation'):
        if op['program_id']==PROGRAM and op['kind']=='train':
            r=school.operation(c,op['id']);exposure.update(op['payload']['module']['record_ids'][:int(r.get('examples')or 0)])
    before=dict(exposure);weak=weakest(s);ids=[]
    foundations=[i for i,m in meta.items()if m['pack']in {'fields','syntax','boolean'}]
    def draw(pool,n):
        if not pool:raise Conflict('No admitted records for the selected hypothesis')
        out=[]
        for _ in range(n):
            i=min(pool,key=lambda i:(exposure[i],i));out.append(i);exposure[i]+=1
        return out
    if stage['mode']=='balanced':
        long=['splc.combining.ordered-correlation','splc.trends.failed-then-success','splc.trends.burst-before-success','splc.combining.append-counts','splc.combining.aggregate-first','splc.combining.left-all-pairs','splc.full.combining.duplicate-lookup','splc.combining.field-collision']
        ordered=long+sorted((i for i in meta if i not in long),key=lambda i:(meta[i]['pack']not in {'fields','syntax','boolean'},i))
        for _ in range(stage['examples']//126):
            ids+=ordered;exposure.update(ordered)
        ids+=draw(foundations,stage['examples']-len(ids))
    elif stage['mode']=='weak':
        ids=draw([i for i,m in meta.items()if m['pack']==weak],stage['examples']//2)
        ids+=draw(foundations,stage['examples']//4)
        ids+=draw(list(meta),stage['examples']-len(ids))
    else:
        pool=[i for i,m in meta.items()if m['task_type']in {'write','repair','clarify','clarification'}]
        ids=draw(pool,stage['examples']*3//4)+draw(list(meta),stage['examples']//4)
    if len(ids)!=stage['examples']or not set(ids)<=set(meta):raise Conflict('Course schedule differs')
    value={'program_id':PROGRAM,'index':index,'protocol_sha256':COURSE_SHA,'objective':weak,
           'record_ids':ids,'record_ids_sha256':digest(ids),'exposure_before':before,'exposure_in_segment':dict(collections.Counter(ids)),
           'subject_exposures':dict(collections.Counter(meta[i]['pack']for i in ids)),'task_exposures':dict(collections.Counter(meta[i]['task_type']for i in ids)),
           'factor':stage['factor'],'at':time.time(),'scope':'Only frozen admitted training records. No generated targets, development answers, protected tests, or cross-source concatenation.'}
    c.ledger.put('school_campaign_course_selection',PROGRAM+':'+str(index),value);return value
def native_parameters(c,s,op):
    if not authority(c,s):return {}
    stage=op['payload']['module']['course'];index=stage['index']
    if stage!={'index':index,'protocol_sha256':COURSE_SHA,**STAGES[index]}:raise Conflict('Experiment factor differs')
    from .school_native import worker_config
    recipe=worker_config(c,'jupiter')['qualified_recipe']
    return {'effective_recipe':{**recipe,'learning_rate':stage['rate']},'campaign_course_sha256':COURSE_SHA,
            **({'qualification_pause_after_update':1,'qualification_reason':stage['qualification']}if stage.get('qualification')else {})}
def teaching(c,s,active):
    from . import school
    authority(c,s);d=s['decision'];history=s['history']+[d]
    from .school_campaign_native import known_query_error
    unknown=[q for q in d['questions']if q['after']=='needs_review']
    known_invalid_only=bool(unknown)and all(known_query_error(q.get('native_after')or{})for q in unknown)and any(q['after']in {'correct','incorrect'}for q in d['questions'])
    if d['veto']and not known_invalid_only:return school.save(c,s,phase='Blocked',active=[],blocker='Independent diagnostic evidence is UNKNOWN; preserve best and latest. No promotion or endless training.',next_action='Focused evaluation repair or independently validated data preparation is required')
    if known_invalid_only:
        history[-1]={**d,'continuation_reason':'Candidate rejected under unchanged selection veto. Remaining uncertainty is independently witnessed invalid model SPL, while other questions have real diagnostic feedback. Change the bounded hypothesis; no unknown result becomes PASS.'}
    kept=d['checkpoint_retained'];best=kept if d.get('candidate_accepted')else s.get('best_lineage')
    index=s['module_index']+1
    solved=d['after_correct']==d['planned']==12 and d.get('required_contracts_met')
    if solved or index>=len(STAGES):
        return school.save(c,s,phase='Completed',active=[],history=history,lineage=kept,best_lineage=best,remediation=None,
                           next_action='Frozen diagnostic objectives met; preserve scoped evidence and best'if solved else 'Supported admitted SFT hypotheses exhausted; retain best, latest resumable state and all failed comparisons. New independent data/evaluation admission is required to justify more repetition.',blocker=None)
    next_state={**s,'history':history,'lineage':kept,'best_lineage':best}
    chosen=selection(c,next_state,index)
    return school.save(c,s,phase='Training',active=[],history=history,lineage=kept,best_lineage=best,
                       module_index=index,boundary=s['boundary']+1,remediation=None,plateau=0,blocker=None,
                       next_action='Automatically test '+STAGES[index]['factor']+'; selected objective '+chosen['objective'])
