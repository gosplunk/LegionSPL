"""Bounded human handoff and pointer publication from the same authoritative status."""
def enrich(c,s,ops,value):
    from . import school
    profiles=[];versions=set()
    for op in ops:
        try:
            for receipt in c.inspect(op['job_id']).get('receipts',[]):versions.add(receipt['source_revision'])
        except (KeyError,TypeError):pass
        if op['kind']!='train':continue
        try:spec=c.ledger.get('school_native_spec',op['id'])['spec']
        except KeyError:continue
        if spec['qualified_recipe']['sequence_length']==768:
            restored=[e for e in op.get('events',[])if e.get('event')=='checkpoint_restored']
            if restored and op.get('updates',0)>1:profiles.append({'operation_id':op['id'],'restored':restored,'actual_updates':op['updates'],'complete_examples_processed':op.get('examples',0)})
    best=value['best_lineage']
    bestop=next((o for o in ops if o['id']==best.get('operation_id')),None)
    latest=max((o for o in ops if o['kind']=='train'and o.get('checkpoint')),key=lambda o:o.get('last_progress_at')or 0,default=None)
    publication=latest.get('publication')if latest else None
    if latest and publication and publication.get('attempt')!=latest.get('attempt'):
        publication={'verified':False,'backup_pending':True,'required_attempt':latest.get('attempt'),'last_verified_prior_publication':publication}
    value.update(profile_qualification={'full768_update_checkpoint_fresh_restore':bool(profiles),'evidence':profiles},
        data_admission={'canonical_train':126,'native_profile_qualified_records':126 if profiles else 118,'development':62,'final_tests_admitted':0,'protected_bodies_read':0,'q2_training_deferred':11,'q2_negatives_not_positive_sft':32,'legacy_bulk_excluded':25001,'metadata_sources_inventoried':222,'release_manifests':7,'distinct_metadata_hashes':118,'evidence_tiers':'10 indexed end-to-end, 141 other inline/schema-bound, 37 prose; these are distinct release-wide record tiers, not all native proof.'},
        best_checkpoint_publication=bestop.get('publication')if bestop else {'kind':'original_base_reference','path':r'D:\LegionSPL\ornith15_9b_3090_sme_v1\model','revision':'489cb97981b8654bcfcf30ce1f94ed1b62e07b53','scope':'Original local weights retained; immutable model provenance/reference published. No duplicate weight download or production promotion.'},
        latest_checkpoint_publication=publication,
        latest_checkpoint_run_id=latest['id']if latest else None,
        course_sha256=s.get('campaign_course_sha256'),controller_source_revisions=sorted(versions),
        assessment_scope='Repeated diagnostic questions, unchanged prompts/decoding/expected typed results; no protected final set. Clarification/abstention accuracy is not measured by this query-writing scorecard.',
        status_command=r"& 'E:\Legion\ornith-managed\programs\lab_95e16491cfffb8e82ff8ab09381a7002\Control-OrnithCampaign.ps1' -Action status",
        resume_command=r"& 'E:\Legion\ornith-managed\programs\lab_95e16491cfffb8e82ff8ab09381a7002\Control-OrnithCampaign.ps1' -Action resume")
    return value
def handoff(v):
    parts=['# Jupiter Ornith campaign MAPPING_PENDING','', 'Phase: '+v['phase']+'. Objective: '+v['objective']+'.',
           'Program: '+v['program_id']+'. Execution owner: '+v['controller_owner']+'. GPU: '+v['gpu']+'.',
           'Historical progress and management track: UNKNOWN. No production promotion.',
           '', 'Actual optimizer updates: '+str(v['actual_updates'])+'; training exposures: '+str(v['actual_training_examples'])+'; assessed cycles: '+str(v['cycles_assessed'])+'.',
           'Full 768 profile update/checkpoint/fresh restore proven: '+str(v['profile_qualification']['full768_update_checkpoint_fresh_restore'])+'.',
           'Unattended train/assess/decision/automatic-next-segment proven: '+str(v['unattended_ready'])+'.',
           '', '## Diagnostic results','',
           '| State | Strict task completions | Output contract | Native semantics |',
           '| --- | --- | --- | --- |']
    for label in ('base','best','latest'):
        score=v['score_components'].get(label)
        if score:
            a=score['summary'];parts.append('| '+label+' | '+str(a['task_correct'])+'/'+str(a['denominator'])+' | '+str(a['output_contract'])+' | '+str(a['semantic'])+' |')
    parts+=['','Each denominator is its own saved question set. UNKNOWN is never PASS. Partial output is not cleaned into a passing answer.',v['assessment_scope'],
            '', '## Checkpoints and continuation','',
            'Best lineage: '+str(v['best_lineage']), 'Best publication: '+str(v['best_checkpoint_publication']),
            'Latest checkpoint: '+str(v['last_checkpoint']), 'Latest publication: '+str(v['latest_checkpoint_publication']),
            'Native run archives: NAS curriculum reports / training-control-20261028 / studio / school / native operation ID / attempt-N.',
            '', 'Status: `'+v['status_command']+'`','Resume a safely paused program: `'+v['resume_command']+'`',
            'Use -Action pause or -Action stop through the same script for owned controls. No browser tab is required.',
            v['reboot_recovery'],
            '', '## Data and current action','',str(v['data_admission']),
            'Next action: '+str(v['next_action']), 'Blocker: '+str(v['blocker']),
            'Controller source revisions: '+str(v['controller_source_revisions']),
            'Course identity: '+str(v['course_sha256'])+'. Selection policy: '+v['policy_sha256']+'.',
            '', 'Full metrics, raw outputs, failure receipts, optimizer/scheduler/RNG/cursor states and manifests remain in the existing ledger and hash-verified native archives. Engine/response wall times are recorded; CUDA kernel time is unmeasured.',
            'No SME expertise, broad native proof, blind generalization, protected final acceptance, reboot recovery, or production writer deployment is claimed.']
    return '\n'.join(parts)+'\n'
