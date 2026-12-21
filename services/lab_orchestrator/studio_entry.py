"""Model-first read projection. Existing worker/controller contracts own all actions."""
from scripts.model_library_metadata import model_family_metadata


def models(state):
    result = []
    for w in state['workers']:
        jupiter = w['id'] == 'jupiter'
        name = 'Ornith' if jupiter else 'Granite'
        logo = model_family_metadata(name.lower())
        runs = [r for r in state['runs'] if not r.get('historical') and r.get('worker', 'granite-amd') == w['id']]
        active = [r for r in runs if r['state'] in {'starting', 'running', 'stopping', 'pausing'}]
        run = (active or runs or [None])[-1]
        caps = w.get('capabilities', {})
        ready = w.get('runtime_ready') and not w.get('stale') and w.get('connectivity') == 'online'
        proof = w.get('integrity_evidence', {})
        cpu = proof.get('cpu_data_path', {})
        retained = w.get('retained_qualification', {})
        prerequisites = [
            {'label': 'Original model files', 'complete': retained.get('model_files_verified', proof.get('integrity') == 'verified')},
            {'label': 'CPU curriculum data path', 'complete': retained.get('curriculum_cpu_verified', cpu.get('status') == 'PASS_CPU_DATA_PATH_ONLY')},
            {'label': 'Managed trainer/control CPU · 1.0.1', 'complete': retained.get('managed_cpu_passed', False)},
            {'label': 'Controller dispatch integration', 'complete': retained.get('dispatch_integration_deployed', False), 'status_label': 'Deployed' if retained.get('dispatch_integration_deployed') else 'Pending'},
            {'label': 'Managed worker hook · native CPU boundary', 'complete': w.get('managed_hook',{}).get('installed',False), 'status_label': w.get('managed_hook',{}).get('status','Not observed')},
            {'label': 'Native GPU execution & recovery', 'complete': retained.get('native_gpu_qualified', False)},
        ] if jupiter else [
            {'label': 'Pinned model & runtime qualification', 'complete': w.get('retained_qualification', {}).get('accepted', False)},
            {'label': 'Current worker readiness', 'complete': bool(ready)},
            {'label': 'Saved training plan', 'complete': bool(run)},
        ]
        action, label, status = 'setup', 'See setup', 'Setup needed'
        explanation = w.get('remedy', 'A current readiness check is required.')
        if run and run.get('launch_request', {}).get('state') in {'queued', 'running'}:
            action, label, status = 'run', 'View launch progress', 'Checking readiness'
            explanation = 'Your launch request is saved. Follow its checks and progress; do not submit another run.'
        elif run and run.get('launch_request', {}).get('state') in {'blocked', 'failed', 'needs_reconciliation'}:
            action, label, status = 'review', 'Review launch check', 'Check needed'
            explanation = 'The launch check needs attention. Your saved plan is unchanged; inspect the result before continuing.'
        elif active:
            action, label, status = 'run', 'View live run', run['state'].capitalize()
            explanation = 'Follow recorded progress, checkpoints and training logs.'
        elif run and run['state'] == 'completed':
            action, label, status = 'run', 'View results', 'Completed'
            explanation = 'Review this run’s execution and saved artifacts. Quality evaluation is separate.'
        elif run and run['state'] in {'paused', 'stopped', 'needs_reconciliation'} and not run.get('recovery') and caps.get('resume') and ready and any(c['id'].startswith('checkpoint-') and c.get('local_retained') is not False for c in run.get('checkpoints', [])):
            action, label, status = 'resume', 'Review resume', 'Checkpoint available'
            explanation = 'Review the latest local checkpoint. The worker must verify its complete state before resuming.'
        elif run and run['state'] in {'failed', 'needs_reconciliation', 'blocked', 'paused', 'stopped'}:
            action, label, status = 'run', 'Inspect run', run['state'].replace('_', ' ').capitalize()
            explanation = 'Inspect the retained failure or checkpoint evidence before continuing. No automatic restart.'
        elif w.get('stale') or w.get('connectivity') != 'online':
            action, label, status = 'setup', 'Check worker' if not jupiter else 'See setup', 'Check needed'
            explanation = ('The last connection check failed.' if w.get('connectivity') == 'offline' else 'The last worker observation is out of date.') + (' Your saved plan is unchanged; automatic checks continue.' if run else ' Setup evidence is retained; automatic checks continue.')
        elif run and run['state'] == 'prepared' and ready and caps.get('start'):
            action, label, status = 'review', 'Review & start ' + name, 'Prepared'
            explanation = ("Checkpoint recovery · one fresh model load · one remaining update over four replayed records. Review before launch." if run.get('recovery') else f"{run['recipe']['examples_this_run']} selected lessons · {run['recipe']['steps_max']} training updates. Review the saved plan before launch.")
        elif ready and caps.get('start'):
            action, label, status = 'prepare', 'Review training plan', 'Ready to prepare'
            explanation = 'Review the approved plan, then prepare a saved run.'
        qualification=state.get('jupiter_qualification') if jupiter else None
        if qualification:
            view=qualification['presentation']
            action,label,status='setup','View qualification',view['label']
            explanation=view['detail']+' Next: '+view['next_action']
            prerequisites[-1].update(complete=view['status']=='complete',status_label='Bounded qualification passed' if view['status']=='complete' else view['label'])
        trial=state.get('ornith_trial') if jupiter else None
        if trial and trial['acceptance']['verified']:
            action,label,status='ornith-trial','Prepare training trial','Training and recovery verified'
            explanation='The bounded GPU and recovery checks passed. Review 16 admitted lessons and four updates before preparing a separate trial. No training starts during preparation.'
            if trial['status']!='review':label='Review training trial'
            prerequisites[-1].update(complete=True,status_label='Training and recovery verified')
        result.append({'worker': w['id'], 'name': name, 'model': w['model'],
                       'logo_path': logo['logo_path'], 'logo_surface': logo.get('icon_presentation_surface', 'dark'),
                       'status': status, 'action': action, 'label': label, 'explanation': explanation,
                       'run_id': trial['plan_id'] if trial and trial['acceptance']['verified'] else qualification['run_id'] if qualification else run['run_id'] if run else None, 'prerequisites': prerequisites,
                       'can_prepare': trial['can_prepare'] if trial and trial['acceptance']['verified'] else bool(ready and caps.get('start')), 'cpu_data_path': cpu})
    return result
