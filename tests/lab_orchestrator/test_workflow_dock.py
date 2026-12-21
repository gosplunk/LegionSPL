"""Programme display contracts use the real projection; no worker/provider execution."""
import copy
import json
from pathlib import Path
import subprocess
from unittest.mock import patch
import pytest
from services.lab_orchestrator import school
from services.lab_orchestrator.controller import Controller
from school_fixtures import ROOT, prepare

JS=ROOT/'assets/legion/training-workflow.js'
NODE="""global.window={};eval(require('fs').readFileSync(process.argv[1],'utf8'));let v=JSON.parse(require('fs').readFileSync(0,'utf8'));console.log(JSON.stringify(window.LegionWorkflowDock.programView(v.program,v.context)));"""

@pytest.fixture
def program(tmp_path):
 c=Controller(tmp_path/'workflow.db',ROOT/'config/lab-registry.v1.json');s=prepare(c)[0]
 return school.project_one(c,s)

def view(s,connected=True):
 return json.loads(subprocess.check_output(['node','-e',NODE,str(JS)],input=json.dumps({'program':s,'context':{'connected':connected,'now':1000}}).encode()))

def live(s,kind='train',state='training',at=990):
 s.update(phase={'train':'Training','review':'Reviewing','baseline':'Baseline','assess':'Assessing'}[kind],authorization='fixture-grant',intent='run')
 s['active_operations']=[{'id':'fixture-op','kind':kind,'state':state,'process_alive':True,'observed_at':at}]
 return s

def test_prepared_is_navigation_not_running(program):
 v=view(program);assert v['state']=='Prepared' and not v['confirmed'] and v['action']=='Review & start'
 assert program['used']['updates']==0

def test_heartbeat_cannot_make_execution_confirmed(program):
 s=live(program);s['active_operations'][0]['process_alive']=False
 v=view(s);assert v['state']=='Status unknown' and not v['confirmed']

def test_stale_and_disconnected_execution_are_not_idle(program):
 s=live(program,at=900);assert view(s)['state']=='Status unknown'
 s['active_operations'][0]['observed_at']=999
 assert view(s,False)['state']=='Status unknown' and not view(s,False)['confirmed']

def test_review_activity_is_explicitly_codex(program):
 s=live(program,'review','reviewing');s['reviewers']=[{'state':'completed'},{'state':'reviewing'},{'state':'completed'}]
 v=view(s);assert v['headline']=='Codex reviewing · 2/3 finished' and v['confirmed']
 assert 'Training' not in v['headline']

def test_completed_training_waits_for_publication_without_spinner(program):
 s=live(program);s['active_operations'][0].update(state='completed',process_alive=False)
 s['progress']['current_track'][1].update(state='waiting',label='Publication pending')
 v=view(s);assert v['headline']=='Verifying checkpoint' and not v['confirmed']

@pytest.mark.parametrize('phase,label',[('Paused','Paused by you'),('Stopped','Program stopped'),('Completed','Course finished')])
def test_durable_terminal_or_pause_state_survives_lost_connection(program,phase,label):
 program['phase']=phase;program['intent']='pause' if phase=='Paused' else 'stopped';program['active_operations']=[]
 v=view(program,False);assert v['headline']==label and not v['confirmed']

def test_review_validation_is_not_a_pass_or_advance(program):
 program.update(phase='Blocked',assessment_repair_proposal={'id':'fixture-amendment'},current_decision={'action':'stop','veto':True},reviewers=[{'state':'completed'}]*3)
 v=view(program);assert v['state']=='Blocked' and v['headline']=='Assessment repair needed' and v['action']=='Review assessment repair'
 assert not v['confirmed']

def test_next_action_distinguishes_queued_resource_and_user_boundary(program):
 s=live(program,state='queued');s['active_operations'][0]['process_alive']=False
 v=view(s);assert v['state']=='Queued' and v['nextLabel']=='Automatic'
 s['waiting']={'reason':'Fixture GPU owned by another workload'}
 v=view(s);assert v['nextLabel']=='Waiting for' and v['nextText']==s['waiting']['reason']
 assert v['action']=='None'


def test_partial_record_does_not_report_a_healthy_ready_state(program):
 program.update(projection_error='Fixture missing syllabus',display_state='Status unknown',controls={})
 program.pop('progress',None)
 v=view(program);assert v['state']=='Status unknown' and not v['confirmed']


def test_codex_queue_scope_is_not_the_previously_selected_student(program):
 other=copy.deepcopy(program);other.update(id='fixture-ornith',worker='jupiter',reviewers=[])
 program['reviewers']=[{'state':'completed'}]*3
 script="global.window={};eval(require('fs').readFileSync(process.argv[1],'utf8'));let v=JSON.parse(require('fs').readFileSync(0,'utf8'));let f=window.LegionWorkflowDock.codexTargets;console.log(JSON.stringify([f(v.students,v.queued).map(s=>s.id),f(v.students,v.standalone).map(s=>s.id)]));"
 jobs=[{'machine':'legion','kind':'codex_review','program_id':other['id'],'state':'queued','confirmed_alive':False}]
 payload={'students':[program,other],'queued':jobs,'standalone':[{**jobs[0],'program_id':None}]}
 result=json.loads(subprocess.check_output(['node','-e',script,str(JS)],input=json.dumps(payload).encode()))
 assert result==[[other['id']],[]]


@pytest.mark.parametrize('phase,intent,label',[('Blocked','pause','Pausing'),('Paused','stop','Stopping')])
def test_pending_whole_program_control_overrides_old_phase(program,phase,intent,label):
 program.update(phase=phase,intent=intent,display_state=label,next_action='Reach the current safe boundary; no subsequent stage will dispatch')
 v=view(program);assert v['state']==label and v['action']=='None' and not v['confirmed']
 assert v['nextLabel']=='Waiting for safe boundary'

def test_accepted_waiting_console_never_asks_to_start_again(program):
 program.update(authorization='fixture-grant',phase='Baseline',intent='run',waiting={'reason':'Remote-desktop process needs classification'},operations=[],active_operations=[])
 script="global.window={};eval(require('fs').readFileSync(process.argv[1],'utf8'));let s=JSON.parse(require('fs').readFileSync(0,'utf8'));console.log(JSON.stringify([window.LegionWorkflowDock.programView(s),window.LegionWorkflowDock.emptySession(s)]));"
 v,text=json.loads(subprocess.check_output(['node','-e',script,str(JS)],input=json.dumps(program).encode()))
 assert 'Program accepted' in v['headline'] and not v['confirmed'] and v['action']=='None'
 assert 'Program accepted' in text and 'has not started' in text and 'Start the program' not in text


@pytest.mark.parametrize('state,label',[('loading','Loading baseline model'),('checking','Checking worker readiness'),('generating','Generating baseline answers')])
def test_baseline_activity_uses_owned_operation_stage(program,state,label):
 s=live(program,'baseline',state);assert view(s)['headline']==label
