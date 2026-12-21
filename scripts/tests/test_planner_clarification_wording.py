from clarification_wording import wording, apply_wording


def test_two_installations_can_use_the_same_planner_wording_contract():
    for labels in (['Campus badge readers', 'Quay reader accounts'], ['Whole-meter readings', 'Channel readings']):
        choices = [{'id': str(i), 'label': label} for i, label in enumerate(labels)]
        canonical = 'Which records should I count?'
        def planner(**kw):
            assert kw['user_payload']['choices'] == labels
            return {'question': 'Which records should I use?'}
        receipt = wording('Investigate the last hour.', canonical, choices, {}, [('local','planner')], planner)
        assert receipt['source'] == 'planner' and receipt['displayed'] == receipt['proposed']
        view = {'semantic_clarification': {'required': True, 'prompt': canonical}, 'outcome': {'code':'clarification'}}
        apply_wording(view, receipt)
        assert view['summary'] == receipt['displayed']
        view['outcome'] = {'code':'failed'}
        view['summary'] = 'Permission denied'
        apply_wording(view, receipt)
        assert view['summary'] == 'Permission denied'


def test_unoffered_choice_cannot_be_added_in_wording():
    receipt = wording('Rank accounts', 'Which population should I use?', [{'id':'a','label':'Dock staff'}],
                      {}, [('local','planner')], lambda **_: {'question':'Should I use Dock staff or visitors?'})
    assert receipt['source'] == 'controller' and 'visitors' not in receipt['displayed']
    assert receipt['proposed'] and receipt['change_reason']


def test_scalar_wording_survives_projection_and_typed_population_reply():
    from clarification_wording import prepare
    from mcp_population_followup import TurnStore, resolve
    from public_result_projection import project_public_result
    from scripts.tests.test_mcp_population_followup import response, WINDOW
    output = response()['result']
    output['question'] = 'What was the average voltage in the last hour?'
    output['scalar_average']['receipts'] = [{'operation_id':'native-population'}]
    state = {'question':output['question'], 'clarification_context':{'environment_aware':True}}
    question = 'Which readings should I average?'
    def propose(**arguments):
        assert set(arguments['user_payload']['choices']) == {
            'Whole-meter readings', 'Individual channel readings', 'All readings together'}
        return {'question':question}
    prepare(state, output, lambda:[('local','planner')], propose)
    public = project_public_result(output)
    assert public['clarification_wording']['displayed'] == question
    assert public['semantic_clarification']['prompt'] == question
    envelope = {'result':public, 'outcome':public['outcome'], 'semantic_clarification':public['semantic_clarification']}
    store = TurnStore()
    key = store.remember('fixture-session', envelope)
    turn = store.lookup('fixture-session', key)
    assert resolve('just the whole meter', turn)['request_time_bounds'] == WINDOW


def test_rejected_invented_population_still_offers_confirmed_account_populations(tmp_path, monkeypatch):
    from scripts.tests.test_environment_clarification_integration import (
        CustomerInstallation, installation, OBJECTIVE, MEASURE, MARKER, proposal,
    )
    import domain_investigation as domains
    first = installation()
    second = installation('x92', 'st:2', 'Canal entry logs', 'badge_21')
    del second['bindings']['realm']
    env = CustomerInstallation([first, second])
    monkeypatch.setattr(domains, 'SETTINGS_PATH', tmp_path/'domains.json')
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path/'checkpoints'))
    for item in env.settings:
        domains.save_domain_setting(item, env.inputs.profile)
    env.proposals.extend([proposal('verify', phrase='invented physical source')] * 2)
    state = env.invoke(MARKER.join([OBJECTIVE, MEASURE]))
    decision = state['environment_interpretation']
    assert decision['action'] == 'choose_sources' and decision['outcome'] == 'failure'
    assert len(state['semantic_clarification']['choices']) == 2 and not env.searches


def test_shared_alias_exposes_namespace_without_requiring_a_physical_name():
    from environment_clarification import distinct_labels
    card = {'label':'Gate sign-ins', 'capability':'authentication', 'sourcetype':'x_4'}
    result = distinct_labels([{**card,'bindings':{'account':'f'},'id':'A'},
                              {**card,'bindings':{'account':'f','realm':'r'},'id':'B'}])
    assert [c['label'] for c in result] == ['Gate sign-ins (authentication, host-local accounts)',
                                           'Gate sign-ins (authentication, realm accounts)']

def test_buttons_own_the_alternatives_even_if_planner_lists_or_abbreviates_them():
    choices = [{'id':'q', 'label':'North quay readings'}, {'id':'w', 'label':'West weir readings'}]
    for proposal in ('Should I count North quay readings or West weir readings?',
                     'Which North quay readings should I count?', 'Which readings, quay or weir?',
                     'Which method should I use?'):
        receipt = wording('Count the West weir and North quay readings.', 'Which readings should I count?',
                          choices, {}, [('local','planner')], lambda **_: {'question':proposal})
        assert receipt['source'] == 'controller' and receipt['displayed'] == 'Which readings should I count?'
        assert receipt['proposed'] == proposal and receipt['change_reason']


def test_short_choice_names_use_operator_alias_or_corroborated_context():
    from environment_clarification import distinct_labels
    cards = [
        {'label':'Microsoft Windows Security Auditing authentication', 'index':'windows',
         'context':[{'value':'Security'}, {'value':"'Microsoft-Windows-Security-Auditing'"}],
         'capability':'authentication'},
        {'label':'ssh authentication', 'index':'linux', 'description':'Linux auditd events',
         'context':[{'value':'USER_AUTH'}, {'value':'/usr/sbin/sshd'}, {'value':'ssh'}],
         'capability':'authentication'},
        {'label':'Dockside weighbridge', 'source_aliases':['Dockside weighbridge'], 'index':'x71',
         'context':[{'value':'delta'}], 'capability':'application'},
        {'label':'Thermal Glaze application', 'index':'x91', 'description':'Kiln temperatures',
         'context':[{'value':'Thermal Glaze'}], 'capability':'application'},
    ]
    shortened = distinct_labels(cards)
    assert [c['label'] for c in shortened] == ['Windows Security', 'Linux auditd (ssh)', 'Dockside weighbridge', 'Thermal Glaze']
    assert shortened[0]['context'] == cards[0]['context'] and shortened[0]['catalog_label'] == cards[0]['label']
    renamed = distinct_labels([{**c, 'index':'x71', 'sourcetype':'z:' + str(i)} for i,c in enumerate(cards)])
    assert [c['label'] for c in renamed] == [c['label'] for c in shortened]


def test_typed_short_name_and_click_address_the_same_server_owned_source():
    from clarification_composer import resume_clarification
    from scripts.tests.test_environment_clarification_integration import OBJECTIVE, MEASURE, MARKER
    prior = MARKER.join([OBJECTIVE, MEASURE])
    spec = {'prompt':'Which records should I use to count failed logins?', 'original_question':OBJECTIVE,
            'identity_verification':'request', 'execution_time':{'request_anchor_epoch':123456},
            'request_time_bounds':{'earliest_time':'119856', 'latest_time':'123456'},
            'environment_decisions':{'action':'choose_sources','group_role':'account', 'outcome':'failure'},
            'choices':[{'label':'Windows Security','id':'realm'}, {'label':'Linux auditd (ssh)','id':'local'}]}
    typed = resume_clarification(spec, prior, 'Use only Windows Security please')
    clicked = resume_clarification(spec, prior, 'ignored', 'realm')
    assert typed['effective_question'] == clicked['effective_question']
    assert typed['clarification_context']['environment_choice_id'] == clicked['clarification_context']['environment_choice_id']
    assert typed['response'] == 'Use only Windows Security please'
    extra = resume_clarification(spec, prior, 'Windows Security except auditors')
    assert 'environment_choice_id' not in extra['clarification_context']
    assert extra['effective_question'].endswith('Windows Security except auditors')
