"""Fixture provider selects supplied server choices; it cannot author claims."""

def unit_interpretation(payload, text=None, *, rationale=None):
    # Legacy caller descriptions explain fixture intent only. Neither text nor
    # rationale enters provider output or bypasses the production choice catalog.
    assert payload['evidence_contract'] == 'record_review_choices_v4'
    choices = payload['choices']
    return {'significance_ids': [choices['significance'][0]['id']] if choices['significance'] else [],
        'hypothesis_ids': [], 'alternative_ids': [], 'attack_candidate_ids': [],
        'evidence_topics': ['source_semantics']}
