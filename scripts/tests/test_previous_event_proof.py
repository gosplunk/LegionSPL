from analyst_requirements import build_analyst_requirement_contract
from previous_event_proof import previous_event_proof, requested_history

QUESTION = ("From index=plant sourcetype=meter:flow, show only circuit 0 or 1 and attach the previous "
            "liters on the same circuit to each reading, in increasing timestamp order. Omit rows with no earlier reading. "
            "Call epoch time epoch_number, the current liters reading, and the previous reading prior. "
            "Show epoch_number, circuit, reading, prior in that order and sort the report by epoch_number ascending, then circuit ascending.")
QUERY = ('search index=plant sourcetype="meter:flow" | where circuit IN (0,1) | sort 0 _time circuit '
         '| streamstats current=f last(liters) as prior by circuit | where isnotnull(prior) '
         '| rename _time as epoch_number, liters as reading | table epoch_number circuit reading prior '
         '| sort 0 epoch_number circuit')


def test_proof_accepts_source_aliased_after_use():
    contract = build_analyst_requirement_contract(QUESTION)
    assert previous_event_proof(contract, {'query': QUERY})


def test_proof_checks_event_window_selection_and_order():
    contract = build_analyst_requirement_contract(QUESTION)
    for old, new in [('IN (0,1)', 'IN (0,2)'), ('by circuit', 'by reading'), ('current=f', 'current=t'),
                     ('_time circuit', 'epoch_number circuit'), ('isnotnull(prior)', 'prior > 10'),
                     ('| table', '| head 5 | table'), ('index=plant', 'index=other')]:
        assert previous_event_proof(contract, {'query': QUERY.replace(old, new)}) is None
    assert requested_history(QUESTION + ' Exclude meter faults.') is None

