"""Dated departure evidence in the existing programme ledger, never a monitor.

Worker/process freshness remains owned by the existing observation pipeline.
This read-only projection cannot authorize, queue or retry execution.
"""
import math
import time


def project(c, s):
    try:
        report = c.ledger.get('training_program_readiness', s['id'])
    except KeyError:
        return None
    if not isinstance(report,dict) or report.get('program_id')!=s['id'] or report.get('syllabus_sha256')!=s['syllabus_sha256']:
        return {'state':'unknown','headline':'Departure checks need reconciliation','checks':[]}
    observed=report.get('observed_at')
    if type(observed) not in (int,float) or not math.isfinite(observed):
        return {'state':'unknown','headline':'Departure check time unavailable','checks':[]}
    return {**report,'age_seconds':max(0,time.time()-observed),'stale':time.time()-observed>86400,
            'scope':'Dated departure inspection. Current connection and GPU availability are checked separately before dispatch.'}
