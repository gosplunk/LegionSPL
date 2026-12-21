"""Graph invariants checked independently from source renderer and native SPL."""
from ..models import GateError

def validate_graph(env):
    hosts={h['id']:h for h in env['entities']['hosts']};networks={n['id']:n for n in env['entities']['networks']};accounts={a['id'] for a in env['entities']['cloud_accounts']};activities={a['id']:a for a in env['activities']}
    for event in env['observations']:
        if event['activity'] not in activities:raise GateError('GRAPH_UNKNOWN_ACTIVITY')
        activity=activities[event['activity']];origin=hosts.get(event.get('origin_endpoint'))
        if not origin or activity['endpoint']!=origin['id']:raise GateError('GRAPH_ORIGIN_MISMATCH')
        segment=networks.get(event['network_segment'])
        if not segment or origin['network_segment']!=segment['id']:raise GateError('GRAPH_SEGMENT_MISMATCH')
        if event['src']!=origin['public_ip'] or event['src']!=segment['nat_ip']:raise GateError('GRAPH_NAT_MISMATCH')
        if event['cloud_account'] not in accounts:raise GateError('GRAPH_UNKNOWN_CLOUD_ACCOUNT')
        if event['endpoint'] not in hosts:raise GateError('GRAPH_UNKNOWN_CLAIMED_ENDPOINT')
    return {'graph_to_observation':'VERIFIED','nat':'VERIFIED','cloud_accounts':'VERIFIED','deliberately_misleading_claimed_endpoints':'Explicitly distinct from origin_endpoint'}
