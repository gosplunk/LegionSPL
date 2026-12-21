"""One bounded inference through the existing configured provider boundary."""
import hashlib
import time
from .adapters import blocked
from spl_qlora_model_lab.store import digest


def connection(controller,worker,model):
    from scripts.inference_nodes import InferenceNodeManager
    host=next(h for h in controller.registry()['hosts'] if h['id']==worker)
    if not host.get('ip'):raise ValueError('Worker identity unavailable')
    registry=InferenceNodeManager()
    nodes=[n for n in registry.list() if n.enabled and n.provider_type=='ollama' and n.endpoint.rstrip('/')==host.get('api','').rstrip('/') and model in n.model_ids]
    if len(nodes)!=1:raise ValueError('Exact model/runtime assignment unavailable')
    node=nodes[0]
    key=registry.resolve_secret(node.api_key_secret_ref) if node.api_key_secret_ref else ''
    if key and not node.endpoint.startswith('https://'):raise ValueError('Credential-bearing model transport requires verified TLS')
    return {'provider':'ollama','endpoint':node.endpoint,'api_key':key,'verify_tls':True},node.id


def authorize(controller,worker,model,actor,minutes):
    """Operator-only CLI: invoking this explicitly makes that worker available."""
    if worker!='jupiter' or type(minutes) is not int or not 1<=minutes<=120:
        raise ValueError('A bounded registered-worker allocation is required')
    link,node=connection(controller,worker,model)
    from scripts.model_provider_transport import _request
    tags=_request(link,'/api/tags',timeout=5)
    selected=[m for m in tags.get('models',[]) if m.get('name')==model or m.get('model')==model]
    if len(selected)!=1 or not selected[0].get('digest'):raise ValueError('Exact installed model digest unavailable')
    value={'worker':worker,'model':model,'model_digest':selected[0]['digest'],'node_id':node,
           'actor':actor,'created_at':time.time(),'expires_at':time.time()+minutes*60,
           'authorization':'Explicit operator CLI allocation; no training authorized'}
    identity=digest(value);controller.ledger.put('lab_inference_allocation',identity,value)
    return {'allocation_id':identity,**value}


def probe(controller,task,spec):
    args=spec['arguments'];worker,model=args['worker'],args['model']
    allocations=[a for a in controller.ledger.list('lab_inference_allocation') if a['worker']==worker and a['model']==model and a['expires_at']>time.time()]
    if not allocations:return blocked('NO_EXPLICIT_CURRENT_INFERENCE_ALLOCATION',worker=worker,model=model,model_calls=0)
    allocation=allocations[-1]
    try:link,node=connection(controller,worker,model)
    except ValueError:return blocked('EXACT_CONFIGURED_MODEL_RUNTIME_UNAVAILABLE',worker=worker,model=model,model_calls=0)
    from scripts.model_provider_transport import _request
    from ollama_client import serialized_ollama_request
    version=_request(link,'/api/version',timeout=5)
    tags=_request(link,'/api/tags',timeout=5)
    selected=[m for m in tags.get('models',[]) if (m.get('name')==model or m.get('model')==model) and m.get('digest')==allocation['model_digest']]
    if len(selected)!=1 or node!=allocation['node_id']:
        return blocked('ALLOCATED_MODEL_OR_RUNTIME_CHANGED',model_calls=0)
    # A fixed, synthetic development prompt. Responses remain untrusted text;
    # this operation never routes model output into a shell or native search.
    prompt='Development integration only. Write one classic SPL pipeline using the declared teaching source index=legion_orchestrator_dev_fixture sourcetype=lab:integration. Count events where outcome="failure" by user. Return only SPL. This source is hypothetical and no search will be executed.'
    payload={'model':model,'prompt':prompt,'stream':False,'think':False,
             'options':{'temperature':0,'seed':27,'num_ctx':2048,'num_predict':160}}
    with serialized_ollama_request(link['endpoint'],60):
        controller.reserve(task,model_calls=1)
        result=_request(link,'/api/generate',payload=payload,timeout=55)
    response=result.get('response')
    if result.get('model')!=model or result.get('done') is not True or not isinstance(response,str) or len(response.encode())>16384:
        return {'outcome':'failed','code':'MODEL_RESPONSE_CONTRACT_MISMATCH','actual_model_calls':1}
    if link.get('api_key'):response=response.replace(link['api_key'],'[REDACTED]')
    return {'outcome':'completed','worker':worker,'node_id':node,'model':model,
            'model_digest':allocation['model_digest'],'runtime':version,'generation_options':payload['options'],
            'prompt_sha256':hashlib.sha256(prompt.encode()).hexdigest(),'response_sha256':hashlib.sha256(response.encode()).hexdigest(),
            'response':response,'actual_model_calls':1,'search_jobs':0,
            'scope':'REAL inference transport integration with synthetic hypothetical context; no native execution or model-improvement claim'}
