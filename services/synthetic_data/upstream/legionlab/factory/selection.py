"""Coverage-driven selection with interpretable novelty, no model outcomes."""
from .engine import Definition,combination
VERSION='coverage-greedy/1.1'

def coverage_tokens(doc):
    sources=doc['sources'];tokens=set()
    for task in doc['tasks']:
        tokens.add(('combination',combination(sources,task)))
        tokens.add(('dependency',task['name'],tuple(s['format'] for s in sources if s['role'] in task['roles'])))
        windows=tuple(task.get('windows',[task.get('window')]))
        tokens.add(('temporal',task['kind'],windows,task['name']=='access_without_auth'))
        tokens.add(('field_types',tuple((s['role'],'native_integer_process_id' if s['sourcetype'].startswith('mscs:azure:eventhub:defender') else 'text_identifier',s['attribution'])for s in sources if s['role'] in task['roles'])))
    for s in sources:tokens.add(('extraction',s['role'],s['provider'],s['attribution'],s['format']))
    f=doc['features'];tokens.add(('topology',f['network_segments'],f['cloud_accounts'],f['source_count']));tokens.add(('schema',f['schema_evolution'],tuple(f['formats'])))
    return tokens

def select(definitions,count,covered=()):
    # Compile each definition once; greedy set differences reuse immutable tokens.
    remaining=[(d,d.public_id(),coverage_tokens(d.document())) for d in definitions]
    seen=set(covered);selected=[]
    weights={'combination':10,'dependency':8,'extraction':6,'topology':4,'schema':3,'temporal':9,'field_types':8}
    while remaining and len(selected)<count:
        ranked=[]
        for d,identity,tokens in remaining:
            new=tokens-seen
            ranked.append((sum(weights[t[0]] for t in new),identity,d,new,tokens))
        score,identity,chosen,new,tokens=max(ranked,key=lambda x:(x[0],x[1]))
        selected.append({'definition':chosen,'new_features':sorted(map(repr,new)),'novelty_score':score})
        seen|=tokens;remaining=[item for item in remaining if item[1]!=identity]
    return selected

def population(count,seed=720000,use_class='DEVELOPMENT',task_limit=0):
    if not 1<=count<=10000:raise ValueError('Definition quota 1..10000')
    for n in range(count):
        # Default includes 6-source definitions with eleven semantic tasks.
        yield Definition(seed+n,use_class,('SIMPLE','MODERATE','COMPLEX','ADVERSARIAL')[n%4],6+n%5,n,task_limit)
