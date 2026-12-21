"""Coverage separates source generation, validation, calibration and admission."""
from collections import Counter
import json
from pathlib import Path
from .families import FAMILIES
from .operations import OPERATIONS
from .contracts import validate

def coverage(root: Path,state: Path) -> dict:
    manifests=[json.loads(f.read_text()) for f in sorted((state/'scenarios').glob('*/*.json'))]
    valid=[]
    for s in manifests:
        try:validate(s);valid.append(s)
        except ValueError:pass
    inline=[json.loads(f.read_text()) for f in sorted((state/'cache'/'calibration').glob('*.json'))]
    registered_ids={s['scenario_id'] for s in manifests}
    unregistered_inline=[r for r in inline if r['scenario_id'] not in registered_ids]
    inline=[r for r in inline if r['scenario_id'] in registered_ids]
    calibrated=[r for r in inline if r['status']=='CALIBRATED']
    indexed=[json.loads(f.read_text()) for f in sorted((state/'cache'/'indexed_receipts').glob('*.json'))]
    latest={r['scenario_id']:r for r in indexed};admitted=[r for r in latest.values() if r['admitted']]
    mutations=Counter(m['status'] for r in latest.values() for m in r.get('mutations',[]))
    return {'generated':len(manifests),'validated':len(valid),'offline_families':dict(Counter(s['data_family_id'] for s in manifests)),
        'offline_operations':dict(Counter(s['operation']['name'] for s in manifests)),
        'layouts':dict(Counter(s['environment']['layout'] for s in manifests)),
        'pools':dict(Counter(s['benchmark_use_class'] for s in manifests)),
        'unregistered_inline_receipts':len(unregistered_inline),'native_inline_calibrated':len(calibrated),'native_inline_rejected':len(inline)-len(calibrated),
        'calibrated_families':dict(Counter(r['family'] for r in calibrated)),
        'calibrated_operations':dict(Counter(r['operation'] for r in calibrated)),
        'inline_mutations':dict(Counter(m['status'] for r in inline for m in r.get('mutations',[]))),
        'mutations':dict(mutations),'benchmark_admitted':len(admitted),'indexed_scenarios':len(latest),
        'indexed_rejected':sum(not r['admitted'] for r in latest.values()),
        'admitted_families':dict(Counter(r['family'] for r in admitted)),
        'admitted_operations':dict(Counter(r['operation'] for r in admitted)),
        'admitted_layouts':dict(Counter(r['layout'] for r in admitted)),
        'admitted_pools':dict(Counter(r['pool'] for r in admitted)),
        'catalog_families':len(FAMILIES),'catalog_operations':len(OPERATIONS),
        'notes':['Indexed admission requires exact extraction, oracle agreement and real native mutation kills.','Physical expiration is observed separately from run completion.']}
