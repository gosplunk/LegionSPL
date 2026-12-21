"""Native reference compiler and separately executable plausible wrong queries."""
import json
from .canonical import canonical
from .models import LabError


def literal(value: object) -> str:
    return json.dumps(value,ensure_ascii=True)


def extract(env: dict) -> str:
    parts=[]
    from .families import KINDS
    for key in KINDS:
        field=env['fields'][key]
        if key=='nullable':continue
        path=field['path']+('{}' if field.get('multivalue') else '')
        parts.append(f'spath input=_raw path={path} output={key}')
    parts.append('eval amount=tonumber(amount), seq=tonumber(seq), epoch=tonumber(time), _time=tonumber(time)')
    return ' | '.join(parts)


def pipeline(op: dict, env: dict) -> str:
    name=op['name'];p=op['parameters']
    table={
      'count_by':'stats count AS value by entity | sort 0 entity',
      'distinct_by':'stats dc(item) AS value by entity | sort 0 entity',
      'sum_by':'stats sum(amount) AS value by entity | sort 0 entity',
      'avg_by':'stats avg(amount) AS value by entity | sort 0 entity',
      'ratio_by':'stats count(eval(status="fail")) AS failed count(eval(status="ok")) AS successful by entity | eval value=if(successful=0,null(),failed/successful) | sort 0 entity | table entity value',
      'top_numeric':f'stats sum(amount) AS value by entity | sort 0 -num(value) +str(entity) | head {p["top_n"]}',
      'filtered_sum':'where status="ok" AND partition!="zone-b" | stats sum(amount) AS value by entity | sort 0 entity',
      'filter_after':f'stats count AS value by entity | where value>={p["group_minimum"]} | sort 0 entity',
      'eventstats':'eventstats sum(amount) AS value by entity | sort 0 +num(seq) | table seq entity value',
      'cumulative':'sort 0 +num(epoch) +num(seq) | streamstats sum(amount) AS value by entity partition | table seq entity value',
      'previous':'sort 0 +num(epoch) +num(seq) | streamstats current=f last(amount) AS value by entity partition | table seq entity value',
      'time_window':f'where epoch>={p["window_start"]} AND epoch<{p["window_end"]} | stats count AS value by entity | sort 0 entity',
      'first_last':'sort 0 +num(epoch) +num(seq) | stats last(amount) AS value by entity | sort 0 entity',
      'mv_counts':'mvexpand tags | stats count AS value by tags | rename tags AS tag | sort 0 tag',
      'transitions':'sort 0 +num(epoch) +num(seq) | streamstats current=f last(status) AS previous by entity partition | where isnotnull(previous) AND status!=previous | stats count AS value by entity | sort 0 entity'
    }
    if name=='null_counts':
        leaf=env['fields']['nullable']['path'].split('.')[-1]
        # Classify raw representation; spath collapses missing and JSON null.
        import re
        key=re.escape('"'+leaf+'"')+r'\s*:'
        return (f'eval kind=case(NOT match(_raw,{literal(key)}),"missing",'
                f'match(_raw,{literal(key+chr(92)+"s*null")}),"null",'
                f'match(_raw,{literal(key+chr(92)+"s*"+chr(34)+chr(34))}),"empty",true(),"value")'
                ' | stats count AS value by kind | sort 0 kind')
    return table[name]


def mutations(op: dict, env: dict) -> list[dict[str,str]]:
    ref=pipeline(op,env);name=op['name']
    changes={
      'count_by': [('wrong_aggregate','count AS','dc(item) AS'),('wrong_group','by entity','by partition')],
      'distinct_by':[('total_not_distinct','dc(item)','count'),('wrong_group','by entity','by partition')],
      'sum_by':[('count_not_sum','sum(amount)','count'),('wrong_group','by entity','by partition')],
      'avg_by':[('sum_not_average','avg(amount)','sum(amount)'),('wrong_group','by entity','by partition')],
      'ratio_by':[('wrong_denominator','failed/successful','failed/(failed+successful)'),('wrong_numerator','failed/successful','successful/successful')],
      'top_numeric':[('wrong_sort','-num(value)','+num(value)'),('early_head','stats sum(amount)','head 2 | stats sum(amount)')],
      'filtered_sum':[('missing_exclusion',' AND partition!="zone-b"',''),('wrong_filter','status="ok"','status="fail"')],
      'filter_after':[('wrong_threshold','value>=13','value>13'),('early_filter','stats count AS value','where amount>=13 | stats count AS value')],
      'eventstats':[('stats_not_eventstats','eventstats','stats'),('wrong_group','by entity','by partition')],
      'cumulative':[('missing_partition','by entity partition','by entity'),('wrong_cumulative','sum(amount)','count')],
      'previous':[('missing_partition','by entity partition','by entity'),('current_not_previous','current=f','current=t')],
      'time_window':[('inclusive_end',f'epoch<{op["parameters"]["window_end"]}',f'epoch<={op["parameters"]["window_end"]}'),('wrong_window',f'epoch>={op["parameters"]["window_start"]}',f'epoch>{op["parameters"]["window_start"]}')],
      'first_last':[('first_not_last','last(amount)','first(amount)'),('arrival_not_event_time','sort 0 +num(epoch) +num(seq) | ','')],
      'mv_counts':[('dedup_labels','mvexpand tags','mvexpand tags | dedup tags'),('distinct_not_total','count AS value','dc(entity) AS value')],
      'null_counts':[('collapse_null_missing','"missing"','"null"'),('collapse_empty_value','"empty"','"value"')],
      'transitions':[('missing_partition','by entity partition','by entity'),('wrong_state','status!=previous','status=previous')]
    }
    out=[]
    for mid,old,new in changes[name]:
        wrong=ref.replace(old,new)
        if wrong==ref:raise LabError(f'Mutation {mid} did not change reference')
        out.append({'id':mid,'pipeline':wrong,'required_dimension':'required_output'})
    return out


def inline_source(events: list[dict]) -> str:
    raw=canonical([canonical(e['event']).decode() for e in events]).decode()
    return f'| makeresults | eval fixture={literal(raw)} | spath input=fixture path={{}} output=records | mvexpand records | eval _raw=records | fields _raw'


def search_source(index: str, run: str, scenario: str) -> str:
    from .safety import namespace
    namespace(index)
    # Correlation in indexed source, not payload fields or a semantic grouping key.
    return f'search index={literal(index)} source={literal("legionlab/"+run+"/"+scenario)}'
