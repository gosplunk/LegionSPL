"""Source-spanned Boolean clauses; a flattened predicate list has no connective.

This is a bounded projection of original request syntax, not an SPL generator.
Unsupported correlated or multivalue conjunctions remain unproven for the
current population checker instead of being silently widened to alternatives.
"""
from __future__ import annotations
from itertools import product
import re
from selection_ast import parse_selection, SelectionSyntaxError


def _node(selection):
    if selection.kind == 'raw_term':
        return {'field': '_raw', 'operator': 'search_term', 'value': selection.value.value}
    if selection.kind == 'comparison':
        return {'field': selection.field.value, 'operator': selection.operator, 'value': selection.value.value}
    return { {'and':'all_of','or':'any_of','not':'not'}.get(selection.kind, selection.kind): [_node(c) for c in selection.children] }


def original_population_boolean_clauses(question):
    from intent_scope import _LITERAL, explicit_population_predicates
    clauses=[]; unresolved=[]
    def record(start,end,node,origin):
        clauses.append({'source_span':[start,end], 'source_text':question[start:end],
                        'source':'original_question', 'capture':origin, 'expression':node})
    # Reuse the native natural-clause producer, including its complete OR-list
    # span. Do not reconstruct alternatives from the flattened contract.
    _,spans=explicit_population_predicates(question)
    if len(spans)>128:return [],['original_boolean_context_budget']
    maximal=[(a,b) for a,b in sorted(set(spans)) if not any(c<=a and b<=d and (a,b)!=(c,d) for c,d in spans)]
    natural_atoms=[]
    for start,end in maximal:
        predicates,_=explicit_population_predicates(question[start:end])
        rows=[{'field':p.field,'operator':p.operator,'value':p.value} for p in predicates]
        if not rows or any(p.operator.startswith('UNPROVEN_') for p in predicates):continue
        same_field=len({p.field for p in predicates})==1
        if len(rows)==1:natural_atoms.append((start,end,rows[0]))
        if same_field and len(rows)>1 and all(p.operator=='=' and p.value!='*' for p in predicates) and re.search(r'\bor\b',question[start:end],re.I):
            record(start,end,{'any_of':rows},'native_explicit_alternative_span')
        elif same_field and all((p.operator,p.value) in {('=','*'),('!=','')} for p in predicates):
            record(start,end,{'all_of':rows},'native_explicit_presence_span')
    # Full natural clauses also carry explicit connectors: "F is A and
    # whose F is B" is not the numeric shorthand alternative production.
    # Only uninterrupted chains with a single connector kind are projected;
    # mixed precedence remains owned by the original question/full contract.
    chains=[]
    for atom in natural_atoms:
        connector=re.fullmatch(r'\s+(and|or)\s+(?:(?:whose|where)\s+)?',
                               question[chains[-1]['atoms'][-1][1]:atom[0]],re.I) if chains else None
        kind=connector.group(1).lower() if connector else None
        if kind and chains[-1]['kind'] in (None,kind):
            chains[-1]['kind']=kind;chains[-1]['atoms'].append(atom)
        else:chains.append({'kind':None,'atoms':[atom]})
    for chain in chains:
        atoms=chain['atoms']
        if len(atoms)<2:continue
        start,end=atoms[0][0],atoms[-1][1]
        rows=[a[2] for a in atoms]
        record(start,end,{'all_of' if chain['kind']=='and' else 'any_of':rows},'native_explicit_clause_connectors')
        if chain['kind']=='and':
            for field in {a['field'] for a in rows}:
                values={a['value'] for a in rows if a['field']==field and a['operator']=='=' and a['value']!='*'}
                if len(values)>1:
                    unresolved.append('original_same_field_conjunction_unproven:'+question[start:end]);break
    # Capture contiguous literal Boolean syntax with the existing bounded AST.
    # Commas/prose break a clause; parentheses and explicit Boolean words do not.
    matches=list(_LITERAL.finditer(question)); chains=[]
    if len(matches)>128:return [],['original_boolean_context_budget']
    for match in matches:
        if chains and re.fullmatch(r'[\s()]*(?:(?:AND|OR|NOT)[\s()]*)*',question[chains[-1][-1].end():match.start()],re.I):
            chains[-1].append(match)
        else:chains.append([match])
    for chain in chains:
        if len(chain)<2:continue
        start,end=chain[0].start(),chain[-1].end()
        # Retain surrounding grouping and NOT, rather than changing precedence.
        prefix=re.search(r'(?:(?:\bNOT\s+)|(?:\(\s*))+$',question[:start],re.I)
        if prefix:start=prefix.start()
        while end>start and question[end-1] in '.?!' and chain[-1].group(5) is not None:end-=1
        suffix=re.match(r'(?:\s*\))+',question[end:])
        if suffix:end+=suffix.end()
        text=question[start:end]
        try:
            selection=parse_selection(text)
            record(start,end,_node(selection),'shared_selection_ast')
            branches=selection.branches()
        except SelectionSyntaxError:
            unresolved.append('original_boolean_clause_unproven:'+text)
            continue
        # The existing flat population checker can prove independent equality
        # alternatives, not multivalue same-field conjunctions or correlated
        # branch combinations. Preserve those requirements as unresolved.
        by_field={}
        conjunctive=False
        for branch in branches:
            fields={f for f,_,_ in branch}
            for field in fields:
                values={v for f,op,v in branch if f==field and op=='=' and v!='*'}
                if len(values)>1:conjunctive=True
        if conjunctive:
            unresolved.append('original_same_field_conjunction_unproven:'+text)
            continue
        all_atoms=set(a for branch in branches for a in branch)
        for field in {f for f,_,_ in all_atoms}:
            literals={a for a in all_atoms if a[0]==field and a[1]=='=' and a[2]!='*'}
            conjuncts=frozenset(a for a in all_atoms if a[0]==field and a not in literals)
            by_field[field]=[conjuncts | {a} for a in literals] if literals else [conjuncts]
        combinations=1
        for alternatives in by_field.values():combinations*=len(alternatives)
        actual={frozenset(b) for b in branches}
        independent=(combinations<=16 and {frozenset().union(*parts) for parts in product(*by_field.values())}==actual)
        if not independent:unresolved.append('original_correlated_branches_unproven:'+text)
    return clauses,list(dict.fromkeys(unresolved))
