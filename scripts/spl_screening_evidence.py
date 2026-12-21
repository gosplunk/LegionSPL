"""Bounded evidence and strict MCP envelopes for screening only."""
import hashlib,json,re

TEXT_LIMIT=8192

def sanitize(value, secrets=(), limit=TEXT_LIMIT):
    text=str(value)
    # Exact configured secrets are redacted before generic patterns. Also cover
    # JSON/URL-encoded occurrences without logging the secret or its hash.
    from urllib.parse import quote
    for secret in secrets:
        if secret:
            for variant in {secret,quote(secret,safe=''),json.dumps(secret)[1:-1]}:
                text=text.replace(variant,'[REDACTED]')
    text=re.sub(r'(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9_+/.=:-]+', '[REDACTED_AUTH]',text)
    text=re.sub(r'(?i)(\b(?:token|password|passwd|authorization|api[_-]?key|secret)\s*[=:]\s*)(?:"[^"]*"|\S+)',r'\1[REDACTED]',text)
    text=re.sub(r'https?://[^\s<>"\x27]+','[REDACTED_ENDPOINT]',text)
    text=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?','[REDACTED_ADDRESS]',text)
    return text[:limit]


def capture(body,evidence,secrets=()):
    """Save statuses and bounded diagnostics, never headers/raw event payloads."""
    if evidence is None:return
    evidence['envelope_type']=type(body).__name__
    if not isinstance(body,dict):return
    result=body.get('result')
    structured=result.get('structuredContent') if isinstance(result,dict) else None
    evidence.update({'jsonrpc_error':bool(body.get('error')),'tool_error':bool(result.get('isError')) if isinstance(result,dict) else False})
    if isinstance(structured,dict):
        evidence.update({k:structured[k] for k in ['status_code','total_rows','truncated','isError'] if k in structured})
        evidence['nested_error']=bool(structured.get('error'))
        rows=structured.get('results')
        evidence['observed_row_count']=len(rows) if isinstance(rows,list) else None
        if isinstance(rows,list):evidence['observed_rows_sha256']=hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        texts=[str(structured[k]) for k in ['error','message','messages','content'] if structured.get(k)]
    else:texts=[]
    if body.get('error'):texts.append(str(body['error']))
    if isinstance(result,dict):
        for item in result.get('content',[]) if isinstance(result.get('content'),list) else []:
            if isinstance(item,dict) and item.get('text'):
                texts.append(str(item['text']))
    # Some tool wrappers repeat the complete aggregate response in text blocks.
    # Only save these text blocks on errors / missing structured results.
    error=bool(body.get('error')) or not isinstance(structured,dict) or bool(evidence.get('tool_error'))
    if isinstance(structured,dict):
        try:error |= int(structured.get('status_code',200))>=400
        except (ValueError,TypeError):error=True
        error |= bool(structured.get('error')) or bool(structured.get('isError'))
    if error:
        evidence['backend_text']=sanitize('\n'.join(dict.fromkeys(texts)),secrets)
        evidence['backend_text_clipped']=sum(len(t) for t in texts)>TEXT_LIMIT


def checked_rows(body,error_class):
    if not isinstance(body,dict) or body.get('error'):raise error_class('mcp_jsonrpc_error')
    result=body.get('result')
    if not isinstance(result,dict) or result.get('isError'):raise error_class('mcp_tool_error')
    obj=result.get('structuredContent')
    if not isinstance(obj,dict):raise error_class('mcp_missing_structured_result')
    status=obj.get('status_code',200)
    try:
        if isinstance(status,bool):raise ValueError()
        status=int(status)
    except (ValueError,TypeError):raise error_class('mcp_invalid_status')
    if status<200 or status>=400 or obj.get('error') or obj.get('isError'):raise error_class('mcp_nested_execution_error')
    rows=obj.get('results')
    if not isinstance(rows,list) or any(not isinstance(x,dict) for x in rows):raise error_class('mcp_missing_results')
    if obj.get('truncated') not in (None,False,0,'false','0'):raise error_class('mcp_truncated')
    total=obj.get('total_rows',len(rows))
    try:
        if isinstance(total,bool):raise ValueError()
        number=int(total)
        if number<0 or str(total).strip()!=str(number):raise ValueError()
    except (ValueError,TypeError):raise error_class('mcp_invalid_total_rows')
    if number>len(rows):raise error_class('mcp_incomplete_results')
    if number<len(rows):raise error_class('mcp_inconsistent_total_rows')
    return rows
