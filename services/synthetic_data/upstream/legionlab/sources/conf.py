"""Small read-only parser for Splunk config, retaining key case and continuations."""
def parse(text: str) -> dict[str,dict[str,str]]:
    rows={};section=None;pending=''
    for physical in text.splitlines():
        line=pending+physical.strip()
        if line.endswith('\\'):pending=line[:-1];continue
        pending=''
        if not line or line.startswith(('#',';')):continue
        if line.startswith('[') and line.endswith(']'):
            section=line[1:-1];rows.setdefault(section,{})
        elif section is not None and '=' in line:
            k,v=line.split('=',1);rows[section][k.strip()]=v.strip()
    return rows
