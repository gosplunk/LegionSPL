"""Bound optional prompt context without cutting code or identifier units."""


def complete_context_units(text: str) -> list[str]:
    """Keep complete lines/fenced blocks and pipeline continuations or omit them.

    This is presentation budgeting, never SPL normalization. Oversized optional
    units are skipped, allowing a later short approved guidance unit to survive.
    """
    units = []
    current = []
    fenced = False
    for line in str(text or '').splitlines():
        if line.lstrip().startswith('```'):
            if fenced:
                current.append(line);units.append('\n'.join(current));current=[];fenced=False
            else:
                if current:units.append('\n'.join(current));current=[]
                label = units.pop() if units and units[-1].strip().endswith((':', '=')) else ''
                current=([label] if label else [])+[line];fenced=True
        elif fenced:
            current.append(line)
        elif line.lstrip().startswith('|') and units:
            units[-1] += '\n'+line
        else:
            if current:units.append('\n'.join(current));current=[]
            units.append(line)
    # Never expose an unterminated fenced block.
    if current and not fenced:units.append('\n'.join(current))
    return units


def bounded_context_units(text: str, max_chars: int) -> str:
    """Fit whole optional units; never emit partial code or identifiers."""
    selected=[];used=0
    for unit in complete_context_units(text):
        if not unit.strip():continue
        cost=len(unit)+(1 if selected else 0)
        if used+cost <= max(0,int(max_chars)):
            selected.append(unit);used+=cost
    return '\n'.join(selected).strip()
