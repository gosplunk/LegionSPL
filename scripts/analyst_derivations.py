"""Analyst-owned field derivations and bounded equivalence proofs.

These describe operations requested in the question, not generated SPL. Proofs
only recognize complete expressions; unsupported equivalents remain unproven.
"""
from dataclasses import asdict, dataclass
import re

FIELD = r"[A-Za-z_][A-Za-z0-9_.:]*"


@dataclass(frozen=True)
class RequiredDerivation:
    kind: str
    source: str
    output: str
    seconds: int = 0
    delimiter: str = ""
    position: int = 0
    divisor: int = 0
    pattern: str | None = None

    def to_dict(self):
        result = asdict(self)
        if self.pattern is None:
            result.pop("pattern")
        if not self.divisor:
            result.pop("divisor")
        return result


def capture_derivations(question, time_bin, outputs):
    text = str(question)
    from request_output_contract import requested_rex
    rex = requested_rex(text)
    result = []
    if rex:
        result.append(RequiredDerivation("rex", rex.input_field, rex.output_field, pattern=rex.pattern))
        text = rex.prose(text)
    for match in re.finditer(
        rf"\bextract\s+({FIELD})\s+from\s+(?:the\s+)?raw\s+(?:[A-Za-z]+\s+)?JSON\s+into\s+({FIELD})\b", text, re.I
    ):
        result.append(RequiredDerivation("json_path", match.group(1), match.group(2)))
    # JSON paths and output aliases belong to the analyst request. Coordinated
    # lists are paired only when both lists are fully parsed and equally sized.
    path = r"[A-Za-z_][A-Za-z0-9_.:{}]*"
    paths = rf"{path}(?:\s*,\s*(?:and\s+)?{path}|\s+and\s+{path})*"
    aliases = rf"{FIELD}(?:\s*,\s*(?:and\s+)?{FIELD}|\s+and\s+{FIELD})*"
    for match in re.finditer(rf"\bextract\s+(?:the\s+)?(?:top-level\s+)?JSON\s+(?:array\s+)?paths?\s+({paths})\s+from\s+_raw\s+into\s+({aliases})(?=[.;]|\s*$)", text, re.I):
        sources = re.split(r"\s*,\s*(?:and\s+)?|\s+and\s+", match.group(1))
        targets = re.split(r"\s*,\s*(?:and\s+)?|\s+and\s+", match.group(2))
        # A final period is prose punctuation in the unquoted list grammar.
        sources = [value.rstrip(".") for value in sources]
        targets = [value.rstrip(".") for value in targets]
        if len(sources) == len(targets):
            result.extend(RequiredDerivation("json_path", source, target) for source, target in zip(sources, targets))
    for match in re.finditer(rf"\b(?:for\s+each\s+event\s+)?calculate\s+({FIELD})\s+as\s+(?:the\s+)?number\s+of\s+(?:extracted\s+)?({FIELD}),?\s+using\s+zero\s+if\s+(?:the\s+)?array\s+(?:is\s+)?absent\b", text, re.I):
        result.append(RequiredDerivation("multivalue_count_zero", match.group(2), match.group(1)))
    for match in re.finditer(rf"\bderive\s+({FIELD})\s+as\s+(?:the\s+)?first\s+backslash-separated\s+component\s+of\s+({FIELD})\b", text, re.I):
        result.append(RequiredDerivation("split_element", match.group(2).rstrip("."), match.group(1), delimiter="\\"))
    for match in re.finditer(rf"\bsum\s+({FIELD})\s+and\s+divide\s+(?:that|the)\s+sum\s+by\s+([1-9]\d*),?\s+(?:naming\s+(?:the\s+)?result|as)\s+({FIELD})\b", text, re.I):
        result.append(RequiredDerivation("aggregate_sum_divide", match.group(1), match.group(3).rstrip("."), divisor=int(match.group(2))))
    # Counting events per distinct field value requests set membership per
    # event. It differs from counting distinct field values across events.
    for match in re.finditer(rf"\bcount\s+(?:events|records)(?:\s+as\s+{FIELD})?\s+(?:for\s+each|by)\s+distinct\s+(?:extracted\s+)?({FIELD})\b", text, re.I):
        field = match.group(1).rstrip(".")
        result.append(RequiredDerivation("multivalue_distinct", field, field))
    named_epoch = re.search(
        rf"\buse\s+({FIELD})\s+as\s+(?:the\s+)?numeric\s+Unix\s+epoch\s+at\s+the\s+start\s+of\s+each\s+bucket\b", text, re.I)
    if named_epoch is None:
        named_epoch = re.search(rf"\b({FIELD})\s*\(\s*bucket\s+start\s+in\s+epoch\s+seconds\s*\)", text, re.I)
    legacy_epoch = re.search(r"\bbucket\s+timestamps?\s+as\s+epoch\s+numbers?\b", text, re.I)
    utc_buckets = re.search(r"\bUTC(?:[- ]midnight[- ]aligned)?\s+(?:[1-9]\d*[- ](?:second|minute|hour|day)s?\s+)?buckets?\b", text, re.I)
    if time_bin and utc_buckets and (named_epoch or legacy_epoch):
        interval = re.fullmatch(r"([1-9]\d*)([smhdw])", time_bin)
        bucket_outputs = [named_epoch.group(1)] if named_epoch else [value for value in outputs if "bucket" in value.casefold()]
        if interval and len(bucket_outputs) == 1 and (named_epoch or bucket_outputs[0] in outputs):
            seconds = int(interval.group(1))*{"s":1,"m":60,"h":3600,"d":86400,"w":604800}[interval.group(2)]
            # Epoch alignment coincides with UTC midnight for day-divisor bins.
            if 86400 % seconds == 0:
                result.append(RequiredDerivation("epoch_bucket", "_time", bucket_outputs[0], seconds=seconds))
    # This is a reusable string operation, independent of DNS/EventCode/dataset.
    split = re.search(r"\b(?:with\s+)?(?:present\s+nonempty\s+)?("+FIELD+r"),?\s+split\s+on\s+the\s+literal\s+(dot|comma|colon|slash),?\s+measure\s+the\s+string\s+length\s+of\s+the\s+first\s+element", text, re.I)
    if split:
        grouping = re.search(r"\bcount\s+events\s+by\s+("+FIELD+r")", text[split.end():], re.I)
        if grouping:
            result.append(RequiredDerivation("split_element_length", split.group(1), grouping.group(1).rstrip("."), delimiter={"dot":".","comma":",","colon":":","slash":"/"}[split.group(2).casefold()]))
    return tuple(result)


def _nonnegative_absolute_time(time_bounds, *, maximum=None):
    """Only a verified absolute nonnegative interval proves SPL remainder domain."""
    from datetime import datetime
    import math
    values = []
    for name in ("earliest", "latest"):
        raw = (time_bounds.get(name) if isinstance(time_bounds, dict) else getattr(time_bounds, name, None))
        try:
            if isinstance(raw, bool) or raw is None:
                return False
            text = str(raw)
            if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", text):
                value = float(text)
            else:
                parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    return False
                value = parsed.timestamp()
            if not math.isfinite(value) or (maximum is not None and value >= maximum):
                return False
            values.append(value)
        except (ValueError, TypeError, OverflowError):
            return False
    return 0 <= values[0] < values[1]


def _unwrap_expression_parentheses(expression):
    """Remove only balanced groups enclosing the whole expression.

    Quote/escape-aware scanning preserves every operator and literal. A closing
    parenthesis before the final token is an operand group, not a whole wrapper.
    Malformed grouping is left unchanged for the bounded proof to reject.
    """
    expression = expression.strip()
    for _ in range(64):
        if not expression.startswith("(") or not expression.endswith(")"):
            break
        depth, quote, escaped, encloses = 0, "", False, True
        for index, char in enumerate(expression):
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = ""
                continue
            if char in {"'", '"'}:
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth < 0 or (depth == 0 and index != len(expression) - 1):
                    encloses = False
                    break
        if not encloses or depth != 0 or quote:
            break
        expression = expression[1:-1].strip()
    return expression


def _function_arguments(expression, name):
    """Parse one complete call without splitting nested calls or quoted literals."""
    expression = _unwrap_expression_parentheses(expression)
    match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", expression)
    if not match or match.group(1).casefold() != name or not expression.endswith(")"):
        return None
    body = expression[match.end():-1]
    depth, quote, escaped, start, arguments = 0, "", False, 0, []
    for index, char in enumerate(body):
        if quote:
            if escaped: escaped = False
            elif char == "\\": escaped = True
            elif char == quote: quote = ""
        elif char in {"'", '"'}: quote = char
        elif char == "(": depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0: return None
        elif char == "," and depth == 0:
            arguments.append(body[start:index].strip()); start = index + 1
    if quote or depth: return None
    arguments.append(body[start:].strip())
    return arguments if all(arguments) and len(arguments) <= 16 else None


def _prefix_present_fields(stages):
    """Exact fields present in every pre-expression selection branch.

    No catalog, request intent, sampled values, or downstream predicate is a
    witness. Unknown commands/lineage invalidate this deliberately small proof.
    Presence says nothing about scalarity or the content of a multivalue field.
    """
    from selection_ast import parse_selection, SelectionSyntaxError
    branches = [[]]
    for index, stage in enumerate(stages):
        pieces = stage.strip().split(None, 1)
        if not pieces: continue
        command = pieces[0].casefold()
        expression = pieces[1] if len(pieces) > 1 else ""
        if index == 0 and command not in {"search", "where"}:
            command, expression = "search", stage
        if command == "rename":
            from intent_proof_transforms import identity_rename
            if identity_rename(expression): continue
        if command not in {"search", "where"}: return frozenset()
        try:
            incoming = parse_selection(expression, where=command == "where").branches()
        except SelectionSyntaxError:
            return frozenset()
        if len(branches) * len(incoming) > 16: return frozenset()
        branches = [a+b for a in branches for b in incoming]
    sets = [{field for field, operator, value in branch if operator == "=" and value != ""}
            for branch in branches]
    return frozenset.intersection(*(frozenset(item) for item in sets)) if sets else frozenset()


def _selected_present_branch(expression, preceding_stages):
    arguments = _function_arguments(expression, "if")
    if not arguments or len(arguments) != 3: return None
    present = _prefix_present_fields(preceding_stages)
    for function, selected in (("isnull", 2), ("isnotnull", 1)):
        operand = _function_arguments(arguments[0], function)
        if not operand or len(operand) != 1: continue
        field = re.fullmatch(rf"(?:'({FIELD})'|([A-Za-z_][A-Za-z0-9_]*))", operand[0])
        if field and (field.group(1) or field.group(2)) in present:
            # Do not grant syntax authority to an arbitrary unselected call.
            # Only a scalar literal is proved syntactically harmless here.
            unused = arguments[1 if selected == 2 else 2]
            if re.fullmatch(r'"(?:\\.|[^"\\])*"|[+-]?\d+(?:\.\d+)?', unused):
                return arguments[selected]
    return None


def proves_derivation(stage, derivation, *, time_bounds=None, preceding_stages=()):
    """Match the full typed operation without granting general eval authority."""
    source = (rf"'{re.escape(derivation.source)}'" if any(char in derivation.source for char in ".:")
              else rf"(?:'{re.escape(derivation.source)}'|{re.escape(derivation.source)})")
    output = re.escape(derivation.output)
    if derivation.kind == "rex":
        from regex_sme import named_captures, parse_rex_stage, RegexContractError, spl_string
        try:
            field, literal = parse_rex_stage(stage)
        except RegexContractError:
            return False
        if field != derivation.source or named_captures(literal) != [derivation.output]:
            return False
        lineage = pre_aggregate_lineage("|".join(preceding_stages))
        if lineage.get(field, field) != derivation.source:
            return False
        return derivation.pattern is None or literal == spl_string(derivation.pattern)
    assignment = re.fullmatch(rf"(?i:eval)\s+{output}\s*=\s*(.+)", stage, re.S)
    if assignment:
        expression = _unwrap_expression_parentheses(assignment.group(1))
        selected = _selected_present_branch(expression, preceding_stages)
        if selected is not None:
            expression = _unwrap_expression_parentheses(selected)
        stage = f"eval {derivation.output} = {expression}"
    if derivation.kind == "epoch_bucket":
        n = str(derivation.seconds)
        floor = bool(re.fullmatch(rf"(?i:eval)\s+{output}\s*=\s*(?i:floor)\(\s*{source}\s*/\s*{n}\s*\)\s*\*\s*{n}", stage))
        # Numerical equality alone does not prove SPL grouping identity.
        # Subtracting a remainder from fractional _time preserves decimal
        # scale: the backend can produce several string group keys for the
        # same numeric epoch. Absolute/nonnegative bounds do not establish
        # canonical representation. Without bound representation evidence,
        # leave this form unproven; do not rewrite the candidate.
        return floor
    if derivation.kind == "split_element_length":
        delimiter = re.escape(derivation.delimiter)
        return bool(re.fullmatch(rf'''(?i:eval)\s+{output}\s*=\s*(?i:len|length)\(\s*(?i:mvindex)\(\s*(?i:split)\(\s*{source}\s*,\s*"{delimiter}"\s*\)\s*,\s*{derivation.position}\s*\)\s*\)''', stage))
    if derivation.kind == "aggregate_sum_divide":
        if not assignment or derivation.divisor <= 0:
            return False
        from analyst_requirements import _query_aggregate_output_bindings
        aggregates = [(i, value) for i, value in enumerate(preceding_stages)
                      if re.match(r"(?:stats|timechart|chart)\b", value, re.I)]
        if len(aggregates) != 1:
            return False
        index, aggregate = aggregates[0]
        # Intervening commands may change the operand; prove only a direct
        # aggregate-to-eval edge with exact source and alias identity.
        if index != len(preceding_stages) - 1:
            return False
        inputs = {alias for function, argument, alias in _query_aggregate_output_bindings("search index=* | " + aggregate)
                  if function == "sum" and argument == derivation.source}
        return any(re.fullmatch(rf"(?:{re.escape(alias)}|'{re.escape(alias)}')\s*/\s*{derivation.divisor}", expression)
                   for alias in inputs)
    if derivation.kind == "split_element":
        if not assignment:
            return False
        from spl_field_expressions import literal_field_operand
        import json
        index = _function_arguments(expression, "mvindex")
        split = _function_arguments(index[0], "split") if index and len(index) == 2 and index[1] == str(derivation.position) else None
        if not split or len(split) != 2:
            return False
        try:
            delimiter = json.loads(split[1])
        except (ValueError, TypeError):
            return False
        return literal_field_operand(split[0], context="eval") == derivation.source and delimiter == derivation.delimiter
    if derivation.kind == "multivalue_distinct":
        if not assignment:
            return False
        from spl_field_expressions import literal_field_operand
        arguments = _function_arguments(expression, "mvdedup")
        return bool(arguments and len(arguments) == 1 and literal_field_operand(arguments[0], context="eval") == derivation.source)
    if derivation.kind == "multivalue_count_zero":
        if not assignment:
            return False
        from spl_field_expressions import literal_field_operand
        def count_source(value):
            args = _function_arguments(value, "mvcount")
            return bool(args and len(args) == 1 and literal_field_operand(args[0], context="eval") == derivation.source)
        coalesce = _function_arguments(expression, "coalesce")
        if coalesce and len(coalesce) == 2 and coalesce[1] == "0" and count_source(coalesce[0]):
            return True
        conditional = _function_arguments(expression, "if")
        if not conditional or len(conditional) != 3:
            return False
        absent = _function_arguments(conditional[0], "isnull")
        return bool(absent and len(absent) == 1 and literal_field_operand(absent[0], context="eval") == derivation.source
                    and conditional[1] == "0" and count_source(conditional[2]))
    if derivation.kind == "json_path":
        if assignment:
            # Eval spath is a two-argument function, unlike the command. The
            # JSON input is a field operand; the requested path is a string.
            import json
            from spl_field_expressions import literal_field_operand
            arguments = _function_arguments(expression, "spath")
            if not arguments or len(arguments) != 2:
                return False
            try:
                path = json.loads(arguments[1])
            except (ValueError, TypeError):
                return False
            return (literal_field_operand(arguments[0], context="eval") == "_raw"
                    and isinstance(path, str) and path == derivation.source)
        if not re.match(r"spath\b", stage, re.I):
            return False
        import shlex
        try:
            tokens = shlex.split(stage)[1:]
        except ValueError:
            return False
        options = {}
        for token in tokens:
            if "=" not in token:
                key, value = "path", token
            else:
                key, value = token.split("=", 1)
            if key.casefold() in options:
                return False
            options[key.casefold()] = value
        return (set(options) <= {"input", "path", "output"}
                and options.get("input", "_raw") == "_raw"
                and options.get("path") == derivation.source
                and options.get("output") == derivation.output)
    return False


def simple_field_copy(stage):
    """Return one lossless eval field copy, preserving identifier spelling."""
    match = re.fullmatch(rf"(?i:eval)\s+({FIELD})\s*=\s*(?:'({FIELD})'|([A-Za-z_][A-Za-z0-9_]*))\s*", stage)
    return (match.group(1), match.group(2) or match.group(3)) if match else None


def pre_aggregate_lineage(query, derivations=(), *, time_bounds=None):
    """Track exact source identity through bounded copies, poisoning overwrites.

    This proves field identity only. Scope and structural validators separately
    decide whether every command preserves the requested event population.
    """
    from query_templates import _split_pipeline
    lineage = {}
    stages = _split_pipeline(query)
    for position, stage in enumerate(stages):
        if re.match(r"(?:stats|timechart|tstats|chart)\b", stage, re.I):
            break
        proven = [item for item in derivations if proves_derivation(stage, item, time_bounds=time_bounds, preceding_stages=stages[:position])]
        if proven:
            for item in proven:
                lineage[item.output] = item.output
            continue
        copy = simple_field_copy(stage)
        if copy:
            output, source = copy
            lineage[output] = lineage.get(source, source)
            continue
        # A non-copy eval cannot borrow the original identity of its target.
        if re.match(r"eval\b", stage, re.I):
            for assignment in re.finditer(rf"(?:^eval\s+|,)\s*({FIELD})\s*=", stage, re.I):
                lineage[assignment.group(1)] = None
        elif re.match(r"rename\b", stage, re.I):
            # Only a fully parsed simultaneous rename is a field-identity proof.
            from intent_proof_transforms import literal_rename_pairs
            from intent_scope import UnprovenScope
            try:
                pairs = literal_rename_pairs(re.sub(r"^rename\s+", "", stage, flags=re.I))
            except UnprovenScope:
                pairs = []
            original=dict(lineage)
            for source, output in pairs:
                lineage[source]=None
            for source, output in pairs:
                lineage[output]=original.get(source,source)
    return lineage


def verified_measure_fields(query, trusted_fields):
    """Exact observed role fields plus aliases proved by this query's expressions.

    A planned normalization output alone is never a source-field witness.
    Coalesce is permitted only when every argument is already verified for the
    same role; an unverified fallback could change the requested measure.
    """
    from query_templates import _split_pipeline
    available = set(trusted_fields)
    operand = rf"(?:'({FIELD})'|([A-Za-z_][A-Za-z0-9_]*))"
    for stage in _split_pipeline(query):
        if re.match(r"(?:stats|timechart|tstats|chart)\b", stage, re.I):
            break
        copied = simple_field_copy(stage)
        if copied:
            output, source = copied
            valid = source in available
            available.discard(output)
            if valid: available.add(output)
            continue
        coalesce = re.fullmatch(rf"(?i:eval)\s+({FIELD})\s*=\s*(?i:coalesce)\(([^()]*)\)\s*", stage)
        if coalesce:
            output, arguments = coalesce.groups()
            sources = [re.fullmatch(operand, value.strip()) for value in arguments.split(',')]
            valid = bool(sources) and all(match and (match.group(1) or match.group(2)) in available for match in sources)
            available.discard(output)
            if valid: available.add(output)
            continue
        if re.match(r"eval\b", stage, re.I):
            for assignment in re.finditer(rf"(?:^eval\s+|,)\s*({FIELD})\s*=", stage, re.I):
                available.discard(assignment.group(1))
        elif re.match(r"rename\b", stage, re.I):
            lineage = pre_aggregate_lineage('search index=* | '+stage)
            original = set(available)
            available.difference_update(lineage)
            available.update(name for name, source in lineage.items() if source in original)
    return available


def requested_time_bin(stage, seconds):
    """Recognize one UTC-epoch-aligned subday bin; option order is immaterial.

    Calendar/day spans and alternate alignment options need separate evidence.
    Unknown options are never silently discarded.
    """
    import shlex
    try:
        tokens = shlex.split(stage)
    except ValueError:
        return False
    if not tokens or tokens[0].casefold() not in {'bin', 'bucket'}:
        return False
    parts = tokens[1:]
    if len(parts) != 2 or '_time' not in parts:
        return False
    other = next((part for part in parts if part != '_time'), '')
    span = re.fullmatch(r'(?i:span)=([1-9]\d*)([smh])', other)
    if not span:
        return False
    actual = int(span.group(1)) * {'s': 1, 'm': 60, 'h': 3600}[span.group(2)]
    return 0 < actual < 86400 and 86400 % actual == 0 and actual == seconds


def requested_time_bin_span(stage, span):
    """Share the existing bounded bin/bucket identity across native consumers."""
    match = re.fullmatch(r'([1-9]\d*)([smh])', str(span), re.I)
    if not match:
        return False
    seconds = int(match.group(1)) * {'s': 1, 'm': 60, 'h': 3600}[match.group(2).lower()]
    return requested_time_bin(stage, seconds)


def _binned_epoch_identity(stage, derivation, time_bounds):
    """Prove a full arithmetic identity on an already established epoch grid.

    The restricted AST is not an SPL interpreter. Integer multiples of the bin
    span remain unchanged by round-to-grid when the rounding grid divides that
    span. Bounded epochs keep every relevant integer exactly representable.
    """
    import ast
    if not _nonnegative_absolute_time(time_bounds, maximum=2**53):
        return False
    match = re.fullmatch(rf"(?i:eval)\s+{re.escape(derivation.output)}\s*=\s*(.+)", stage, re.S)
    if not match:
        return False
    try:
        expression = ast.parse(match.group(1).strip(), mode='eval').body
    except (SyntaxError, ValueError, RecursionError):
        return False
    def integer(node):
        return node.value if isinstance(node, ast.Constant) and type(node.value) is int else None
    if not isinstance(expression, ast.BinOp) or not isinstance(expression.op, ast.Mult):
        return False
    call, multiplier = expression.left, integer(expression.right)
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
            and call.func.id.casefold() == 'round' and len(call.args) == 2
            and not call.keywords and integer(call.args[1]) == 0):
        return False
    division = call.args[0]
    if not (isinstance(division, ast.BinOp) and isinstance(division.op, ast.Div)
            and isinstance(division.left, ast.Name) and division.left.id == '_time'):
        return False
    divisor = integer(division.right)
    return bool(divisor and divisor > 0 and divisor == multiplier
                and derivation.seconds > 0 and derivation.seconds % divisor == 0)


def query_epoch_bucket_proof(stages, derivation, *, time_bounds=None):
    """Prove bin(_time) then a lossless requested epoch-output copy.

    Tracks native _time identity through one aggregate retaining its grouping
    key. A later overwrite, extra bin, premature projection, or unknown command
    invalidates the proof. Returns exact transformation positions, not rewritten
    SPL. Scope/measure validators still own populations and aggregate semantics.
    """
    if derivation.kind != 'epoch_bucket' or derivation.source != '_time':
        return ()
    binned = False
    aggregate = False
    copied = False
    positions = []
    for i, stage in enumerate(stages):
        command = stage.split(None, 1)[0].casefold() if stage.strip() else ''
        if command in {'bin', 'bucket'}:
            if binned or aggregate or copied or not requested_time_bin(stage, derivation.seconds):
                return ()
            binned = True
            positions.append(i)
        elif command in {'stats', 'timechart', 'chart', 'tstats'}:
            if aggregate or not binned or command != 'stats':
                return ()
            grouping = re.search(r'(?i:\sby\s)(.*)$', stage)
            group_key = derivation.output if copied else '_time'
            if not grouping or group_key not in re.findall(FIELD, grouping.group(1)):
                return ()
            # A same-named aggregate would overwrite or conflict with the key.
            if re.search(rf'(?i:\bas\s){re.escape(group_key)}\b', stage):
                return ()
            aggregate = True
        elif command == 'eval':
            copy = simple_field_copy(stage)
            if binned and not copied and (copy == (derivation.output, '_time')
                    or _binned_epoch_identity(stage, derivation, time_bounds)):
                copied = True
                positions.append(i)
            elif re.search(rf'(?:^eval\s+|,)\s*(?:_time|{re.escape(derivation.output)})\s*=', stage, re.I):
                return ()
            elif not copied:
                return ()
        elif command in {'fields', 'table'}:
            if not copied or not aggregate:
                return ()
        elif command == 'rename':
            from intent_proof_transforms import literal_rename_pairs
            from intent_scope import UnprovenScope
            try:
                pairs = literal_rename_pairs(stage.split(None, 1)[1])
            except (UnprovenScope, IndexError):
                return ()
            if not aggregate or copied or ('_time', derivation.output) not in pairs:
                return ()
            copied = True
            positions.append(i)
        elif command in {'lookup', 'rex', 'join', 'append', 'appendcols', 'appendpipe', 'makeresults'}:
            return ()
    return tuple(positions) if binned and copied and aggregate else ()
