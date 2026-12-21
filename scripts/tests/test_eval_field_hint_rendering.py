"""Actual discovery/strategy expressions survive writer projection unchanged."""
from spl_field_expressions import eval_field_operand, coalesce_expression
from spl_field_discovery import _coalesce_hints
from spl_field_strategy import SemanticFieldBinding
from spl_writer_prompt import build_writer_user_payload


def test_eval_operands_preserve_plain_case_and_quote_literal_special_names():
    assert coalesce_expression(['SourceIp','src_ip'])=='coalesce(SourceIp,src_ip)'
    assert eval_field_operand('userIdentity.type')=="'userIdentity.type'"
    assert eval_field_operand('useridentity.type')=="'useridentity.type'" # no case repair
    assert eval_field_operand('aws:field')=="'aws:field'"
    assert eval_field_operand('field with space')=="'field with space'"
    assert eval_field_operand("a'b\\c")=="'a\\'b\\\\c'"
    assert eval_field_operand('x),evil(')=="'x),evil('" # literal name, not function injection
    assert coalesce_expression([])==''
    assert coalesce_expression(['userIdentity.arn'],always_coalesce=True)=="coalesce('userIdentity.arn')"


def test_discovery_and_verified_strategy_quote_expressions_not_source_fields():
    fields=['userIdentity.arn','userIdentity.principalId']
    expected="coalesce('userIdentity.arn','userIdentity.principalId')"
    hints=_coalesce_hints({'username':fields,'single':['userIdentity.type'],'plain':['SourceIp']})
    assert hints=={'username':expected,'single':"'userIdentity.type'",'plain':'SourceIp'}
    binding=SemanticFieldBinding('username',binding_status='verified',binding_kind='alias_coalesce',trusted_fields=tuple(fields)).to_dict()
    assert binding['coalesce_expression']==expected
    assert binding['trusted_fields']==fields


def test_real_discovery_expression_reaches_compact_and_full_writer_projection():
    fields=['userIdentity.arn','userIdentity.principalId']
    hints=_coalesce_hints({'username':fields})
    context={'index_expr':'index=botsv3','sourcetype':'aws:cloudtrail','source':'field_discovery','field_hints':fields,'coalesce_hints':hints,'role_mappings':{'username':fields}}
    for compact in (True,False):
        payload=build_writer_user_payload(question='Count CloudTrail identities.',planner_output={},field_bind_output=context,compact=compact,allow_template_fallback=False)
        assert payload['field_binding_context']['coalesce_hints']['username']=="coalesce('userIdentity.arn','userIdentity.principalId')"
        assert payload['field_binding_context']['role_mappings']['username']==fields
