"""Reusable artwork resolution must not invent artifact lineage or runtime state."""
from copy import deepcopy
from unittest.mock import patch
import pytest
from scripts import model_library_metadata as metadata

@pytest.mark.parametrize('family', ['qwen','llama','phi','granite','gemma','mistral','ministral','mixtral','devstral','codestral','deepseek','gpt_oss','foundation_sec','falcon','liquid','command','olmo','smollm','starcoder','yi','dbrx','arctic','jamba','glm','minimax','zamba','ornith'])
def test_requested_families_have_reviewed_local_reference(family):
    result=metadata.model_family_metadata(family)
    assert result['family']==family
    assert result['publisher_id'] in metadata._catalog()['publishers']
    assert result['source_url'].startswith('https://')
    assert metadata.local_model_icon_path(result['logo_path']).is_file()
    assert not {'installed','available','assigned','recommended'} & result.keys()
    if result['icon_identity_level']=='fallback':
        assert result['icon_fallback_reason']
        assert result['icon_terms_url'].startswith('https://')

@pytest.mark.parametrize('native,family', [
 ('Qwen/Qwen3-8B','qwen'),('hf.co/Qwen/Qwen2.5-7B-Instruct','qwen'),
 ('mistralai/Mixtral-8x22B-Instruct-v0.1','mixtral'),('mistralai/Devstral-Small-2507','devstral'),
 ('mistralai/Codestral-22B-v0.1','codestral'),('deepseek-ai/DeepSeek-R1','deepseek'),
 ('openai/gpt-oss-120b','gpt_oss'),('01-ai/Yi-1.5-9B-Chat','yi'),
 ('MiniMaxAI/MiniMax-M2','minimax'),('zai-org/GLM-4.5-Air','glm'),
 ('hf.co/EnlistedGhost/Ministral-3-3B-Reasoning-2512-GGUF:Q5_K_M','ministral'),
 ('hf.co/MaziyarPanahi/Qwen3-30B-A3B-Instruct-2507-GGUF:Q4_K_M','qwen')])
def test_reviewed_variants_preserve_native_id(native,family):
    result=metadata.model_library_metadata(native)
    assert result['family']==family
    assert result['model_id']==native

@pytest.mark.parametrize('native', ['my-Qwen/Qwen3-8B','customer/MiniMax-M2','evil/mistralai/Mixtral-8x7B-Instruct-v0.1','Qwen/Qwen3-72B','custom/GLM-4.5','Qwen/Qwen3-8B-finetune','MiniMaxAI/MiniMax-M2\n','01-ai/Yi-other','x'*5000])
def test_unreviewed_aliases_do_not_borrow_brands(native):
    assert metadata.model_library_metadata(native)['family']=='unknown'

def test_family_publisher_parent_resolution_order_and_missing_asset():
    catalog=deepcopy(metadata._catalog())
    family=catalog['families']['granite']
    family.update(custom_artwork_candidates=[],artwork_candidates=['model.absent'],publisher_id='nomic',parent_company_id='hugging_face')
    with patch.object(metadata,'_catalog',return_value=catalog):
        publisher=metadata.model_family_metadata('granite')
    assert publisher['icon_asset_key']=='model.nomic'
    assert publisher['icon_identity_level']=='publisher'
    catalog['publishers']['nomic']['artwork_candidates']=[]
    with patch.object(metadata,'_catalog',return_value=catalog):
        parent=metadata.model_family_metadata('granite')
    assert parent['icon_asset_key']=='model.huggingface'
    assert parent['icon_identity_level']=='parent_company'
    family['artwork_candidates']=['model.granite']
    with patch.object(metadata,'_catalog',return_value=catalog):
        preferred=metadata.model_family_metadata('granite')
    assert preferred['icon_asset_key']=='model.granite'
    assert preferred['icon_identity_level']=='official_family'

def test_parent_relationship_without_reviewed_art_does_not_grant_logo_rights():
    result=metadata.model_family_metadata('qwen')
    assert result['parent_company_id']=='alibaba'
    assert result['icon_identity_level']=='custom_family'
    assert not result['icon_is_official']
    assert 'editorial' in result['icon_official_artwork_gap']
    parent=metadata.model_publisher_metadata('alibaba')
    assert parent['icon_identity_level']=='fallback'
    assert parent['logo_path']=='/brand/models/unknown.svg'

def test_reference_and_artifact_metadata_cannot_mutate_cached_catalog():
    result=metadata.model_family_metadata('granite')
    result['artwork_candidates'].clear()
    assert metadata.model_family_metadata('granite')['artwork_candidates']
    native='Qwen/Qwen3-8B'
    item=metadata.model_library_metadata(native)
    item['metadata_evidence']['source_url']='mutated'
    assert metadata.model_library_metadata(native)['metadata_evidence']['source_url'].startswith('https://')

def test_conditional_publisher_art_is_not_mislabeled_family_or_open_license():
    result=metadata.model_library_metadata('MiniMaxAI/MiniMax-M2')
    assert result['icon_identity_level']=='publisher'
    assert result['icon_asset_key']=='model.minimax'
    assert 'not an open artwork license' in result['icon_license']
    assert 'MiniMax' in result['icon_represents']

def test_imported_publisher_art_does_not_keep_neutral_subject_or_failure():
    result=metadata.model_library_metadata('sentence-transformers/all-MiniLM-L6-v2')
    assert result['icon_identity_level']=='publisher'
    assert result['icon_represents'] != 'Neutral model pictogram'
    assert result['icon_fallback_reason']==''

def test_publisher_reference_never_impersonates_a_different_family_or_parent():
    for publisher in metadata._catalog()['publishers']:
        result=metadata.model_publisher_metadata(publisher)
        assert result['publisher_id']==publisher
        assert metadata.local_model_icon_path(result['logo_path']).is_file()
        assert result['icon_identity_level'] in {'publisher','custom_publisher','custom_parent_company','fallback'}
        assert result['family']=='unknown'
        if result['icon_identity_level'].startswith('custom_'):
            asset=metadata._visual_manifest()['assets'][result['icon_asset_key']]
            assert asset['identity_scope']=='publisher'
            expected=publisher if result['icon_identity_level']=='custom_publisher' else result['parent_company_id']
            assert asset['publisher_id']==expected
            assert not result['icon_is_official']
            if result['icon_identity_level']=='custom_parent_company':
                assert result['icon_asset_key'] in metadata._catalog()['publishers'][publisher]['custom_parent_artwork_candidates']
                assert 'parent' in result['icon_represents'].lower()
        if result['icon_identity_level']=='fallback':
            assert result['icon_fallback_reason']
            assert result['icon_terms_url'].startswith('https://')
    assert metadata.model_publisher_metadata('ibm')['icon_identity_level']=='fallback'
    assert metadata.model_family_metadata('granite')['icon_identity_level']=='custom_family'
    assert metadata.model_publisher_metadata('not-a-publisher')['family']=='unknown'


def test_custom_publisher_owner_mismatch_and_unapproved_parent_do_not_borrow_artwork():
    catalog=deepcopy(metadata._catalog())
    catalog['publishers']['google_deepmind']['custom_artwork_candidates']=['model.custom_llama']
    catalog['publishers']['cohere_labs'].pop('custom_parent_artwork_candidates')
    with patch.object(metadata,'_catalog',return_value=catalog):
        google=metadata.model_publisher_metadata('google_deepmind')
        labs=metadata.model_publisher_metadata('cohere_labs')
    assert google['icon_asset_key']!='model.custom_llama'
    assert not google['icon_identity_level'].startswith('custom_')
    assert labs['icon_asset_key']!='model.custom_command'
    assert not labs['icon_identity_level'].startswith('custom_')
