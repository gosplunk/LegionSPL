"""Versioned source adapter dispatch shared by generation and qualification."""
from .renderers import compile_real
from .custom import compile_custom
from ..fidelity.adapters import ADAPTERS,compile_fixture

def compile_profile(profile,seed,anchor):
    if profile['kind']!='REAL':return compile_custom(profile,seed,anchor)
    adapter=next((a for a in ADAPTERS if a.sourcetype==profile['canonical_sourcetype']),None)
    return compile_fixture(adapter,profile,seed,anchor) if adapter else compile_real(profile,seed,anchor)
