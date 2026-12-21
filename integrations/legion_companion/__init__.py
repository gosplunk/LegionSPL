"""Opt-in Legion adapter. Ordinary startup does not import this package.

Load only the pure RFC 8785 dependency; never place the CPython 3.9 image
vendor directory on Legion's Python 3.12 path.
"""
import importlib.util
from pathlib import Path
import sys
_BIN=Path(__file__).resolve().parents[2]/'splunk_app'/'agent_smith'/'bin'


def _load_package(name,directory):
    if importlib.util.find_spec(name) is not None:return
    spec=importlib.util.spec_from_file_location(name,directory/'__init__.py',submodule_search_locations=[str(directory)])
    module=importlib.util.module_from_spec(spec)
    sys.modules[name]=module
    spec.loader.exec_module(module)


_load_package('rfc8785',_BIN/'vendor'/'rfc8785')
_load_package('legion_companion',_BIN/'legion_companion')
