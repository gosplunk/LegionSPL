"""Fail-closed proof for using this deployment's unrestricted shared search actor."""


def unrestricted_search(role_names, role_records):
    if 'admin' not in role_names or not role_records:
        return False
    allowed, denied = set(), set()
    for role in role_records:
        for key in ['srchIndexesAllowed', 'imported_srchIndexesAllowed']:
            allowed.update(role.get(key, []))
        for key in ['srchIndexesDisallowed', 'imported_srchIndexesDisallowed']:
            denied.update(role.get(key, []))
        for key in ['srchFilter', 'imported_srchFilter']:
            value = role.get(key, '')
            if not isinstance(value, str) or value.strip() not in ['', '*']:
                return False
        for key in ['srchTimeWin', 'imported_srchTimeWin']:
            try:
                if int(role.get(key, -1)) > 0:
                    return False
            except (TypeError, ValueError):
                return False
    # Splunk represents internal-index access separately from ordinary indexes.
    return {'*', '_*'} <= allowed and not denied
