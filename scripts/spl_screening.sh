#!/usr/bin/env bash
# Run the screening tools with the deployed Smith configuration and dependencies.
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
project_root="$(cd -- "$script_dir/.." && pwd)"
container_name="${SMITH_SCREENING_CONTAINER:-agtsmith-ui-deploy}"
screening_dir="/tmp/spl_screening_v4"
action="${1:-help}"
if [[ "$action" == "help" || "$action" == "--help" ]]; then
    cat <<'EOF'
Usage: bash scripts/spl_screening.sh prepare|freeze|run|test|export [arguments]

prepare and run forward arguments to run_spl_screening.py.
test runs the targeted scoring/safety tests.
export copies screening artifacts into this checkout's artifacts/spl_screening/.
No container rebuild, restart, live configuration edit, or model download occurs.
EOF
    exit 0
fi
shift
if [[ "$action" == "export" ]]; then
    mkdir -p "$project_root/artifacts/spl_screening"
    docker cp "$container_name:/app/artifacts/spl_screening/." "$project_root/artifacts/spl_screening/"
    printf '%s\n' "$project_root/artifacts/spl_screening"
    exit 0
fi
if [[ "$action" != "prepare" && "$action" != "run" && "$action" != "freeze" && "$action" != "test" ]]; then
    printf '%s\n' "Unknown action: $action" >&2
    exit 2
fi
docker exec "$container_name" mkdir -p "$screening_dir/tests"
docker cp "$script_dir/run_spl_screening.py" "$container_name:$screening_dir/run_spl_screening.py"
docker cp "$script_dir/spl_screening_cases.py" "$container_name:$screening_dir/spl_screening_cases.py"
docker cp "$script_dir/spl_screening_evidence.py" "$container_name:$screening_dir/spl_screening_evidence.py"
docker cp "$script_dir/spl_screening_context.py" "$container_name:$screening_dir/spl_screening_context.py"
if [[ "$action" == "test" ]]; then
    docker cp "$script_dir/tests/test_spl_screening.py" "$container_name:$screening_dir/tests/test_spl_screening.py"
    exec docker exec -e "PYTHONPATH=$screening_dir:/app/scripts:/app" -w /app "$container_name" \
        python -m unittest discover -s "$screening_dir/tests" -p test_spl_screening.py -v
fi
exec docker exec -e "PYTHONPATH=$screening_dir:/app/scripts:/app" -w /app "$container_name" \
    python "$screening_dir/run_spl_screening.py" "$action" "$@"
