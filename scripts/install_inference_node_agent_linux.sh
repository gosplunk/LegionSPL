#!/usr/bin/env bash
set -euo pipefail

install_root="${AGTSMITH_NODE_INSTALL_ROOT:-/opt/agtsmith-node-agent}"
config_path="${AGTSMITH_NODE_CONFIG_PATH:-/etc/agtsmith/inference-node-agent.json}"
service_user="${AGTSMITH_NODE_SERVICE_USER:-agtsmith-node}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this installer as root (sudo)." >&2
  exit 1
fi

id "${service_user}" >/dev/null 2>&1 || useradd --system --home-dir "${install_root}" --shell /usr/sbin/nologin "${service_user}"
install -d -m 0750 -o "${service_user}" -g "${service_user}" "${install_root}/scripts" /etc/agtsmith
install -m 0644 scripts/inference_telemetry.py scripts/inference_node_agent.py scripts/ollama_log_stream.py "${install_root}/scripts/"
python3 -m venv "${install_root}/.venv"
"${install_root}/.venv/bin/pip" install --disable-pip-version-check 'httpx>=0.24,<1'
if [[ ! -f "${config_path}" ]]; then
  install -m 0600 -o root -g "${service_user}" config/inference-node-agent.example.json "${config_path}"
fi
install -m 0644 packaging/agtsmith-node-agent.service /etc/systemd/system/agtsmith-node-agent.service
systemctl daemon-reload
systemctl enable --now agtsmith-node-agent.service
echo "Installed. Edit ${config_path}, then run: systemctl restart agtsmith-node-agent"
