param(
  [string]$InstallRoot = "$env:ProgramData\AGENTSmith\NodeAgent",
  [string]$Python = "python",
  [string]$ConfigPath = "$env:ProgramData\AGENTSmith\inference-node-agent.json"
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
New-Item -ItemType Directory -Force -Path "$InstallRoot\scripts" | Out-Null
Copy-Item "$PSScriptRoot\inference_telemetry.py", "$PSScriptRoot\inference_node_agent.py", "$PSScriptRoot\ollama_log_stream.py" -Destination "$InstallRoot\scripts" -Force
& $Python -m venv "$InstallRoot\.venv"
& "$InstallRoot\.venv\Scripts\python.exe" -m pip install --disable-pip-version-check "httpx>=0.24,<1"
if (-not (Test-Path $ConfigPath)) {
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $ConfigPath) | Out-Null
  Copy-Item "$repoRoot\config\inference-node-agent.example.json" $ConfigPath
}

$pythonExe = "$InstallRoot\.venv\Scripts\python.exe"
$agentScript = "$InstallRoot\scripts\inference_node_agent.py"
$arguments = "`"$agentScript`" --config `"$ConfigPath`""
$action = New-ScheduledTaskAction -Execute $pythonExe -Argument $arguments -WorkingDirectory $InstallRoot
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 3650)
Register-ScheduledTask -TaskName "AGENTSmithNodeAgent" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName "AGENTSmithNodeAgent"
Write-Host "Installed A.G.E.N.T. Smith Node Agent. Edit $ConfigPath and restart the AGENTSmithNodeAgent task."
