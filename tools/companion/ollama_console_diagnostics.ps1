# Passive reader for an existing interactive Ollama console. No provider restart,
# debug mode, prompts or response bodies. Run as its existing Windows user.
param([int]$ProviderPid, [string]$Directory="$env:LOCALAPPDATA\LegionCompanionDiagnostics")
$ErrorActionPreference='Stop'
Add-Type @'
using System; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public class OllamaConsole {
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool FreeConsole();
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool AttachConsole(uint id);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern SafeFileHandle CreateFile(string name,uint a,uint share,IntPtr sa,uint mode,uint flags,IntPtr template);
 [StructLayout(LayoutKind.Sequential)] public struct XY {public short X,Y;}
 [StructLayout(LayoutKind.Sequential)] public struct RECT {public short L,T,R,B;}
 [StructLayout(LayoutKind.Sequential)] public struct INFO {public XY size,cursor;public ushort attrs;public RECT window;public XY maximum;}
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool GetConsoleScreenBufferInfo(SafeFileHandle h,out INFO info);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern bool ReadConsoleOutputCharacter(SafeFileHandle h,System.Text.StringBuilder sb,uint n,XY coord,out uint read);
 public static string[] Read(uint pid) {
 FreeConsole();if(!AttachConsole(pid))throw new Exception("console_unavailable");
 try {using(var h=CreateFile("CONOUT$",0x80000000,3,IntPtr.Zero,3,0,IntPtr.Zero)){
 INFO i;if(!GetConsoleScreenBufferInfo(h,out i))throw new Exception("console_unavailable");
 var sb=new System.Text.StringBuilder(i.size.X*i.size.Y);uint n;
 if(!ReadConsoleOutputCharacter(h,sb,(uint)sb.Capacity,new XY(),out n))throw new Exception("console_read_failed");
 var all=sb.ToString();var lines=new System.Collections.Generic.List<string>();
 var pending=new System.Text.StringBuilder();
 for(int x=0;x<all.Length;x+=i.size.X){
 string row=all.Substring(x,Math.Min(i.size.X,all.Length-x)).TrimEnd();pending.Append(row);
 if(row.Length<i.size.X){lines.Add(pending.ToString());pending.Clear();}}
 if(pending.Length>0)lines.Add(pending.ToString());
 return lines.ToArray();}}finally{FreeConsole();}}
}
'@
New-Item -ItemType Directory -Force $Directory | Out-Null
& icacls $Directory /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" 'SYSTEM:(OI)(CI)F' | Out-Null
$log=Join-Path $Directory 'ollama-safe.jsonl'
$seen=New-Object 'System.Collections.Generic.HashSet[string]'
$sha=[Security.Cryptography.SHA256]::Create()
function Record($record) {
 if((Test-Path $log) -and (Get-Item $log).Length -gt 1048576) {
  Remove-Item "$log.4" -Force -ErrorAction SilentlyContinue
  for($i=3;$i -ge 1;$i--){if(Test-Path "$log.$i"){Move-Item "$log.$i" "$log.$($i+1)" -Force}}
  Move-Item $log "$log.1" -Force
 }
 $record.at=[DateTime]::UtcNow.ToString('o')
 Add-Content -LiteralPath $log -Value ($record|ConvertTo-Json -Compress) -Encoding UTF8
}
Record @{stage='observer_started';provider_pid=$ProviderPid;observer_pid=$PID;retention='current + four 1MiB files; delete files older than 14d';mode='passive console; fixed classifications and line hashes only'}
$initial=$true
try {
 while(Get-Process -Id $ProviderPid -ErrorAction SilentlyContinue) {
  # The native reader reassembles hard-wrapped rows into logical lines.
  # Avoid scanning the entire console with a backtracking regex.
  foreach($line in [OllamaConsole]::Read($ProviderPid)) {
   if($line -notmatch '(?i)(error|failed|/api/generate|/api/chat)'){continue}
   $hash=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($line)))).Replace('-','').ToLowerInvariant()
   if(!$seen.Add($hash)){continue}
   $kind='unclassified_console_error';$status=$null
   if($line -match '\|\s*(\d{3})\s*\|.*\b(?:POST|GET)\s+"?/?api/(?:generate|chat)'){$kind='provider_http';$status=[int]$Matches[1]}
   elseif($line -match 'failed to parse grammar|error parsing grammar|exceeds sane defaults'){$kind='grammar_rejection'}
   elseif($line -match 'requires more system memory|out of memory'){$kind='memory_error'}
   elseif($line -match 'runner.*(terminat|exit|fail)'){$kind='runner_error'}
   elseif($line -match 'invalid image|image.*decode'){$kind='image_decode_error'}
   elseif($line -match 'failed to load model'){$kind='model_load_error'}
   Record @{stage=$kind;http_status=$status;line_sha256=$hash;observed_existing_buffer=$initial}
  }
  $initial=$false
  if($seen.Count -gt 8192){$seen.Clear()}
  Get-ChildItem $Directory -Filter 'ollama-safe.jsonl*' | Where-Object LastWriteTimeUtc -lt ([DateTime]::UtcNow.AddDays(-14)) | Remove-Item -Force
  Start-Sleep -Seconds 2
 }
 Record @{stage='provider_exited'}
} catch {Record @{stage='observer_stopped';error_code='console_observer_unavailable'}}
