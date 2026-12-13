# Records a genuine, benign MalTrace demonstration session on this Windows machine.
# It runs only the harmless fixtures built by fixtures/pe/build.sh and performs ordinary file operations in a
# new folder under %TEMP%. Screenshots are taken with PrintWindow of the fixture's own dialog window only,
# never of the desktop. The user name, machine name and absolute temp path are not recorded.
#   powershell -ExecutionPolicy Bypass -File tools/record-benign-session.ps1
# Output: fixtures/recordings/benign-session.json and fixtures/recordings/benign-dialog-{1,2}.png
param([string]$OutDir = (Join-Path $PSScriptRoot '..\fixtures\recordings'))
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices; using System.Text;
public static class MtWin {
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
  public struct RECT { public int Left, Top, Right, Bottom; }
  public static IntPtr Find(uint pid, string prefix) {
    IntPtr found = IntPtr.Zero;
    EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p);
      if (p == pid && IsWindowVisible(h)) { var sb = new StringBuilder(256); GetWindowText(h, sb, 256);
        if (sb.ToString().StartsWith(prefix)) { found = h; return false; } } return true; }, IntPtr.Zero);
    return found;
  }
}
'@
$bin = Join-Path $PSScriptRoot '..\fixtures\pe\bin'
$console = Join-Path $bin 'fixture-x64-release.exe'; $gui = Join-Path $bin 'fixture-gui-x64.exe'
foreach ($f in $console, $gui) { if (-not (Test-Path $f)) { throw "Build the fixtures first: bash fixtures/pe/build.sh ($f missing)" } }
New-Item -ItemType Directory -Force $OutDir | Out-Null
$t0 = Get-Date
$stamp = { param($d) $d.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss,fff') }
$calls = New-Object System.Collections.ArrayList
$log = { param($api, $cat, $path) [void]$calls.Add([ordered]@{ timestamp = (& $stamp (Get-Date)); api = $api; category = $cat; status = $true; arguments = @(@{ name = 'Path'; value = $path }) }) }
# Ordinary file operations performed by the recorder itself in its own temp folder.
$work = Join-Path $env:TEMP ('maltrace-recording-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$shown = '%TEMP%\maltrace-recording'
New-Item -ItemType Directory $work | Out-Null; & $log 'Recorder: CreateDirectory' 'filesystem' $shown
Set-Content -Path (Join-Path $work 'notes.txt') -Value 'Benign MalTrace recording test file.' -Encoding ascii; & $log 'Recorder: WriteFile' 'filesystem' "$shown\notes.txt"
Copy-Item (Join-Path $work 'notes.txt') (Join-Path $work 'notes-copy.txt'); & $log 'Recorder: CopyFile' 'filesystem' "$shown\notes-copy.txt"
Rename-Item (Join-Path $work 'notes-copy.txt') 'notes-renamed.txt'; & $log 'Recorder: MoveFile' 'filesystem' "$shown\notes-renamed.txt"
Remove-Item (Join-Path $work 'notes-renamed.txt'); & $log 'Recorder: DeleteFile' 'filesystem' "$shown\notes-renamed.txt"
# Console fixture: start, wait, record exit code and output line count.
$outFile = Join-Path $work 'console-output.txt'
$cStart = Get-Date
$c = Start-Process -FilePath $console -ArgumentList 'date' -PassThru -WindowStyle Hidden -RedirectStandardOutput $outFile
$null = $c.Handle; $c.WaitForExit(); $cEnd = Get-Date
$cLines = (Get-Content $outFile).Count
# GUI fixture: capture each dialog with PrintWindow, then close it.
$gStart = Get-Date
$g = Start-Process -FilePath $gui -PassThru; $null = $g.Handle
$shots = @(); $guiCalls = New-Object System.Collections.ArrayList
foreach ($step in 1, 2) {
  $h = [IntPtr]::Zero; $deadline = (Get-Date).AddSeconds(10)
  while ($h -eq [IntPtr]::Zero -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 150; $h = [MtWin]::Find([uint32]$g.Id, "MalTrace benign fixture - step $step") }
  if ($h -eq [IntPtr]::Zero) { throw "Dialog $step did not appear" }
  Start-Sleep -Milliseconds 400
  $r = New-Object MtWin+RECT; [void][MtWin]::GetWindowRect($h, [ref]$r)
  $bmp = New-Object System.Drawing.Bitmap ([Math]::Max(1, $r.Right - $r.Left)), ([Math]::Max(1, $r.Bottom - $r.Top))
  $gfx = [System.Drawing.Graphics]::FromImage($bmp); $dc = $gfx.GetHdc(); [void][MtWin]::PrintWindow($h, $dc, 2); $gfx.ReleaseHdc($dc); $gfx.Dispose()
  $png = Join-Path $OutDir "benign-dialog-$step.png"; $bmp.Save($png, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
  $when = Get-Date
  [void]$guiCalls.Add([ordered]@{ timestamp = (& $stamp $when); api = 'Recorder: dialog shown (PrintWindow capture)'; category = 'ui'; status = $true })
  $shots += [ordered]@{ number = $step; timestamp = (& $stamp $when); process_id = $g.Id; event = "behavior.processes[2].calls[$($step - 1)]"
    note = "Captured with PrintWindow from the fixture's own dialog window"; sha256 = (Get-FileHash $png -Algorithm SHA256).Hash.ToLower(); file = "benign-dialog-$step.png" }
  [void][MtWin]::PostMessage($h, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)  # WM_CLOSE
}
if (-not $g.WaitForExit(10000)) { $g.Kill(); throw 'GUI fixture did not exit' }
$gEnd = Get-Date
Remove-Item -Recurse -Force $work
& $log 'Recorder: DeleteDirectory' 'filesystem' $shown
$hash = { param($p) (Get-FileHash $p -Algorithm SHA256).Hash.ToLower() }
$report = [ordered]@{
  recording = [ordered]@{ kind = 'benign-recording'; recorder = 'tools/record-benign-session.ps1'; recordedAt = (& $stamp $t0)
    note = 'Genuine recording of harmless MalTrace fixtures on a Windows workstation. Not a sandbox run and not malware. Host details are omitted.' }
  info = [ordered]@{ id = 1; category = 'file'; started = (& $stamp $t0); ended = (& $stamp $gEnd); duration = [Math]::Round(($gEnd - $t0).TotalSeconds, 1)
    machine = @{ name = 'redacted-workstation'; platform = 'windows' }; package = 'benign-recorder'; version = 'recorder-1' }
  target = @{ file = [ordered]@{ name = 'fixture-gui-x64.exe'; size = (Get-Item $gui).Length; sha256 = (& $hash $gui); type = 'Benign MalTrace GUI fixture (PE32+)' } }
  behavior = [ordered]@{
    processes = @(
      [ordered]@{ process_name = 'record-benign-session.ps1 (PowerShell)'; process_id = $PID; parent_id = $null; first_seen = (& $stamp $t0); calls = @($calls) },
      [ordered]@{ process_name = 'fixture-x64-release.exe'; process_id = $c.Id; parent_id = $PID; first_seen = (& $stamp $cStart)
        environ = @{ CommandLine = 'fixture-x64-release.exe date' }
        calls = @([ordered]@{ timestamp = (& $stamp $cStart); api = 'Recorder: process started'; category = 'process'; status = $true },
                  [ordered]@{ timestamp = (& $stamp $cEnd); api = "Recorder: process exited with code $($c.ExitCode) after printing $cLines lines"; category = 'process'; status = ($c.ExitCode -eq 0) }) },
      [ordered]@{ process_name = 'fixture-gui-x64.exe'; process_id = $g.Id; parent_id = $PID; first_seen = (& $stamp $gStart)
        environ = @{ CommandLine = 'fixture-gui-x64.exe' }
        calls = @($guiCalls) + @([ordered]@{ timestamp = (& $stamp $gEnd); api = "Recorder: process exited with code $($g.ExitCode)"; category = 'process'; status = ($g.ExitCode -eq 0) }) })
    summary = [ordered]@{ write_files = @("$shown\notes.txt", "$shown\notes-copy.txt"); delete_files = @("$shown\notes-renamed.txt"); executed_commands = @('fixture-x64-release.exe date', 'fixture-gui-x64.exe') } }
  screenshots = $shots
  network = @{ dns = @(); tcp = @(); udp = @(); http = @() }
}
$json = $report | ConvertTo-Json -Depth 8
[IO.File]::WriteAllText((Join-Path $OutDir 'benign-session.json'), $json, (New-Object Text.UTF8Encoding $false))
Write-Output "Recorded benign session: $($shots.Count) screenshots, console exit $($c.ExitCode), GUI exit $($g.ExitCode)."
