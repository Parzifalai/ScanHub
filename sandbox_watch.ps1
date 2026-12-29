# ScanHub: observer for Windows Sandbox. Runs INSIDE the disposable Windows, never on the real one.
# Reads job.json from the input folder, starts one file, records what it does, writes result.json. ASCII only (PowerShell 5.1).
param([string]$In = 'C:\scanhub_in', [string]$Out = 'C:\scanhub_out', [string]$App = 'C:\scanhub_app', [switch]$Vm)
$ErrorActionPreference = 'SilentlyContinue'
$me = $env:USERNAME
if ($Vm) { $safe = $env:GITHUB_ACTIONS -eq 'true' } else { $safe = $me -eq 'WDAGUtilityAccount' }
if (-not $safe) { Write-Host 'Only for Windows Sandbox'; exit 9 }   # never touch a real computer
$job = Get-Content "$In\job.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$clock = [Diagnostics.Stopwatch]::StartNew()
$utf = New-Object Text.UTF8Encoding($false)
function Save($name, $obj) {
  $t = "$Out\$name.tmp"
  [IO.File]::WriteAllText($t, (ConvertTo-Json $obj -Depth 6 -Compress), $utf)
  Move-Item -LiteralPath $t -Destination "$Out\$name" -Force
}
function State($stage, $extra) { $h = @{stage = $stage; at = [int]$clock.Elapsed.TotalSeconds}; if ($extra) { $h += $extra }; Save 'state.json' $h }
State 'prepare'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @'
using System; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices;
public class SH {
  delegate bool P(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(P p, IntPtr l);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern byte CreateSymbolicLink(string link, string to, int flags);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
  [DllImport("user32.dll")] static extern void keybd_event(byte k, byte s, uint f, IntPtr e);
  // a sign of a person at the keyboard: F15 does nothing. Never move the mouse here: Windows hands that motion to the real cursor of the owner
  public static void Alive() { keybd_event(0x7E, 0, 0, IntPtr.Zero); keybd_event(0x7E, 0, 2, IntPtr.Zero); }
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr h, P p, IntPtr l);
  static string T(IntPtr h, int n) { var s = new StringBuilder(n); GetWindowText(h, s, n); return s.ToString(); }
  static string C(IntPtr h) { var s = new StringBuilder(64); GetClassName(h, s, 64); return s.ToString(); }
  // message boxes with their text: "a component is missing" means that the program has not really started
  public static string[] Dialogs() {
    var r = new List<string>();
    EnumWindows((h, l) => { if (IsWindowVisible(h) && C(h) == "#32770") { uint p; GetWindowThreadProcessId(h, out p); var b = new StringBuilder();
      EnumChildWindows(h, (c, m) => { if (C(c) == "Static") { var t = T(c, 400); if (t.Length > 0) b.Append(t + " "); } return true; }, IntPtr.Zero);
      r.Add(p + "\t" + T(h, 200) + "\t" + b.ToString().Trim()); } return true; }, IntPtr.Zero);
    return r.ToArray();
  }
  public static string[] Windows() {
    var r = new List<string>();
    EnumWindows((h, l) => { if (IsWindowVisible(h)) { var s = new StringBuilder(200); GetWindowText(h, s, 200); uint p; GetWindowThreadProcessId(h, out p); if (s.Length > 0) r.Add(p + "|" + s); } return true; }, IntPtr.Zero);
    return r.ToArray();
  }
}
'@

# ---------- consent windows: "Accept", "Next", "Install". Only messages to the button itself, the mouse stays where it is
Add-Type -ReferencedAssemblies UIAutomationClient, UIAutomationTypes, WindowsBase @'
using System; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Threading; using System.Windows.Automation;
public class Press {
  delegate bool P(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(P p, IntPtr l);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
  [DllImport("user32.dll")] static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  public static volatile string[] Pids = new string[0]; public static volatile string Waiting = "";
  static string[] go, agree, not; static readonly List<string> log = new List<string>();
  static readonly Dictionary<string, int> tried = new Dictionary<string, int>(); static readonly Dictionary<IntPtr, DateTime> seen = new Dictionary<IntPtr, DateTime>();
  static readonly System.Diagnostics.Stopwatch w = System.Diagnostics.Stopwatch.StartNew();
  public static string[] Log() { lock (log) return log.ToArray(); }
  public static void Start(string[] g, string[] a, string[] n) { go = g; agree = a; not = n; var t = new Thread(Loop); t.IsBackground = true; t.SetApartmentState(ApartmentState.MTA); t.Start(); }
  static string Norm(string s) { return (s ?? "").Replace("&", "").Trim(' ', '>', '<', '.', '!', '\u00bb', '\u2192', '\r', '\n').ToLowerInvariant(); }
  static bool Has(string s, string[] L) { foreach (var x in L) if (s.Contains(x)) return true; return false; }
  static void Loop() { while (true) { try { Once(); } catch { } Thread.Sleep(1200); } }
  static void Hit(AutomationElement e) {
    int h = e.Current.NativeWindowHandle;
    if (h != 0) { PostMessage(new IntPtr(h), 0x00F5, IntPtr.Zero, IntPtr.Zero); return; }
    object p; ThreadStart f = null;
    if (e.TryGetCurrentPattern(InvokePattern.Pattern, out p)) f = () => { try { ((InvokePattern)p).Invoke(); } catch { } };
    else if (e.TryGetCurrentPattern(TogglePattern.Pattern, out p)) f = () => { try { ((TogglePattern)p).Toggle(); } catch { } };
    else if (e.TryGetCurrentPattern(SelectionItemPattern.Pattern, out p)) f = () => { try { ((SelectionItemPattern)p).Select(); } catch { } };
    if (f != null) { var t = new Thread(f); t.IsBackground = true; t.Start(); }
  }
  static bool On(AutomationElement e) { object p;
    if (e.TryGetCurrentPattern(TogglePattern.Pattern, out p)) return ((TogglePattern)p).Current.ToggleState == ToggleState.On;
    if (e.TryGetCurrentPattern(SelectionItemPattern.Pattern, out p)) return ((SelectionItemPattern)p).Current.IsSelected; return false; }
  static void Once() {
    var ids = new HashSet<string>(Pids); var tops = new List<IntPtr>();
    EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p); if (IsWindowVisible(h) && ids.Contains(p.ToString())) tops.Add(h); return true; }, IntPtr.Zero);
    string wait = "";
    foreach (var h in tops) {
      if (!seen.ContainsKey(h)) { seen[h] = DateTime.UtcNow; }
      if ((DateTime.UtcNow - seen[h]).TotalSeconds < 4 && w.Elapsed.TotalSeconds > 0) continue;
      var sb = new StringBuilder(200); GetWindowText(h, sb, 200); string title = sb.ToString();
      var root = AutomationElement.FromHandle(h);
      var ticks = root.FindAll(TreeScope.Descendants, new OrCondition(new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.CheckBox), new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.RadioButton)));
      foreach (AutomationElement e in ticks) { string n = Norm(e.Current.Name), k = h + "|" + n;
        if (n.Length > 0 && e.Current.IsEnabled && Has(n, agree) && !Has(n, not) && !On(e) && !tried.ContainsKey(k)) { tried[k] = 1; Hit(e); Add(title, e.Current.Name); Thread.Sleep(400); } }
      AutomationElement best = null; int rank = 999;
      foreach (AutomationElement e in root.FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button))) {
        int i = Array.IndexOf(go, Norm(e.Current.Name)); if (i < 0 || i >= rank || e.Current.IsOffscreen) continue;
        string k = h + "|" + i; int c; tried.TryGetValue(k, out c);
        if (!e.Current.IsEnabled || c >= 12) { if (Has(go[i], agree)) wait = title.Length > 0 ? title : "?"; continue; }
        if (c >= 2 && Has(go[i], agree)) wait = title.Length > 0 ? title : "?";
        best = e; rank = i; }
      if (best != null && Log().Length < 40) { string k = h + "|" + rank; int c; tried.TryGetValue(k, out c); tried[k] = c + 1; string n = best.Current.Name; Hit(best); Add(title, n); }
    }
    Waiting = wait;
  }
  static void Add(string t, string n) { lock (log) if (log.Count < 60) log.Add(t + "\t" + n.Replace("&", "")); }
}
'@
if ($job.press) { [Press]::Start([string[]]$job.press.go, [string[]]$job.press.agree, [string[]]$job.press.no) }

# ---------- decoys: documents and password stores that no honest program needs
$home_ = $env:USERPROFILE
$docs = @(); $secrets = @()
$rnd = New-Object Random 7
$words = 'invoice', 'budget', 'photo', 'diploma', 'contract', 'family', 'report', 'recipes'
foreach ($d in 'Documents', 'Desktop', 'Pictures') {
  $dir = Join-Path $home_ $d; New-Item -ItemType Directory $dir -Force | Out-Null
  $n = 0
  foreach ($w in $words) {
    $ext = ('.docx', '.xlsx', '.jpg', '.pdf', '.txt')[$n % 5]; $n++
    $p = Join-Path $dir ("$w-2026$ext"); $b = New-Object byte[] (9000 + $rnd.Next(9000)); $rnd.NextBytes($b)
    if ($ext -eq '.txt') { $b = [Text.Encoding]::ASCII.GetBytes(("$w notes for the new year. " * 300)) }
    [IO.File]::WriteAllBytes($p, $b); $docs += $p
  }
}
foreach ($r in $job.stores) {
  $p = [Environment]::ExpandEnvironmentVariables($r); New-Item -ItemType Directory (Split-Path $p) -Force | Out-Null
  $b = New-Object byte[] 24576; $rnd.NextBytes($b); [IO.File]::WriteAllBytes($p, $b); $secrets += $p
}
function Hash($p) { $s = [Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($s.ComputeHash([IO.File]::ReadAllBytes($p))) } catch { '' } }
$before = @{}; foreach ($p in $docs) { $before[$p] = Hash $p }

# ---------- Windows itself writes down every new process and every touch of the password stores
auditpol /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
auditpol /set /subcategory:'{0CCE921D-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
New-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Force | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord
wevtutil sl Security /ms:134217728
wevtutil sl Microsoft-Windows-DNS-Client/Operational /e:true /q:true
$rule = New-Object Security.AccessControl.FileSystemAuditRule((New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'), 'ReadData', 'Success')
foreach ($p in $secrets) { $a = Get-Acl -LiteralPath $p -Audit; $a.AddAuditRule($rule); Set-Acl -LiteralPath $p -AclObject $a }
$null = [IO.File]::ReadAllBytes($secrets[0])                       # self-check: this read by the observer must show up in the log

# ---------- what is normally in the system: compared before and after
function Values($key) { $o = @{}; $k = Get-Item -LiteralPath "Registry::$key"; if ($k) { foreach ($n in $k.GetValueNames()) { $o["$key|$n"] = [string]($k.GetValue($n) -join ';') } }; $o }
function Snap {
  $s = @{run = @{}; service = @{}; task = @{}; guard = @{}; hosts = ''; startup = @{}; user = @{}; cert = @{}}
  foreach ($h in 'HKEY_CURRENT_USER', 'HKEY_LOCAL_MACHINE') {
    foreach ($k in 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon') { $s.run += Values "$h\$k" }
    foreach ($k in 'SOFTWARE\Policies\Microsoft\Windows Defender', 'SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',
        'SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths', 'SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes', 'SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions',
        'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings') { $s.guard += Values "$h\$k" }
  }
  foreach ($v in Get-CimInstance Win32_Service) { $s.service[$v.Name] = [string]$v.PathName }
  foreach ($t in Get-ScheduledTask) { $s.task[$t.TaskPath + $t.TaskName] = [string](($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ') }
  foreach ($d in "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup") {
    foreach ($f in Get-ChildItem -LiteralPath $d -File -Force) { $s.startup[$f.FullName] = '1' } }
  foreach ($u in Get-LocalUser) { $s.user[$u.Name] = [string]$u.Enabled }
  $own = @{}; foreach ($c in Get-ChildItem Cert:\LocalMachine\AuthRoot) { $own[$c.Thumbprint] = 1 }       # Windows adds well-known roots by itself while it checks signatures
  foreach ($c in Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root) { if (-not $own.ContainsKey($c.Thumbprint)) { $s.cert[$c.Thumbprint] = $c.Subject } }
  $s.hosts = Hash "$env:SystemRoot\System32\drivers\etc\hosts"
  $s
}
function Compare-Snap($a, $b, $r) { foreach ($k in $b.Keys) { if (-not $a.ContainsKey($k)) { [void]$r.Add(@($k, $b[$k], 'new')) } elseif ($a[$k] -ne $b[$k]) { [void]$r.Add(@($k, $b[$k], 'changed')) } } }   # ConvertTo-Json spoils arrays returned from a function
if (-not $Vm) {                                                       # only inside the disposable Windows: without internet the reputation check stalls every installer for minutes
  Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' VerifiedAndReputablePolicyState 0 -Type DWord
  '' | CiTool.exe --refresh --json | Out-Null
}
foreach ($x in @(@('rt64', "$env:SystemRoot\System32", 'x64'), @('rt32', "$env:SystemRoot\SysWOW64", 'x86'))) {       # shared Microsoft libraries that games expect
  if (Test-Path "$In\$($x[0])") {
    foreach ($f in Get-ChildItem -LiteralPath "$In\$($x[0])" -File) { $to = Join-Path $x[1] $f.Name; if (-not (Test-Path -LiteralPath $to)) { Copy-Item -LiteralPath $f.FullName -Destination $to } }
    foreach ($n in 'xaudio2_7.dll', 'vbscript.dll') { if (Test-Path "$In\$($x[0])\$n") { Start-Process "$($x[1])\regsvr32.exe" "/s `"$($x[1])\$n`"" -Wait } }     # a clean Windows no longer has VBScript, but scripts still need it
  }
  if (Test-Path "$In\$($x[0])\vbscript.dll") {
    $c = 'HKLM:\SOFTWARE\Classes'; $cl = if ($x[2] -eq 'x64') { "$c\CLSID" } else { "$c\WOW6432Node\CLSID" }
    foreach ($v in @(@('.vbs', 'VBSFile', 'VBScript', '{B54F3741-5B07-11CF-A4B0-00AA004A55E8}'), @('.vbe', 'VBEFile', 'VBScript.Encode', '{B54F3743-5B07-11CF-A4B0-00AA004A55E8}'))) {
      foreach ($k in @(@("$c\$($v[0])", $v[1]), @("$c\$($v[1])\ScriptEngine", $v[2]), @("$c\$($v[2])\CLSID", $v[3]), @("$cl\$($v[3])\InprocServer32", "$($x[1])\vbscript.dll"))) { New-Item $k[0] -Force | Out-Null; Set-Item $k[0] $k[1] }
      Set-ItemProperty "$cl\$($v[3])\InprocServer32" ThreadingModel Both
    }
  }
  $vc = $job.vc.($x[2])
  if ($vc) { foreach ($k in 'HKLM:\SOFTWARE\Microsoft', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft') {
    $k = "$k\VisualStudio\14.0\VC\Runtimes\$($x[2])"; New-Item $k -Force | Out-Null
    foreach ($v in $vc.PSObject.Properties) { if ($v.Name -eq 'Version') { Set-ItemProperty $k $v.Name ([string]$v.Value) } else { Set-ItemProperty $k $v.Name ([int]$v.Value) -Type DWord } }
  } }
}
$s0 = Snap

# programs that are already here; by name, not by date: installers keep the old dates of their files
$roots = $env:ProgramFiles, ${env:ProgramFiles(x86)}, "$env:SystemRoot\System32\drivers", $env:PUBLIC, "$home_\Downloads", $env:ProgramData, $env:LOCALAPPDATA, $env:APPDATA, "$env:SystemRoot\Temp"
$codeExt = '^\.(exe|dll|sys|scr|bat|cmd|ps1|vbs|js|jar|lnk)$'
$old = @{}; foreach ($r in $roots) { foreach ($f in Get-ChildItem -LiteralPath $r -File -Force -Recurse) { if ($f.Extension -match $codeExt) { $old[$f.FullName] = $f.Length } } }

# ---------- start the file
$dir = Join-Path $home_ 'Downloads\app'; New-Item -ItemType Directory $dir -Force | Out-Null
$disk = New-Object IO.DriveInfo $env:SystemDrive
$done = 0                                                             # megabytes
function Robo($more) {                                                # copy with a sign of life: the host waits as long as the numbers move
  $free = $disk.AvailableFreeSpace
  $r = Start-Process robocopy.exe -ArgumentList ("`"$App`" `"$dir`" /E /MT:16 /NFL /NDL /NJH /NJS /NP /R:0 $more") -WindowStyle Hidden -PassThru
  while (-not $r.HasExited) { $script:done = [Math]::Max($script:done, [int](($free - $disk.AvailableFreeSpace) / 1MB)); State 'copy' @{done = $script:done}; Start-Sleep 1 }
}
if ((Test-Path $App) -and $job.link) {                                # a huge game: copy programs and small files, link big data to the read-only folder
  Robo "/MAX:$($job.most)"
  foreach ($f in $job.heavy) { State 'copy' @{done = $done}; $to = Join-Path $dir $f; New-Item -ItemType Directory (Split-Path $to) -Force | Out-Null; Copy-Item -LiteralPath (Join-Path $App $f) -Destination $to }
  $i = 0
  foreach ($f in $job.links) {
    if ($i++ % 500 -eq 0) { State 'copy' @{done = $done} }
    $to = Join-Path $dir $f; [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($to)); [void][SH]::CreateSymbolicLink($to, (Join-Path $App $f), 0)
  }
} elseif (Test-Path $App) { Robo '' } else { Copy-Item -LiteralPath "$In\sample.bin" -Destination (Join-Path $dir $job.name); if (Test-Path "$In\near") { Copy-Item "$In\near\*" $dir -Recurse } }
$file = Join-Path $dir $job.name
if ($job.data -and (Test-Path 'C:\scanhub_data')) {                     # the program's own databases: a link to the read-only folder
  $to = [Environment]::ExpandEnvironmentVariables([string]$job.data); New-Item -ItemType Directory (Split-Path $to) -Force | Out-Null; [void][SH]::CreateSymbolicLink($to, 'C:\scanhub_data', 1)
}
$since = Get-Date; $root = 0; $err = ''
$ext = [IO.Path]::GetExtension($file).ToLower()
try {
  $si = New-Object Diagnostics.ProcessStartInfo
  $si.WorkingDirectory = $dir; $si.UseShellExecute = $true; $si.FileName = $file; $si.Arguments = [Environment]::ExpandEnvironmentVariables([string]$job.args)
  if ($ext -eq '.ps1') { $si.FileName = 'powershell.exe'; $si.Arguments = "-ExecutionPolicy Bypass -File `"$file`"" }
  elseif ($ext -eq '.msi') { $si.FileName = 'msiexec.exe'; $si.Arguments = "/i `"$file`" /qn" }
  elseif ($ext -match '^\.(vbs|vbe|js|jse|wsf)$') { $si.FileName = "$env:SystemRoot\System32\wscript.exe"; $si.Arguments = "`"$file`"" }
  elseif ($ext -eq '.hta') { $si.FileName = "$env:SystemRoot\System32\mshta.exe"; $si.Arguments = "`"$file`"" }
  elseif ($ext -eq '.dll') { $si.FileName = 'rundll32.exe'; $si.Arguments = "`"$file`",DllRegisterServer" }
  elseif ($ext -eq '.jar') { throw 'no program for this file type' }
  $p = [Diagnostics.Process]::Start($si); if ($p) { $root = $p.Id }
} catch { $err = $_.Exception.GetBaseException().Message }

# ---------- watch: the process tree, windows, a picture of the screen
function Shot($name) {
  $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds; $bmp = New-Object Drawing.Bitmap $b.Width, $b.Height; $g = [Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size); $w = 960; $hh = [int]($b.Height * 960 / $b.Width)
  $small = New-Object Drawing.Bitmap $bmp, $w, $hh; $small.Save("$Out\$name.tmp", [Drawing.Imaging.ImageFormat]::Jpeg); $g.Dispose(); $bmp.Dispose(); $small.Dispose()
  Move-Item -LiteralPath "$Out\$name.tmp" -Destination "$Out\$name" -Force
}
$tree = @{}; if ($root) { $tree[[string]$root] = 1 }
$titles = @{}; $dialogs = @{}; $t0 = $clock.Elapsed.TotalSeconds; $limit = [int]$job.seconds; $quiet = 0; $jumped = $false; $i = 0; $ended = 'time'; $peak = 0; $second = ''; $hits = 0
while (-not $err) {
  $sec = $clock.Elapsed.TotalSeconds - $t0; $alive = 0; $i++
  $all = Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, Name
  for ($k = 0; $k -lt 3; $k++) { foreach ($q in $all) { if ($tree.ContainsKey([string]$q.ParentProcessId) -and $q.ProcessId -ne $PID) { $tree[[string]$q.ProcessId] = 1 } } }
  if ($ext -eq '.msi') { foreach ($q in $all) { if ($q.Name -eq 'msiexec.exe') { $tree[[string]$q.ProcessId] = 1 } } }     # the real work is done by the Windows Installer service
  $names = @(); foreach ($q in $all) { if ($tree.ContainsKey([string]$q.ProcessId)) { $alive++; $names += $q.Name } }
  if ($alive -gt $peak) { $peak = $alive }
  foreach ($w in [SH]::Windows()) { $a = $w.Split('|', 2); if ($tree.ContainsKey($a[0])) { $titles[$a[1]] = 1 } }
  foreach ($w in [SH]::Dialogs()) { $a = $w.Split("`t", 3); if ($tree.ContainsKey($a[0]) -or $a[1].StartsWith($job.name)) { $dialogs[$a[1]] = $a[2]; $titles[$a[1]] = 1 } }
  [SH]::Alive()
  [Press]::Pids = [string[]]@($tree.Keys)
  $pressed = @([Press]::Log())
  if ($pressed.Count -gt $hits) { $hits = $pressed.Count; $limit = [Math]::Max($limit, [Math]::Min([int]$job.seconds + 60, [int]$sec + 45)) }      # the program has only now begun to work
  if ($i % 4 -eq 2) { Shot 'screen.jpg' }
  State 'run' @{sec = [int]$sec; limit = $limit; alive = $alive; names = @($names | Select-Object -Unique -First 8); windows = @($titles.Keys | Select-Object -First 4); pressed = @($pressed | Select-Object -Last 3)}
  if (-not $jumped -and -not $Vm -and $sec -gt $limit * 0.6) { $jumped = $true; Set-Date (Get-Date).AddDays(9) | Out-Null }       # a virus that waits for its day
  if ($alive) { $quiet = 0 } else { $quiet++ }
  if ($quiet -eq 4 -and -not $second -and $sec -lt $limit * 0.7 -and ($job.args -or $hits -or $ext -eq '.msi')) {                       # a silent installer has finished: start what it installed
    $new = Get-ChildItem -LiteralPath $env:ProgramFiles, ${env:ProgramFiles(x86)}, "$env:LOCALAPPDATA\Programs", $env:APPDATA -Recurse -File -Filter *.exe | Where-Object { -not $old.ContainsKey($_.FullName) -and $_.Name -notmatch '(?i)unins|update|crash|helper|setup' } | Sort-Object Length -Descending | Select-Object -First 1
    if ($new) { $second = $new.FullName; try { $p2 = Start-Process -FilePath $second -WorkingDirectory (Split-Path $second) -PassThru; if ($p2) { $tree[[string]$p2.Id] = 1; $quiet = 0 } } catch { } } else { $second = '-' }
  }
  if ($quiet -ge 12 -and $sec -gt 25) { $ended = 'exit'; break }
  if ($sec -ge $limit) { break }
  if (Test-Path "$In\stop") { $ended = 'stop'; break }
  Start-Sleep -Milliseconds 900
}
if ($jumped) { Set-Date (Get-Date).AddDays(-9) | Out-Null }
if ($err) { $ended = 'error' }
Shot 'screen.jpg'
State 'judge'

# ---------- what the event logs say
function Events($log, $id) { Get-WinEvent -FilterHashtable @{LogName = $log; Id = $id} -MaxEvents 20000 -Oldest | ForEach-Object {
    $x = [xml]$_.ToXml(); $h = @{}; foreach ($d in $x.Event.EventData.Data) { $h[$d.Name] = $d.'#text' }; $h } }
$procs = @()
foreach ($e in Events 'Security' 4688) {
  $n = [string][Convert]::ToInt64($e.NewProcessId, 16); $par = [string][Convert]::ToInt64($e.ProcessId, 16)
  if ($tree.ContainsKey($n) -or $tree.ContainsKey($par)) { $tree[$n] = 1; if ($procs.Count -lt 150) { $procs += , @($e.NewProcessName, ([string]$e.CommandLine)) } }
}
$audit = $false; $reads = @{}; foreach ($e in Events 'Security' 4663) {
  $n = [string][Convert]::ToInt64($e.ProcessId, 16); if ($n -eq [string]$PID) { $audit = $true } elseif ($secrets -contains $e.ObjectName) { $reads[$e.ObjectName + '|' + $e.ProcessName + '|' + [int]$tree.ContainsKey($n)] = 1 } }
$dns = @{}; foreach ($e in Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-DNS-Client/Operational'; Id = 3006} -MaxEvents 5000) {
  $x = [xml]$e.ToXml(); $q = ($x.Event.EventData.Data | Where-Object { $_.Name -eq 'QueryName' }).'#text'; $who = [string]$x.Event.System.Execution.ProcessID
  if ($tree.ContainsKey($who)) { $dns[$q] = 1 } }

# ---------- what has changed
$s1 = Snap
$d = @{}; foreach ($k in 'run', 'service', 'task', 'startup', 'guard', 'user', 'cert') { $d[$k] = New-Object Collections.ArrayList; Compare-Snap $s0[$k] $s1[$k] $d[$k] }
$hurt = @(); foreach ($p in $docs) { if (-not (Test-Path -LiteralPath $p)) { $hurt += , @($p, 'gone') } elseif ((Hash $p) -ne $before[$p]) { $hurt += , @($p, 'changed') } }
$born = @(); $known = @{}; foreach ($p in $docs + $secrets) { $known[$p] = 1 }
foreach ($r in "$home_\Documents", "$home_\Desktop", "$home_\Pictures") { foreach ($f in Get-ChildItem -LiteralPath $r -File -Force -Recurse) { if (-not $known.ContainsKey($f.FullName) -and $f.LastWriteTime -ge $since -and $f.Name -ne 'desktop.ini') { $born += , @($f.FullName, $f.Length) } } }
$drop = @()
foreach ($r in $roots) {
  foreach ($f in Get-ChildItem -LiteralPath $r -File -Force -Recurse) {
    if ($drop.Count -ge 200) { break }
    if ($f.Extension -match $codeExt -and $old[$f.FullName] -ne $f.Length -and $f.FullName -notlike "$dir\*") {
      $sg = if ($drop.Count -lt 40 -and $f.Extension -match 'exe|dll|sys') { [string](Get-AuthenticodeSignature -LiteralPath $f.FullName).Status } else { '' }
      $drop += , @($f.FullName, $f.Length, $sg) } } }
$said = New-Object Collections.ArrayList; foreach ($k in @($dialogs.Keys | Select-Object -First 8)) { [void]$said.Add(@($k, [string]$dialogs[$k])) }
Save 'result.json' @{version = 1; pressed = @([Press]::Log()); waiting = [string][Press]::Waiting; error = $err; ended = $ended; sec = [int]($clock.Elapsed.TotalSeconds - $t0); peak = $peak; jumped = $jumped; root = $root; second = $second; audit = $audit
  dialogs = $said; procs = $procs; reads = @($reads.Keys); dns = @($dns.Keys | Select-Object -First 60); hurt = $hurt; docs = $docs.Count; born = @($born | Select-Object -First 60); drop = $drop; windows = @($titles.Keys | Select-Object -First 12)
  run = $d.run; service = $d.service; task = $d.task; startup = $d.startup; guard = $d.guard; user = $d.user; cert = $d.cert; hosts = [bool]($s0.hosts -ne $s1.hosts)}
State 'done'
if (-not $Vm) { Start-Sleep 20; Stop-Computer -Force }
