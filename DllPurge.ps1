<#
.SYNOPSIS
    DllPurge - aggressive DLL unloading and removal for Windows (PowerShell 5.1, 64-bit, run as admin).

.DESCRIPTION
    Every cycle (default 500 ms) it lists every module mapped into every process, using
    EnumProcessModulesEx(LIST_MODULES_ALL), which also covers 32-bit (WOW64) processes.
    Each module seen for the first time in a process is checked with Get-AuthenticodeSignature.
    That check understands catalog signatures (most Windows DLLs) and verifies the file hash.
    Anything that is not 'Valid' is treated as hostile and handled in stages:

      1. UNLOAD   remote thread -> FreeLibrary(module), repeated until the module is gone
                  (handles reference counts above 1). The thread exit code and the module list
                  are checked, so a failure is never reported as success.
      2. RETRY    modules that refuse to unload are retried every 30 s, up to 5 times.
      3. KILL     with -KillOnFail the holding process is terminated (never protected/shell ones).
      4. REMOVE   the file is moved to quarantine. If it is locked: take ownership, copy to
                  quarantine, rename in place (.purged), schedule delete-on-reboot, deny ACL.

    A FileSystemWatcher on user-writable locations quarantines new unsigned DLLs the moment
    they land, before anything loads them. A full sweep of those locations runs at start.

    Everything quarantined is logged in C:\ProgramData\DllPurge\manifest.txt (original path,
    quarantine path, SHA256, reason) so it can be restored by hand.

.PARAMETER DryRun         Detect and log only. Run this first.
.PARAMETER Paranoid       Also treat SIGNED dlls loaded from Temp, Downloads and Users\Public as hostile.
.PARAMETER IncludeWindows Also act on files under %windir% when the status is not 'Valid'
                          (default: only HashMismatch there, and unload only - never delete OS files).
.PARAMETER KillOnFail     Terminate the process if a hostile module cannot be unloaded.
.PARAMETER NoDiskSweep    Skip the start-up sweep and the file watcher (memory unloading only).
.PARAMETER ExtraExclude   Path prefixes to leave alone.
.PARAMETER IntervalMs     Polling interval for process modules. Default 500.
.PARAMETER Install        Copy to C:\ProgramData\DllPurge and register a SYSTEM task at startup.
.PARAMETER Uninstall      Remove that task.

.NOTES
    A DLL's DllMain runs before it can be unloaded, so this limits damage and persistence.
    It cannot prevent the first instant of execution.
    Unloading code that a process is still using can crash that process. That is the cost of
    aggressive mode.
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$Paranoid,
    [switch]$IncludeWindows,
    [switch]$KillOnFail,
    [switch]$NoDiskSweep,
    [string[]]$ExtraExclude = @(),
    [int]$IntervalMs = 500,
    [switch]$Install,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Continue'
$BaseDir  = 'C:\ProgramData\DllPurge'
$QuarDir  = Join-Path $BaseDir 'Quarantine'
$LogFile  = Join-Path $BaseDir 'purge.log'
$Manifest = Join-Path $BaseDir 'manifest.txt'
$TaskName = 'DllPurge'

# ---------------------------------------------------------------- prerequisites
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Error 'Run from an elevated PowerShell.'; exit 1 }
if (-not [Environment]::Is64BitProcess) { Write-Error 'Run in 64-bit PowerShell (not the x86 host).'; exit 1 }
foreach ($d in @($BaseDir, $QuarDir)) { if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null } }

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "Task '$TaskName' removed. Files in $BaseDir were left in place."
    exit 0
}
if ($Install) {
    $target = Join-Path $BaseDir 'DllPurge.ps1'
    Copy-Item -LiteralPath $PSCommandPath -Destination $target -Force
    $argList = @()
    foreach ($k in $PSBoundParameters.Keys) {
        if ($k -in 'Install','Uninstall') { continue }
        $v = $PSBoundParameters[$k]
        if ($v -is [switch]) { if ($v.IsPresent) { $argList += "-$k" } }
        elseif ($v -is [array]) { $argList += "-$k " + (($v | ForEach-Object { "'$_'" }) -join ',') }
        else { $argList += "-$k $v" }
    }
    $cmd = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$target`" " + ($argList -join ' ')
    $action    = New-ScheduledTaskAction -Execute "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $cmd
    $trigger   = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Write-Host "Installed task '$TaskName' (SYSTEM, at startup): powershell $cmd"
    exit 0
}

# ---------------------------------------------------------------- native layer
if (-not ([System.Management.Automation.PSTypeName]'DllPurgeNative').Type) {
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public class PurgeHit {
    public int Pid; public string Name; public string Image; public string Path; public long Base;
}

public static class DllPurgeNative {
    const uint QUERY_READ = 0x0410;     // PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    const uint UNLOAD_ACCESS = 0x043A;  // + CREATE_THREAD | VM_OPERATION | VM_WRITE
    const uint LIST_MODULES_ALL = 3;

    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint a, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr CreateRemoteThread(IntPtr p, IntPtr attr, UIntPtr stack, IntPtr start, IntPtr param, uint flags, out uint tid);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeThread(IntPtr h, out uint code);
    [DllImport("kernel32.dll")] static extern bool GetProcessTimes(IntPtr h, out long c, out long e, out long k, out long u);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool QueryFullProcessImageNameW(IntPtr h, uint flags, StringBuilder sb, ref int size);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool MoveFileExW(string src, string dst, int flags);
    [DllImport("psapi.dll", SetLastError=true)] static extern bool EnumProcessModulesEx(IntPtr h, [Out] IntPtr[] mods, int cb, out int needed, uint filter);
    [DllImport("psapi.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern uint GetModuleFileNameExW(IntPtr h, IntPtr mod, StringBuilder sb, int n);

    [StructLayout(LayoutKind.Sequential)] struct LUID { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential, Pack=1)] struct TOKEN_PRIVS { public int Count; public LUID Luid; public uint Attr; }
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p, uint acc, out IntPtr tok);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool LookupPrivilegeValueW(string sys, string name, out LUID l);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr tok, bool all, ref TOKEN_PRIVS n, int len, IntPtr prev, IntPtr ret);

    class ProcState {
        public long Created;
        public HashSet<string> Paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }
    static readonly Dictionary<int, ProcState> seen = new Dictionary<int, ProcState>();

    public static bool EnableDebug() {
        IntPtr tok;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) return false;
        try {
            LUID l;
            if (!LookupPrivilegeValueW(null, "SeDebugPrivilege", out l)) return false;
            TOKEN_PRIVS tp = new TOKEN_PRIVS(); tp.Count = 1; tp.Luid = l; tp.Attr = 2;
            AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            return Marshal.GetLastWin32Error() == 0;
        } finally { CloseHandle(tok); }
    }

    public static bool ScheduleDelete(string path) { return MoveFileExW(path, null, 4); }

    static IntPtr[] ListModules(IntPtr h) {
        int size = 512;
        for (int i = 0; i < 4; i++) {
            IntPtr[] arr = new IntPtr[size]; int needed;
            if (!EnumProcessModulesEx(h, arr, arr.Length * IntPtr.Size, out needed, LIST_MODULES_ALL)) return null;
            int count = needed / IntPtr.Size;
            if (count <= size) { IntPtr[] r = new IntPtr[count]; Array.Copy(arr, r, count); return r; }
            size = count + 64;
        }
        return null;
    }

    static string ModPath(IntPtr h, IntPtr m) {
        StringBuilder sb = new StringBuilder(1024);
        if (GetModuleFileNameExW(h, m, sb, sb.Capacity) == 0) return null;
        string s = sb.ToString();
        if (s.StartsWith(@"\\?\")) s = s.Substring(4);
        else if (s.StartsWith(@"\??\")) s = s.Substring(4);
        return s;
    }

    static string ImagePath(IntPtr h) {
        StringBuilder sb = new StringBuilder(1024); int n = sb.Capacity;
        return QueryFullProcessImageNameW(h, 0, sb, ref n) ? sb.ToString() : null;
    }

    static bool IsLoaded(IntPtr h, IntPtr modBase) {
        IntPtr[] mods = ListModules(h);
        if (mods == null) return true;   // cannot tell: assume still loaded
        foreach (IntPtr m in mods) if (m == modBase) return true;
        return false;
    }

    // Returns modules not seen before in each process (first call returns everything).
    public static List<PurgeHit> NewModules(string[] protectedNames, int selfPid) {
        List<PurgeHit> hits = new List<PurgeHit>();
        HashSet<int> alive = new HashSet<int>();
        HashSet<string> prot = new HashSet<string>(protectedNames, StringComparer.OrdinalIgnoreCase);
        Process[] procs = Process.GetProcesses();
        foreach (Process p in procs) {
            int pid = p.Id; string name = null;
            try { name = p.ProcessName; } catch { }
            p.Dispose();
            if (name == null || pid <= 4 || pid == selfPid || prot.Contains(name)) continue;
            alive.Add(pid);
            IntPtr h = OpenProcess(QUERY_READ, false, pid);
            if (h == IntPtr.Zero) continue;
            try {
                long c, e, k, u; GetProcessTimes(h, out c, out e, out k, out u);
                ProcState st;
                if (!seen.TryGetValue(pid, out st) || st.Created != c) { st = new ProcState(); st.Created = c; seen[pid] = st; }
                IntPtr[] mods = ListModules(h);
                if (mods == null) continue;
                string image = ImagePath(h);
                foreach (IntPtr m in mods) {
                    string path = ModPath(h, m);
                    if (path == null) continue;
                    if (!st.Paths.Add(path)) continue;
                    if (path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;
                    if (image != null && string.Equals(path, image, StringComparison.OrdinalIgnoreCase)) continue;
                    PurgeHit hit = new PurgeHit();
                    hit.Pid = pid; hit.Name = name; hit.Image = image; hit.Path = path; hit.Base = m.ToInt64();
                    hits.Add(hit);
                }
            } finally { CloseHandle(h); }
        }
        List<int> dead = new List<int>();
        foreach (int k2 in seen.Keys) if (!alive.Contains(k2)) dead.Add(k2);
        foreach (int k3 in dead) seen.Remove(k3);
        return hits;
    }

    // Remote FreeLibrary until the module is gone. Every step is verified.
    public static string Unload(int pid, long modBase) {
        IntPtr h = OpenProcess(UNLOAD_ACCESS, false, pid);
        if (h == IntPtr.Zero) return "open-failed:" + Marshal.GetLastWin32Error();
        try {
            IntPtr target = new IntPtr(modBase);
            if (!IsLoaded(h, target)) return "gone";
            IntPtr start = ResolveRemote(h, "FreeLibrary");
            if (start == IntPtr.Zero) return "resolve-failed";
            for (int calls = 0; calls < 64; calls++) {
                uint tid;
                IntPtr t = CreateRemoteThread(h, IntPtr.Zero, UIntPtr.Zero, start, target, 0, out tid);
                if (t == IntPtr.Zero) return "thread-failed:" + Marshal.GetLastWin32Error() + " after " + calls;
                uint w = WaitForSingleObject(t, 3000);
                uint code = 0;
                if (w == 0) GetExitCodeThread(t, out code);
                CloseHandle(t);
                if (w != 0) return "timeout after " + calls;
                if (!IsLoaded(h, target)) return "unloaded:" + (calls + 1);
                if (code == 0) return "refused (pinned/not unloadable) after " + (calls + 1);
            }
            return "still-loaded after 64 calls";
        } finally { CloseHandle(h); }
    }

    // Address of an export inside the TARGET process (works for 32-bit and 64-bit targets,
    // and does not depend on ASLR matching between processes).
    static IntPtr ResolveRemote(IntPtr h, string fn) {
        IntPtr[] mods = ListModules(h);
        if (mods == null) return IntPtr.Zero;
        string win = Environment.GetEnvironmentVariable("windir") ?? @"C:\Windows";
        string[] order = new string[] { "kernel32.dll", "kernelbase.dll" };
        foreach (string want in order) {
            foreach (IntPtr m in mods) {
                string p = ModPath(h, m);
                if (p == null) continue;
                if (!string.Equals(Path.GetFileName(p), want, StringComparison.OrdinalIgnoreCase)) continue;
                if (!p.StartsWith(win, StringComparison.OrdinalIgnoreCase)) continue;
                bool fwd;
                uint rva = ExportRva(p, fn, out fwd);
                if (rva != 0 && !fwd) return new IntPtr(m.ToInt64() + rva);
            }
        }
        return IntPtr.Zero;
    }

    static int RvaToOff(byte[] d, int sec, int nsec, uint rva) {
        for (int i = 0; i < nsec; i++) {
            int s = sec + i * 40;
            uint va = BitConverter.ToUInt32(d, s + 12);
            uint vs = BitConverter.ToUInt32(d, s + 8);
            uint rawSize = BitConverter.ToUInt32(d, s + 16);
            uint raw = BitConverter.ToUInt32(d, s + 20);
            uint span = Math.Max(vs, rawSize);
            if (rva >= va && rva < va + span) return (int)(raw + (rva - va));
        }
        return -1;
    }

    static uint ExportRva(string file, string fn, out bool forwarded) {
        forwarded = false;
        try {
            byte[] d = File.ReadAllBytes(file);
            int pe = BitConverter.ToInt32(d, 0x3C);
            if (BitConverter.ToUInt32(d, pe) != 0x4550) return 0;
            int nsec = BitConverter.ToUInt16(d, pe + 6);
            int optSize = BitConverter.ToUInt16(d, pe + 20);
            int opt = pe + 24;
            ushort magic = BitConverter.ToUInt16(d, opt);
            int dd = opt + (magic == 0x20B ? 112 : 96);
            uint expRva = BitConverter.ToUInt32(d, dd);
            uint expSize = BitConverter.ToUInt32(d, dd + 4);
            if (expRva == 0) return 0;
            int sec = opt + optSize;
            int ex = RvaToOff(d, sec, nsec, expRva);
            if (ex < 0) return 0;
            uint nNames = BitConverter.ToUInt32(d, ex + 24);
            int funcs = RvaToOff(d, sec, nsec, BitConverter.ToUInt32(d, ex + 28));
            int names = RvaToOff(d, sec, nsec, BitConverter.ToUInt32(d, ex + 32));
            int ords = RvaToOff(d, sec, nsec, BitConverter.ToUInt32(d, ex + 36));
            if (funcs < 0 || names < 0 || ords < 0) return 0;
            for (uint i = 0; i < nNames; i++) {
                int no = RvaToOff(d, sec, nsec, BitConverter.ToUInt32(d, names + (int)i * 4));
                if (no < 0) continue;
                int end = no; while (end < d.Length && d[end] != 0) end++;
                if (Encoding.ASCII.GetString(d, no, end - no) != fn) continue;
                ushort ord = BitConverter.ToUInt16(d, ords + (int)i * 2);
                uint rva = BitConverter.ToUInt32(d, funcs + ord * 4);
                forwarded = rva >= expRva && rva < expRva + expSize;
                return rva;
            }
        } catch { }
        return 0;
    }
}
'@
}

[void][DllPurgeNative]::EnableDebug()

# ---------------------------------------------------------------- policy
# Never touched at all (OS core, AV, the tool itself).
$ProtectedProcesses = @(
    'System','Idle','Registry','smss','csrss','wininit','services','lsass','winlogon',
    'MsMpEng','NisSrv','MsSense','SgrmBroker','Memory Compression','Secure System',
    'Gnyida.Service','Gnyida.Agent'
)
# Modules that are never unloaded, whatever their status.
$CoreModules = @('ntdll.dll','kernel32.dll','kernelbase.dll','win32u.dll','user32.dll','gdi32.dll',
                 'ucrtbase.dll','msvcrt.dll','wow64.dll','wow64cpu.dll','wow64win.dll','wow64base.dll')
# Processes that are unloaded from but never killed.
$NoKill = @('explorer','svchost','dwm','sihost','ctfmon','taskhostw','RuntimeBroker','fontdrvhost',
            'ShellExperienceHost','StartMenuExperienceHost','SearchHost','dllhost','conhost','powershell','pwsh')

$WinDir = $env:windir.TrimEnd('\')
$ModuleExt = '.dll','.ocx','.drv','.cpl','.ax','.acm','.winmd','.scr'
$AlwaysSafePrefixes = @(
    $BaseDir,
    "$WinDir\assembly\",                       # NGEN native images are unsigned by design
    "$env:ProgramFiles\WindowsApps\",          # AppX packages use their own signature format
    "$env:ProgramData\Microsoft\Windows Defender\",
    "$env:ProgramFiles\Windows Defender\"
) + $ExtraExclude
$WritableRegex = '\\temp\\|\\downloads\\|\\users\\public\\'

$script:SigCache = @{}
$script:PendingQuar = @{}
$script:Retry = @{}
$script:Queue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
$global:DllPurgeQueue = $script:Queue

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'), $Level, $Message
    Write-Host $line
    try {
        if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 20MB) {
            Move-Item $LogFile ($LogFile + '.' + (Get-Date -Format 'yyyyMMddHHmmss')) -Force
        }
        Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    } catch { }
}

function Get-DllVerdict {
    param([string]$Path)
    $r = [pscustomobject]@{ Bad = $false; Reason = ''; InWindows = $false }
    try {
        $fi = New-Object IO.FileInfo $Path
        if (-not $fi.Exists) { return $r }
        $key = '{0}|{1}|{2}' -f $Path.ToLowerInvariant(), $fi.LastWriteTimeUtc.Ticks, $fi.Length
        if ($script:SigCache.ContainsKey($key)) { return $script:SigCache[$key] }

        $lower = $Path.ToLowerInvariant()
        $r.InWindows = $lower.StartsWith($WinDir.ToLowerInvariant() + '\') -and -not $lower.StartsWith($WinDir.ToLowerInvariant() + '\temp\')
        if ($CoreModules -contains $fi.Name.ToLowerInvariant()) { $script:SigCache[$key] = $r; return $r }
        foreach ($p in $AlwaysSafePrefixes) {
            if ($p -and $lower.StartsWith($p.ToLowerInvariant())) { $script:SigCache[$key] = $r; return $r }
        }

        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $status = [string]$sig.Status
        if ($status -eq 'Valid') {
            if ($Paranoid -and $lower -match $WritableRegex) { $r.Bad = $true; $r.Reason = 'signed-but-in-writable-location' }
        }
        elseif ($r.InWindows -and -not $IncludeWindows) {
            if ($status -eq 'HashMismatch') { $r.Bad = $true; $r.Reason = 'OS-file-hash-mismatch (tampered)' }
        }
        else { $r.Bad = $true; $r.Reason = "signature:$status" }

        if ($script:SigCache.Count -gt 50000) { $script:SigCache.Clear() }
        $script:SigCache[$key] = $r
    } catch {
        # cannot be read/verified: outside the OS tree treat as hostile, inside it leave alone
        if (-not $r.InWindows) { $r.Bad = $true; $r.Reason = "unverifiable:$($_.Exception.Message)" }
    }
    return $r
}

function Invoke-Quarantine {
    param([string]$Path, [string]$Reason)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    if ($DryRun) { Write-Log "DRYRUN would quarantine $Path ($Reason)" 'DRY'; return }

    $hash = 'nohash'
    try { $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
    $name = Split-Path $Path -Leaf
    $dest = Join-Path $QuarDir ('{0}_{1}_{2}.quar' -f (Get-Date -Format 'yyyyMMdd_HHmmss'), $hash.Substring(0, [Math]::Min(8, $hash.Length)), $name)
    $how = ''

    try { Move-Item -LiteralPath $Path -Destination $dest -Force -ErrorAction Stop; $how = 'moved' } catch { }

    if (-not $how) {   # take ownership and retry
        & takeown.exe /F $Path /A 2>&1 | Out-Null
        & icacls.exe $Path /grant '*S-1-5-32-544:F' 2>&1 | Out-Null
        try { Move-Item -LiteralPath $Path -Destination $dest -Force -ErrorAction Stop; $how = 'moved-after-takeown' } catch { }
    }
    if (-not $how) {   # locked (still mapped): keep a copy, rename in place, delete at reboot
        try { Copy-Item -LiteralPath $Path -Destination $dest -Force -ErrorAction Stop } catch { }
        $renamed = "$Path.purged"
        try {
            Rename-Item -LiteralPath $Path -NewName ($name + '.purged') -Force -ErrorAction Stop
            $how = 'renamed-in-place'
            [void][DllPurgeNative]::ScheduleDelete($renamed)
        } catch {
            & icacls.exe $Path /deny '*S-1-1-0:(RX)' 2>&1 | Out-Null
            [void][DllPurgeNative]::ScheduleDelete($Path)
            $how = 'acl-denied+delete-on-reboot'
        }
    }
    Write-Log "QUARANTINED [$how] $Path ($Reason) sha256=$hash" 'ACT'
    try { Add-Content -LiteralPath $Manifest -Value ("{0}|{1}|{2}|{3}|{4}" -f (Get-Date -Format s), $Path, $dest, $hash, $Reason) -Encoding UTF8 } catch { }
}

function Stop-HostIfAllowed {
    param($Hit)
    if ($NoKill -contains $Hit.Name) { Write-Log "not killing shell/system host $($Hit.Name) PID $($Hit.Pid)" 'WARN'; return $false }
    try { Stop-Process -Id $Hit.Pid -Force -ErrorAction Stop; Write-Log "KILLED $($Hit.Name) PID $($Hit.Pid) (module would not unload)" 'ACT'; return $true }
    catch { Write-Log "kill failed for PID $($Hit.Pid): $($_.Exception.Message)" 'WARN'; return $false }
}

function Invoke-Hit {
    param($Hit)
    $v = Get-DllVerdict $Hit.Path
    if (-not $v.Bad) { return }
    Write-Log "HOSTILE module $($Hit.Path) in $($Hit.Name) PID $($Hit.Pid): $($v.Reason)" 'DET'
    if ($DryRun) { $script:PendingQuar[$Hit.Path] = $v; return }

    $res = [DllPurgeNative]::Unload($Hit.Pid, $Hit.Base)
    Write-Log "unload $($Hit.Name) PID $($Hit.Pid) $($Hit.Path) -> $res" 'ACT'
    if ($res -notlike 'unloaded*' -and $res -ne 'gone') {
        $killed = $false
        if ($KillOnFail) { $killed = Stop-HostIfAllowed $Hit }
        if (-not $killed) {
            $script:Retry["$($Hit.Pid):$($Hit.Base)"] = @{ Hit = $Hit; Next = (Get-Date).AddSeconds(30); Tries = 1 }
        }
    }
    $script:PendingQuar[$Hit.Path] = $v
}

function Invoke-Retries {
    $now = Get-Date
    foreach ($k in @($script:Retry.Keys)) {
        $e = $script:Retry[$k]
        if ($e.Next -gt $now) { continue }
        $hit = $e.Hit
        $res = [DllPurgeNative]::Unload($hit.Pid, $hit.Base)
        $e.Tries++
        Write-Log "retry $($e.Tries) unload $($hit.Name) PID $($hit.Pid) $($hit.Path) -> $res" 'ACT'
        if ($res -like 'unloaded*' -or $res -eq 'gone' -or $res -like 'open-failed*') { $script:Retry.Remove($k); continue }
        if ($e.Tries -ge 5) {
            if ($KillOnFail) { [void](Stop-HostIfAllowed $hit) }
            else { Write-Log "giving up on $($hit.Path) in PID $($hit.Pid); use -KillOnFail to terminate the host" 'WARN' }
            $script:Retry.Remove($k)
        } else { $e.Next = $now.AddSeconds(30) }
    }
}

function Complete-Quarantines {
    foreach ($p in @($script:PendingQuar.Keys)) {
        $v = $script:PendingQuar[$p]
        if ($v.InWindows -and -not $IncludeWindows) { Write-Log "OS-tree file left on disk (unloaded only): $p" 'WARN' }
        else { Invoke-Quarantine -Path $p -Reason $v.Reason }
        $script:PendingQuar.Remove($p)
    }
}

# ---------------------------------------------------------------- disk side
function Get-WritableRoots {
    $roots = New-Object System.Collections.Generic.List[string]
    Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
        foreach ($sub in 'AppData\Local\Temp','AppData\Roaming','AppData\LocalLow','Downloads','Desktop','Documents') {
            $p = Join-Path $_.FullName $sub
            if (Test-Path -LiteralPath $p) { $roots.Add($p) }
        }
    }
    foreach ($p in 'C:\Users\Public', "$WinDir\Temp", $env:ProgramData) { if (Test-Path -LiteralPath $p) { $roots.Add($p) } }
    return $roots
}

function Test-ModuleName { param([string]$p) return ($ModuleExt -contains [IO.Path]::GetExtension($p).ToLowerInvariant()) }

function Invoke-DiskCheck {
    param([string]$Path)
    if (-not (Test-ModuleName $Path)) { return }
    if ($Path.StartsWith($BaseDir, [StringComparison]::OrdinalIgnoreCase)) { return }
    $v = Get-DllVerdict $Path
    if ($v.Bad) {
        Write-Log "HOSTILE file on disk $Path : $($v.Reason)" 'DET'
        if (-not ($v.InWindows -and -not $IncludeWindows)) { Invoke-Quarantine -Path $Path -Reason $v.Reason }
    }
}

function Start-DiskSweep {
    Write-Log 'disk sweep of user-writable locations started'
    $n = 0
    foreach ($root in Get-WritableRoots) {
        Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $ModuleExt -contains $_.Extension.ToLowerInvariant() } |
            ForEach-Object { $n++; Invoke-DiskCheck $_.FullName }
    }
    Write-Log "disk sweep finished ($n module files checked)"
}

$script:Watchers = @()
function Start-Watchers {
    foreach ($root in Get-WritableRoots) {
        try {
            $w = New-Object IO.FileSystemWatcher $root
            $w.IncludeSubdirectories = $true
            $w.NotifyFilter = [IO.NotifyFilters]'FileName, LastWrite, CreationTime'
            $w.InternalBufferSize = 65536
            $act = { $p = $Event.SourceEventArgs.FullPath; if ($p) { [void]$global:DllPurgeQueue.Enqueue($p) } }
            Register-ObjectEvent $w Created -Action $act | Out-Null
            Register-ObjectEvent $w Renamed -Action $act | Out-Null
            Register-ObjectEvent $w Changed -Action $act | Out-Null
            $w.EnableRaisingEvents = $true
            $script:Watchers += $w
        } catch { Write-Log "watcher failed for ${root}: $($_.Exception.Message)" 'WARN' }
    }
    Write-Log "watching $($script:Watchers.Count) locations for new module files"
}

function Invoke-QueueDrain {
    $p = $null; $done = @{}
    while ($script:Queue.TryDequeue([ref]$p)) {
        if ($done.ContainsKey($p) -or -not (Test-ModuleName $p)) { continue }
        $done[$p] = $true
        # file may still be being written; wait briefly until it can be opened
        for ($i = 0; $i -lt 10; $i++) {
            try { $fs = [IO.File]::Open($p, 'Open', 'Read', 'ReadWrite,Delete'); $fs.Dispose(); break }
            catch { Start-Sleep -Milliseconds 200 }
        }
        Invoke-DiskCheck $p
    }
}

# ---------------------------------------------------------------- main
Write-Log ("DllPurge started. DryRun={0} Paranoid={1} IncludeWindows={2} KillOnFail={3} Interval={4}ms PID={5}" -f $DryRun, $Paranoid, $IncludeWindows, $KillOnFail, $IntervalMs, $PID)

if (-not $NoDiskSweep) { Start-Watchers; Start-DiskSweep }

try {
    while ($true) {
        try {
            $hits = [DllPurgeNative]::NewModules($ProtectedProcesses, $PID)
            foreach ($h in $hits) { Invoke-Hit $h }
            Invoke-Retries
            Complete-Quarantines
            if (-not $NoDiskSweep) { Invoke-QueueDrain }
        } catch { Write-Log "cycle error: $($_.Exception.Message)" 'ERROR' }
        Start-Sleep -Milliseconds $IntervalMs
    }
}
finally {
    foreach ($w in $script:Watchers) { $w.EnableRaisingEvents = $false; $w.Dispose() }
    Get-EventSubscriber -ErrorAction SilentlyContinue | Unregister-Event -ErrorAction SilentlyContinue
    Write-Log 'DllPurge stopped.'
}
