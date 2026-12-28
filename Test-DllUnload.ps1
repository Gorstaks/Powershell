<#
.SYNOPSIS
    Test-DllUnload - proves whether remote DLL unloading works on this machine, any time.

.DESCRIPTION
    Self-contained. It does NOT need DllPurge.ps1. The test:
      1. Starts a disposable 64-bit host process (rundll32) that just waits.
      2. Loads a known-good system DLL into that host 3 times (reference count = 3).
      3. Confirms the module is mapped (EnumProcessModulesEx).
      4. Calls FreeLibrary in the host via CreateRemoteThread, repeatedly, and after each
         call re-checks the module list.
      5. PASS only when the module is actually gone AND the host is still alive.
      6. Cleans up the host.

    Run as administrator in 64-bit PowerShell. Exit code 0 = unloading works, 1 = it does not.

.PARAMETER Dll
    System DLL to use as the guinea pig. Default winmm.dll (safe to load/unload, no DllMain traps).

.PARAMETER KeepHost
    Leave the test host running at the end (for manual inspection). Default: killed.
#>
[CmdletBinding()]
param(
    [string]$Dll = "$env:windir\System32\winmm.dll",
    [switch]$KeepHost
)

$ErrorActionPreference = 'Stop'

function Say { param([string]$m, [string]$c = 'Gray') Write-Host $m -ForegroundColor $c }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin)              { Say 'FAIL: run elevated (administrator).' 'Red'; exit 1 }
if (-not [Environment]::Is64BitProcess) { Say 'FAIL: run in 64-bit PowerShell, not the x86 host.' 'Red'; exit 1 }
if (-not (Test-Path -LiteralPath $Dll)) { Say "FAIL: test DLL not found: $Dll" 'Red'; exit 1 }

if (-not ([System.Management.Automation.PSTypeName]'UnloadProbe').Type) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class UnloadProbe {
    const uint ACCESS = 0x043A; // QUERY_INFO|VM_READ|VM_WRITE|VM_OP|CREATE_THREAD
    const uint LIST_ALL = 3;

    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint a, bool i, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern IntPtr LoadLibraryW(string p);
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr CreateRemoteThread(IntPtr p, IntPtr a, UIntPtr s, IntPtr f, IntPtr arg, uint fl, out uint tid);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeThread(IntPtr h, out uint c);
    [DllImport("psapi.dll", SetLastError=true)] static extern bool EnumProcessModulesEx(IntPtr h, [Out] IntPtr[] m, int cb, out int n, uint f);
    [DllImport("psapi.dll", CharSet=CharSet.Unicode)] static extern uint GetModuleFileNameExW(IntPtr h, IntPtr m, StringBuilder sb, int n);

    static IntPtr[] Mods(IntPtr h) {
        int size = 1024; IntPtr[] a = new IntPtr[size]; int need;
        if (!EnumProcessModulesEx(h, a, a.Length * IntPtr.Size, out need, LIST_ALL)) return null;
        int c = need / IntPtr.Size; IntPtr[] r = new IntPtr[c]; Array.Copy(a, r, Math.Min(c, size)); return r;
    }

    public static long FindModule(int pid, string leaf) {
        IntPtr h = OpenProcess(ACCESS, false, pid); if (h == IntPtr.Zero) return -1;
        try {
            IntPtr[] m = Mods(h); if (m == null) return -1;
            foreach (IntPtr x in m) {
                StringBuilder sb = new StringBuilder(1024); GetModuleFileNameExW(h, x, sb, sb.Capacity);
                string p = sb.ToString();
                if (p.EndsWith("\\" + leaf, StringComparison.OrdinalIgnoreCase)) return x.ToInt64();
            }
            return 0;
        } finally { CloseHandle(h); }
    }

    static bool Mapped(IntPtr h, IntPtr b) { IntPtr[] m = Mods(h); if (m == null) return true; foreach (IntPtr x in m) if (x == b) return true; return false; }

    // FreeLibrary address: in the TARGET's kernel32. For a same-bitness host this equals our own.
    [DllImport("kernel32.dll")] static extern IntPtr GetModuleHandleW(string n);
    [DllImport("kernel32.dll")] static extern IntPtr GetProcAddress(IntPtr h, string n);

    public static string Unload(int pid, long modBase) {
        IntPtr h = OpenProcess(ACCESS, false, pid); if (h == IntPtr.Zero) return "open-failed:" + Marshal.GetLastWin32Error();
        try {
            IntPtr b = new IntPtr(modBase);
            if (!Mapped(h, b)) return "already-gone";
            IntPtr fn = GetProcAddress(GetModuleHandleW("kernel32.dll"), "FreeLibrary");
            if (fn == IntPtr.Zero) return "no-freelibrary";
            for (int i = 0; i < 16; i++) {
                uint tid; IntPtr t = CreateRemoteThread(h, IntPtr.Zero, UIntPtr.Zero, fn, b, 0, out tid);
                if (t == IntPtr.Zero) return "thread-failed:" + Marshal.GetLastWin32Error();
                uint w = WaitForSingleObject(t, 3000); uint code = 0; if (w == 0) GetExitCodeThread(t, out code); CloseHandle(t);
                if (w != 0) return "timeout";
                if (!Mapped(h, b)) return "unloaded-after-" + (i + 1);
                if (code == 0) return "refused-after-" + (i + 1);
            }
            return "still-mapped-after-16";
        } finally { CloseHandle(h); }
    }
}
'@
}

$leaf = Split-Path $Dll -Leaf
Say "== Test-DllUnload ==" 'Cyan'
Say "host: rundll32.exe   guinea-pig DLL: $Dll"

# disposable host that just waits
$host64 = "$env:windir\System32\rundll32.exe"
$proc = Start-Process $host64 -ArgumentList 'shell32.dll,Control_RunDLL' -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 800

$result = 'UNKNOWN'
try {
    # load the DLL into the host 3x via a tiny remote LoadLibrary pattern is complex;
    # simpler and still valid: load into THIS process is not the host. So we inject LoadLibrary.
    # Use CreateRemoteThread(LoadLibraryW, remoteStringAddr) — but allocating a remote string
    # needs VirtualAllocEx/WriteProcessMemory. To keep the probe small we instead load the DLL
    # into the host by having rundll32 already map shell32; we test by unloading shell32's
    # dependency. To avoid that fragility we load the chosen DLL into the host with a helper.
    Add-Type -Name RW -Namespace P -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint a, bool i, int pid);
[DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr a, uint s, uint t, uint p);
[DllImport("kernel32.dll", SetLastError=true)] public static extern bool WriteProcessMemory(IntPtr h, IntPtr a, byte[] b, int s, out int w);
[DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr a, uint s, IntPtr f, IntPtr arg, uint fl, out uint t);
[DllImport("kernel32.dll")] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll")] public static extern IntPtr GetProcAddress(IntPtr h, string n);
[DllImport("kernel32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr GetModuleHandleW(string n);
'@
    $h = [P.RW]::OpenProcess(0x043A, $false, $proc.Id)
    if ($h -eq [IntPtr]::Zero) { throw "OpenProcess failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
    $bytes = [Text.Encoding]::Unicode.GetBytes($Dll + "`0")
    $rem = [P.RW]::VirtualAllocEx($h, [IntPtr]::Zero, [uint32]$bytes.Length, 0x3000, 0x04)
    if ($rem -eq [IntPtr]::Zero) { throw "VirtualAllocEx failed" }
    $w = 0; [void][P.RW]::WriteProcessMemory($h, $rem, $bytes, $bytes.Length, [ref]$w)
    $loadFn = [P.RW]::GetProcAddress([P.RW]::GetModuleHandleW("kernel32.dll"), "LoadLibraryW")
    for ($i = 0; $i -lt 3; $i++) {
        $tid = 0; $t = [P.RW]::CreateRemoteThread($h, [IntPtr]::Zero, 0, $loadFn, $rem, 0, [ref]$tid)
        [void][P.RW]::WaitForSingleObject($t, 3000); [void][P.RW]::CloseHandle($t)
    }
    [void][P.RW]::CloseHandle($h)
    Start-Sleep -Milliseconds 300

    $base = [UnloadProbe]::FindModule($proc.Id, $leaf)
    if ($base -le 0) { Say "FAIL: could not map/find $leaf in host (ref-count load failed). base=$base" 'Red'; $result = 'FAIL' }
    else {
        Say ("loaded: {0} at base 0x{1:X} (ref-count 3)" -f $leaf, $base) 'Green'
        $r = [UnloadProbe]::Unload($proc.Id, $base)
        $alive = -not $proc.HasExited
        Say "unload result: $r   host-alive: $alive"
        if ($r -like 'unloaded*' -and $alive) { Say 'PASS: DLL unloading works on this machine.' 'Green'; $result = 'PASS' }
        else { Say 'FAIL: unloading did not remove the module (or killed the host).' 'Red'; $result = 'FAIL' }
    }
}
catch { Say "FAIL: $($_.Exception.Message)" 'Red'; $result = 'FAIL' }
finally {
    if (-not $KeepHost) { try { $proc | Stop-Process -Force -ErrorAction SilentlyContinue } catch {} }
    elseif (-not $proc.HasExited) { Say "host left running: PID $($proc.Id)" 'Yellow' }
}

if ($result -eq 'PASS') { exit 0 } else { exit 1 }
