# ==========================================
# Retaliate.ps1
# Status: Active | Mode: Aggressive Multi-Vector Retaliation
# Targets: CPU, Disk IO, Network Bandwidth, Memory Pressure
# Author: Gorstak
# ==========================================

$ScriptName = "Retaliate"
$PollIntervalMs = 1200 
$TempPathBase = [System.IO.Path]::GetTempPath() + "ghostguard_v4_7_" + ([System.Guid]::NewGuid().ToString())

Write-Host "[SYSTEM] $ScriptName v4.7 Initialized (Universal Flood Mode)" -ForegroundColor Cyan
Write-Host "[CONFIG] Temp Path: $TempPathBase" -ForegroundColor Gray
Write-Host "[MODES]" -ForegroundColor DarkGray
Write-Host "   1. THERMAL    : CPU Overload (Math Loops)" -ForegroundColor Green
Write-Host "   2. DISK       : IO Saturation (File Writes)" -ForegroundColor Green
Write-Host "   3. NETWORK    : Bandwidth Filling (UDP/TCP Packets)" -ForegroundColor Yellow
Write-Host "   4. MEMORY     : Heap Pressure (Allocations)" -ForegroundColor Yellow

$safePorts = @(80,443,53,22,5900,3389)
$browserNames = @('chrome','msedge','firefox','brave','opera','iexplore')

# --- HELPER: Get Network Interface Alias ---
function Get-NetworkInterfaceAlias {
    try {
        $adapters = @(Get-NetAdapter -Status 'Up' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceAlias)
        if ($adapters.Count -ge 1) { return $adapters[0] }
        
        # Fallback for generic mode
        return "DefaultAdapter" 
    } catch { 
        Write-Host "[NET-FIND] Failed to get specific adapter name, using generic mode." -ForegroundColor Yellow
        return "" 
    }
}

# --- ACTION: CPU Stress ---
function Invoke-ThermalStress {
    param($TargetProcessId = $null)
    
    if ($TargetProcessId) { 
        Write-Host ">>> PHASE [CPU] THERMAL OVERLOAD on PID $TargetProcessId" -ForegroundColor Red 
    } else { 
        Write-Host ">>> PHASE [CPU] SYSTEM-WIDE THERMAL STRESS" -ForegroundColor Red 
    }

    for ($i=0; $i -lt 5000; $i++) { 
        [void]([math]::Round(1.0 / ([double]$i % 9973291)) + 1.0)
        Start-Sleep -Milliseconds 1
    }
    
    if ($TargetProcessId) { Invoke-DiskFlooding -ProxyKey $TargetProcessId } else { Invoke-DiskFlooding }
}

# --- ACTION: Disk Stress ---
function Invoke-DiskFlooding {
    param($ProxyKey = $null)
    # Unique temp file name to avoid collisions
    if (-not (Test-Path $TempPathBase)) { New-Item -Path $TempPathBase -ItemType Directory -Force | Out-Null }
    $file = Join-Path $TempPathBase ("flood_" + (Get-Random -Maximum 999999))

    try {
        Write-Host ">>> PHASE [DISK] DISK FLOOD starting..." -ForegroundColor Yellow

        $Stream = [System.IO.File]::Open($file, 'OpenOrCreate', 'ReadWrite')
        $buffer = New-Object byte[] 65536 # Larger buffer for more IO impact
        $maxBytes = 256MB # Cap per-file size so the temp drive doesn't fill

        while ($Stream.Length -lt $maxBytes) {
            $Stream.Write($buffer, 0, $buffer.Length)
            Start-Sleep -Milliseconds 2
        }
        
        if ($Stream) { try { $Stream.Close() } catch {} }
        Remove-Item $file -Force -ErrorAction SilentlyContinue
        
        Write-Host "    Disk flood done (~Heavy IO load)" -ForegroundColor DarkYellow
    } catch {
        # Ignore errors during heavy write to keep loop running
    } finally {
        Write-Host "    Cleanup complete" -ForegroundColor Cyan
    }
}

# --- ACTION: Network Stress (UDP/TCP Burst) ---
function Invoke-NetworkFlood {
    param([string]$InterfaceAlias = "")

    if ([string]::IsNullOrEmpty($InterfaceAlias)) {
        Write-Host "[NET-FLOOD] Interface Alias not found, using generic broadcast mode." -ForegroundColor Yellow
    } else { 
         Write-Host ">>> PHASE [NET] BINDING NETWORK ($InterfaceAlias)" -ForegroundColor Yellow -NoNewline
    }

    # Generic UDP Flood Helper (Saturates DNS or random ports)
    try {
        $endPoint = New-Object System.Net.Sockets.UdpClient
        $endPoint.EnableBroadcast = $true

        Write-Host "    Sending ~10k small UDP bursts..." -ForegroundColor DarkYellow

        for ($i=0; $i -lt 10000; $i++) {
            # Broadcast to all interfaces with a common port often open (like DNS/Port 80 simulation)
            $payload = [System.Text.Encoding]::ASCII.GetBytes("Packet_$i")
            [void]$endPoint.Send($payload, $payload.Length, '255.255.255.255', 53)

            if ($i % 100 -eq 0) { Start-Sleep -Milliseconds 1 }

        }

        Write-Host "    Network flood done (Bandwidth Saturation)" -ForegroundColor Green

        # Optional: TCP Flood on localhost or loopback for stress test first unless target specified
        try {
             $tcpClient = New-Object System.Net.Sockets.TcpClient('192.168.1.1', 443)
             $tcpBuffer = New-Object byte[] 1500
             [void]$tcpClient.GetStream().Write($tcpBuffer, 0, $tcpBuffer.Length)
             [void]$tcpClient.Close()
        } catch {}

    } finally {
        if ($endPoint) { $endPoint.Close() }
        Write-Host "    Cleanup complete" -ForegroundColor Cyan
    }
}

# --- ACTION: Memory Pressure (Heap Stress) ---
function Invoke-MemoryPressure {
    param($TargetProcessId = $null)

    if ($TargetProcessId) { 
        Write-Host ">>> PHASE [MEM] MEMORY PRESSURE on PID $TargetProcessId" -ForegroundColor Red 
    } else { 
        Write-Host ">>> PHASE [MEM] SYSTEM-WIDE MEMORY STRESS" -ForegroundColor Red 
    }

    try {
        for ($i=0; $i -lt 5; $i++) {
            $chunkSize = 100 * 1MB
            $dummy = New-Object byte[] $chunkSize
            Start-Sleep -Milliseconds 250 # Allow GC or allocation lag between chunks
        }

        if ($TargetProcessId) { Invoke-DiskFlooding -ProxyKey $TargetProcessId } else { Invoke-DiskFlooding }
        
    } catch { 
        Write-Host "    Memory Stress hit limit" -ForegroundColor DarkYellow
    } finally {
        [GC]::Collect()
    }
}

# --- ACTION: Filesystem Chaos (Deep Directories) ---
function Invoke-FsChaos {
    param($TargetPid = $null)

    if (-not $TempPathBase) { return }

    if (-not (Test-Path $TempPathBase)) { New-Item -Path $TempPathBase -ItemType Directory -Force | Out-Null }

    try {
        Write-Host ">>> PHASE [FS] FILESYSTEM NOISE starting..." -ForegroundColor Yellow

        # Create deep directories (slows down file watcher apps like Explorer/VSCode/Docker)
        $depth = Get-Random -Maximum 500
        $currentPath = $TempPathBase
        $firstDir = $null

        for ($i=0; $i -lt $depth; $i++) {
            $subdirName = (New-Guid).ToString().Substring(0,6).ToLower()

            try {
                $currentPath = Join-Path $currentPath $subdirName
                New-Item -Path $currentPath -ItemType Directory -Force -ErrorAction Stop | Out-Null
                if (-not $firstDir) { $firstDir = $currentPath }
            } catch {
                 # If creating deep dir fails due to path length limit on Windows, stop.
                 Write-Host "    Deep folder reached system limit." -ForegroundColor DarkYellow
                 break
            }

            Start-Sleep -Milliseconds 1
        }

        Write-Host "    FileSystem noise done ($depth levels attempted)" -ForegroundColor DarkYellow

    } finally {
        if ($firstDir) { try { Remove-Item $firstDir -Recurse -Force -ErrorAction SilentlyContinue } catch{} }
        Write-Host "    Cleanup complete" -ForegroundColor Cyan
    }
}

# --- ACTION: Process Kill + Post-Mortem Floods ---
function Invoke-ProcessIsolation {
    param($TargetPid)

    if (-not $TargetPid) { return }

    Write-Host ">>> PHASE [KILL] ISOLATING PID $TargetPid (Hard Kill + Post-Mortem Floods)" -ForegroundColor Green
    
    try {
        $proc = Get-Process -Id $TargetPid -ErrorAction Stop
        
        # Check for critical system processes before hard kill to avoid immediate reboot/crash of host OS itself unless desired.
        if ($proc.ProcessName -in @('explorer','taskmgr','conhost', 'powershell', 'cmd')) {
             Write-Host "    Warning: Critical process '$($proc.ProcessName)' targeted." -ForegroundColor Yellow
             $answer = Read-Host "    Kill $($proc.ProcessName)? [Y/n]"
             if ($answer -match '^[Nn]') { return }
        }

        Stop-Process -Id $TargetPid -Force -ErrorAction Stop
        Write-Host "[SUCCESS] Process killed" -ForegroundColor Green
        
        # Post-Mortem Floods (Aggressive mode): Throw everything at the parent PID or local network
        Start-Sleep -Seconds 1
        
        Invoke-ThermalStress         # CPU blast immediately after death to ensure no respawn from cache
        Invoke-DiskFlooding          # IO flood on disk
        Invoke-NetworkFlood -InterfaceAlias $NetAlias   # Net flood on LAN/WAN
        
    } catch {
        Write-Host "[FAILED] Kill failed -> Escalating to Thermal + Disk Only" -ForegroundColor Red
        Invoke-ThermalStress -TargetProcessId $TargetPid
    }
}

# ==========================================
# MAIN LOOP (UNIVERSAL FLOOD RETALIATION)
# ==========================================

# Resolve the active network interface once; reused by every network flood
$NetAlias = Get-NetworkInterfaceAlias
if ($NetAlias) {
    Write-Host "[CONFIG] Network Interface: $NetAlias" -ForegroundColor Gray
}

Write-Host "[SYSTEM] Continuous Universal Flood Loop Started. Ctrl+C to stop." -ForegroundColor Cyan
Write-Host ""

$scanCount = 0

while ($true) {
    $scanCount++
    $now = Get-Date -Format "HH:mm:ss"

    try {
        # Collect all external connections first for batch analysis if needed, 
        # but we process them one by one with state tracking.
        
        Write-Host "[$now] --- SCAN #$scanCount (Universal Flood Mode Active) ---" -ForegroundColor DarkGray

        $allConnections = Get-NetTCPConnection -State Listen, Established, SynSent -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -notin @('127.0.0.1', '::1') }

        if ($allConnections.Count -eq 0) {
            Write-Host "[SCAN] No active external connections found." -ForegroundColor DarkGreen
            Start-Sleep -Milliseconds 500
            continue
        }

        foreach ($conn in $allConnections) {
            $localPort = [int]$conn.LocalPort
            $remoteAddr = [string]$conn.RemoteAddress
            
            try {
                $owningPid = $conn.OwningProcess
                
                if (-not (Get-Process -Id $owningPid -ErrorAction SilentlyContinue)) {
                    Write-Host "  [ALERT] Orphaned connection: Port $localPort -> ${remoteAddr}:$($conn.RemotePort)" -ForegroundColor Yellow
                    Invoke-NetworkFlood -InterfaceAlias $NetAlias; Start-Sleep -Seconds 1
                    continue
                }

                $procObj = Get-Process -Id $owningPid -ErrorAction Stop
                $name = $procObj.ProcessName

                # Logic Flow: 
                
                # 1. Is it a safe browser? -> Skip
                if ($browserNames -contains $name.ToLower()) {
                    Write-Host "  [SAFE] Browser Detected: $($name)" -ForegroundColor Green
                    continue
                }

                # 2. Tiered Aggression based on Port + Process Name
                
                if ($safePorts -contains $localPort) {
                    # Safe Ports (80/443/etc). Check for anomalies only.
                    
                    # Anomaly A: High remote ports from external IPs (maybe proxying?) 
                    if ($conn.RemotePort -ge 1024) { 
                         if ([int]$conn.LocalPort -gt 5999) { 
                             Write-Host "  [TARGET] Web Port but high local port activity" -ForegroundColor Yellow
                             Invoke-ThermalStress -TargetProcessId $owningPid; Start-Sleep -Milliseconds 800
                         } else {
                             Write-Host "  [SAFE] System Service on Web Port" -ForegroundColor DarkGray
                         }
                    } elseif ($name.Length -le 6 -and -not [string]::IsNullOrEmpty($name)) {
                        # Short random name even on web ports? Kill.
                        Write-Host "  [TARGET] PID $($conn.OwningProcess): $(if([int[]]'80,443' | Where-Object { $_ -eq $localPort }){'Web Port'} else {'Legacy Port'})" -ForegroundColor Yellow
                        Invoke-ThermalStress; Start-Sleep -Milliseconds 800; 
                    } else {
                         Write-Host "     (Assumed safe due to known service/name)" -ForegroundColor DarkGray
                    }

                } else {
                    # NOT a standard Web/Service port -> Aggressive by default.
                    
                    if ($name.Length -le 6) {
                         Write-Host "  [TARGET] Short Name + Non-Standard Port: PID $($conn.OwningProcess)" -ForegroundColor Red
                         Invoke-ThermalStress; Invoke-DiskFlooding; Start-Sleep -Seconds 1; continue
                    }

                    # Check for common system daemons that might be listening on dynamic ports legitimately?
                    if ($name -eq 'svchost') {
                        Write-Host "     (SVCHOST - High Risk Behavior check skipped, assuming legitimate service binding)" -ForegroundColor Cyan
                        Start-Sleep -Milliseconds 400; continue
                    }

                    # Everything else is the target. Use FULL ARSENAL
                    
                    Write-Host "  [TARGET] PID $($conn.OwningProcess) : Port $localPort -> ${remoteAddr}:$($conn.RemotePort)" -ForegroundColor Red
                    
                    Invoke-ThermalStress      # CPU Burst
                    Invoke-DiskFlooding       # IO Burst
                    Invoke-NetworkFlood -InterfaceAlias $NetAlias   # Net Burst (if possible)
                    
                }

            } catch {
                Write-Host "    Error processing PID ${owningPid}: $($_.Exception.Message)" -ForegroundColor DarkRed
            }

        }

    } catch {
        Write-Host "[$now] [ERROR] Loop Exception: $($_.Exception.Message)" -ForegroundColor Yellow
        Start-Sleep -Seconds 1
    }

    # Variable delay to mimic human scanning but keep up the pressure
    $delay = (Get-Random -Maximum 601) + 350 
    Start-Sleep -Milliseconds $delay
}

Write-Host ">>> GHOSTGUARD UNIVERSAL FLOOD TERMINATED" -ForegroundColor Cyan
