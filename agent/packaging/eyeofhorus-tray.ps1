# Eyeofhorus agent tray (Windows system tray / right status bar).
#
# The Horus logo is always present in the tray while this runs in the
# user session, with a status dot on the logo itself:
#   green dot  = Protected   (agent reachable, no alerts)
#   amber dot  = Attention   (isolated / stale signatures / not
#                             enrolled / heartbeat failing / detections)
#   red dot    = Offline     (agent status service unreachable)
# Hover shows the real state; a left click opens a clean status
# popover (logo header, big Protected/Attention/Offline, device,
# last heartbeat/scan, agent version, alerts) with Scan now / Open
# console / View alerts wired to the agent's real loopback API
# (http://127.0.0.1:8917/api/status, POST /api/scan). Buttons disable
# honestly when the agent or console URL is unavailable.
#
# Starts at every logon (HKLM Run written by the installer / console
# Deploy Agent; this script also self-heals the per-user HKCU Run
# entry). It cannot stop or uninstall the agent (tamper lock: console
# only) and offers no such menu. Closing the tray icon leaves the
# agent service running.
#
# Note: Windows itself decides whether a tray icon sits on the bar or
# in the overflow (^) area; no supported API can force promotion.
# Users can pin it via Settings > Personalization > Taskbar > Other
# system tray icons > Eyeofhorus Agent. The icon is always present
# either way -- this app never hides it.
#
# HONEST STATUS: inspected on Linux, NOT live-tested on real Windows;
# unsigned.
param([int]$StatusPort = 8917)
$ErrorActionPreference = "SilentlyContinue"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

# Single instance per user session.
$script:mutex = New-Object System.Threading.Mutex($false, "EyeOfHorusAgentTray")
if (-not $script:mutex.WaitOne(0, $false)) { exit 0 }

$script:base = "http://127.0.0.1:$StatusPort"
$script:iconDir = Join-Path $PSScriptRoot "icons"
$script:state = "offline"          # protected | attention | offline
$script:status = $null             # last real /api/status payload
$script:lastBalloonState = ""

function Get-TrayIcon([string]$state) {
    # Real Horus logo .ico per state (generated from the logo SVG
    # geometry by scripts/generate-icons.mjs, shipped in icons\).
    foreach ($name in @("eyeofhorus-$state.ico", "eyeofhorus.ico")) {
        $path = Join-Path $script:iconDir $name
        if (Test-Path $path) {
            try { return New-Object System.Drawing.Icon($path) } catch { }
        }
    }
    # Only if the icon files are missing entirely (broken install).
    return [System.Drawing.SystemIcons]::Shield
}
function Get-LogoImage {
    foreach ($name in @("eyeofhorus-$($script:state).png", "eyeofhorus.png")) {
        $path = Join-Path $script:iconDir $name
        if (Test-Path $path) {
            try { return [System.Drawing.Image]::FromFile($path) } catch { }
        }
    }
    return $null
}
function Format-Time($value) {
    if (-not $value) { return "never" }
    try {
        $dt = [DateTime]::Parse([string]$value).ToLocalTime()
        return $dt.ToString("yyyy-MM-dd HH:mm")
    } catch { return [string]$value }
}
function Get-StateLabel([string]$state) {
    switch ($state) {
        "protected" { return "Protected" }
        "attention" { return "Attention" }
        default     { return "Offline" }
    }
}
function Get-StateColor([string]$state) {
    switch ($state) {
        "protected" { return [System.Drawing.Color]::FromArgb(22, 163, 74) }
        "attention" { return [System.Drawing.Color]::FromArgb(217, 119, 6) }
        default     { return [System.Drawing.Color]::FromArgb(220, 38, 38) }
    }
}

# --- Autostart self-heal (per-user; installer writes HKLM Run) ------
try {
    $runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    $cmd = 'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "' +
           (Join-Path $PSScriptRoot "eyeofhorus-tray.ps1") + '"'
    if ((Get-ItemProperty -Path $runKey -Name "EyeOfHorusAgentTray" -ErrorAction SilentlyContinue).EyeOfHorusAgentTray -ne $cmd) {
        New-ItemProperty -Path $runKey -Name "EyeOfHorusAgentTray" -Value $cmd -PropertyType String -Force | Out-Null
    }
} catch { }

# --- Tray icon --------------------------------------------------------
$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = Get-TrayIcon "offline"
$notify.Text = "Eye of Horus - Offline (agent unreachable)"
$notify.Visible = $true

# --- Clean status popover ---------------------------------------------
$form = New-Object System.Windows.Forms.Form
$form.Text = "Eye of Horus Agent"
$form.Size = New-Object System.Drawing.Size(372, 520)
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedSingle
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.ShowInTaskbar = $false
$form.TopMost = $true
$form.BackColor = [System.Drawing.Color]::FromArgb(11, 15, 25)
$form.ForeColor = [System.Drawing.Color]::FromArgb(241, 245, 249)
$form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
try { $form.Icon = Get-TrayIcon "protected" } catch { }

$logoBox = New-Object System.Windows.Forms.PictureBox
$logoBox.Location = New-Object System.Drawing.Point(20, 18)
$logoBox.Size = New-Object System.Drawing.Size(56, 56)
$logoBox.SizeMode = [System.Windows.Forms.PictureBoxSizeMode]::Zoom
$form.Controls.Add($logoBox)

$title = New-Object System.Windows.Forms.Label
$title.Text = "EYE OF HORUS"
$title.Font = New-Object System.Drawing.Font("Segoe UI", 15, [System.Drawing.FontStyle]::Bold)
$title.Location = New-Object System.Drawing.Point(88, 22)
$title.AutoSize = $true
$form.Controls.Add($title)

$subtitle = New-Object System.Windows.Forms.Label
$subtitle.Text = "Endpoint agent"
$subtitle.Font = New-Object System.Drawing.Font("Segoe UI", 9)
$subtitle.ForeColor = [System.Drawing.Color]::FromArgb(148, 163, 184)
$subtitle.Location = New-Object System.Drawing.Point(90, 52)
$subtitle.AutoSize = $true
$form.Controls.Add($subtitle)

$bigState = New-Object System.Windows.Forms.Label
$bigState.Text = "Offline"
$bigState.Font = New-Object System.Drawing.Font("Segoe UI", 26, [System.Drawing.FontStyle]::Bold)
$bigState.Location = New-Object System.Drawing.Point(20, 92)
$bigState.AutoSize = $true
$form.Controls.Add($bigState)

$detail = New-Object System.Windows.Forms.Label
$detail.Font = New-Object System.Drawing.Font("Segoe UI", 10)
$detail.Location = New-Object System.Drawing.Point(22, 148)
$detail.Size = New-Object System.Drawing.Size(328, 132)
$form.Controls.Add($detail)

$alertsLabel = New-Object System.Windows.Forms.Label
$alertsLabel.Text = "Alerts"
$alertsLabel.Font = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Bold)
$alertsLabel.Location = New-Object System.Drawing.Point(22, 286)
$alertsLabel.AutoSize = $true
$form.Controls.Add($alertsLabel)

$alertsBox = New-Object System.Windows.Forms.Label
$alertsBox.Font = New-Object System.Drawing.Font("Segoe UI", 9.5)
$alertsBox.ForeColor = [System.Drawing.Color]::FromArgb(252, 211, 77)
$alertsBox.Location = New-Object System.Drawing.Point(22, 310)
$alertsBox.Size = New-Object System.Drawing.Size(328, 92)
$form.Controls.Add($alertsBox)

function New-ActionButton([string]$text, [int]$x, [int]$y, [int]$w) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text
    $b.Location = New-Object System.Drawing.Point($x, $y)
    $b.Size = New-Object System.Drawing.Size($w, 34)
    $b.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $b.BackColor = [System.Drawing.Color]::FromArgb(30, 41, 59)
    $b.ForeColor = [System.Drawing.Color]::FromArgb(241, 245, 249)
    $form.Controls.Add($b)
    return $b
}
$scanBtn    = New-ActionButton "Scan now"     20  412 104
$consoleBtn = New-ActionButton "Open console" 132 412 110
$alertsBtn  = New-ActionButton "View alerts"  250 412 102
$refreshBtn = New-ActionButton "Refresh"      20  456 104
$statusBtn  = New-ActionButton "Agent status" 132 456 110
$closeBtn   = New-ActionButton "Close"        250 456 102

function Open-Console {
    $url = $null
    if ($script:status) { $url = [string]$script:status.consoleUrl }
    if (-not $url -and $script:status) { $url = [string]$script:status.server }
    if ($url -match '^https?://') { Start-Process $url }
}
function Start-Scan {
    $scanBtn.Enabled = $false
    try {
        Invoke-RestMethod -Method Post -Uri "$script:base/api/scan" -TimeoutSec 10 -Headers @{'X-Eyeofhorus-Status'='1'} | Out-Null
        $notify.ShowBalloonTip(5000, "Eye of Horus", "Scan started; results go to the console.",
            [System.Windows.Forms.ToolTipIcon]::Info)
    } catch {
        $notify.ShowBalloonTip(5000, "Eye of Horus", "Agent status service unreachable.",
            [System.Windows.Forms.ToolTipIcon]::Warning)
    }
    Update-Status
}
$scanBtn.add_Click({ Start-Scan })
$consoleBtn.add_Click({ Open-Console })
$alertsBtn.add_Click({ Open-Console })
$refreshBtn.add_Click({ Update-Status })
$statusBtn.add_Click({ Start-Process "$script:base/" })
$closeBtn.add_Click({ $form.Hide() })
$form.add_Deactivate({ $form.Hide() })
$form.KeyPreview = $true
$form.add_KeyDown({ if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $form.Hide() } })

function Update-Popover {
    $logoBox.Image = Get-LogoImage
    $bigState.Text = Get-StateLabel $script:state
    $bigState.ForeColor = Get-StateColor $script:state
    $s = $script:status
    if (-not $s) {
        $detail.Text = "Device: $env:COMPUTERNAME`r`n" +
            "Agent status service is unreachable.`r`n" +
            "The agent may be stopped or still starting."
        $alertsBox.Text = "No status available while offline."
        $alertsBox.ForeColor = [System.Drawing.Color]::FromArgb(252, 211, 77)
        $scanBtn.Enabled = $false
        $consoleBtn.Enabled = $false
        $alertsBtn.Enabled = $false
        $statusBtn.Enabled = $false
        return
    }
    $lastScan = "never"
    if ($s.lastScan -and $s.lastScan.finishedAt) {
        $lastScan = "$(Format-Time $s.lastScan.finishedAt) ($($s.lastScan.filesScanned) files, $($s.lastScan.detections) detection(s))"
    }
    $detail.Text = "Device: $($s.hostname)`r`n" +
        "OS: $($s.os)`r`n" +
        "Agent version: $($s.version)`r`n" +
        "Last heartbeat: $(Format-Time $s.lastHeartbeatAt)`r`n" +
        "Last scan: $lastScan`r`n" +
        "Signatures updated: $(Format-Time $s.signatures.updatedAt)"
    $alertList = @($s.alerts | Where-Object { $_ -and $_.message })
    if ($alertList.Count -gt 0) {
        $alertsBox.Text = ($alertList | ForEach-Object { "- $($_.message)" }) -join "`r`n"
        $alertsBox.ForeColor = [System.Drawing.Color]::FromArgb(252, 211, 77)
    } else {
        $alertsBox.Text = "No alerts. This device is protected."
        $alertsBox.ForeColor = [System.Drawing.Color]::FromArgb(134, 239, 172)
    }
    $scanBtn.Enabled = $true
    $statusBtn.Enabled = $true
    $hasConsole = ([string]$s.consoleUrl) -match '^https?://'
    $consoleBtn.Enabled = $hasConsole
    # View alerts opens the console; disabled honestly with no
    # console URL or nothing to view.
    $alertsBtn.Enabled = ($hasConsole -and $alertList.Count -gt 0)
}

function Show-Popover {
    Update-Popover
    $area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $form.Location = New-Object System.Drawing.Point(
        ($area.Right - $form.Width - 12), ($area.Bottom - $form.Height - 12))
    $form.Show()
    $form.Activate()
}

# --- Context menu -------------------------------------------------------
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$openItem = $menu.Items.Add("Open Eye of Horus status")
$openItem.add_Click({ Show-Popover })
$scanItem = $menu.Items.Add("Scan now")
$scanItem.add_Click({ Start-Scan })
$consoleItem = $menu.Items.Add("Open console")
$consoleItem.add_Click({ Open-Console })
$menu.Items.Add("-") | Out-Null
$exitItem = $menu.Items.Add("Close tray icon (agent keeps running)")
$exitItem.add_Click({
    $notify.Visible = $false
    $form.Close()
    [System.Windows.Forms.Application]::Exit()
})
$notify.ContextMenuStrip = $menu
$notify.add_MouseClick({
    if ($_.Button -eq [System.Windows.Forms.MouseButtons]::Left) {
        if ($form.Visible) { $form.Hide() } else { Update-Status; Show-Popover }
    }
})
$notify.add_BalloonTipClicked({ Show-Popover })

# --- Poll the real agent status -----------------------------------------
function Update-Status {
    try {
        $s = Invoke-RestMethod -Uri "$script:base/api/status" -TimeoutSec 5
        $script:status = $s
        # Prefer the agent's own state; fall back to the legacy fields
        # so an older agent still shows an honest dot.
        if ($s.state -eq "protected" -or $s.state -eq "attention") {
            $script:state = [string]$s.state
        } elseif ($s.protection.isolated -or $s.signatures.stale) {
            $script:state = "attention"
        } else {
            $script:state = "protected"
        }
    } catch {
        $script:status = $null
        $script:state = "offline"
    }
    $notify.Icon = Get-TrayIcon $script:state
    $label = Get-StateLabel $script:state
    $hostName = $env:COMPUTERNAME
    if ($script:status -and $script:status.hostname) { $hostName = [string]$script:status.hostname }
    $tip = "Eye of Horus - $label - $hostName"
    if ($tip.Length -gt 63) { $tip = $tip.Substring(0, 63) }
    $notify.Text = $tip
    $scanItem.Enabled = ($script:state -ne "offline")
    $consoleItem.Enabled = ($null -ne $script:status)
    if ($form.Visible) { Update-Popover }
    # Balloon only on a transition into Attention/Offline (and the
    # recovery back to Protected), never on every poll.
    if ($script:state -ne $script:lastBalloonState) {
        if ($script:state -eq "attention" -and $script:status) {
            $first = @($script:status.alerts | Where-Object { $_ -and $_.message }) | Select-Object -First 1
            $msg = if ($first) { [string]$first.message } else { "This device needs attention." }
            $notify.ShowBalloonTip(10000, "Eye of Horus - Attention", $msg,
                [System.Windows.Forms.ToolTipIcon]::Warning)
        } elseif ($script:state -eq "offline" -and $script:lastBalloonState -ne "") {
            $notify.ShowBalloonTip(10000, "Eye of Horus - Offline",
                "Agent status service unreachable on this device.",
                [System.Windows.Forms.ToolTipIcon]::Warning)
        } elseif ($script:state -eq "protected" -and $script:lastBalloonState -ne "") {
            $notify.ShowBalloonTip(5000, "Eye of Horus - Protected",
                "This device is protected again.",
                [System.Windows.Forms.ToolTipIcon]::Info)
        }
        $script:lastBalloonState = $script:state
    }
}

Update-Status
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 15000
$timer.add_Tick({ Update-Status })
$timer.Start()
[System.Windows.Forms.Application]::Run()
