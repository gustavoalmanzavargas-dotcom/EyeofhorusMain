# Horus Sentinel (Windows desktop endpoint app + system tray).
#
# Gustavo-approved design (2026-12-28): a regular resizable desktop
# app (OpenText Core Endpoint size, ~1120x760, minimize/maximize,
# taskbar presence), NOT a small fixed popover. Double-clicking the
# tray icon (or the Start Menu "Horus Sentinel" entry) opens it;
# closing minimizes to the tray, where the real Horus logo is always
# present with a status dot:
#   green dot = Protected, amber = Attention, red = Offline.
#
# Pages: Status / Protection / Scan / Signatures / Alerts /
# Settings / Advanced Settings / About. Everything shown comes from
# the agent's real loopback API (http://127.0.0.1:8917/api/status);
# actions call real endpoints (POST /api/scan, /api/settings,
# /api/signatures/update, all header-guarded). Settings that affect
# the agent (firewall, WebShield, realtime protection) are applied
# by the elevated agent service and confirmed in a pop-up; a control
# that fails says so and does not flip. There is NO System
# Optimizer and NO local uninstall/stop anywhere in this app:
# removal is only from the web console/SOC (tamper lock).
#
# Themes: Dark / Light / System, in the Horus logo colors (cyan
# #22D3EE / sky #38BDF8 / blue #2563EB on slate #0B0F19). The logo
# is the shipped real Horus logo asset (icons\eyeofhorus-*.png,
# generated from components/HorusLogo.tsx geometry) -- never redrawn.
#
# HONEST STATUS: inspected on Linux, NOT live-tested on real
# Windows; unsigned (SmartScreen expected until code signing).
param([int]$StatusPort = 8917, [switch]$Open)
$ErrorActionPreference = "SilentlyContinue"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$script:mutex = New-Object System.Threading.Mutex($false, "HorusSentinel")
if (-not $script:mutex.WaitOne(0, $false)) { exit 0 }

$script:base = "http://127.0.0.1:$StatusPort"
$script:iconDir = Join-Path $PSScriptRoot "icons"
$script:state = "offline"
$script:status = $null
$script:lastBalloonState = ""
$script:page = "Status"

# --- Preferences (per-user; local UI prefs only) ---------------------
$script:prefDir = Join-Path $env:APPDATA "HorusSentinel"
$script:prefPath = Join-Path $script:prefDir "prefs.json"
$script:prefs = @{ theme = "system"; notifications = $true; minimizeToTray = $true;
                   pollSec = 5; width = 1120; height = 760; x = -1; y = -1 }
try {
    if (Test-Path $script:prefPath) {
        $loaded = Get-Content $script:prefPath -Raw | ConvertFrom-Json
        foreach ($k in @($script:prefs.Keys)) {
            if ($null -ne $loaded.$k) { $script:prefs[$k] = $loaded.$k }
        }
    }
} catch { }
function Save-Prefs {
    try {
        if (-not (Test-Path $script:prefDir)) { New-Item -ItemType Directory -Path $script:prefDir -Force | Out-Null }
        $script:prefs | ConvertTo-Json | Set-Content $script:prefPath -Encoding UTF8
    } catch { }
}

# --- Theme (Horus logo colors) ---------------------------------------
function Get-Palette {
    $dark = $true
    if ($script:prefs.theme -eq "light") { $dark = $false }
    elseif ($script:prefs.theme -eq "system") {
        try {
            $v = (Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name "AppsUseLightTheme" -ErrorAction Stop).AppsUseLightTheme
            $dark = ($v -eq 0)
        } catch { $dark = $true }
    }
    if ($dark) {
        return @{ Bg = [System.Drawing.Color]::FromArgb(11, 15, 25)
                  Surface = [System.Drawing.Color]::FromArgb(15, 23, 42)
                  Card = [System.Drawing.Color]::FromArgb(30, 41, 59)
                  Text = [System.Drawing.Color]::FromArgb(241, 245, 249)
                  Muted = [System.Drawing.Color]::FromArgb(148, 163, 184)
                  Accent = [System.Drawing.Color]::FromArgb(34, 211, 238)
                  Accent2 = [System.Drawing.Color]::FromArgb(56, 189, 248) }
    }
    return @{ Bg = [System.Drawing.Color]::FromArgb(248, 250, 252)
              Surface = [System.Drawing.Color]::FromArgb(241, 245, 249)
              Card = [System.Drawing.Color]::FromArgb(226, 232, 240)
              Text = [System.Drawing.Color]::FromArgb(15, 23, 42)
              Muted = [System.Drawing.Color]::FromArgb(100, 116, 139)
              Accent = [System.Drawing.Color]::FromArgb(2, 132, 199)
              Accent2 = [System.Drawing.Color]::FromArgb(37, 99, 235) }
}
$script:pal = Get-Palette

function Get-TrayIcon([string]$state) {
    foreach ($name in @("eyeofhorus-$state.ico", "eyeofhorus.ico")) {
        $path = Join-Path $script:iconDir $name
        if (Test-Path $path) {
            try { return New-Object System.Drawing.Icon($path) } catch { }
        }
    }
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
    try { return [DateTime]::Parse([string]$value).ToLocalTime().ToString("yyyy-MM-dd HH:mm") }
    catch { return [string]$value }
}
function Format-Age($value) {
    if (-not $value) { return "never" }
    try {
        $span = [DateTime]::Now - [DateTime]::Parse([string]$value).ToLocalTime()
        if ($span.TotalSeconds -lt 90) { return "just now" }
        if ($span.TotalMinutes -lt 90) { return "$([int]$span.TotalMinutes)m ago" }
        if ($span.TotalHours -lt 48) { return "$([int]$span.TotalHours)h ago" }
        return "$([int]$span.TotalDays)d ago"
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
function Show-Balloon([string]$title, [string]$msg, $icon) {
    if ($script:prefs.notifications) { $notify.ShowBalloonTip(8000, $title, $msg, $icon) }
}

# --- Autostart self-heal (HorusSentinel; migrates the old name) -----
$script:runCmd = 'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "' +
    (Join-Path $PSScriptRoot "eyeofhorus-tray.ps1") + '"'
function Set-Autostart([bool]$on) {
    $runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    try {
        if ($on) {
            New-ItemProperty -Path $runKey -Name "HorusSentinel" -Value $script:runCmd -PropertyType String -Force | Out-Null
        } else {
            Remove-ItemProperty -Path $runKey -Name "HorusSentinel" -ErrorAction SilentlyContinue
        }
        Remove-ItemProperty -Path $runKey -Name "EyeOfHorusAgentTray" -ErrorAction SilentlyContinue
    } catch { }
}
function Get-Autostart {
    try {
        $v = (Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "HorusSentinel" -ErrorAction Stop).HorusSentinel
        return ($v -eq $script:runCmd)
    } catch { return $false }
}
if (-not (Get-Autostart)) { Set-Autostart $true }

# --- Tray icon (real Horus logo, always present) ---------------------
$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = Get-TrayIcon "offline"
$notify.Text = "Horus Sentinel - Offline"
$notify.Visible = $true

# --- Main window: regular resizable desktop app ----------------------
$form = New-Object System.Windows.Forms.Form
$form.Text = "Horus Sentinel"
$form.Size = New-Object System.Drawing.Size([int]$script:prefs.width, [int]$script:prefs.height)
$form.MinimumSize = New-Object System.Drawing.Size(900, 600)
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::Sizable
$form.MaximizeBox = $true
$form.MinimizeBox = $true
$form.ShowInTaskbar = $true
$form.BackColor = $script:pal.Bg
$form.ForeColor = $script:pal.Text
if ([int]$script:prefs.x -ge 0 -and [int]$script:prefs.y -ge 0) {
    $form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
    $form.Location = New-Object System.Drawing.Point([int]$script:prefs.x, [int]$script:prefs.y)
} else {
    $form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
}
try { $form.Icon = Get-TrayIcon "protected" } catch { }

# Left navigation
$nav = New-Object System.Windows.Forms.Panel
$nav.Dock = [System.Windows.Forms.DockStyle]::Left
$nav.Width = 220
$nav.BackColor = $script:pal.Surface
$form.Controls.Add($nav)

$navLogo = New-Object System.Windows.Forms.PictureBox
$navLogo.Location = New-Object System.Drawing.Point(20, 18)
$navLogo.Size = New-Object System.Drawing.Size(64, 64)
$navLogo.SizeMode = [System.Windows.Forms.PictureBoxSizeMode]::Zoom
$nav.Controls.Add($navLogo)

$navTitle = New-Object System.Windows.Forms.Label
$navTitle.Text = "Horus Sentinel"
$navTitle.Font = New-Object System.Drawing.Font("Segoe UI", 14, [System.Drawing.FontStyle]::Bold)
$navTitle.Location = New-Object System.Drawing.Point(18, 90)
$navTitle.AutoSize = $true
$nav.Controls.Add($navTitle)

$navSub = New-Object System.Windows.Forms.Label
$navSub.Text = "Cyverax Horus Shield endpoint protection"
$navSub.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)
$navSub.ForeColor = $script:pal.Muted
$navSub.Location = New-Object System.Drawing.Point(18, 118)
$navSub.Size = New-Object System.Drawing.Size(190, 30)
$nav.Controls.Add($navSub)

$script:navButtons = @{}
$script:pages = @{}
$content = New-Object System.Windows.Forms.Panel
$content.Dock = [System.Windows.Forms.DockStyle]::Fill
$content.BackColor = $script:pal.Bg
$form.Controls.Add($content)
$content.BringToFront()

function New-Page([string]$name) {
    $p = New-Object System.Windows.Forms.Panel
    $p.Dock = [System.Windows.Forms.DockStyle]::Fill
    $p.BackColor = $script:pal.Bg
    $p.Visible = $false
    $p.AutoScroll = $true
    $content.Controls.Add($p)
    $script:pages[$name] = $p
    return $p
}
function Add-Label($page, [string]$text, [int]$x, [int]$y, [int]$w, [int]$h, [double]$size, [bool]$bold, $color) {
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $text
    $style = if ($bold) { [System.Drawing.FontStyle]::Bold } else { [System.Drawing.FontStyle]::Regular }
    $l.Font = New-Object System.Drawing.Font("Segoe UI", $size, $style)
    $l.Location = New-Object System.Drawing.Point($x, $y)
    $l.Size = New-Object System.Drawing.Size($w, $h)
    if ($color) { $l.ForeColor = $color }
    $page.Controls.Add($l)
    return $l
}
function Add-Button($page, [string]$text, [int]$x, [int]$y, [int]$w) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text
    $b.Location = New-Object System.Drawing.Point($x, $y)
    $b.Size = New-Object System.Drawing.Size($w, 38)
    $b.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $b.BackColor = $script:pal.Card
    $b.ForeColor = $script:pal.Text
    $page.Controls.Add($b)
    return $b
}
function Add-Check($page, [string]$text, [int]$x, [int]$y, [int]$w) {
    $c = New-Object System.Windows.Forms.CheckBox
    $c.Text = $text
    $c.Location = New-Object System.Drawing.Point($x, $y)
    $c.Size = New-Object System.Drawing.Size($w, 28)
    $c.Font = New-Object System.Drawing.Font("Segoe UI", 10.5)
    $c.ForeColor = $script:pal.Text
    $page.Controls.Add($c)
    return $c
}

# Status page
$pgStatus = New-Page "Status"
$bigState = Add-Label $pgStatus "Offline" 32 28 600 64 34 $true (Get-StateColor "offline")
$statusDetail = Add-Label $pgStatus "" 34 104 760 300 11.5 $false $script:pal.Text
$btnScan = Add-Button $pgStatus "Scan now" 32 420 150
$btnAlerts = Add-Button $pgStatus "View alerts" 196 420 150
$btnConsole = Add-Button $pgStatus "Open console" 360 420 170
$btnRefresh = Add-Button $pgStatus "Refresh" 544 420 130

# Protection page
$pgProtection = New-Page "Protection"
$null = Add-Label $pgProtection "Protection" 32 28 600 44 22 $true $script:pal.Text
$protectionDetail = Add-Label $pgProtection "" 34 84 780 380 11.5 $false $script:pal.Text

# Scan page
$pgScan = New-Page "Scan"
$null = Add-Label $pgScan "Scan" 32 28 600 44 22 $true $script:pal.Text
$scanDetail = Add-Label $pgScan "" 34 84 780 220 11.5 $false $script:pal.Text
$btnScan2 = Add-Button $pgScan "Scan now" 32 320 150

# Signatures page
$pgSig = New-Page "Signatures"
$null = Add-Label $pgSig "Signatures" 32 28 600 44 22 $true $script:pal.Text
$sigDetail = Add-Label $pgSig "" 34 84 780 300 11.5 $false $script:pal.Text
$btnSigUpdate = Add-Button $pgSig "Update signatures" 32 400 200

# Alerts page
$pgAlerts = New-Page "Alerts"
$null = Add-Label $pgAlerts "Alerts" 32 28 600 44 22 $true $script:pal.Text
$alertsDetail = Add-Label $pgAlerts "" 34 84 800 420 11.5 $false $script:pal.Text
$btnAlertsConsole = Add-Button $pgAlerts "Open console" 32 520 170

# Settings page (local UI prefs -- real, saved per user)
$pgSettings = New-Page "Settings"
$null = Add-Label $pgSettings "Settings" 32 28 600 44 22 $true $script:pal.Text
$chkAutostart = Add-Check $pgSettings "Start Horus Sentinel with Windows" 34 92 520
$chkNotify = Add-Check $pgSettings "Show notifications (pop-ups) on state changes" 34 130 560
$chkTray = Add-Check $pgSettings "Minimize to tray when the window is closed" 34 168 560
$null = Add-Label $pgSettings "Theme" 34 216 120 28 11 $true $script:pal.Text
$themeBox = New-Object System.Windows.Forms.ComboBox
$themeBox.Location = New-Object System.Drawing.Point(34, 248)
$themeBox.Size = New-Object System.Drawing.Size(220, 30)
$themeBox.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
[void]$themeBox.Items.AddRange(@("System", "Dark", "Light"))
$themeBox.SelectedItem = (Get-Culture).TextInfo.ToTitleCase([string]$script:prefs.theme)
$pgSettings.Controls.Add($themeBox)
$settingsNote = Add-Label $pgSettings "Agent removal is only from the web console / SOC (tamper lock). There is no local uninstall." 34 310 760 60 10.5 $false $script:pal.Muted

# Advanced Settings page (agent-applied, confirmed by pop-up)
$pgAdvanced = New-Page "Advanced Settings"
$null = Add-Label $pgAdvanced "Advanced Settings" 32 28 700 44 22 $true $script:pal.Text
$null = Add-Label $pgAdvanced "These controls are applied by the Horus agent service on this device. Turning protection off asks for confirmation first." 34 78 780 44 10.5 $false $script:pal.Muted
$chkFirewall = Add-Check $pgAdvanced "Firewall" 34 140 400
$chkWebShield = Add-Check $pgAdvanced "WebShield (DNS sinkhole for blocked domains)" 34 180 640
$chkRealtime = Add-Check $pgAdvanced "Realtime protection (file monitoring)" 34 220 560
$advancedNote = Add-Label $pgAdvanced "" 34 280 780 120 10.5 $false $script:pal.Muted

# About page
$pgAbout = New-Page "About"
$aboutLogo = New-Object System.Windows.Forms.PictureBox
$aboutLogo.Location = New-Object System.Drawing.Point(32, 28)
$aboutLogo.Size = New-Object System.Drawing.Size(96, 96)
$aboutLogo.SizeMode = [System.Windows.Forms.PictureBoxSizeMode]::Zoom
$pgAbout.Controls.Add($aboutLogo)
$null = Add-Label $pgAbout "Horus Sentinel" 148 44 500 44 22 $true $script:pal.Text
$aboutDetail = Add-Label $pgAbout "" 34 150 780 300 11.5 $false $script:pal.Text
$btnTerms = Add-Button $pgAbout "Terms and license" 32 470 200

function Show-Page([string]$name) {
    $script:page = $name
    foreach ($k in $script:pages.Keys) { $script:pages[$k].Visible = ($k -eq $name) }
    foreach ($k in $script:navButtons.Keys) {
        $b = $script:navButtons[$k]
        if ($k -eq $name) { $b.BackColor = $script:pal.Card; $b.ForeColor = $script:pal.Accent }
        else { $b.BackColor = $script:pal.Surface; $b.ForeColor = $script:pal.Text }
    }
    Update-Ui
}
$pageNames = @("Status", "Protection", "Scan", "Signatures", "Alerts", "Settings", "Advanced Settings", "About")
$y = 160
foreach ($name in $pageNames) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $name
    $b.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
    $b.Location = New-Object System.Drawing.Point(12, $y)
    $b.Size = New-Object System.Drawing.Size(196, 40)
    $b.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $b.FlatAppearance.BorderSize = 0
    $b.BackColor = $script:pal.Surface
    $b.ForeColor = $script:pal.Text
    $b.Font = New-Object System.Drawing.Font("Segoe UI", 10.5)
    $captured = $name
    $b.add_Click({ Show-Page $captured }.GetNewClosure())
    $nav.Controls.Add($b)
    $script:navButtons[$name] = $b
    $y += 44
}

# --- Actions (real agent endpoints) -----------------------------------
function Open-Console {
    $url = $null
    if ($script:status) { $url = [string]$script:status.consoleUrl }
    if ($url -match '^https?://') { Start-Process $url }
}
function Start-Scan {
    try {
        Invoke-RestMethod -Method Post -Uri "$script:base/api/scan" -TimeoutSec 10 -Headers @{'X-Eyeofhorus-Status'='1'} | Out-Null
        Show-Balloon "Horus Sentinel" "Scan started; results go to the console." ([System.Windows.Forms.ToolTipIcon]::Info)
        [System.Windows.Forms.MessageBox]::Show("Scan started. Results are reported to the Cyverax Horus Shield console.", "Horus Sentinel") | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Agent status service unreachable; the scan was not started.", "Horus Sentinel") | Out-Null
    }
    Update-Status
}
function Start-SignatureUpdate {
    try {
        $r = Invoke-RestMethod -Method Post -Uri "$script:base/api/signatures/update" -TimeoutSec 10 -Headers @{'X-Eyeofhorus-Status'='1'}
        if ($r.alreadyRunning) {
            [System.Windows.Forms.MessageBox]::Show("A signature update is already running.", "Horus Sentinel") | Out-Null
        } else {
            [System.Windows.Forms.MessageBox]::Show("Signature update started. This page refreshes when it finishes.", "Horus Sentinel") | Out-Null
        }
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Agent status service unreachable; signatures were not updated.", "Horus Sentinel") | Out-Null
    }
    Update-Status
}
$script:applyingSetting = $false
function Set-AgentSetting([string]$key, [bool]$value, $checkBox) {
    if ($script:applyingSetting) { return }
    if (-not $value) {
        $answer = [System.Windows.Forms.MessageBox]::Show(
            "Turn OFF $key protection on this device? The Cyverax Horus Shield console will see this change.",
            "Horus Sentinel", [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning)
        if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) {
            $script:applyingSetting = $true; $checkBox.Checked = $true; $script:applyingSetting = $false
            return
        }
    }
    try {
        $body = @{ $key = $value } | ConvertTo-Json
        $r = Invoke-RestMethod -Method Post -Uri "$script:base/api/settings" -TimeoutSec 60 `
            -Headers @{'X-Eyeofhorus-Status'='1'} -ContentType "application/json" -Body $body
        $applied = $r.applied.$key
        if ($applied -and $applied.ok) {
            $advancedNote.Text = [string]$applied.detail
            Show-Balloon "Horus Sentinel" ([string]$applied.detail) ([System.Windows.Forms.ToolTipIcon]::Info)
        } else {
            $advancedNote.Text = "Not applied: " + [string]$applied.error
            [System.Windows.Forms.MessageBox]::Show("Setting not applied: " + [string]$applied.error, "Horus Sentinel") | Out-Null
        }
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Agent status service unreachable; the setting was not changed.", "Horus Sentinel") | Out-Null
    }
    Update-Status
}
$btnScan.add_Click({ Start-Scan })
$btnScan2.add_Click({ Start-Scan })
$btnAlerts.add_Click({ Show-Page "Alerts" })
$btnConsole.add_Click({ Open-Console })
$btnAlertsConsole.add_Click({ Open-Console })
$btnRefresh.add_Click({ Update-Status })
$btnSigUpdate.add_Click({ Start-SignatureUpdate })
$btnTerms.add_Click({
    [System.Windows.Forms.MessageBox]::Show(
        "Horus Sentinel is proprietary Cyverax software, licensed per endpoint. Abusing the license or misusing the product can bring legal repercussions; Cyverax will use all available legal remedies. Full terms are shown in the Cyverax Horus Shield console at sign-in.",
        "Horus Sentinel - Terms and license") | Out-Null
})
$chkAutostart.add_CheckedChanged({ Set-Autostart $chkAutostart.Checked })
$chkNotify.add_CheckedChanged({ $script:prefs.notifications = $chkNotify.Checked; Save-Prefs })
$chkTray.add_CheckedChanged({ $script:prefs.minimizeToTray = $chkTray.Checked; Save-Prefs })
$themeBox.add_SelectedIndexChanged({
    $script:prefs.theme = ([string]$themeBox.SelectedItem).ToLower()
    Save-Prefs
    [System.Windows.Forms.MessageBox]::Show("Theme saved. It applies the next time Horus Sentinel opens.", "Horus Sentinel") | Out-Null
})
$chkFirewall.add_CheckedChanged({ Set-AgentSetting "firewall" $chkFirewall.Checked $chkFirewall })
$chkWebShield.add_CheckedChanged({ Set-AgentSetting "webShield" $chkWebShield.Checked $chkWebShield })
$chkRealtime.add_CheckedChanged({ Set-AgentSetting "realtime" $chkRealtime.Checked $chkRealtime })

# --- Rendering from the real status payload ---------------------------
function Update-Ui {
    $navLogo.Image = Get-LogoImage
    $aboutLogo.Image = Get-LogoImage
    $bigState.Text = Get-StateLabel $script:state
    $bigState.ForeColor = Get-StateColor $script:state
    $s = $script:status
    $chkAutostart.Checked = Get-Autostart
    $chkNotify.Checked = [bool]$script:prefs.notifications
    $chkTray.Checked = [bool]$script:prefs.minimizeToTray
    if (-not $s) {
        $offline = "Device: $env:COMPUTERNAME`r`nAgent status service is unreachable.`r`nThe agent may be stopped or still starting. Horus Sentinel keeps checking."
        $statusDetail.Text = $offline
        $protectionDetail.Text = $offline
        $scanDetail.Text = $offline
        $sigDetail.Text = $offline
        $alertsDetail.Text = "No status available while offline."
        $aboutDetail.Text = "Horus Sentinel`r`nAgent status service unreachable; version unknown until the agent answers."
        $btnScan.Enabled = $false; $btnScan2.Enabled = $false
        $btnConsole.Enabled = $false; $btnAlertsConsole.Enabled = $false
        $btnSigUpdate.Enabled = $false
        $chkFirewall.Enabled = $false; $chkWebShield.Enabled = $false; $chkRealtime.Enabled = $false
        return
    }
    $lastScan = "never"
    if ($s.lastScan -and $s.lastScan.finishedAt) {
        $lastScan = "$(Format-Time $s.lastScan.finishedAt) ($(Format-Age $s.lastScan.finishedAt)) - $($s.lastScan.filesScanned) files, $($s.lastScan.detections) detection(s)"
    }
    $sigState = if ($s.signatures.stale) { "STALE or missing - update recommended" } else { "up to date" }
    $statusDetail.Text =
        "Device: $($s.hostname)`r`n" +
        "OS: $($s.os)`r`n" +
        "Realtime protection: $(if ($s.sentinel.settings.realtime) { 'on' } else { 'OFF' })`r`n" +
        "Last heartbeat: $(Format-Time $s.lastHeartbeatAt) ($(Format-Age $s.lastHeartbeatAt))`r`n" +
        "Last scan: $lastScan`r`n" +
        "Signatures: $sigState (updated $(Format-Time $s.signatures.updatedAt))`r`n" +
        "Agent version: $($s.version)`r`n" +
        "Console: $($s.consoleUrl)"
    $protectionDetail.Text =
        "State: $(Get-StateLabel $script:state)`r`n" +
        "Realtime protection: $(if ($s.sentinel.settings.realtime) { 'on' } else { 'OFF' }) - $($s.sentinel.realtime.mechanism), $($s.sentinel.realtime.dirs.Count) directory(ies) watched, $($s.sentinel.realtime.eventsSeen) event(s) seen`r`n" +
        "Firewall: $(if ($s.sentinel.settings.firewall) { 'on' } else { 'OFF' })`r`n" +
        "WebShield: $(if ($s.sentinel.settings.webShield) { 'on' } else { 'OFF' }) - $($s.dnsBlocklist.Count) blocked domain(s) sinkholed`r`n" +
        "ClamAV: $($s.protection.clamav); hash IOCs: $($s.protection.hashIoc); YARA: $($s.protection.yara)`r`n" +
        "Tamper lock: enabled - removal only from the web console / SOC`r`n" +
        "Isolated by console: $(if ($s.protection.isolated) { 'YES' } else { 'no' })`r`n" +
        "Quarantined files: $($s.quarantineCount)`r`n" +
        "File integrity: $($s.fim.baselineFiles) file(s) baselined, last check $(Format-Time $s.fim.lastCheckAt)"
    $scanDetail.Text =
        "Last scan: $lastScan`r`n`r`n" +
        "Scan now runs a full scan with the agent's engines (ClamAV, YARA, hash IOCs). " +
        "Detections are reported to the Cyverax Horus Shield console and appear under Alerts."
    $updating = if ($s.sentinel.signaturesUpdating) { "`r`nSignature update is running now..." } else { "" }
    $sigDetail.Text =
        "Signatures: $sigState`r`n" +
        "Updated: $(Format-Time $s.signatures.updatedAt) ($(Format-Age $s.signatures.updatedAt))$updating`r`n" +
        "ClamAV database: $(Format-Time $s.signatures.clamav.dbUpdatedAt)`r`n" +
        "Hash IOCs: $($s.signatures.hashIoc.count) ($($s.signatures.hashIoc.source))`r`n" +
        "YARA rule files: $($s.signatures.yara.ruleFiles)"
    $alertList = @($s.alerts | Where-Object { $_ -and $_.message })
    if ($alertList.Count -gt 0) {
        $alertsDetail.Text = ($alertList | ForEach-Object { "[$($_.level)] $($_.message)" }) -join "`r`n`r`n"
        $alertsDetail.ForeColor = [System.Drawing.Color]::FromArgb(217, 119, 6)
    } else {
        $alertsDetail.Text = "No alerts. This device is protected."
        $alertsDetail.ForeColor = [System.Drawing.Color]::FromArgb(22, 163, 74)
    }
    $aboutDetail.Text =
        "Horus Sentinel - Cyverax Horus Shield endpoint protection`r`n" +
        "Agent version: $($s.version)`r`n" +
        "Device: $($s.hostname) ($($s.os))`r`n" +
        "Console: $($s.consoleUrl)`r`n" +
        "Enrolled: $($s.enrolled)`r`n`r`n" +
        "Proprietary Cyverax software, licensed per endpoint. " +
        "Removal is only from the web console / SOC (tamper lock)."
    $script:applyingSetting = $true
    $chkFirewall.Checked = [bool]$s.sentinel.settings.firewall
    $chkWebShield.Checked = [bool]$s.sentinel.settings.webShield
    $chkRealtime.Checked = [bool]$s.sentinel.settings.realtime
    $script:applyingSetting = $false
    $btnScan.Enabled = $true; $btnScan2.Enabled = $true
    $btnSigUpdate.Enabled = (-not $s.sentinel.signaturesUpdating)
    $hasConsole = ([string]$s.consoleUrl) -match '^https?://'
    $btnConsole.Enabled = $hasConsole; $btnAlertsConsole.Enabled = $hasConsole
    $chkFirewall.Enabled = $true; $chkWebShield.Enabled = $true; $chkRealtime.Enabled = $true
}

# --- Tray menu + window behavior ---------------------------------------
function Show-App {
    Update-Status
    if (-not $form.Visible) { $form.Show() }
    if ($form.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
        $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal
    }
    $form.Activate()
}
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$openItem = $menu.Items.Add("Open Horus Sentinel")
$openItem.add_Click({ Show-App })
$scanItem = $menu.Items.Add("Scan now")
$scanItem.add_Click({ Start-Scan })
$alertsItem = $menu.Items.Add("View alerts")
$alertsItem.add_Click({ Show-App; Show-Page "Alerts" })
$consoleItem = $menu.Items.Add("Open console")
$consoleItem.add_Click({ Open-Console })
$menu.Items.Add("-") | Out-Null
$exitItem = $menu.Items.Add("Close Horus Sentinel window app (agent keeps running)")
$exitItem.add_Click({
    $notify.Visible = $false
    $form.Close()
    [System.Windows.Forms.Application]::Exit()
})
$notify.ContextMenuStrip = $menu
$notify.add_MouseDoubleClick({ Show-App })
$notify.add_MouseClick({
    if ($_.Button -eq [System.Windows.Forms.MouseButtons]::Left) { Show-App }
})
$notify.add_BalloonTipClicked({ Show-App; Show-Page "Alerts" })
$form.add_FormClosing({
    param($sender, $e)
    $script:prefs.width = $form.Width; $script:prefs.height = $form.Height
    $script:prefs.x = $form.Location.X; $script:prefs.y = $form.Location.Y
    Save-Prefs
    if ($script:prefs.minimizeToTray -and $e.CloseReason -eq [System.Windows.Forms.CloseReason]::UserClosing) {
        $e.Cancel = $true
        $form.Hide()
        Show-Balloon "Horus Sentinel" "Still protecting this device from the tray. Removal is only from the web console." ([System.Windows.Forms.ToolTipIcon]::Info)
    }
})

# --- Poll the real agent status -----------------------------------------
function Update-Status {
    try {
        $s = Invoke-RestMethod -Uri "$script:base/api/status" -TimeoutSec 5
        $script:status = $s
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
    $tip = "Horus Sentinel - $label - $hostName"
    if ($tip.Length -gt 63) { $tip = $tip.Substring(0, 63) }
    $notify.Text = $tip
    $scanItem.Enabled = ($script:state -ne "offline")
    $consoleItem.Enabled = ($null -ne $script:status)
    if ($form.Visible) { Update-Ui }
    if ($script:state -ne $script:lastBalloonState) {
        if ($script:state -eq "attention" -and $script:status) {
            $first = @($script:status.alerts | Where-Object { $_ -and $_.message }) | Select-Object -First 1
            $msg = if ($first) { [string]$first.message } else { "This device needs attention." }
            Show-Balloon "Horus Sentinel - Attention" $msg ([System.Windows.Forms.ToolTipIcon]::Warning)
        } elseif ($script:state -eq "offline" -and $script:lastBalloonState -ne "") {
            Show-Balloon "Horus Sentinel - Offline" "Agent status service unreachable on this device." ([System.Windows.Forms.ToolTipIcon]::Warning)
        } elseif ($script:state -eq "protected" -and $script:lastBalloonState -ne "") {
            Show-Balloon "Horus Sentinel - Protected" "This device is protected again." ([System.Windows.Forms.ToolTipIcon]::Info)
        }
        $script:lastBalloonState = $script:state
    }
}

Show-Page "Status"
Update-Status
if ($Open) { Show-App }
$timer = New-Object System.Windows.Forms.Timer
$poll = [int]$script:prefs.pollSec
if ($poll -lt 2) { $poll = 5 }
$timer.Interval = $poll * 1000
$timer.add_Tick({ Update-Status })
$timer.Start()
[System.Windows.Forms.Application]::Run()
