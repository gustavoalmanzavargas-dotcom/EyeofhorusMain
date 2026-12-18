# Eyeofhorus agent tray (Windows): NotifyIcon in the user session.
# Shows protection state from the agent's loopback status API
# (http://127.0.0.1:8917/api/status), balloon-notifies on isolation or
# stale signatures, and opens the status page on click. It cannot stop or
# uninstall the agent (tamper lock: console only) and offers no such menu.
# HONEST STATUS: syntax-checked/inspected on Linux, NOT live-tested on
# real Windows; unsigned.
param([int]$StatusPort = 8917)
$ErrorActionPreference = "SilentlyContinue"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = [System.Drawing.SystemIcons]::Shield
$notify.Text = "Eyeofhorus Agent"
$notify.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$statusItem = $menu.Items.Add("Protection status...")
$statusItem.add_Click({ Start-Process "http://127.0.0.1:$StatusPort/" })
$scanItem = $menu.Items.Add("Scan now")
$scanItem.add_Click({
    try {
        Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$StatusPort/api/scan" | Out-Null
        $notify.ShowBalloonTip(5000, "Eyeofhorus Agent", "Scan started; results go to the console.", [System.Windows.Forms.ToolTipIcon]::Info)
    } catch {
        $notify.ShowBalloonTip(5000, "Eyeofhorus Agent", "Agent status service unreachable.", [System.Windows.Forms.ToolTipIcon]::Warning)
    }
})
$exitItem = $menu.Items.Add("Close tray icon (agent keeps running)")
$exitItem.add_Click({ $notify.Visible = $false; [System.Windows.Forms.Application]::Exit() })
$notify.ContextMenuStrip = $menu
$notify.add_DoubleClick({ Start-Process "http://127.0.0.1:$StatusPort/" })

$script:lastAlert = ""
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 60000
$timer.add_Tick({
    try {
        $s = Invoke-RestMethod -Uri "http://127.0.0.1:$StatusPort/api/status" -TimeoutSec 5
        $isolated = [bool]$s.protection.isolated
        $stale = [bool]$s.signatures.stale
        $notify.Text = "Eyeofhorus Agent - $($s.hostname)" + $(if ($isolated) { " (ISOLATED)" } elseif ($stale) { " (signatures stale)" } else { " (protected)" })
        $alert = $(if ($isolated) { "isolated" } elseif ($stale) { "stale" } else { "" })
        if ($alert -and $alert -ne $script:lastAlert) {
            $msg = $(if ($isolated) { "This host is isolated by the Eyeofhorus console." } else { "Antivirus signatures are stale or missing." })
            $notify.ShowBalloonTip(10000, "Eyeofhorus Agent", $msg, [System.Windows.Forms.ToolTipIcon]::Warning)
        }
        $script:lastAlert = $alert
    } catch {
        $notify.Text = "Eyeofhorus Agent - status unreachable"
    }
})
$timer.Start()
[System.Windows.Forms.Application]::Run()
