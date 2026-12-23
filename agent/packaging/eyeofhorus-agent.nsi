; Eyeofhorus agent Windows installer (NSIS), self-contained: bundles the
; Node.js runtime (runtime\node\node.exe), so no Node is needed on target.
; Built/inspected on Linux with makensis; NOT live-tested on real Windows
; and unsigned (SmartScreen expected until a code-signing certificate).
; Usage:
;   eyeofhorus-agent-<version>-windows-x64-setup.exe /S /SERVER=https://console /KEY=eoh_reg_...
; With /SERVER + /KEY it writes the config, enrolls, and creates/starts
; the EyeOfHorusAgent service. Without them it only installs files and
; the console Deploy Agent PowerShell flow can enroll afterwards (it
; prefers this bundled runtime).
Unicode True
!include "FileFunc.nsh"
!insertmacro GetParameters
!insertmacro GetOptions
!ifndef VERSION
  !define VERSION "0.26.0"
!endif
!ifndef STAGE_DIR
  !define STAGE_DIR "."
!endif
!ifndef OUTFILE
  !define OUTFILE "eyeofhorus-agent-${VERSION}-windows-x64-setup.exe"
!endif
Name "Eyeofhorus Agent ${VERSION}"
; Installer/uninstaller carry the Horus logo, same as the tray.
Icon "${STAGE_DIR}\icons\eyeofhorus.ico"
UninstallIcon "${STAGE_DIR}\icons\eyeofhorus.ico"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\EyeOfHorusAgent"
RequestExecutionLevel admin
Var ServerUrl
Var RegKey
Var TlsPin
Section "Agent"
  SetOutPath "$INSTDIR"
  File "${STAGE_DIR}\eyeofhorus-agent.mjs"
  File "${STAGE_DIR}\eyeofhorus-tray.ps1"
  ; Horus logo tray icons: protected (green dot) / attention (amber)
  ; / offline (red), multi-size .ico + popover PNGs.
  SetOutPath "$INSTDIR\icons"
  File "${STAGE_DIR}\icons\eyeofhorus.ico"
  File "${STAGE_DIR}\icons\eyeofhorus-protected.ico"
  File "${STAGE_DIR}\icons\eyeofhorus-attention.ico"
  File "${STAGE_DIR}\icons\eyeofhorus-offline.ico"
  File "${STAGE_DIR}\icons\eyeofhorus.png"
  File "${STAGE_DIR}\icons\eyeofhorus-protected.png"
  File "${STAGE_DIR}\icons\eyeofhorus-attention.png"
  File "${STAGE_DIR}\icons\eyeofhorus-offline.png"
  SetOutPath "$INSTDIR"
  ; Start Menu entry with the Horus logo (opens the tray status).
  CreateDirectory "$SMPROGRAMS\EyeOfHorus"
  CreateShortCut "$SMPROGRAMS\EyeOfHorus\Eyeofhorus Agent Status.lnk" "powershell.exe" '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "$INSTDIR\eyeofhorus-tray.ps1"' "$INSTDIR\icons\eyeofhorus.ico"
  ; Tray icon at every user logon (status only; cannot stop/uninstall).
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "EyeOfHorusAgentTray" 'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "$INSTDIR\eyeofhorus-tray.ps1"'
  File "${STAGE_DIR}\VERSION"
  File "${STAGE_DIR}\LICENSE"
  File "${STAGE_DIR}\INTEGRITY.json"
  SetOutPath "$INSTDIR\yara"
  File "${STAGE_DIR}\yara\eyeofhorus.yar"
  ; Native scan sidecar (phase 18; optional accelerator, JS fallback).
  SetOutPath "$INSTDIR\native"
  File /nonfatal "${STAGE_DIR}\native\horus-scan.exe"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  SetOutPath "$INSTDIR\runtime\node"
  File "${STAGE_DIR}\runtime\node\node.exe"
  File "${STAGE_DIR}\runtime\node\LICENSE"

  ${GetParameters} $R0
  ${GetOptions} $R0 "/SERVER=" $ServerUrl
  ${GetOptions} $R0 "/KEY=" $RegKey
  ${GetOptions} $R0 "/TLSPIN=" $TlsPin
  StrCmp $ServerUrl "" no_enroll
  StrCmp $RegKey "" no_enroll
    ; Config in machine-wide ProgramData, restricted to SYSTEM + Admins.
    ReadEnvStr $R1 "ProgramData"
    CreateDirectory "$R1\EyeOfHorusAgent\state"
    FileOpen $R2 "$R1\EyeOfHorusAgent\config.json" w
    FileWrite $R2 "{$\r$\n  $\"server$\": $\"$ServerUrl$\",$\r$\n  $\"tlsPin$\": $\"$TlsPin$\",$\r$\n  $\"key$\": $\"$RegKey$\"$\r$\n}$\r$\n"
    FileClose $R2
    nsExec::ExecToLog 'icacls "$R1\EyeOfHorusAgent" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"'
    DetailPrint "Enrolling with console $ServerUrl (bundled Node runtime)"
    nsExec::ExecToLog '"$INSTDIR\runtime\node\node.exe" "$INSTDIR\eyeofhorus-agent.mjs" enroll --config "$R1\EyeOfHorusAgent\config.json"'
    Pop $R3
    StrCmp $R3 "0" enroll_ok
      MessageBox MB_OK|MB_ICONEXCLAMATION "Enrollment failed (exit $R3). Check the server URL/key and network, then run the console Deploy Agent command."
      Abort
    enroll_ok:
    nsExec::ExecToLog 'sc.exe stop EyeOfHorusAgent'
    nsExec::ExecToLog 'sc.exe delete EyeOfHorusAgent'
    nsExec::ExecToLog 'sc.exe create EyeOfHorusAgent binPath= "\"$INSTDIR\runtime\node\node.exe\" \"$INSTDIR\eyeofhorus-agent.mjs\" run --config \"$R1\EyeOfHorusAgent\config.json\"" start= auto DisplayName= "EyeofHorus Endpoint Agent"'
    nsExec::ExecToLog 'sc.exe failure EyeOfHorusAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000'
    nsExec::ExecToLog 'sc.exe start EyeOfHorusAgent'
    DetailPrint "EyeOfHorusAgent service installed and started. Status UI: http://127.0.0.1:8917"
    Goto done
  no_enroll:
    DetailPrint "Files installed (bundled Node runtime included). Run the console Deploy Agent PowerShell command, or re-run with /SERVER=<console-url> /KEY=<registration-key>, to enroll and start the EyeOfHorusAgent service."
  done:
  ; Show the Horus logo in the tray right away (also starts at every
  ; logon via the HKLM Run entry above).
  Exec 'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "$INSTDIR\eyeofhorus-tray.ps1"'
SectionEnd
Section "Uninstall"
  ; Tamper lock: refuse local uninstall; use the web console.
  MessageBox MB_OK|MB_ICONSTOP "The Eyeofhorus agent is tamper-locked. Uninstall it from the web console, or redeem a console-issued unlock token (see docs/AGENT.md)."
  Abort
SectionEnd
