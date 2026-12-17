; Eyeofhorus agent Windows installer (NSIS).
; Built/inspected on Linux with makensis when available; NOT live-tested
; on real Windows and unsigned (SmartScreen expected). Needs Node >= 18
; on the target (the console .ps1 Deploy flow can winget-install it).
; Usage: eyeofhorus-agent-setup.exe /S /SERVER=https://console /KEY=eoh_reg_...
Unicode True
Name "Eyeofhorus Agent"
OutFile "eyeofhorus-agent-setup.exe"
InstallDir "$PROGRAMFILES64\EyeOfHorusAgent"
RequestExecutionLevel admin
Section "Agent"
  SetOutPath "$INSTDIR"
  File "..\eyeofhorus-agent.mjs"
  SetOutPath "$INSTDIR\yara"
  File "..\yara\eyeofhorus.yar"
  ; Config + enrollment + service creation are done by the daemon/PS1 flow
  ; because the server URL and registration key are per-deployment.
  DetailPrint "Run the console Deploy Agent PowerShell command to enroll and start the EyeOfHorusAgent service."
SectionEnd
Section "Uninstall"
  ; Tamper lock: refuse local uninstall; use the web console.
  MessageBox MB_OK|MB_ICONSTOP "The Eyeofhorus agent is tamper-locked. Uninstall it from the web console, or redeem a console-issued unlock token (see docs/AGENT.md)."
  Abort
SectionEnd
