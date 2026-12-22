; Eyeofhorus Windows one-click installer (NSIS).
; Built by build.sh, which stages the bundled Node.js runtime, PostgreSQL
; binaries, WinSW service wrapper, built app and helper scripts, then runs:
;   makensis -DVERSION=<v> -DSTAGE_DIR=<stage> -DOUTFILE=<setup.exe> eyeofhorus.nsi
;
; Installs to Program Files\Eyeofhorus; data/config/logs live in
; ProgramData\Eyeofhorus and survive upgrades and (optionally) uninstall.
; No downloads at install time. Requires administrator (UAC elevation).

Unicode True
RequestExecutionLevel admin
; Non-solid: solid LZMA makes makensis mmap a temp file as large as the
; whole payload, which fails on build hosts with a small /tmp.
SetCompressor lzma
BrandingText "Eyeofhorus"

!ifndef VERSION
  !define VERSION "0.26.0"
!endif
!ifndef STAGE_DIR
  !error "STAGE_DIR not defined; build via installer/windows/build.sh"
!endif
!ifndef OUTFILE
  !define OUTFILE "eyeofhorus-${VERSION}-windows-x64-setup.exe"
!endif

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "WinMessages.nsh"

Name "Eyeofhorus"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\Eyeofhorus"
InstallDirRegKey HKLM "Software\Eyeofhorus" "InstallDir"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Eyeofhorus"
VIAddVersionKey "FileDescription" "Eyeofhorus one-click installer (bundled Node.js + PostgreSQL)"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Eyeofhorus"

Var DataRoot
Var KeepData

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_LINK "Open Eyeofhorus (https://localhost:3000)"
!define MUI_FINISHPAGE_LINK_LOCATION "https://localhost:3000"
!define MUI_FINISHPAGE_TEXT "Eyeofhorus is installed and running as Windows services (Eyeofhorus + EyeofhorusPostgres, auto-start on boot).$\r$\n$\r$\nWeb UI: https://localhost:3000 (self-signed certificate: your browser will warn on first open, that is expected)$\r$\nNext: open the web UI now and create the first administrator account there (email + password, click create). On an upgrade your existing account is kept and setup stays closed.$\r$\n$\r$\nDo this immediately: whoever opens an unconfigured console first can claim that account, so do not expose it publicly before setup is complete.$\r$\n$\r$\nData, config and logs: $DataRoot"

!insertmacro MUI_PAGE_WELCOME
; No admin wizard page: the installer never asks for or seeds an admin
; account. The first administrator is created in the web UI first-run
; setup when the install finishes (see the finish page warning).
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  SetRegView 64
  ReadEnvStr $DataRoot "PROGRAMDATA"
  StrCpy $DataRoot "$DataRoot\Eyeofhorus"
FunctionEnd

Section "Eyeofhorus" SecMain
  SetRegView 64
  SetShellVarContext all

  ; Stop a previous install before replacing binaries (data is untouched).
  DetailPrint "Stopping existing Eyeofhorus services (if any)..."
  nsExec::ExecToLog 'sc.exe stop Eyeofhorus'
  nsExec::ExecToLog 'sc.exe stop EyeofhorusPostgres'
  Sleep 4000

  DetailPrint "Installing program files to $INSTDIR"
  RMDir /r "$INSTDIR\app"
  RMDir /r "$INSTDIR\runtime"
  RMDir /r "$INSTDIR\service"
  RMDir /r "$INSTDIR\scripts"
  SetOutPath "$INSTDIR"
  File /r "${STAGE_DIR}\*"

  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Eyeofhorus" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Eyeofhorus" "DisplayName" "Eyeofhorus"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Eyeofhorus" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Eyeofhorus" "Publisher" "Eyeofhorus"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Eyeofhorus" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Eyeofhorus" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Eyeofhorus" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Eyeofhorus" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Eyeofhorus" "NoRepair" 1

  ; Shortcuts open the web UI.
  WriteINIStr "$DESKTOP\Eyeofhorus.url" "InternetShortcut" "URL" "https://localhost:3000"
  CreateDirectory "$SMPROGRAMS\Eyeofhorus"
  WriteINIStr "$SMPROGRAMS\Eyeofhorus\Eyeofhorus.url" "InternetShortcut" "URL" "https://localhost:3000"
  CreateShortCut "$SMPROGRAMS\Eyeofhorus\Uninstall Eyeofhorus.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortCut "$SMPROGRAMS\Eyeofhorus\Eyeofhorus Control (status).lnk" "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" '-NoProfile -ExecutionPolicy Bypass -NoExit -File "$INSTDIR\scripts\eyeofhorusctl.ps1" status' 

  ; Setup: secrets, PostgreSQL cluster, services. No admin account is
  ; asked for or seeded (silent /S installs need no credentials either);
  ; the first administrator is created in the web UI after install.
  DetailPrint "Configuring database and Windows services (this can take a minute)..."
  ExecWait '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\scripts\setup.ps1" -InstallDir "$INSTDIR"' $0
  ${If} $0 != 0
    DetailPrint "Setup failed with exit code $0. See $DataRoot\logs\install.log"
    MessageBox MB_OK|MB_ICONSTOP "Eyeofhorus setup failed (exit code $0).$\r$\n$\r$\nDetails: $DataRoot\logs\install.log$\r$\nProgram files were installed to $INSTDIR; fix the cause and run the installer again (existing data is kept)."
    SetErrorLevel 1
    Abort
  ${EndIf}
  DetailPrint "Eyeofhorus is running at https://localhost:3000"
  DetailPrint "Next: open the web UI and create the first administrator account there, immediately."
  DetailPrint "Whoever opens an unconfigured console first can claim that account; do not expose it publicly before setup."
SectionEnd

Function un.onInit
  SetRegView 64
  ReadEnvStr $DataRoot "PROGRAMDATA"
  StrCpy $DataRoot "$DataRoot\Eyeofhorus"
  StrCpy $KeepData "1"
  ${IfNot} ${Silent}
    MessageBox MB_YESNO|MB_ICONQUESTION "Keep Eyeofhorus data, config and logs in $DataRoot?$\r$\n$\r$\nYes = keep everything (reinstalling picks up where you left off).$\r$\nNo = delete the database, secrets and the EyeofhorusSvc service account permanently." IDYES keep IDNO remove
    remove:
      StrCpy $KeepData "0"
    keep:
  ${EndIf}
FunctionEnd

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all
  DetailPrint "Stopping and removing Eyeofhorus services..."
  nsExec::ExecToLog 'sc.exe stop Eyeofhorus'
  nsExec::ExecToLog 'sc.exe stop EyeofhorusPostgres'
  Sleep 4000
  ExecWait '"$INSTDIR\service\EyeofhorusService.exe" uninstall'
  ExecWait '"$INSTDIR\runtime\postgres\bin\pg_ctl.exe" unregister -N EyeofhorusPostgres'
  nsExec::ExecToLog 'sc.exe delete Eyeofhorus'
  nsExec::ExecToLog 'sc.exe delete EyeofhorusPostgres'
  Sleep 2000

  Delete "$DESKTOP\Eyeofhorus.url"
  RMDir /r "$SMPROGRAMS\Eyeofhorus"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Eyeofhorus"
  DeleteRegKey HKLM "Software\Eyeofhorus"
  RMDir /r "$INSTDIR"

  ${If} $KeepData == "0"
    DetailPrint "Removing data, config and service account..."
    RMDir /r "$DataRoot"
    nsExec::ExecToLog 'net.exe user EyeofhorusSvc /delete'
    DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList" "EyeofhorusSvc"
  ${Else}
    DetailPrint "Kept data, config and logs in $DataRoot"
  ${EndIf}
SectionEnd
