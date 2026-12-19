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
  !define VERSION "0.12.0"
!endif
!ifndef STAGE_DIR
  !error "STAGE_DIR not defined; build via installer/windows/build.sh"
!endif
!ifndef OUTFILE
  !define OUTFILE "eyeofhorus-${VERSION}-windows-x64-setup.exe"
!endif

!include "MUI2.nsh"
!include "nsDialogs.nsh"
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
Var AdminEmail
Var AdminPassword
Var Dialog
Var EmailText
Var PasswordText
Var ConfirmText
Var KeepData

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_LINK "Open Eyeofhorus (http://localhost:3000)"
!define MUI_FINISHPAGE_LINK_LOCATION "http://localhost:3000"
!define MUI_FINISHPAGE_TEXT "Eyeofhorus is installed and running as Windows services (Eyeofhorus + EyeofhorusPostgres, auto-start on boot).$\r$\n$\r$\nWeb UI: http://localhost:3000$\r$\nSign in with the admin email and password you just chose.$\r$\n$\r$\nData, config and logs: $DataRoot"

!insertmacro MUI_PAGE_WELCOME
Page custom AdminPageCreate AdminPageLeave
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

; --- First-admin wizard page (skipped on upgrade/reinstall) ------------------
Function AdminPageCreate
  IfFileExists "$DataRoot\config\eyeofhorus.env" 0 +2
    Abort ; existing install: data, secrets and admin account are kept
  !insertmacro MUI_HEADER_TEXT "First admin account" "Create the administrator account for the Eyeofhorus console."
  nsDialogs::Create 1018
  Pop $Dialog
  ${If} $Dialog == error
    Abort
  ${EndIf}
  ${NSD_CreateLabel} 0 0 100% 24u "This account is created on first boot and stored (argon2-hashed) in the bundled PostgreSQL database. Public sign-up stays off."
  Pop $0
  ${NSD_CreateLabel} 0 34u 100% 10u "Admin email:"
  Pop $0
  ${NSD_CreateText} 0 46u 100% 13u ""
  Pop $EmailText
  ${NSD_CreateLabel} 0 66u 100% 10u "Admin password (at least 12 characters):"
  Pop $0
  ${NSD_CreatePassword} 0 78u 100% 13u ""
  Pop $PasswordText
  ${NSD_CreateLabel} 0 98u 100% 10u "Repeat password:"
  Pop $0
  ${NSD_CreatePassword} 0 110u 100% 13u ""
  Pop $ConfirmText
  nsDialogs::Show
FunctionEnd

Function AdminPageLeave
  ${NSD_GetText} $EmailText $AdminEmail
  ${NSD_GetText} $PasswordText $AdminPassword
  ${NSD_GetText} $ConfirmText $0
  ${If} $AdminEmail == ""
    MessageBox MB_OK|MB_ICONEXCLAMATION "Enter an admin email address."
    Abort
  ${EndIf}
  StrCpy $1 0 ; scan for "@" (LogicLib in NSIS 3.09 has no contains)
  StrLen $2 $AdminEmail
  scan_at:
    ${If} $1 >= $2
      MessageBox MB_OK|MB_ICONEXCLAMATION "That email address does not look valid (missing @)."
      Abort
    ${EndIf}
    StrCpy $3 $AdminEmail 1 $1
    IntOp $1 $1 + 1
    StrCmp $3 "@" found_at scan_at
  found_at:
  StrLen $1 $AdminPassword
  ${If} $1 < 12
    MessageBox MB_OK|MB_ICONEXCLAMATION "Use a password of at least 12 characters."
    Abort
  ${EndIf}
  ${If} $AdminPassword != $0
    MessageBox MB_OK|MB_ICONEXCLAMATION "Passwords do not match."
    Abort
  ${EndIf}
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
  WriteINIStr "$DESKTOP\Eyeofhorus.url" "InternetShortcut" "URL" "http://localhost:3000"
  CreateDirectory "$SMPROGRAMS\Eyeofhorus"
  WriteINIStr "$SMPROGRAMS\Eyeofhorus\Eyeofhorus.url" "InternetShortcut" "URL" "http://localhost:3000"
  CreateShortCut "$SMPROGRAMS\Eyeofhorus\Uninstall Eyeofhorus.lnk" "$INSTDIR\Uninstall.exe"

  ; First-run setup: secrets, PostgreSQL cluster, services, admin seed.
  ; Admin credentials travel via this process's environment (inherited by
  ; setup.ps1), never on a command line. On silent installs, set
  ; EYEOFHORUS_ADMIN_EMAIL / EYEOFHORUS_ADMIN_PASSWORD before running /S.
  DetailPrint "Configuring database and Windows services (this can take a minute)..."
  ${If} $AdminEmail != ""
    System::Call 'kernel32::SetEnvironmentVariable(t "EYEOFHORUS_ADMIN_EMAIL", t "$AdminEmail")'
    System::Call 'kernel32::SetEnvironmentVariable(t "EYEOFHORUS_ADMIN_PASSWORD", t "$AdminPassword")'
  ${EndIf}
  ExecWait '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\scripts\setup.ps1" -InstallDir "$INSTDIR"' $0
  System::Call 'kernel32::SetEnvironmentVariable(t "EYEOFHORUS_ADMIN_PASSWORD", t "")'
  StrCpy $AdminPassword ""
  ${If} $0 != 0
    DetailPrint "Setup failed with exit code $0. See $DataRoot\logs\install.log"
    MessageBox MB_OK|MB_ICONSTOP "Eyeofhorus setup failed (exit code $0).$\r$\n$\r$\nDetails: $DataRoot\logs\install.log$\r$\nProgram files were installed to $INSTDIR; fix the cause and run the installer again (existing data is kept)."
    SetErrorLevel 1
    Abort
  ${EndIf}
  DetailPrint "Eyeofhorus is running at http://localhost:3000"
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
