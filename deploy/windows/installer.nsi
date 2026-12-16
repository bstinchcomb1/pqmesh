; pqmesh for Windows: the installer. It asks nothing: it copies the files to
; C:\pqmesh (the OpenSSL build has that path compiled in), runs
; "pqmeshd install" (FIPS self-tests, adapter, firewall, services) and starts
; the tray app. An administrator can bake in a join token or sign-in link:
;   pqmesh-setup.exe /JOIN=pqj1....        (or /S /JOIN=... for silent installs)
;   or a file pqmesh-join.txt next to the installer
; Built by scripts/build-windows-installer.sh.
Unicode true
SetCompressor /SOLID lzma
RequestExecutionLevel admin
ManifestDPIAware true

!ifndef VERSION
  !define VERSION "0.0.0-dev"
!endif
!ifndef STAGE
  !error "define STAGE (the staged C:\pqmesh tree)"
!endif
!ifndef OUTFILE
  !define OUTFILE "pqmesh-setup.exe"
!endif

Name "pqmesh"
Caption "pqmesh ${VERSION} setup"
OutFile "${OUTFILE}"
InstallDir "C:\pqmesh"
BrandingText "pqmesh ${VERSION} - post-quantum mesh VPN (GPL-2.0-or-later)"
ShowInstDetails show
ShowUninstDetails show
VIProductVersion "0.0.0.0"
VIAddVersionKey "ProductName" "pqmesh"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "pqmesh setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "The pqmesh Authors, GPL-2.0-or-later"

!include "FileFunc.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"

Page instfiles
UninstPage instfiles

!define UNINST "Software\Microsoft\Windows\CurrentVersion\Uninstall\pqmesh"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "pqmesh needs 64-bit Windows 10 or later."
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

Section "pqmesh"
  SetShellVarContext all
  DetailPrint "stopping a running pqmesh (upgrade)"
  nsExec::ExecToLog 'taskkill.exe /f /im pqmesh-tray.exe'
  nsExec::ExecToLog 'sc.exe stop pqmesh'
  nsExec::ExecToLog 'sc.exe stop pqmesh-charon'
  ; the earlier script-based preview ran both in PowerShell windows
  nsExec::ExecToLog 'taskkill.exe /f /im pqmeshd.exe'
  nsExec::ExecToLog 'taskkill.exe /f /im charon-svc.exe'
  Sleep 2000

  SetOutPath "$INSTDIR"
  File /r "${STAGE}\*.*"

  ; a baked-in join token or sign-in link: /JOIN=... or pqmesh-join.txt
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/JOIN=" $1
  ${If} ${Errors}
    ${If} ${FileExists} "$EXEDIR\pqmesh-join.txt"
      CopyFiles /SILENT "$EXEDIR\pqmesh-join.txt" "$INSTDIR\join.txt"
    ${EndIf}
  ${Else}
    FileOpen $2 "$INSTDIR\join.txt" w
    FileWrite $2 "$1"
    FileClose $2
  ${EndIf}

  DetailPrint "setting this PC up (pqmeshd install)"
  nsExec::ExecToLog '"$INSTDIR\bin\pqmeshd.exe" install'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "pqmesh could not finish setting up (see the details above). Nothing is left running."
    Abort
  ${EndIf}

  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\pqmesh.lnk" "$INSTDIR\bin\pqmesh-tray.exe" "" "" 0 SW_SHOWNORMAL "" "pqmesh tray app"
  WriteRegStr HKLM "${UNINST}" "DisplayName" "pqmesh"
  WriteRegStr HKLM "${UNINST}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST}" "Publisher" "The pqmesh Authors"
  WriteRegStr HKLM "${UNINST}" "URLInfoAbout" "https://github.com/bstinchcomb1/pqmesh"
  WriteRegStr HKLM "${UNINST}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST}" "DisplayIcon" "$INSTDIR\bin\pqmesh-tray.exe"
  WriteRegStr HKLM "${UNINST}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINST}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  WriteRegDWORD HKLM "${UNINST}" "EstimatedSize" $0

  ; the tray runs as the signed-in user: explorer starts it without elevation
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\bin\pqmesh-tray.exe"'
SectionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

Section "Uninstall"
  SetShellVarContext all
  nsExec::ExecToLog '"$INSTDIR\bin\pqmeshd.exe" uninstall'
  Delete "$SMPROGRAMS\pqmesh.lnk"
  RMDir /r "$INSTDIR\bin"
  RMDir /r "$INSTDIR\openssl"
  RMDir /r "$INSTDIR\strongswan"
  RMDir /r "$INSTDIR\doc"
  Delete "$INSTDIR\uninstall.exe"
  DeleteRegKey HKLM "${UNINST}"
  DetailPrint "kept this device's key and enrolment in $INSTDIR\etc (delete the folder to remove them)"
SectionEnd
