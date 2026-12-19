; Yado One for Windows. Made on the Yado One server for that server only (vmos/desktopbuild.py fills in the -D values).
; It installs for the person who runs it (no administrator rights, nothing outside their own folders) and can be removed again from
; Settings > Apps, or with "Uninstall Yado" in the Start menu folder.
Unicode true
!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"

!ifndef VERSION
  !error "pass -DVERSION=..."
!endif

Name "Yado One"
OutFile "${OUT}"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\Yado"
InstallDirRegKey HKCU "Software\Yado" "InstallDir"
SetCompressor /SOLID lzma
SetCompressorDictSize 32
BrandingText "Yado One"
CRCCheck on

VIProductVersion "${VERSION4}"
VIAddVersionKey "ProductName" "Yado One"
VIAddVersionKey "FileDescription" "Yado One for Windows"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "CompanyName" "Yado One"

!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\Yado.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Open Yado One"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Section "Install"
  ; an older copy that is still open (this is also how an update replaces it)
  nsExec::Exec 'taskkill /F /T /IM Yado.exe'
  Sleep 800
  RMDir /r "$INSTDIR\resources"
  SetOutPath "$INSTDIR"
  File /r "${SRC}/*.*"
  WriteUninstaller "$INSTDIR\Uninstall Yado.exe"
  Delete "$SMPROGRAMS\Yado.lnk"                                           ; the shortcut an earlier version made, before the name became Yado One
  CreateShortCut "$SMPROGRAMS\Yado One.lnk" "$INSTDIR\Yado.exe" "" "$INSTDIR\Yado.exe" 0
  WriteRegStr HKCU "Software\Yado" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Yado" "DisplayName" "Yado One"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Yado" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Yado" "Publisher" "Yado One"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Yado" "DisplayIcon" "$INSTDIR\Yado.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Yado" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Yado" "UninstallString" '"$INSTDIR\Uninstall Yado.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Yado" "QuietUninstallString" '"$INSTDIR\Uninstall Yado.exe" /S'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Yado" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Yado" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Yado" "EstimatedSize" "$0"
SectionEnd

; After an update that the app started itself (it passes --updated), open it again.
Function .onInstSuccess
  ${GetParameters} $R0
  ${GetOptions} $R0 "--updated" $R1
  ${IfNot} ${Errors}
    Exec '"$INSTDIR\Yado.exe"'
  ${EndIf}
FunctionEnd

Section "Uninstall"
  nsExec::Exec 'taskkill /F /T /IM Yado.exe'
  Sleep 800
  Delete "$SMPROGRAMS\Yado One.lnk"
  Delete "$SMPROGRAMS\Yado.lnk"
  RMDir /r "$INSTDIR"
  RMDir /r "$APPDATA\Yado"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Yado"
  DeleteRegKey HKCU "Software\Yado"
SectionEnd
