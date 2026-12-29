Unicode true
!include "MUI2.nsh"
Name "Nodavo"
OutFile "../dist/Nodavo-Windows-x64-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\Nodavo"
RequestExecutionLevel user
Icon "../build/app.ico"
SetCompressor /SOLID zlib
!define MUI_FINISHPAGE_RUN "$INSTDIR\Nodavo.exe"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Russian"

Section
  SetShellVarContext current
  SetOutPath "$INSTDIR"
  File /r "../dist/Nodavo-win32-x64/*"
  CreateShortcut "$SMPROGRAMS\Nodavo.lnk" "$INSTDIR\Nodavo.exe"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Nodavo" "DisplayName" "Nodavo"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Nodavo" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Nodavo" "DisplayIcon" "$INSTDIR\Nodavo.exe"
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  Delete "$SMPROGRAMS\Nodavo.lnk"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Nodavo"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Nodavo"
  Delete "$INSTDIR\Nodavo.exe"
  Delete "$INSTDIR\Uninstall.exe"
  Delete "$INSTDIR\*.dll"
  Delete "$INSTDIR\*.bin"
  Delete "$INSTDIR\*.pak"
  Delete "$INSTDIR\*.dat"
  Delete "$INSTDIR\vk_swiftshader_icd.json"
  Delete "$INSTDIR\LICENSE*"
  RMDir /r "$INSTDIR\locales"
  RMDir /r "$INSTDIR\resources"
  RMDir "$INSTDIR"
SectionEnd
