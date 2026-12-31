Unicode True
!include "MUI2.nsh"
Name "Deluxe Guard"
OutFile "${OUTPUT}"
InstallDir "$LOCALAPPDATA\Programs\Deluxe Guard"
RequestExecutionLevel user
SetCompressor /SOLID lzma

VIProductVersion "1.0.0.0"
VIAddVersionKey "ProductName" "Deluxe Guard"
VIAddVersionKey "FileDescription" "Deluxe Guard desktop installer"
VIAddVersionKey "FileVersion" "1.0.0"
VIAddVersionKey "CompanyName" "Deluxe Guard"
VIAddVersionKey "LegalCopyright" "Deluxe Guard contributors"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Section "Deluxe Guard"
  SetOutPath "$INSTDIR\python"
  File /r "${PAYLOAD}/python/*"
  SetOutPath "$INSTDIR\app"
  File /r "${PAYLOAD}/app/*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Deluxe Guard.lnk" "$INSTDIR\python\pythonw.exe" '"$INSTDIR\app\desktop_app.py"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeluxeGuard" "DisplayName" "Deluxe Guard"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeluxeGuard" "DisplayVersion" "1.0.0"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeluxeGuard" "Publisher" "Deluxe Guard"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeluxeGuard" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeluxeGuard" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeluxeGuard" "NoRepair" 1
SectionEnd

Section "Uninstall"
  Delete "$SMPROGRAMS\Deluxe Guard.lnk"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeluxeGuard"
  RMDir /r "$INSTDIR\app"
  RMDir /r "$INSTDIR\python"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
