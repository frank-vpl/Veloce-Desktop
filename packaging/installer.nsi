Unicode true
RequestExecutionLevel user
Name "Veloce"
OutFile "${OUTPUT}"
InstallDir "$LOCALAPPDATA\Programs\Veloce"
InstallDirRegKey HKCU "Software\Veloce" ""
SetCompressor /SOLID lzma
Icon "${ICON}"
UninstallIcon "${ICON}"
!include "MUI2.nsh"
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\Veloce.exe"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Farsi"
Section "Veloce"
 SetShellVarContext current
 SetOutPath "$INSTDIR"
 File /r "${STAGE}\*"
 WriteUninstaller "$INSTDIR\Uninstall.exe"
 CreateShortcut "$SMPROGRAMS\Veloce.lnk" "$INSTDIR\Veloce.exe"
 WriteRegStr HKCU "Software\Veloce" "" "$INSTDIR"
 WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veloce" "DisplayName" "Veloce"
 WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veloce" "DisplayVersion" "${VERSION}"
 WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veloce" "Publisher" "Hossein Pira"
 WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veloce" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
 WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veloce" "DisplayIcon" "$INSTDIR\Veloce.exe"
SectionEnd
Section "Uninstall"
 SetShellVarContext current
 Delete "$SMPROGRAMS\Veloce.lnk"
 DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veloce"
 DeleteRegKey HKCU "Software\Veloce"
 Delete "$INSTDIR\Veloce.exe"
 Delete "$INSTDIR\WebView2Loader.dll"
 Delete "$INSTDIR\resources\hiddify-core.dll"
 Delete "$INSTDIR\resources\libcronet.dll"
 Delete "$INSTDIR\resources\aether.exe"
 Delete "$INSTDIR\resources\aether-licenses\*.txt"
 RMDir "$INSTDIR\resources\aether-licenses"
 Delete "$INSTDIR\resources\geo\*.srs"
 RMDir "$INSTDIR\resources\geo"
 RMDir "$INSTDIR\resources"
 Delete "$INSTDIR\licenses\*.txt"
 RMDir "$INSTDIR\licenses"
 Delete "$INSTDIR\LICENSE"
 Delete "$INSTDIR\Uninstall.exe"
 RMDir "$INSTDIR"
SectionEnd
