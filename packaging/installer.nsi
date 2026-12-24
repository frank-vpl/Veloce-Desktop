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
; Components page: the desktop shortcut is a checkbox the user can
; clear; the shortcut is created only when it stays checked.
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\Veloce.exe"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Farsi"
LangString DesktopShortcut ${LANG_ENGLISH} "Create desktop shortcut"
LangString DesktopShortcut ${LANG_FARSI} "ساخت میانبر روی دسکتاپ"
Section "Veloce"
 SectionIn RO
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
Section "$(DesktopShortcut)"
 SetShellVarContext current
 CreateShortcut "$DESKTOP\Veloce.lnk" "$INSTDIR\Veloce.exe"
SectionEnd
Section "Uninstall"
 SetShellVarContext current
 Delete "$SMPROGRAMS\Veloce.lnk"
 Delete "$DESKTOP\Veloce.lnk"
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
 ; Bundled Tor daemon + lyrebird and the Psiphon core tree: these
 ; were left behind by older uninstallers, which also kept the
 ; resources and install folders from being removed.
 RMDir /r "$INSTDIR\resources\tor"
 RMDir /r "$INSTDIR\resources\pt"
 RMDir "$INSTDIR\resources"
 Delete "$INSTDIR\licenses\*.txt"
 RMDir "$INSTDIR\licenses"
 Delete "$INSTDIR\LICENSE"
 Delete "$INSTDIR\Uninstall.exe"
 RMDir "$INSTDIR"
SectionEnd
