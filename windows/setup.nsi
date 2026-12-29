; The setup program for Windows. It only unpacks, asks and tells Windows about the program; install.ps1 and uninstall.ps1 do the work.
; network-atlas-setup.exe /S installs without questions, /OPTIONS="--listen 0.0.0.0" hands over options and comes last. uninstall.exe /S keeps the data.
Unicode true
SetCompressor /SOLID lzma
RequestExecutionLevel admin
!include MUI2.nsh
!include x64.nsh
!include WinVer.nsh
!include FileFunc.nsh
!include WordFunc.nsh

!define NAME "Network Atlas"
!define ENTRY "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetworkAtlas"
!define POWERSHELL '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File'
Name "${NAME}"
OutFile "/out/network-atlas-${VERSION}-setup.exe"
InstallDir "$PROGRAMFILES64\${NAME}"
BrandingText "${NAME} ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey ProductName "${NAME}"
VIAddVersionKey ProductVersion "${VERSION}"
VIAddVersionKey FileVersion "${VERSION}"
VIAddVersionKey FileDescription "${NAME} setup"
VIAddVersionKey LegalCopyright "Apache License 2.0"
ShowInstDetails show
ShowUninstDetails show

!define MUI_ICON "/payload/network-atlas.ico"
!define MUI_UNICON "/payload/network-atlas.ico"
!define MUI_ABORTWARNING
!define MUI_WELCOMEFINISHPAGE_BITMAP "${NSISDIR}/Contrib/Graphics/Wizard/nsis3-metro.bmp"
!define MUI_FINISHPAGE_NOAUTOCLOSE
!define MUI_WELCOMEPAGE_TEXT "This installs ${NAME} ${VERSION} for all users. It starts with the computer and shows its page only on this computer.$\r$\n$\r$\nA rule is added to the Windows firewall, so that devices of a private network can introduce themselves.$\r$\n$\r$\nAn earlier version is updated. Its data and options stay.$\r$\n$\r$\nScan only networks that you own or are allowed to scan."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Open ${NAME}"
!define MUI_FINISHPAGE_RUN_FUNCTION OpenPage
!define MUI_FINISHPAGE_TEXT "${NAME} is running. You find it in the start menu.$\r$\n$\r$\nWith Nmap from nmap.org installed, it also identifies services and systems."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE English

Var Options

Function .onInit
  ${IfNot} ${RunningX64}
  ${OrIfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "${NAME} needs a 64-bit Windows 10 or newer." /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
FunctionEnd

Function OpenPage
  ; Explorer hands the page to the browser of the user. Started from here, the browser would have the rights of an administrator.
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\${NAME}.url"'
FunctionEnd

Section
  InitPluginsDir
  SetOutPath "$PLUGINSDIR\payload"
  DetailPrint "Unpacking"
  SetDetailsPrint none
  File /r "/payload/*"
  WriteUninstaller "$PLUGINSDIR\payload\uninstall.exe"
  SetDetailsPrint both
  SetOutPath "$PLUGINSDIR"
  ${GetParameters} $0
  ; Everything after /OPTIONS=, because the quotes stand before or after that word, depending on where the command was typed.
  ClearErrors
  ${WordFind} $0 "/OPTIONS=" "E+1}" $Options
  ${If} ${Errors}
    StrCpy $Options ""
  ${EndIf}
  ${WordReplace} $Options '"' "" "+" $Options
  ${If} $Options != ""
    StrCpy $Options '-Options "$Options"'
  ${EndIf}
  DetailPrint "Installing and starting. This can take a minute."
  nsExec::ExecToLog '${POWERSHELL} "$PLUGINSDIR\payload\install.ps1" -KeepOptions $Options'
  Pop $0
  ${IfNot} ${FileExists} "$INSTDIR\uninstall.exe"
    StrCpy $0 "the program is not there"
  ${EndIf}
  ; Any code but 0 is a failure, also when an earlier version is still in place.
  ${If} $0 != 0
    DetailPrint "The installation failed ($0). The reason is written above."
    SetErrorLevel 1
    MessageBox MB_ICONSTOP "${NAME} was not installed. If there was an earlier version, it is still in place.$\r$\n$\r$\nThe window behind this one shows the reason. A right click copies the text." /SD IDOK
    Abort
  ${EndIf}

  CreateShortCut "$SMPROGRAMS\${NAME}.lnk" "$INSTDIR\${NAME}.url" "" "$INSTDIR\network-atlas.ico"
  WriteRegStr HKLM "${ENTRY}" DisplayName "${NAME}"
  WriteRegStr HKLM "${ENTRY}" DisplayVersion "${VERSION}"
  WriteRegStr HKLM "${ENTRY}" DisplayIcon "$INSTDIR\network-atlas.ico"
  WriteRegStr HKLM "${ENTRY}" InstallLocation "$INSTDIR"
  WriteRegStr HKLM "${ENTRY}" UninstallString '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${ENTRY}" QuietUninstallString '"$INSTDIR\uninstall.exe" /S'
  WriteRegStr HKLM "${ENTRY}" URLInfoAbout "https://github.com/Jason-Nevill/network-atlas"
  WriteRegDWORD HKLM "${ENTRY}" NoModify 1
  WriteRegDWORD HKLM "${ENTRY}" NoRepair 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  WriteRegDWORD HKLM "${ENTRY}" EstimatedSize $0
SectionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext all
FunctionEnd

Section Uninstall
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File uninstall.ps1
  StrCpy $Options ""
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Delete the data too? That is the list of devices with your names and their history.$\r$\n$\r$\nNo: a later installation finds everything again." /SD IDNO IDNO keep
  StrCpy $Options "-Data"
  keep:
  nsExec::ExecToLog '${POWERSHELL} "$PLUGINSDIR\uninstall.ps1" $Options'
  Pop $0
  ${If} $0 != 0
    SetErrorLevel 1
    MessageBox MB_ICONSTOP "${NAME} could not be removed completely. The window behind this one shows the reason." /SD IDOK
    Abort
  ${EndIf}
  Delete "$SMPROGRAMS\${NAME}.lnk"
  DeleteRegKey HKLM "${ENTRY}"
SectionEnd
