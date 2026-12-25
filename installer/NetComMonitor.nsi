Unicode true
Name "通信監視"
OutFile "../dist/NetComMonitor-Setup-1.0.0.exe"
InstallDir "$PROGRAMFILES64\NetComMonitor"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show

!include "MUI2.nsh"
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Japanese"

Function .onInit
  SetRegView 64
FunctionEnd

Section "Install"
  SetOutPath "$INSTDIR"
  File /r "../dist/payload/app/*.*"
  SetOutPath "$INSTDIR\collector"
  File /r "../dist/payload/collector/*.*"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; 収集サービス。既存セッションの停止や上限変更はアプリ側でも行わない。
  nsExec::ExecToLog 'sc.exe stop NetComMonitorCollector'
  nsExec::ExecToLog 'sc.exe delete NetComMonitorCollector'
  nsExec::ExecToLog 'sc.exe create NetComMonitorCollector binPath= "$INSTDIR\collector\NetComMonitor.Collector.exe" start= auto DisplayName= "通信監視 収集サービス"'
  nsExec::ExecToLog 'sc.exe description NetComMonitorCollector "通信監視の詳細モード用 ETW 収集。外部待受ポートは開きません。"'
  nsExec::ExecToLog 'sc.exe start NetComMonitorCollector'

  CreateDirectory "$SMPROGRAMS\通信監視"
  CreateShortCut "$SMPROGRAMS\通信監視\通信監視.lnk" "$INSTDIR\NetComMonitor.exe"
  CreateShortCut "$SMPROGRAMS\通信監視\アンインストール.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortCut "$DESKTOP\通信監視.lnk" "$INSTDIR\NetComMonitor.exe"

  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetComMonitor" "DisplayName" "通信監視"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetComMonitor" "UninstallString" "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetComMonitor" "DisplayVersion" "1.0.0"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetComMonitor" "Publisher" "net_com_monitor"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetComMonitor" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetComMonitor" "NoRepair" 1
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog 'sc.exe stop NetComMonitorCollector'
  nsExec::ExecToLog 'sc.exe delete NetComMonitorCollector'
  Delete "$DESKTOP\通信監視.lnk"
  RMDir /r "$SMPROGRAMS\通信監視"
  RMDir /r "$INSTDIR"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetComMonitor"
SectionEnd
