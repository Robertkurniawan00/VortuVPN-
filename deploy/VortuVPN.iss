; VortuVPN Inno Setup Installer Script
; Compile with ISCC.exe after running build.ps1

#define MyAppName "VortuVPN"
#define MyAppVersion "1.1.0"
#define MyAppPublisher "VortuVPN"
#define MyAppExeName "VortuVPN.exe"

[Setup]
AppId={{8E9B7D21-9A3C-4E12-B8C0-202611260001}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\VortuVPN
DefaultGroupName={#MyAppName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
SetupIconFile=..\src\VortuVPN.App\Resources\vortuvpn.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
AppMutex=Local\VortuVPNDesktopUI
OutputDir=..\dist
OutputBaseFilename=VortuVPN-Setup-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern

[Files]
Source: "..\dist\VortuVPN\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"

[Run]
Filename: "sc.exe"; Parameters: "stop VortuVPNCore"; Flags: runhidden waituntilterminated; StatusMsg: "Updating VortuVPNCore background service..."
Filename: "{app}\vortuvpn-core.exe"; Parameters: "service install"; Flags: runhidden waituntilterminated
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{app}\vortuvpn-core.exe"; Parameters: "service uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallVortuVPNService"
