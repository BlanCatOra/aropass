; Aropass v0.9.0 Windows installer (Inno Setup 6)
; Build the release binaries first (cargo build --release --offline) or run
; scripts\package-windows.ps1, which invokes ISCC.exe when it is installed.

#define MyAppName "Aropass"
#define MyAppVersion "0.9.0"
#define MyAppPublisher "BlanCatOra"
#define MyAppExeName "aropass-desktop.exe"

[Setup]
AppId={{8F1B2C64-9A7D-4E3B-B5A2-6C0D1E4F7A89}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\Aropass
DefaultGroupName=Aropass
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\crates\aropass-desktop\assets\aropass.ico
UninstallDisplayIcon={app}\aropass.ico
LicenseFile=..\LICENSE
OutputDir=output
OutputBaseFilename=aropass-windows-x64-setup-v{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "startmenuicon"; Description: "Create a Start Menu shortcut"; GroupDescription: "{cm:AdditionalIcons}"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\target\release\aropass-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\aropass-native-host.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\browser-extension\*"; DestDir: "{app}\browser-extension"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\crates\aropass-desktop\assets\aropass.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\PRIVACY.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\aropass.ico"; Tasks: startmenuicon
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\aropass.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
