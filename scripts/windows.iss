#ifdef Preview
#define Channel " Preview"
#else
#define Channel ""
#endif
[Setup]
AppId=CodeSentinel.Windows.x64{#Channel}
AppName=CodeSentinel{#Channel}
AppVersion={#AppVersion}
VersionInfoVersion={#FileVersion}
AppPublisher=CodeSentinel Contributors
AppPublisherURL=https://github.com/superFRANK666/CodeSentinel
DefaultDirName={localappdata}\Programs\CodeSentinel{#Channel}
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist\assets
OutputBaseFilename=CodeSentinel-Setup-x64-v{#AppVersion}
UninstallDisplayIcon={app}\CodeSentinel.exe
Compression=zip
WizardStyle=modern
DisableProgramGroupPage=yes
CloseApplications=no

[Files]
Source: "..\dist\portable\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs; Excludes: "codesentinel.config.json"
Source: "..\dist\portable\codesentinel.config.json"; DestDir: "{app}"; Flags: onlyifdoesntexist uninsneveruninstall

[Icons]
Name: "{userprograms}\CodeSentinel{#Channel}"; Filename: "{app}\CodeSentinel.exe"; Parameters: "--gui"; WorkingDir: "{app}"
