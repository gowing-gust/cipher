; Inno Setup 6 script for the CIPHER Windows installer.
;
; Build (after packaging/build_desktop.py has produced packaging\dist\cipher\):
;   iscc /DAppVersion=2.2.0 /DArch=x64 packaging\windows\cipher.iss
;
; The installer is per-user and never asks for administrator rights
; (PrivilegesRequired=lowest). It installs to %LOCALAPPDATA%\Programs\CIPHER
; and adds Start-menu (and optional desktop) shortcuts plus an uninstaller.
; User data in %APPDATA%\CIPHER (key store, settings, output) is NOT removed
; on uninstall, so keys are never deleted by accident.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef Arch
  #define Arch "x64"
#endif

[Setup]
AppId={{062BE4AB-2E97-486E-81AB-7037EA6A6722}
AppName=CIPHER
AppVersion={#AppVersion}
AppVerName=CIPHER {#AppVersion}
AppPublisher=CIPHER contributors
AppComments=Local file and text encryption (AES-256-GCM, Argon2id). Runs offline.
DefaultDirName={localappdata}\Programs\CIPHER
DefaultGroupName=CIPHER
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist
OutputBaseFilename=CIPHER-{#AppVersion}-windows-{#Arch}-setup
SetupIconFile=..\icons\cipher.ico
UninstallDisplayIcon={app}\cipher.exe
UninstallDisplayName=CIPHER {#AppVersion}
LicenseFile=..\..\LICENSE
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "..\dist\cipher\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\PACKAGE_README.txt"; DestDir: "{app}"; DestName: "README.txt"; Flags: ignoreversion

[Icons]
Name: "{group}\CIPHER"; Filename: "{app}\cipher.exe"; WorkingDir: "{app}"; Comment: "Start CIPHER (opens in your browser)"
Name: "{group}\Uninstall CIPHER"; Filename: "{uninstallexe}"
Name: "{userdesktop}\CIPHER"; Filename: "{app}\cipher.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\cipher.exe"; Description: "Start CIPHER now"; Flags: nowait postinstall skipifsilent
