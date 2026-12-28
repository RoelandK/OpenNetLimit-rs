; OpenNetLimit-RS Inno Setup installer script.
; Compiled by scripts\build-installer.ps1, which scripts\build-release.ps1 and the release workflow
; call after staging the package folder. Installs per machine because the service needs
; administrator rights to load the WinDivert driver.

#if Ver < EncodeVer(6, 3, 0)
  #error Inno Setup 6.3 or newer is required (x64os architecture identifiers).
#endif

#ifndef AppVersion
  #error AppVersion is required. Build with scripts\build-installer.ps1, or pass /DAppVersion=X.Y.Z
#endif

#ifndef SourceDir
  #error SourceDir is required: the release package folder scripts\build-release.ps1 assembles.
#endif

#ifndef OutputDir
  #define OutputDir "..\artifacts"
#endif

; Compile-time checks that the package scripts\build-release.ps1 assembles is complete.
#if !FileExists(AddBackslash(SourceDir) + "OpenNetLimit.UI.exe")
  #error SourceDir does not contain OpenNetLimit.UI.exe
#endif
#if !FileExists(AddBackslash(SourceDir) + "onl.exe")
  #error SourceDir does not contain onl.exe
#endif
#if !FileExists(AddBackslash(SourceDir) + "service\OpenNetLimit.Service.exe")
  #error SourceDir does not contain service\OpenNetLimit.Service.exe
#endif
#if !FileExists(AddBackslash(SourceDir) + "service\WinDivert.dll")
  #error SourceDir does not contain service\WinDivert.dll
#endif
#if !FileExists(AddBackslash(SourceDir) + "service\WinDivert64.sys")
  #error SourceDir does not contain service\WinDivert64.sys
#endif
#if !FileExists(AddBackslash(SourceDir) + "Install-Service.ps1")
  #error SourceDir does not contain Install-Service.ps1
#endif
#if !FileExists(AddBackslash(SourceDir) + "Uninstall-Service.ps1")
  #error SourceDir does not contain Uninstall-Service.ps1
#endif

[Setup]
; Distinct from the upstream C# OpenNetLimit installer's AppId so the two products do not
; overwrite or uninstall each other.
AppId={{1A5E5E9A-E944-4F60-957B-E45E5DD1EC97}
AppName=OpenNetLimit-RS
AppVersion={#AppVersion}
AppVerName=OpenNetLimit-RS v{#AppVersion}
AppPublisher=RoelandK
AppPublisherURL=https://github.com/RoelandK/OpenNetLimit-rs
AppSupportURL=https://github.com/RoelandK/OpenNetLimit-rs/issues
AppUpdatesURL=https://github.com/RoelandK/OpenNetLimit-rs/releases
DefaultDirName={autopf}\OpenNetLimit-RS
DefaultGroupName=OpenNetLimit-RS
DisableDirPage=auto
DisableProgramGroupPage=yes
OutputDir={#OutputDir}
OutputBaseFilename=OpenNetLimit-RS-{#AppVersion}-setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\crates\onl-ui\assets\OpenNetLimit.ico
PrivilegesRequired=admin
; WinDivert 2.2.2-A ships only x86 and x64 binaries (no ARM64 driver), and an x64 kernel driver
; cannot load under Arm64 emulation, so the installer is x64 Windows only.
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
UninstallDisplayIcon={app}\OpenNetLimit.UI.exe
UninstallDisplayName=OpenNetLimit-RS
CloseApplications=yes
ChangesEnvironment=yes
VersionInfoVersion={#AppVersion}
VersionInfoCompany=RoelandK
VersionInfoDescription=OpenNetLimit-RS installer
VersionInfoProductName=OpenNetLimit-RS
VersionInfoProductVersion={#AppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
english.TaskGroupAdditional=Additional options:
english.TaskAddToPath=Add the onl CLI to the system PATH
english.ServiceFailed=OpenNetLimit-RS was installed, but the OpenNetLimit-RS service could not be registered.%n%nRun "%1" from an Administrator PowerShell window to finish the service setup, or run the installer again.

[Messages]
english.UninstalledAll=%1 was removed from this PC.%n%nYour rules, traffic history and settings are still in %%ProgramData%%\OpenNetLimit.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "{cm:TaskAddToPath}"; GroupDescription: "{cm:TaskGroupAdditional}"; Flags: unchecked

[Dirs]
Name: "{app}"; Flags: uninsalwaysuninstall

[Files]
; The staged package holds OpenNetLimit.UI.exe, onl.exe, service\OpenNetLimit.Service.exe,
; service\WinDivert.dll, service\WinDivert64.sys, the install/uninstall scripts, docs and licenses.
; The uninstall script stays in {app} so the uninstaller can remove the service before files go.
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\OpenNetLimit-RS"; Filename: "{app}\OpenNetLimit.UI.exe"; WorkingDir: "{app}"
Name: "{group}\{cm:UninstallProgram,OpenNetLimit-RS}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\OpenNetLimit-RS"; Filename: "{app}\OpenNetLimit.UI.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\OpenNetLimit.UI.exe"; Description: "{cm:LaunchProgram,OpenNetLimit-RS}"; Flags: nowait postinstall skipifsilent

[Code]
const
  ServiceName = 'OpenNetLimit';
  EnvironmentKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

var
  ServiceInstallFailed: Boolean;

function RunHidden(const FileName, Params: String): Integer;
var
  ResultCode: Integer;
begin
  if not Exec(ExpandConstant('{sys}\') + FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    ResultCode := -1;
  Log(Format('%s %s exited with %d', [FileName, Params, ResultCode]));
  Result := ResultCode;
end;

function RunPowerShell(const Arguments: String): Integer;
begin
  Result := RunHidden('WindowsPowerShell\v1.0\powershell.exe', Arguments);
end;

function ServiceExists: Boolean;
begin
  Result := RunHidden('sc.exe', 'query ' + ServiceName) <> 1060;
end;

procedure CloseAppEverywhere;
begin
  RunHidden('taskkill.exe', '/F /IM OpenNetLimit.UI.exe');
end;

procedure StopService;
begin
  if ServiceExists then
    RunHidden('net.exe', 'stop ' + ServiceName);
end;

{ Runs the package's Install-Service.ps1 as Administrator (Setup is elevated). The script copies
  the service files to Program Files\OpenNetLimit Service, registers the service and starts it. }
function InstallServiceScript: Boolean;
var
  Script: String;
begin
  Script := ExpandConstant('{app}\Install-Service.ps1');
  if not FileExists(Script) then
  begin
    Log('Install-Service.ps1 was not found in ' + ExpandConstant('{app}') + '.');
    Result := False;
    Exit;
  end;
  Result := RunPowerShell('-NoProfile -ExecutionPolicy Bypass -File "' + Script + '"') = 0;
end;

{ Runs the package's Uninstall-Service.ps1, which stops the service and the WinDivert driver if it
  was loaded from the service folder, removes the service and cleans up its service folder. User
  data in %ProgramData%\OpenNetLimit is deliberately left alone. }
procedure UninstallService;
var
  Script: String;
  ServiceDir: String;
  ResultCode: Integer;
begin
  Script := ExpandConstant('{app}\Uninstall-Service.ps1');
  ResultCode := -1;
  if FileExists(Script) then
    ResultCode := RunPowerShell('-NoProfile -ExecutionPolicy Bypass -File "' + Script + '"')
  else
    Log('Uninstall-Service.ps1 was not found in ' + ExpandConstant('{app}') + '.');

  if ResultCode <> 0 then
  begin
    { Fallback when the script is missing or failed: remove the service directly. }
    if ServiceExists then
    begin
      StopService;
      RunHidden('sc.exe', 'delete ' + ServiceName);
    end;
    RunHidden('netsh.exe', 'http delete urlacl url=http://127.0.0.1:47719/');
    RegDeleteKeyIncludingSubkeys(HKLM, 'SYSTEM\CurrentControlSet\Services\EventLog\Application\' + ServiceName);
  end;

  { Install-Service.ps1 puts the running service in Program Files\OpenNetLimit Service. }
  ServiceDir := ExpandConstant('{commonpf}\OpenNetLimit Service');
  if DirExists(ServiceDir) then
    if not DelTree(ServiceDir, True, True, True) then
      Log('The service folder could not be removed: ' + ServiceDir);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  CloseAppEverywhere;
  StopService;
  Result := '';
end;

function NormalizePathEntry(const Value: String): String;
var
  S: String;
begin
  S := Trim(Value);
  if (Length(S) >= 2) and (S[1] = '"') and (S[Length(S)] = '"') then
    S := Trim(Copy(S, 2, Length(S) - 2));
  while (Length(S) > 3) and (S[Length(S)] = '\') do
    Delete(S, Length(S), 1);
  Result := LowerCase(S);
end;

procedure AddToSystemPath(const Dir: String);
var
  OldPath, Remaining, Segment, Target: String;
  SepPos: Integer;
begin
  if not RegQueryStringValue(HKLM, EnvironmentKey, 'Path', OldPath) then
    Exit;
  if OldPath = '' then
    Exit;

  Target := NormalizePathEntry(Dir);
  Remaining := OldPath;
  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Segment := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Segment := Remaining;
      Remaining := '';
    end;
    if NormalizePathEntry(Segment) = Target then
      Exit;
  end;

  if OldPath[Length(OldPath)] = ';' then
    OldPath := OldPath + Dir
  else
    OldPath := OldPath + ';' + Dir;

  if not RegWriteExpandStringValue(HKLM, EnvironmentKey, 'Path', OldPath) then
    Log('Failed to append install folder to system PATH.');
end;

procedure RemoveFromSystemPath(const Dir: String);
var
  OldPath, NewPath, Remaining, Segment, Target: String;
  SepPos: Integer;
  Changed: Boolean;
begin
  if not RegQueryStringValue(HKLM, EnvironmentKey, 'Path', OldPath) then
    Exit;
  if OldPath = '' then
    Exit;

  Target := NormalizePathEntry(Dir);
  NewPath := '';
  Remaining := OldPath;
  Changed := False;

  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Segment := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Segment := Remaining;
      Remaining := '';
    end;

    if NormalizePathEntry(Segment) = Target then
      Changed := True
    else if Segment <> '' then
    begin
      if NewPath <> '' then
        NewPath := NewPath + ';';
      NewPath := NewPath + Segment;
    end;
  end;

  if Changed then
  begin
    if not RegWriteExpandStringValue(HKLM, EnvironmentKey, 'Path', NewPath) then
      Log('Failed to remove install folder from system PATH.');
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    if not InstallServiceScript then
    begin
      ServiceInstallFailed := True;
      SuppressibleMsgBox(FmtMessage(CustomMessage('ServiceFailed'), [ExpandConstant('{app}\Install-Service.ps1')]), mbError, MB_OK, IDOK);
    end;
    if WizardIsTaskSelected('addtopath') then
      AddToSystemPath(ExpandConstant('{app}'));
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  if ServiceInstallFailed then
    Result := 1
  else
    Result := 0;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    CloseAppEverywhere;
    UninstallService;
    RemoveFromSystemPath(ExpandConstant('{app}'));
  end;
end;
