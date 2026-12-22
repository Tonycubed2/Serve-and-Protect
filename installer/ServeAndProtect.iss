; Serve and Protect installer (Inno Setup 6).
; Build: ISCC.exe /DAppVersion=0.5.15 /DSourceDir=..\publish installer\ServeAndProtect.iss
; Installs to C:\Program Files\Serve and Protect, registers the Windows service and the tray icon task through
; "ServeAndProtect.exe --post-install", and upgrades in place (same AppId): the service is stopped, files are
; replaced, settings are migrated and the service is started again. Uninstall is in Add/Remove Programs.

#ifndef AppVersion
  #define AppVersion "0.5.15"
#endif
#ifndef SourceDir
  #define SourceDir "..\publish"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist-installer"
#endif

[Setup]
AppId={{8E4B6A52-5C2D-4C1E-9B7A-3F0D2E61A9C4}
AppName=Serve and Protect
AppVersion={#AppVersion}
AppVerName=Serve and Protect {#AppVersion}
AppPublisher=Tonycubed2
AppCopyright=Copyright (C) 2026 Tonycubed2. All rights reserved.
LicenseFile=..\LICENSE
VersionInfoCompany=Tonycubed2
VersionInfoCopyright=Copyright (C) 2026 Tonycubed2. All rights reserved.
VersionInfoProductName=Serve and Protect
AppPublisherURL=https://github.com/Tonycubed2/Serve-and-Protect
AppSupportURL=https://github.com/Tonycubed2/Serve-and-Protect/issues
AppUpdatesURL=https://github.com/Tonycubed2/Serve-and-Protect/releases
DefaultDirName={autopf}\Serve and Protect
DisableDirPage=yes
DisableProgramGroupPage=yes
DefaultGroupName=Serve and Protect
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputDir={#OutputDir}
OutputBaseFilename=ServeAndProtect-Setup-{#AppVersion}
SetupIconFile=..\src\ServeAndProtect.App\Assets\ServeAndProtect.ico
UninstallDisplayIcon={app}\ServeAndProtect.exe
UninstallDisplayName=Serve and Protect
VersionInfoVersion={#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=no
RestartApplications=no

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\Serve and Protect"; Filename: "{app}\ServeAndProtect.exe"; Parameters: "--tray"

[Run]
; --post-install runs elevated (no postinstall flag) as part of setup, before the finish page.
Filename: "{app}\ServeAndProtect.exe"; Parameters: "--post-install"; StatusMsg: "Registering the Serve and Protect service..."; Flags: runhidden waituntilterminated
; Launch the tray as the signed-in user, not as the elevated installer. CreateProcess of cmd.exe
; always succeeds, so a problem starting the tray is not shown as a failed install (error 740).
Filename: "{cmd}"; Parameters: "/C start """" ""{app}\ServeAndProtect.exe"" --tray"; Description: "Open Serve and Protect"; Flags: postinstall nowait skipifsilent runhidden runasoriginaluser
; Silent upgrades (including those started by the SYSTEM service) skip the line above. --post-install
; starts the "Serve and Protect" sign-in task so the tray comes back for the signed-in user.

[Code]
var
  DeleteData: Boolean;

function DotNetDesktopRuntimePresent(): Boolean;
var
  FindRec: TFindRec;
begin
  Result := False;
  if FindFirst(ExpandConstant('{commonpf64}\dotnet\shared\Microsoft.WindowsDesktop.App\8.*'), FindRec) then
  begin
    Result := True;
    FindClose(FindRec);
  end;
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  if not DotNetDesktopRuntimePresent() then
  begin
    { Silent background upgrades must not wait on a message box. }
    if WizardSilent() then
    begin
      Result := False;
      Exit;
    end;
    if MsgBox('Serve and Protect needs the Microsoft .NET 8 Desktop Runtime (x64), which was not found.' + #13#10 +
              'Install it from Microsoft (dotnet.microsoft.com, ".NET Desktop Runtime 8"), then run this installer again.' + #13#10#13#10 +
              'Continue anyway?', mbConfirmation, MB_YESNO) = IDNO then
      Result := False;
  end;
end;

procedure StopEverything();
var
  ResultCode: Integer;
begin
  { Stopping the service makes it turn Defender real-time protection back on and remove its temporary exclusions. }
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop ServeAndProtect', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(3000);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM ServeAndProtect.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM ServeAndProtect.Service.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopEverything();
  Result := '';
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  DeleteData := False;
  if not UninstallSilent() then
  begin
    case MsgBox('Also delete Serve and Protect''s data?' + #13#10#13#10 +
                'Yes deletes settings, logs, quarantine, backups and the install snapshots Serve and Protect made.' + #13#10 +
                'No keeps them in C:\ProgramData\ServeAndProtect (a later install picks them up again).' + #13#10#13#10 +
                'Microsoft Defender real-time protection is turned on either way. Nothing else in Defender is turned off.',
                mbConfirmation, MB_YESNOCANCEL) of
      IDYES: DeleteData := True;
      IDNO: DeleteData := False;
    else
      Result := False;
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
  Params: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    Params := '--uninstall-cleanup';
    if DeleteData then
      Params := Params + ' --purge';
    { Stops and deletes the service, removes the tasks, the app's own Defender exclusions and policy entries,
      turns real-time protection on; deletes data and the app's own snapshots only when chosen above. }
    Exec(ExpandConstant('{app}\ServeAndProtect.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    StopEverything();
  end;
end;
