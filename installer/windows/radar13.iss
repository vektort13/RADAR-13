; RADAR-13's native, offline, single-file Windows installer.
; The Rust setup engine owns the application transaction; this shell owns its UI.
#ifndef R13_VERSION
  #error R13_VERSION must name the matching package version.
#endif
#ifndef R13_PACKAGE_DIR
  #error R13_PACKAGE_DIR must be the verified package directory.
#endif
#ifndef R13_WEBVIEW_INSTALLER
  #error R13_WEBVIEW_INSTALLER must be the official offline x64 runtime installer.
#endif
#ifndef R13_OUTPUT_DIR
  #error R13_OUTPUT_DIR must be the release output directory.
#endif

[Setup]
AppId=VektorT13.RADAR13.Setup
AppName=RADAR-13
AppVersion={#R13_VERSION}
AppVerName=RADAR-13 {#R13_VERSION}
AppPublisher=Vektor T13
AppPublisherURL=https://anti.bot
AppSupportURL=https://github.com/vektort13/RADAR-13/issues
AppUpdatesURL=https://github.com/vektort13/RADAR-13/releases/latest
DefaultDirName={autopf}\RADAR-13
UsePreviousAppDir=no
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
DisableWelcomePage=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.26100
CreateAppDir=no
CreateUninstallRegKey=no
UninstallFilesDir={autopf}\Vektor T13\RADAR-13 Setup
UninstallDisplayName=RADAR-13
UninstallDisplayIcon={autopf}\RADAR-13\radar13.exe
UninstallLogMode=append
CloseApplications=no
RestartApplications=no
SetupMutex=VektorT13.RADAR13.Setup
Uninstallable=yes
SetupLogging=yes
UninstallLogging=yes
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes
LZMABlockSize=262144
DiskSpanning=no
OutputDir={#R13_OUTPUT_DIR}
OutputBaseFilename=RADAR-13-{#R13_VERSION}-setup-x64
SetupIconFile=assets\radar13.ico
WizardStyle=modern dark polar includetitlebar
WizardSizePercent=120,120
WizardImageFile=assets\wizard.png
WizardImageStretch=yes
WizardSmallImageFile=assets\small.png
WizardImageBackColor=#091522
ShowLanguageDialog=auto
LanguageDetectionMethod=uilanguage
LicenseFile=..\..\licenses\WebView2-Runtime-LICENSE.txt

[Languages]
Name: english; MessagesFile: compiler:Default.isl
Name: russian; MessagesFile: compiler:Languages\Russian.isl

[LangOptions]
english.LanguageName=English
russian.LanguageName=Русский
DialogFontName=Segoe UI
DialogFontSize=10

[Messages]
english.WelcomeLabel1=Your Windows.%nOn the radar.
english.WelcomeLabel2=Clipboard. Keyboard. Connections.%n%nInstall RADAR-13 and see the activity behind your applications.
english.FinishedHeadingLabel=You're on the radar.
english.FinishedLabel=RADAR-13 is installed. The monitoring service is running.
english.ButtonNext=&Install
english.ButtonFinish=&Finish
english.ClickNext=Click Install to continue.
english.LicenseLabel=Microsoft WebView2 is needed to display RADAR-13. Its complete offline installer is included in this package. Review its license below.
russian.WelcomeLabel1=Ваша Windows.%nНа радаре.
russian.WelcomeLabel2=Буфер обмена. Клавиатура. Соединения.%n%nУстановите RADAR-13 и следите за активностью приложений.
russian.FinishedHeadingLabel=Вы на радаре.
russian.FinishedLabel=RADAR-13 установлен. Служба мониторинга работает.
russian.ButtonNext=&Установить
russian.ButtonFinish=&Готово
russian.ClickNext=Нажмите «Установить», чтобы продолжить.
russian.LicenseLabel=Для интерфейса RADAR-13 нужен Microsoft WebView2. Полный автономный установщик включён в этот пакет. Ознакомьтесь с лицензией ниже.

[CustomMessages]
english.Options=Options
english.OptionsTitle=Installation options
english.Desktop=Create a desktop shortcut
english.ScanEvents=Enable port scan events
english.ScanHint=Records inbound packets refused by Windows.
english.Apply=Done
english.Cancel=Cancel
english.Location=Install location
english.Author=By Vektor T13  ·  anti.bot
english.ProgressTitle=Bringing RADAR-13 online
english.ProgressSubtitle=Installing the application and monitoring service.
english.Unpacking=Unpacking the application
english.Verifying=Verifying the package
english.Runtime=Installing Microsoft WebView2
english.RuntimeHint=The included offline runtime is installed only when needed.
english.Applying=Installing RADAR-13
english.Step=Step %d of %d
english.Rollback=Restoring the previous installation
english.SetupFailed=Installation could not be completed.
english.RuntimeFailed=Microsoft WebView2 could not be installed. RADAR-13 has not been changed.
english.OpenLog=Open setup log
english.LogHint=Details are in %s
english.Launch=Open RADAR-13
english.Warning=RADAR-13 is installed, but a setup step needs attention. Open the setup log for details.
english.RemoveTitle=Remove RADAR-13
english.RemoveText=Remove the application and monitoring service?
english.RemoveHint=Your journal, rules and settings are kept by default.
english.RemoveData=Also delete the journal, rules and local settings
english.Remove=Uninstall
english.Removing=Removing RADAR-13
english.RemoveFailed=RADAR-13 could not be fully removed. The uninstaller has been kept so you can try again.
english.EngineMissing=The installed setup engine is missing. Run the RADAR-13 installer to repair the application first.
english.WindowsOnly=RADAR-13 requires 64-bit Windows.
russian.Options=Настроить
russian.OptionsTitle=Параметры установки
russian.Desktop=Создать ярлык на рабочем столе
russian.ScanEvents=Включить события сканирования портов
russian.ScanHint=Записывать входящие пакеты, отклонённые Windows.
russian.Apply=Готово
russian.Cancel=Отмена
russian.Location=Папка установки
russian.Author=Разработано Vektor T13  ·  anti.bot
russian.ProgressTitle=Выводим RADAR-13 на орбиту
russian.ProgressSubtitle=Устанавливаем приложение и службу мониторинга.
russian.Unpacking=Распаковка приложения
russian.Verifying=Проверка пакета
russian.Runtime=Установка Microsoft WebView2
russian.RuntimeHint=Встроенный автономный компонент устанавливается только при необходимости.
russian.Applying=Установка RADAR-13
russian.Step=Шаг %d из %d
russian.Rollback=Восстановление предыдущей версии
russian.SetupFailed=Не удалось завершить установку.
russian.RuntimeFailed=Не удалось установить Microsoft WebView2. RADAR-13 не был изменён.
russian.OpenLog=Открыть журнал установки
russian.LogHint=Подробности: %s
russian.Launch=Открыть RADAR-13
russian.Warning=RADAR-13 установлен, но один из этапов требует внимания. Подробности — в журнале установки.
russian.RemoveTitle=Удаление RADAR-13
russian.RemoveText=Удалить приложение и службу мониторинга?
russian.RemoveHint=По умолчанию журнал, правила и настройки сохраняются.
russian.RemoveData=Также удалить журнал, правила и локальные настройки
russian.Remove=Удалить
russian.Removing=Удаление RADAR-13
russian.RemoveFailed=Не удалось полностью удалить RADAR-13. Установщик сохранён для повторной попытки.
russian.EngineMissing=Не найден установленный механизм удаления. Запустите установщик RADAR-13 для восстановления приложения.
russian.WindowsOnly=Для RADAR-13 нужна 64-разрядная Windows.

[Files]
; Kept in separate solid blocks: extracting the small application never expands
; the much larger runtime, and an already installed runtime is never extracted.
Source: {#R13_PACKAGE_DIR}\*; DestDir: {tmp}\package; Flags: dontcopy recursesubdirs createallsubdirs
Source: {#R13_PACKAGE_DIR}\radar13-setup.exe; DestDir: {autopf}\Vektor T13\RADAR-13 Setup; DestName: radar13-maintenance.exe; Flags: ignoreversion
Source: {#R13_WEBVIEW_INSTALLER}; DestDir: {tmp}; DestName: WebView2Runtime-x64.exe; Flags: dontcopy solidbreak

[Icons]
Name: {commonprograms}\RADAR-13; Filename: {autopf}\RADAR-13\radar13.exe; WorkingDir: {autopf}\RADAR-13
Name: {commondesktop}\RADAR-13; Filename: {autopf}\RADAR-13\radar13.exe; WorkingDir: {autopf}\RADAR-13; Check: WantsDesktopShortcut

[Run]
Filename: {autopf}\RADAR-13\radar13.exe; Description: {cm:Launch}; WorkingDir: {autopf}\RADAR-13; Flags: postinstall nowait skipifsilent runascurrentuser

[Code]
const
  ProductUninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\RADAR-13';
  RuntimeKey = 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

var
  ProgressPage: TOutputProgressWizardPage;
  OptionsButton, LogButton: TNewButton;
  DesktopShortcut, ScanEvents, Installed, EngineWarnings: Boolean;
  Removing, RemoveData: Boolean;
  EngineProblem: String;

type
  TServiceStatus = record
    ServiceType, CurrentState, ControlsAccepted, Win32ExitCode,
    ServiceSpecificExitCode, CheckPoint, WaitHint: LongWord;
  end;

function OpenSCManager(Machine, Database: LongWord; Access: LongWord): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenService(Manager: THandle; Name: String; Access: LongWord): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function QueryServiceStatus(Service: THandle; var Status: TServiceStatus): Boolean;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function CloseServiceHandle(Handle: THandle): Boolean;
  external 'CloseServiceHandle@advapi32.dll stdcall';

function ServiceRemovedOrPending: Boolean;
var
  Manager, Service: THandle;
  Error: Integer;
begin
  Result := False;
  Manager := OpenSCManager(0, 0, 1);
  if Manager = 0 then Exit;
  try
    Service := OpenService(Manager, 'RADAR13', 4);
    if Service = 0 then begin
      Error := DLLGetLastError;
      Result := (Error = 1060) or (Error = 1072);
      Exit;
    end;
    { A stopped but still registered service needs another cleanup attempt. }
    CloseServiceHandle(Service);
  finally
    CloseServiceHandle(Manager);
  end;
end;

function Quote(const Value: String): String;
begin
  Result := '"' + Value + '"';
end;

function RuntimePresent: Boolean;
var
  Version: String;
  PackedVersion: Int64;
begin
  Result := RegQueryStringValue(HKLM32, RuntimeKey, 'pv', Version) and
    StrToVersion(Version, PackedVersion) and (PackedVersion > 0);
end;

function WantsDesktopShortcut: Boolean;
begin
  Result := DesktopShortcut;
end;

procedure OpenLog(Sender: TObject);
var
  Code: Integer;
begin
  if FileExists(ExpandConstant('{commonappdata}\RADAR-13\setup.log')) then
    ShellExec('open', ExpandConstant('{commonappdata}\RADAR-13\setup.log'), '', '', SW_SHOWNORMAL, ewNoWait, Code)
  else
    ShellExec('open', ExpandConstant('{log}'), '', '', SW_SHOWNORMAL, ewNoWait, Code);
end;

procedure ShowOptions(Sender: TObject);
var
  Form: TSetupForm;
  Desktop, Scan: TNewCheckBox;
  Hint: TNewStaticText;
  Done: TNewButton;
begin
  Form := CreateCustomForm(400, 186, True, True);
  try
    Form.Caption := CustomMessage('OptionsTitle');
    Form.Position := poScreenCenter;
    Desktop := TNewCheckBox.Create(Form);
    Desktop.Parent := Form;
    Desktop.SetBounds(ScaleX(24), ScaleY(24), ScaleX(350), ScaleY(24));
    Desktop.Caption := CustomMessage('Desktop');
    Desktop.Checked := DesktopShortcut;
    Scan := TNewCheckBox.Create(Form);
    Scan.Parent := Form;
    Scan.SetBounds(ScaleX(24), ScaleY(64), ScaleX(350), ScaleY(24));
    Scan.Caption := CustomMessage('ScanEvents');
    Scan.Checked := ScanEvents;
    Hint := TNewStaticText.Create(Form);
    Hint.Parent := Form;
    Hint.SetBounds(ScaleX(46), ScaleY(91), ScaleX(330), ScaleY(36));
    Hint.Caption := CustomMessage('ScanHint');
    Hint.WordWrap := True;
    Done := TNewButton.Create(Form);
    Done.Parent := Form;
    Done.SetBounds(ScaleX(274), ScaleY(144), ScaleX(102), ScaleY(26));
    Done.Caption := CustomMessage('Apply');
    Done.Default := True;
    Done.Cancel := True;
    Done.ModalResult := mrOk;
    if Form.ShowModal = mrOk then begin
      DesktopShortcut := Desktop.Checked;
      ScanEvents := Scan.Checked;
    end;
  finally
    Form.Free;
  end;
end;

procedure InitializeWizard;
var
  Location, Author: TNewStaticText;
begin
  DesktopShortcut := FileExists(ExpandConstant('{commondesktop}\RADAR-13.lnk'));
  ScanEvents := False;
  ProgressPage := CreateOutputProgressPage(CustomMessage('ProgressTitle'), CustomMessage('ProgressSubtitle'));
  WizardForm.WelcomeLabel1.Font.Size := 24;
  WizardForm.WelcomeLabel1.Height := ScaleY(78);
  WizardForm.WelcomeLabel2.Top := WizardForm.WelcomeLabel1.Top + WizardForm.WelcomeLabel1.Height + ScaleY(18);
  WizardForm.WelcomeLabel2.Height := ScaleY(94);
  Location := TNewStaticText.Create(WizardForm);
  Location.Parent := WizardForm.WelcomePage;
  Location.Left := WizardForm.WelcomeLabel2.Left;
  Location.Top := WizardForm.WelcomeLabel2.Top + WizardForm.WelcomeLabel2.Height + ScaleY(20);
  Location.Width := WizardForm.WelcomeLabel2.Width;
  Location.Height := ScaleY(42);
  Location.Caption := CustomMessage('Location') + #13#10 + ExpandConstant('{autopf}\RADAR-13');
  Location.WordWrap := True;
  Location.Font.Size := 9;
  OptionsButton := TNewButton.Create(WizardForm);
  OptionsButton.Parent := WizardForm.WelcomePage;
  OptionsButton.Left := Location.Left;
  OptionsButton.Top := Location.Top + Location.Height + ScaleY(8);
  OptionsButton.Width := ScaleX(112);
  OptionsButton.Height := ScaleY(27);
  OptionsButton.Caption := CustomMessage('Options');
  OptionsButton.Default := False;
  OptionsButton.OnClick := @ShowOptions;
  Author := TNewStaticText.Create(WizardForm);
  Author.Parent := WizardForm;
  Author.Left := ScaleX(18);
  Author.Top := WizardForm.NextButton.Top + ScaleY(6);
  Author.Width := ScaleX(240);
  Author.Height := ScaleY(20);
  Author.Caption := CustomMessage('Author');
  Author.Font.Size := 8;
  LogButton := TNewButton.Create(WizardForm);
  LogButton.Parent := WizardForm.FinishedPage;
  LogButton.Left := WizardForm.FinishedLabel.Left;
  LogButton.Top := WizardForm.FinishedLabel.Top + ScaleY(108);
  LogButton.Width := ScaleX(216);
  LogButton.Height := ScaleY(28);
  LogButton.Caption := CustomMessage('OpenLog');
  LogButton.OnClick := @OpenLog;
  LogButton.Visible := False;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = wpLicense) and RuntimePresent;
end;

procedure EngineOutput(const Line: String; const Error, FirstLine: Boolean);
var
  At, Slash, Colon, Number, Total: Integer;
  Tail, Mark: String;
begin
  Log(Line);
  if Error then begin
    EngineProblem := Line;
    Exit;
  end;
  if (Pos('FAILED ', Line) > 0) or (Pos('Refused:', Line) > 0) or
     (Pos('radar13-setup:', Line) = 1) then EngineProblem := Line;
  if Pos(' rollback', Line) > 0 then begin
    if not Removing then ProgressPage.SetText(CustomMessage('Rollback'), '');
    Exit;
  end;
  At := Pos(' done ', Line);
  Mark := ' done ';
  if At = 0 then begin At := Pos(' begin ', Line); Mark := ' begin '; end;
  if At = 0 then Exit;
  Tail := Copy(Line, At + Length(Mark), Length(Line));
  Slash := Pos('/', Tail);
  Colon := Pos(':', Tail);
  if (Slash < 2) or (Colon <= Slash) then Exit;
  Number := StrToIntDef(Copy(Tail, 1, Slash - 1), 0);
  Total := StrToIntDef(Copy(Tail, Slash + 1, Colon - Slash - 1), 0);
  if (Total < 1) or (Number < 1) or (Number > Total) then Exit;
  if Mark = ' begin ' then Number := Number - 1;
  if Removing then begin
    UninstallProgressForm.StatusLabel.Caption := CustomMessage('Removing');
    UninstallProgressForm.ProgressBar.Position := (Number * 100) div Total;
  end else begin
    ProgressPage.SetText(CustomMessage('Applying'), Format(CustomMessage('Step'), [Number, Total]));
    ProgressPage.SetProgress(Number, Total);
  end;
end;

function RunEngine(const ProgramFile, Arguments, WorkingDir: String; var Code: Integer): Boolean;
begin
  EngineProblem := '';
  Result := ExecAndLogOutput(ProgramFile, Arguments, WorkingDir, SW_SHOWNORMAL,
    ewWaitUntilTerminated, Code, @EngineOutput);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
  PackageDir, Engine, Arguments: String;
begin
  Result := '';
  if Installed then Exit;
  ProgressPage.SetText(CustomMessage('Unpacking'), '');
  ProgressPage.ProgressBar.Style := npbstMarquee;
  ProgressPage.SetProgress(1, 100);
  ProgressPage.Show;
  try
    try
      ExtractTemporaryFiles('{tmp}\package\*');
      PackageDir := ExpandConstant('{tmp}\package');
      Engine := PackageDir + '\radar13-setup.exe';
      ProgressPage.SetText(CustomMessage('Verifying'), '');
      if not RunEngine(Engine, 'install --dry-run --source ' + Quote(PackageDir), PackageDir, Code) or (Code <> 0) then begin
        Result := CustomMessage('SetupFailed') + #13#10 + EngineProblem;
        Exit;
      end;
      if not RuntimePresent then begin
        ProgressPage.SetText(CustomMessage('Runtime'), CustomMessage('RuntimeHint'));
        ExtractTemporaryFile('WebView2Runtime-x64.exe');
        if not ExecAndLogOutput(ExpandConstant('{tmp}\WebView2Runtime-x64.exe'), '/silent /install',
          ExpandConstant('{tmp}'), SW_SHOWNORMAL, ewWaitUntilTerminated, Code, nil) or
          not RuntimePresent then begin
          Result := CustomMessage('RuntimeFailed');
          Exit;
        end;
      end;
      Arguments := 'install --source ' + Quote(PackageDir);
      if ScanEvents then Arguments := Arguments + ' --scan-events on';
      ProgressPage.SetText(CustomMessage('Applying'), '');
      ProgressPage.ProgressBar.Style := npbstNormal;
      ProgressPage.SetProgress(0, 100);
      if not RunEngine(Engine, Arguments, PackageDir, Code) or ((Code <> 0) and (Code <> 3)) then begin
        Result := CustomMessage('SetupFailed') + #13#10 + EngineProblem + #13#10 +
          Format(CustomMessage('LogHint'), [ExpandConstant('{commonappdata}\RADAR-13\setup.log')]);
        Exit;
      end;
      EngineWarnings := Code = 3;
      Installed := True;
    except
      Result := CustomMessage('SetupFailed') + #13#10 + GetExceptionMessage;
    end;
  finally
    ProgressPage.Hide;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and Installed then begin
    if not RegWriteStringValue(HKLM64, ProductUninstallKey, 'UninstallString', Quote(ExpandConstant('{uninstallexe}')) + ' /SILENT /INTERACTIVE=1') or
       not RegWriteStringValue(HKLM64, ProductUninstallKey, 'QuietUninstallString', Quote(ExpandConstant('{uninstallexe}')) + ' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART') then
      RaiseException('Could not register the RADAR-13 uninstaller.');
    RegWriteStringValue(HKLM64, ProductUninstallKey, 'Publisher', 'Vektor T13');
    RegWriteStringValue(HKLM64, ProductUninstallKey, 'URLInfoAbout', 'https://anti.bot');
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpWelcome then begin
    OptionsButton.Default := False;
    WizardForm.NextButton.Default := True;
    WizardForm.ActiveControl := WizardForm.NextButton;
  end;
  if (CurPageID = wpFinished) and EngineWarnings then begin
    WizardForm.FinishedLabel.Caption := CustomMessage('Warning');
    LogButton.Visible := True;
  end;
end;

procedure CancelButtonClick(CurPageID: Integer; var Cancel, Confirm: Boolean);
begin
  if Assigned(ProgressPage) and (WizardForm.CurPageID = ProgressPage.ID) then begin
    Cancel := False;
    Confirm := False;
  end;
end;

function ConfirmRemoval: Boolean;
var
  Form: TSetupForm;
  Title, Hint: TNewStaticText;
  Choice: TNewCheckBox;
  RemoveButton, CancelButton: TNewButton;
begin
  Form := CreateCustomForm(456, 224, True, True);
  try
    Form.Caption := CustomMessage('RemoveTitle');
    Form.Position := poScreenCenter;
    Title := TNewStaticText.Create(Form);
    Title.Parent := Form;
    Title.SetBounds(ScaleX(24), ScaleY(22), ScaleX(408), ScaleY(44));
    Title.Caption := CustomMessage('RemoveText');
    Title.Font.Size := 13;
    Title.WordWrap := True;
    Hint := TNewStaticText.Create(Form);
    Hint.Parent := Form;
    Hint.SetBounds(ScaleX(24), ScaleY(78), ScaleX(408), ScaleY(38));
    Hint.Caption := CustomMessage('RemoveHint');
    Hint.WordWrap := True;
    Choice := TNewCheckBox.Create(Form);
    Choice.Parent := Form;
    Choice.SetBounds(ScaleX(24), ScaleY(126), ScaleX(408), ScaleY(36));
    Choice.Caption := CustomMessage('RemoveData');
    Choice.Checked := False;
    RemoveButton := TNewButton.Create(Form);
    RemoveButton.Parent := Form;
    RemoveButton.SetBounds(ScaleX(204), ScaleY(180), ScaleX(110), ScaleY(28));
    RemoveButton.Caption := CustomMessage('Remove');
    RemoveButton.ModalResult := mrOk;
    CancelButton := TNewButton.Create(Form);
    CancelButton.Parent := Form;
    CancelButton.SetBounds(ScaleX(324), ScaleY(180), ScaleX(108), ScaleY(28));
    CancelButton.Caption := CustomMessage('Cancel');
    CancelButton.ModalResult := mrCancel;
    CancelButton.Default := True;
    CancelButton.Cancel := True;
    Result := Form.ShowModal = mrOk;
    RemoveData := Result and Choice.Checked;
  finally
    Form.Free;
  end;
end;

function InitializeUninstall: Boolean;
begin
  Result := FileExists(ExpandConstant('{autopf}\Vektor T13\RADAR-13 Setup\radar13-maintenance.exe'));
  if not Result then begin
    if not UninstallSilent then MsgBox(CustomMessage('EngineMissing'), mbError, MB_OK);
    Exit;
  end;
  RemoveData := ExpandConstant('{param:REMOVEDATA|0}') = '1';
  if (ExpandConstant('{param:INTERACTIVE|0}') = '1') or not UninstallSilent then
    Result := ConfirmRemoval;
end;

procedure InitializeUninstallProgressForm;
begin
  UninstallProgressForm.Caption := CustomMessage('RemoveTitle');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
  Engine, Arguments: String;
begin
  if CurUninstallStep <> usUninstall then Exit;
  Removing := True;
  Engine := ExpandConstant('{tmp}\radar13-remove.exe');
  if not CopyFile(ExpandConstant('{autopf}\Vektor T13\RADAR-13 Setup\radar13-maintenance.exe'), Engine, False) then
    RaiseException(CustomMessage('EngineMissing'));
  Arguments := 'uninstall';
  if RemoveData then Arguments := Arguments + ' --remove-data';
  if not RunEngine(Engine, Arguments, ExpandConstant('{tmp}'), Code) or ((Code <> 0) and (Code <> 3)) then
    RaiseException(CustomMessage('RemoveFailed') + #13#10 + EngineProblem);
  if RegKeyExists(HKLM64, ProductUninstallKey) or
     FileExists(ExpandConstant('{autopf}\RADAR-13\radar13-service.exe')) or
     FileExists(ExpandConstant('{autopf}\RADAR-13\radar13-setup.exe')) or
     not ServiceRemovedOrPending then
    RaiseException(CustomMessage('RemoveFailed') + #13#10 +
      Format(CustomMessage('LogHint'), [ExpandConstant('{commonappdata}\RADAR-13\setup.log')]));
  if RemoveData then begin
    DeleteFile(ExpandConstant('{localappdata}\RADAR-13\settings.json'));
    RemoveDir(ExpandConstant('{localappdata}\RADAR-13'));
  end;
end;
