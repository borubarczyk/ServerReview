<#
.SYNOPSIS
    Przegląd serwerów – zbiorczy audyt stanu serwerów Windows w domenie z GUI (WPF).

.DESCRIPTION
    Łączy się równolegle (WinRM / Invoke-Command, pula wątków z limitem czasu na każdy serwer) ze wszystkimi
    serwerami z listy i zbiera:
      - system: uptime, oczekujący restart, ostatnia aktualizacja, CPU/RAM, role, WSUS, wirtualizacja (host Hyper-V gościa)
      - dyski, adresację IP, porty nasłuchujące, aktywne połączenia (z procesem i usługą)
      - usługi (nie-Microsoft, zatrzymane automatyczne, konta usług, niecytowane ścieżki)
      - harmonogram zadań (poza \Microsoft\) z wynikiem ostatniego uruchomienia
      - błędy i zdarzenia krytyczne z System/Application, historię restartów i przestoje (wyłączenie → start)
      - zdarzenia bezpieczeństwa (nieudane logowania, zmiany kont i grup, czyszczenie logów, nowe usługi)
      - oprogramowanie, aktualizacje KB, grupy uprzywilejowane, konta lokalne, sesje RDP
      - udziały, autostart, certyfikaty, zawartość wskazanych folderów
      - Hyper-V: pojemność hosta, maszyny wirtualne (system gościa, adresy IP), checkpointy, dyski VM, klaster
      - podstawowy hardening (SMBv1, NLA, WDigest, NTLM, Defender, zapora, LLMNR, autologon...)
    Każdy skan zapisuje migawkę (JSON, domyślnie skompresowaną). Kolejny skan porównuje się z poprzednim i pokazuje,
    co NOWEGO pojawiło się na serwerze (usługi, zadania, porty, admini, autostart, oprogramowanie).

    Niedostępne serwery są diagnozowane ze stacji (DNS, ping, porty WinRM/RPC/SMB/RDP, konto komputera w AD,
    klasyfikacja błędu WinRM, stan maszyny wirtualnej na hoście Hyper-V), a każdy wynik trafia do dziennika
    dostępności. Dziennik operacji (panel na dole okna, Ctrl+L) zapisuje się do Logs\ServerReview_RRRRMMDD.log.
    Program można zablokować PIN-em (przycisk z kłódką, Ctrl+Shift+L, automatycznie po bezczynności).
    Widok „Weryfikacja stanu” (Ctrl+4) w kilka sekund na serwer sprawdza bieżący stan bez pełnego skanu: usługi automatyczne i kluczowe
    usługi ról, zdarzenia z 1 h i 24 h, obciążenie, dyski, oczekujący restart, certyfikaty, karty sieciowe, Hyper-V, klaster, kontroler domeny.
    Maszyny z Linuksem nie są skanowane – są rozpoznawane na hostach Hyper-V i pomijane.

.PARAMETER ServerListFile
    Własny plik z listą serwerów (domyślnie servers.txt obok skryptu).

.PARAMETER Scan
    Tryb bez okna (np. zadanie Harmonogramu zadań): skanuje wszystkie serwery z listy, zapisuje migawki, dziennik
    i raport HTML, po czym kończy pracę z kodem 0 (wszystkie serwery odpowiedziały), 1 (część serwerów bez
    połączenia) albo 2 (skan się nie odbył). PIN nie jest wymagany.

.PARAMETER ReportMode
    Z -Scan: rodzaj raportu HTML – Summary (problemy i pozycje wymagające uwagi, domyślnie) albo Full (wszystkie sekcje).

.PARAMETER NoReport
    Z -Scan: bez raportu HTML.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\ServerReview.ps1

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\ServerReview.ps1 -Scan -ReportMode Summary

.NOTES
    Wymagania:
      - Windows PowerShell 5.1 na stacji, z której uruchamiasz (WPF)
      - WinRM na serwerach (domyślnie włączony na Windows Server 2012+), port 5985
      - konto z uprawnieniami administratora lokalnego na serwerach (odczyt dziennika Security)
    Plik musi być zapisany jako UTF-8 z BOM (polskie znaki w Windows PowerShell 5.1).

    Copyright (C) 2026 Borys Kaleta
    Wszelkie prawa zastrzeżone. Licencja zastrzeżona - zobacz plik LICENSE.
    Używanie, kopiowanie, modyfikowanie i rozpowszechnianie wymaga uprzedniej zgody autora.
    Program jest dostarczany bez jakichkolwiek gwarancji.

.LINK
    https://github.com/borubarczyk/ServerReview
#>
[CmdletBinding()]
param(
    [string]$ServerListFile,
    [switch]$Scan,
    [ValidateSet('Summary', 'Full')][string]$ReportMode = 'Summary',
    [switch]$NoReport,
    [switch]$TestNotify
)

#region ── Konfiguracja ─────────────────────────────────────────────────────────
$Base = if ($PSScriptRoot) { $PSScriptRoot } else { Join-Path $env:USERPROFILE 'Documents\ServerReview' }

$Config = [ordered]@{
    EventDays              = 7        # domyślny zakres zdarzeń (można zmienić w GUI)
    MaxEvents              = 3000     # limit pobieranych zdarzeń na dziennik
    IncludeWarnings        = $false   # $true = także ostrzeżenia z System/Application (dużo szumu)
    DiskWarnPct            = 20
    DiskCritPct            = 10
    DiskMinFreeGB          = 0        # dysk poniżej progu krytycznego, ale z co najmniej tyloma GB wolnego = tylko ostrzeżenie (duże wolumeny; 0 = bez warunku)
    UptimeWarnDays         = 45
    PatchWarnDays          = 45
    CertWarnDays           = 30
    CheckpointWarnDays     = 7
    FailedLogonWarn        = 25
    RecentSoftwareDays     = 14
    RamWarnPct             = 90
    CommitWarnPct          = 90       # zajętość pamięci wirtualnej (commit) [%]
    TimeSkewWarnSec        = 60       # różnica czasu serwera względem stacji skanującej [s]
    TimeSkewCritSec        = 300      # Kerberos domyślnie toleruje 5 minut
    SupportWarnDays        = 365      # uprzedzaj o końcu wsparcia systemu [dni]
    DiskWearWarnPct        = 90       # zużycie SSD wg licznika niezawodności [%]
    DiskRetryWarn          = 10       # tyle zdarzeń 129/153/157 (reset/ponowienie I/O) w okresie = ostrzeżenie
    BugCheckCritCount      = 2        # tyle awarii BSOD w okresie = problem krytyczny
    DiskForecastDays       = 30       # prognoza: dysk spadnie poniżej progu krytycznego w ciągu tylu dni = ostrzeżenie
    DiskForecastCritDays   = 7        # prognoza: dysk zapełni się w ciągu tylu dni = problem krytyczny
    BackupWarnDays         = 2        # ostatnia udana kopia zapasowa starsza niż tyle dni = ostrzeżenie
    BackupCritDays         = 7        # ... = problem krytyczny (także bazy SQL bez kopii danych)
    SqlLogBackupHours      = 24       # baza SQL w modelu FULL/BULK_LOGGED bez kopii dziennika od tylu godzin = ostrzeżenie (dziennik rośnie)
    DhcpWarnPct            = 85       # zajętość zakresu DHCP: ostrzeżenie od [%]
    DhcpCritPct            = 95       # ... krytyczne od [%]
    ThrottleLimit          = 25       # ile serwerów skanować równolegle
    ServerTimeoutSec       = 300      # limit czasu zbierania danych z JEDNEGO serwera (liczony od chwili, gdy jego skan ruszył)
    ConnectTimeoutSec      = 30       # limit nawiązania połączenia WinRM
    ScanTimeoutSec         = 3600     # limit czasu całego skanu (zabezpieczenie)
    Preflight              = $true    # szybki test portu WinRM 5985 przed skanem – wyłączony serwer nie zajmuje wątku przez pełny limit połączenia
    RetryFailed            = $true    # po skanie jedna ponowna próba dla serwerów z błędem, który może być chwilowy (restart, WinRM jeszcze nie wstał)
    SnapshotsToKeep        = 30
    CompressSnapshots      = $true    # migawki zapisywane jako .json.gz (ok. 10x mniej miejsca przy dużej liczbie serwerów)
    AdminPromptOnStart     = $true    # start bez uprawnień administratora: pytanie o ponowne uruchomienie jako administrator (UAC)
    # Diagnostyka niedostępnych serwerów (ze stacji): sprawdzane porty TCP i limit czasu pojedynczej próby
    DiagPorts              = @(5985, 5986, 135, 445, 3389)
    DiagTimeoutMs          = 2000
    # Hyper-V: pamięć przydzielona działającym maszynom względem RAM hosta i stosunek vCPU do procesorów logicznych
    HostRamWarnPct         = 90
    VcpuRatioWarn          = 6
    HvHostMinFreeGB        = 8        # host Hyper-V: zajęty RAM to normalny stan (pamięć maszyn), liczy się zapas wolnej pamięci
    VmOffInfoDays          = 30       # maszyna wyłączona dłużej = prawdopodobnie wycofana
    # Weryfikacja stanu serwerów (widok „Weryfikacja stanu”, Ctrl+4): lekkie sprawdzenie bieżącego stanu i progi jego oceny
    HealthErr1hWarn        = 10       # błędy (System + Application) w ostatniej godzinie: ostrzeżenie od tylu
    HealthErr24hWarn       = 100      # błędy w ostatnich 24 h: ostrzeżenie od tylu
    HealthWarn24hWarn      = 500      # ostrzeżenia w ostatnich 24 h: ostrzeżenie od tylu
    HealthCpuWarnPct       = 90       # CPU (średnia z 3 pomiarów co ok. 1 s): ostrzeżenie od [%]
    HealthCertDays         = 14       # certyfikaty komputera wygasające w ciągu tylu dni (także wygasłe w ostatnich 30 dniach, bez następcy)
    HealthMaxEvents        = 5000     # limit odczytywanych zdarzeń z 24 h (osobno System i Application)
    HealthTimeoutSec       = 60       # limit czasu sprawdzenia jednego serwera [s]
    HealthAutoMinutes      = 0        # sprawdzanie automatyczne co tyle minut (0 = wyłączone)
    # Active Directory: przycisk „Pobierz z AD” (pusta ścieżka = cała domena) i diagnoza kont komputerów
    AdSearchBase           = ''
    AdInactiveDays         = 60
    # Dziennik operacji (Logs\ServerReview_RRRRMMDD.log) i dziennik dostępności (Logs\Availability_RRRRMM.csv)
    LogRetentionDays       = 90
    # Blokada programu po bezczynności [min] (działa, gdy ustawiono PIN; 0 = wyłączona)
    LockIdleMinutes        = 10
    # Wyciszone problemy: @{ Server = 'SRV01' albo '*'; Key = klucz problemu; Text = przykładowa treść; Added; By }
    IgnoredIssues          = @()
    # Foldery sprawdzane na KAŻDYM serwerze (zmienne środowiskowe są rozwijane zdalnie)
    Folders                = @('C:\Temp', 'C:\Windows\Temp', 'C:\Users\Public\Downloads', 'C:\Install', 'C:\Scripts')
    # Usługi automatyczne, których zatrzymanie nie jest problemem (obsługiwane wildcardy)
    IgnoredStoppedServices = @(
        'gupdate', 'gupdatem', 'GoogleUpdater*', 'edgeupdate', 'edgeupdatem', 'MicrosoftEdgeElevationService',
        'sppsvc', 'RemoteRegistry', 'MapsBroker', 'ShellHWDetection', 'tiledatamodelsvc', 'CDPSvc',
        'CDPUserSvc_*', 'OneSyncSvc_*', 'WpnUserService_*', 'WbioSrvc', 'TrustedInstaller', 'clr_optimization_*',
        'stisvc', 'BITS', 'DoSvc', 'wuauserv', 'UsoSvc', 'WaaSMedicSvc', 'AGSService', 'Net Driver HPZ12',
        'Pml Driver HPZ12', 'IaasVmProvider', 'WSearch', 'ClickToRunSvc', 'ose64', 'AdobeARMservice', 'uhssvc',
        'dmwappushservice', 'lfsvc', 'BthAvctpSvc', 'camsvc', 'Intel(R) TPM Provisioning Service', 'SysMain'
    )
    # Porty uznawane za wrażliwe przy przeglądzie reguł zapory (sekcja Ekspozycja)
    ExposedPorts           = @(21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986)
    # Subskrypcje WMI obecne w czystym systemie – nie są zgłaszane (sekcja Trwałość)
    IgnoredWmiConsumers    = @('SCM Event Log Filter', 'SCM Event Log Consumer', 'BVTFilter', 'BVTConsumer')
    # Wymagane podkategorie audytu. GUID jest niezależny od języka systemu. Need: 1 = sukces, 2 = niepowodzenie, 3 = oba
    AuditRequired          = @(
        @{ Guid = '0CCE9215-69AE-11D9-BED3-505054503030'; Need = 2; Why = 'nieudane logowania (4625)' }
        @{ Guid = '0CCE9242-69AE-11D9-BED3-505054503030'; Need = 2; Why = 'nieudane uwierzytelnienia Kerberos (4771)'; DcOnly = $true }
        @{ Guid = '0CCE9235-69AE-11D9-BED3-505054503030'; Need = 1; Why = 'zmiany kont (4720, 4722, 4724, 4726, 4740)' }
        @{ Guid = '0CCE9237-69AE-11D9-BED3-505054503030'; Need = 1; Why = 'zmiany grup (4728, 4732, 4756)' }
        @{ Guid = '0CCE9211-69AE-11D9-BED3-505054503030'; Need = 1; Why = 'instalacja usług (4697)' }
        @{ Guid = '0CCE9227-69AE-11D9-BED3-505054503030'; Need = 1; Why = 'tworzenie zadań harmonogramu (4698)' }
        @{ Guid = '0CCE922F-69AE-11D9-BED3-505054503030'; Need = 1; Why = 'zmiany polityki audytu' }
    )
    # Podatności (CVE): stacja pobiera dane Microsoft (Security Update Guide) i katalog CISA KEV i wylicza brakujące poprawki Windows
    CveCheck               = $true
    CveMonths              = 12      # okres danych [miesiące]
    CveRefreshHours        = 24      # dane starsze niż tyle godzin są pobierane ponownie
    CveProxy               = ''      # serwer proxy dla pobierania, np. http://proxy:8080 (puste = ustawienia systemowe)
    # Koniec rozszerzonego wsparcia Microsoft wg numeru kompilacji (bez płatnego ESU)
    OsSupportEnd           = @{ '6001' = '2020-01-14'; '6002' = '2020-01-14'; '6003' = '2020-01-14'; '7600' = '2020-01-14'; '7601' = '2020-01-14'; '9200' = '2023-10-10'; '9600' = '2023-10-10'; '14393' = '2027-01-12'; '17763' = '2029-01-09'; '20348' = '2031-10-14'; '26100' = '2034-10-10' }
    # Powiadomienia po skanie bez okna (-Scan): e-mail (SMTP) i/lub webhook (Slack, Mattermost, Microsoft Teams – Workflows)
    NotifyOnlyNew          = $true   # tylko gdy pojawiły się nowe problemy krytyczne (względem poprzedniego powiadomienia)
    NotifyWarnings         = $false  # także nowe ostrzeżenia
    SmtpServer             = ''      # puste = bez e-maila
    SmtpPort               = 25
    SmtpUseSsl             = $false
    SmtpFrom               = ''
    SmtpTo                 = @()
    SmtpAttachReport       = $true   # dołącz raport HTML
    WebhookUrl             = ''      # puste = bez webhooka
    WebhookTeams           = $false  # format karty adaptacyjnej (Teams Workflows) zamiast {"text": …}
    # Sekcje pomijane podczas skanu – ustawiane w oknie Ustawienia (puste = skanuj wszystko)
    SkipSections           = @()
    ServerListFile         = Join-Path $Base 'servers.txt'
    SnapshotDir            = Join-Path $Base 'Snapshots'
    ReportDir              = Join-Path $Base 'Reports'
    LogDir                 = Join-Path $Base 'Logs'
    CacheDir               = Join-Path $Base 'Cache'       # dane CVE pobierane przez stację (Microsoft, CISA)
    SettingsFile           = Join-Path $Base 'settings.json'   # zapis z okna Ustawienia (nadpisuje wartości powyżej)
}
if ($ServerListFile) { $Config.ServerListFile = $ServerListFile }
#endregion

#region ── Start: wersja PowerShell i tryb STA ───────────────────────────────────
$script:AppVersion = '2.0'
# WPF wymaga wątku STA; skrypt jest pisany pod Windows PowerShell 5.1 – z PowerShell 7 (Core) też przełączamy się na powershell.exe.
# Tryb bez okna (-Scan) nie potrzebuje STA, ale z PowerShell 7 też przechodzi na 5.1 (czeka na wynik i oddaje kod wyjścia).
$isCore = $PSVersionTable.PSEdition -eq 'Core'
$isSta  = [Threading.Thread]::CurrentThread.GetApartmentState() -eq 'STA'
$noGui  = $Scan -or $TestNotify   # tryby bez okna nie potrzebują STA
if ($isCore -or (-not $noGui -and -not $isSta)) {
    if (-not $PSCommandPath) { throw 'Uruchom skrypt jako plik: powershell.exe -STA -File .\ServerReview.ps1' }
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $argList = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($ServerListFile) { $argList += @('-ServerListFile', "`"$ServerListFile`"") }   # nie gub parametrów przy ponownym uruchomieniu
    # Start-Process (inaczej niż zwykłe wywołanie) przekazuje ścieżki modułów PowerShell 7 do 5.1 – moduły systemowe z PS 7
    # nie ładują się wtedy w 5.1 (np. Get-Credential); czyścimy je tylko na czas uruchomienia procesu potomnego
    $pmp = $env:PSModulePath
    if ($isCore) { $env:PSModulePath = $null }
    $p = $null
    try {
        if ($noGui) {
            if ($Scan) { $argList += @('-Scan', '-ReportMode', $ReportMode) }
            if ($NoReport) { $argList += '-NoReport' }
            if ($TestNotify) { $argList += '-TestNotify' }
            $p = Start-Process -FilePath $exe -ArgumentList $argList -Wait -PassThru -NoNewWindow
        } else { Start-Process -FilePath $exe -ArgumentList $argList }
    } finally { if ($isCore) { $env:PSModulePath = $pmp } }
    if ($noGui) { exit $p.ExitCode }
    return
}
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
Add-Type -AssemblyName System.Windows.Forms   # pozycja kursora (blokada po bezczynności)
# Folder danych musi być zapisywalny (np. skrypt na udziale tylko do odczytu) – inaczej dane trafiają do %LOCALAPPDATA%\ServerReview
$script:BaseFallback = ''
try {
    New-Item -ItemType Directory -Force -Path $Base -ErrorAction Stop | Out-Null
    $probe = Join-Path $Base ('.sr_write_test_{0}.tmp' -f [guid]::NewGuid().ToString('N'))
    [IO.File]::WriteAllText($probe, 'x'); [IO.File]::Delete($probe)
} catch {
    $newBase = Join-Path $env:LOCALAPPDATA 'ServerReview'
    New-Item -ItemType Directory -Force -Path $newBase | Out-Null
    foreach ($k in 'SnapshotDir', 'ReportDir', 'LogDir', 'CacheDir', 'SettingsFile') { $Config[$k] = $Config[$k].Replace($Base, $newBase) }
    # lista serwerów i ustawienia: kopia przy pierwszym uruchomieniu, dalej zapisywane w nowym miejscu
    $oldList = $Config.ServerListFile
    if (-not $ServerListFile) {
        $Config.ServerListFile = Join-Path $newBase 'servers.txt'
        if ((Test-Path -LiteralPath $oldList) -and -not (Test-Path -LiteralPath $Config.ServerListFile)) { Copy-Item -LiteralPath $oldList -Destination $Config.ServerListFile -ErrorAction SilentlyContinue }
    }
    $oldSettings = Join-Path $Base 'settings.json'
    if ((Test-Path -LiteralPath $oldSettings) -and -not (Test-Path -LiteralPath $Config.SettingsFile)) { Copy-Item -LiteralPath $oldSettings -Destination $Config.SettingsFile -ErrorAction SilentlyContinue }
    $script:BaseFallback = "Folder $Base jest tylko do odczytu – dane programu zapisywane są w $newBase"
    $Base = $newBase
}
#endregion

#region ── Kolektor (uruchamiany zdalnie na każdym serwerze) ─────────────────────
$Collector = {
    param([int]$Days, [string[]]$Folders, [int]$MaxEvents, [bool]$IncludeWarnings, [string[]]$SkipSections = @(), [int[]]$ExposedPorts = @())

    # Moduły ładujemy jawnie, ZANIM włączymy ErrorActionPreference = 'Stop'. Autoładowanie pod 'Stop' potrafi się nie udać.
    # Brak modułu na danym systemie nie jest błędem. 2>$null: błędy z wnętrza modułu (np. brak pliku lokalizacji w języku sesji,
    # pl-PL\*.psd1) nie trafiają do strumienia błędów – moduł i tak się ładuje. SMB czytamy przez CIM (bez modułu SmbShare).
    foreach ($m in 'NetTCPIP', 'NetAdapter', 'DnsClient', 'NetSecurity', 'ScheduledTasks', 'Defender', 'Microsoft.PowerShell.LocalAccounts') {
        Import-Module $m -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null
    }
    if (Get-Service vmms -ErrorAction SilentlyContinue) { Import-Module Hyper-V -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null }
    if (Get-Service W3SVC -ErrorAction SilentlyContinue) { Import-Module WebAdministration -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null }
    if (Get-Service DHCPServer -ErrorAction SilentlyContinue) { Import-Module DhcpServer -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null }
    if (Get-Service DNS -ErrorAction SilentlyContinue) { Import-Module DnsServer -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null }
    if (Get-Service wbengine -ErrorAction SilentlyContinue) { Import-Module WindowsServerBackup -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null }
    if (Get-Service ClusSvc -ErrorAction SilentlyContinue) { Import-Module FailoverClusters -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null }

    $ErrorActionPreference = 'Stop'
    $ProgressPreference    = 'SilentlyContinue'
    $sw    = [Diagnostics.Stopwatch]::StartNew()
    $now   = Get-Date
    $since = $now.AddDays(-$Days)
    $errs  = New-Object System.Collections.Generic.List[string]
    $timings = @{}   # czas zbierania sekcji [s] – pokazuje, które sekcje spowalniają skan
    $failedKeys = New-Object System.Collections.Generic.List[string]   # sekcje, których nie udało się zebrać (stacja nie porównuje ich ze skanem poprzednim)
    try {

    # $Key = klucz sekcji (jak w danych wynikowych); sekcje z listy $SkipSections są pomijane
    function Want([string]$Key) { -not $Key -or $SkipSections -notcontains $Key }
    function S([string]$Key, [string]$Section, [scriptblock]$Block) {
        if (-not (Want $Key)) { return }
        $t0 = $sw.Elapsed.TotalSeconds
        try { & $Block } catch { if ($Key) { $failedKeys.Add($Key) }; $errs.Add("$Section`: $($_.Exception.Message) ($($_.CategoryInfo.Reason)) [linia $($_.InvocationInfo.ScriptLineNumber): $("$($_.InvocationInfo.Line)".Trim())]") }
        finally { $timings[$Section] = [math]::Round($sw.Elapsed.TotalSeconds - $t0, 1) }
    }
    function D($dt) { if ($dt) { try { ([datetime]$dt).ToString('yyyy-MM-dd HH:mm') } catch { "$dt" } } else { '' } }
    function Short([string]$s, [int]$n) { $s = "$s" -replace '\s+', ' '; if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s.Trim() } }
    # Hasła podane w linii poleceń (usługi, zadania, autostart, WMI) nie trafiają do migawek, raportów ani CSV
    function Hide-Secret([string]$s) {
        if (-not $s) { return $s }
        # hasło doklejone do -p (mysql, mysqldump, 7-Zip, RAR: -pHASLO; samo -p to pytanie o hasło). Szukanie -p kończy się na następnej
        # nazwie programu (od niej szuka kolejne dopasowanie), więc długi tekst z wieloma nazwami nie jest przeglądany w kółko do końca
        $kw = '\b(?:mysql\w*|7z[ar]?|(?:un|win)?rar)(?:\.exe)?"?\s'
        $s = [regex]::Replace($s, '(?i)(' + $kw + '(?:(?:(?!' + $kw + ')[^|])*?\s)?(?-i:-p))(?!\s)("[^"]*"|\S+)', '$1***')
        # przełącznik z hasłem (-P x, --password x, /rp x, -SqlPassword x, --client-secret x); -p z numerem portu, kolejnym przełącznikiem, ścieżką albo /p:Nazwa=wartość zostaje
        $s = [regex]::Replace($s, '(?i)((?:^|\s)(?:--?|/)(?:(?:[\w-]{2,}?)?(?:password|passwd|passphrase|secret|token|api[-_]?key)|p(?![:=\s]+(?:\d{1,5}(?:\s|$)|[-/]\w|"?[a-z]:\\|"?\\\\)|:\w+=)|pw|pwd|pass|rp)(?::|=|\s+))(''[^'']*''|"[^"]*"|\S+)', '$1***')
        # hasło pozycyjne net use (\\serwer\udział HASLO, także po /user:)
        $s = [regex]::Replace($s, '(?i)(\bnet(?:\.exe)?\s+use\s+(?:[a-z]:\s+|\*\s+)?(?:"\\\\[^"]+"|\\\\\S+)\s+(?:/u(?:ser)?:(?:"[^"]*"|\S+)\s+)?)(?![/-])(''[^'']*''|"[^"]*"|\S+)', '$1***')
        # adres z poświadczeniami (https://login:HASLO@host); dopasowanie od ostatniego znaku schematu, bo wzorzec od początku schematu
        # sprawdzany przy każdej granicy słowa przeglądał długi ciąg a.b.c… od nowa
        $s = [regex]::Replace($s, '(?i)([a-z0-9+.-]://[^/\s:@]+:)[^\s/]+(@)', '$1***$2')
        # skrypty WMI (VBS/JS): czwarty argument ConnectServer(serwer, przestrzeń nazw, login, HASLO)
        $s = [regex]::Replace($s, '(?i)(\bConnectServer\s*\((?:[^,()]*,){3}\s*)("[^"]*"|[^,()\s]+)', '$1***')
        # ConvertTo-SecureString 'HASLO' -AsPlainText (przełączniki w dowolnej kolejności, także -String) i 'HASLO' | ConvertTo-SecureString
        $s = [regex]::Replace($s, '(?i)(\bConvertTo-SecureString(?:\s+-(?:AsPlainText|Force)\b)*\s+(?:-String\s+)?)(?![-$(])(''[^'']*''|"[^"]*"|[^\s;|)]+)', '$1***')
        $s = [regex]::Replace($s, '(?i)(''[^'']*''|"[^"]*")(\s*\|\s*ConvertTo-SecureString\b)', '''***''$2')
        # login:hasło po -u / --user (curl, wget)
        $s = [regex]::Replace($s, '(?i)((?:^|\s)(?:-u|--user)[\s=]+"?[^\s:"@/=]+:)(?![\\/])([^\s"]+)', '$1***')
        # przypisanie: Password=x, w ciągu połączenia także ze spacją (Password=a b;), -Dpassword=x -jar – tylko wartość
        [regex]::Replace($s, '(?i)((?:password|passwd|passphrase|pwd|secret|token|api[-_]?key)\s*=\s*)("[^"]*"|''[^'']*''|[^;"=\s&|]+(?:\s+[^;"=\s&|/-][^;"=\s&|]*)*(?=;)|[^;\s"]+)', '$1***')
    }
    # Wartość z rejestru albo $null (brak klucza lub wartości)
    function RegV([string]$Path, [string]$Name) { try { $k = Get-Item -LiteralPath $Path -ErrorAction Stop; return $k.GetValue($Name) } catch { return $null } }
    # Pola EventData zdarzenia jako tabela nazwa → wartość (niezależne od języka systemu)
    function EvMap($e) { $h = @{}; try { $x = [xml]$e.ToXml(); foreach ($n in @($x.Event.EventData.Data)) { if ($n.Name) { $h["$($n.Name)"] = "$($n.'#text')" } } } catch { }; $h }
    # Zdarzenia wprost przez EventLogReader, od najnowszych (z -Oldest: od najstarszego). Get-WinEvent formatuje treść każdego rekordu,
    # a sekcje czytające dane z ToXml() jej nie używają (Zdarzenia formatują tylko pokazywaną: FormatDescription()). Brak dostępu do dziennika
    # zgłasza wyjątek – Get-WinEvent -FilterHashtable zwraca wtedy pusty wynik, nie do odróżnienia od braku zdarzeń
    function EvRead([string]$Log, [int[]]$Id, [int[]]$Level, $Since, [int]$Max = 1, [switch]$Oldest) {
        $c = @()
        if ($Since) { $c += "TimeCreated[@SystemTime>='" + ([datetime]$Since).ToUniversalTime().ToString('yyyy-MM-dd''T''HH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) + "Z']" }
        if ($Id) { $c += '(' + (@($Id | ForEach-Object { "EventID=$_" }) -join ' or ') + ')' }
        if ($Level) { $c += '(' + (@($Level | ForEach-Object { "Level=$_" }) -join ' or ') + ')' }
        $xp = if ($c.Count) { '*[System[' + ($c -join ' and ') + ']]' } else { '*' }
        $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery -ArgumentList $Log, ([System.Diagnostics.Eventing.Reader.PathType]::LogName), $xp
        $q.ReverseDirection = -not $Oldest
        $rd = New-Object System.Diagnostics.Eventing.Reader.EventLogReader -ArgumentList $q
        $n = 0
        try { while ($n -lt $Max) { $e = $rd.ReadEvent(); if (-not $e) { break }; $e; $n++ } }
        catch { if (-not $n) { throw $_ }; $errs.Add("Dziennik $Log`: odczyt przerwany po $n zdarzeniach – $($_.Exception.Message)") }
        finally { $rd.Dispose() }
    }

    # ── System ──
    $sys = [ordered]@{}
    try {
        $os  = Get-CimInstance Win32_OperatingSystem
        $cs  = Get-CimInstance Win32_ComputerSystem
        $cpu = @(Get-CimInstance Win32_Processor)
        $roles = @('Stacja robocza', 'Stacja robocza (domena)', 'Serwer autonomiczny', 'Serwer członkowski', 'Kontroler domeny', 'Kontroler domeny (PDC)')
        $ubr = ''
        try { $ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR } catch {}
        $sys.ComputerName  = $env:COMPUTERNAME
        $sys.FQDN          = $env:COMPUTERNAME
        try { $sys.FQDN = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName } catch {}
        $sys.OS            = $os.Caption
        $sys.Build         = if ($ubr) { "$($os.Version).$ubr" } else { $os.Version }
        $sys.OSInstallDate = D $os.InstallDate
        $sys.LastBoot      = D $os.LastBootUpTime
        $sys.UptimeDays    = [math]::Round(($now - $os.LastBootUpTime).TotalDays, 1)
        $sys.Model         = "$($cs.Manufacturer) $($cs.Model)".Trim()
        $sys.CPUName       = ("$($cpu[0].Name)" -replace '\s+', ' ').Trim()
        $sys.Cores         = [int](($cpu | Measure-Object NumberOfLogicalProcessors -Sum).Sum)
        $sys.CpuSockets    = $cpu.Count   # gniazda (w maszynie wirtualnej – gniazda wirtualne); szczegóły w sekcji Sprzęt i konfiguracja
        $sys.CpuCores      = [int](($cpu | Measure-Object NumberOfCores -Sum).Sum)
        $sys.CpuLoad       = [int](($cpu | Measure-Object LoadPercentage -Average).Average)
        $sys.RamGB         = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
        $sys.RamUsedPct    = [int](100 - ($os.FreePhysicalMemory / $os.TotalVisibleMemorySize * 100))
        $sys.RamFreeGB     = [math]::Round($os.FreePhysicalMemory / 1MB, 2)   # FreePhysicalMemory w KB
        $sys.Domain        = $cs.Domain
        $sys.DomainRole    = $roles[[int]$cs.DomainRole]
        $sys.IsDC          = ([int]$cs.DomainRole -ge 4)
        $sys.DomainRoleId  = [int]$cs.DomainRole
        $sys.BuildNumber   = [int]$os.BuildNumber
        # Pamięć wirtualna (commit): limit = RAM + pliki stronicowania
        $sys.CommitLimitGB = [math]::Round($os.TotalVirtualMemorySize / 1MB, 1)
        $sys.CommitUsedPct = if ($os.TotalVirtualMemorySize) { [int](100 - ($os.FreeVirtualMemory / $os.TotalVirtualMemorySize * 100)) } else { $null }
        $sys.PageFileAuto  = [bool]$cs.AutomaticManagedPagefile
        # Wirtualizacja (model komputera); host Hyper-V sam w sobie nie jest maszyną wirtualną
        $mm = "$($cs.Manufacturer) $($cs.Model)"
        $sys.Hypervisor = if ($mm -match 'Microsoft Corporation Virtual Machine') { 'Hyper-V' } elseif ($mm -match 'VMware') { 'VMware' }
                          elseif ($mm -match 'QEMU|KVM|Bochs|Nutanix|OpenStack|Red Hat') { 'KVM' } elseif ($mm -match 'Xen|HVM domU') { 'Xen' }
                          elseif ($mm -match 'VirtualBox|innotek') { 'VirtualBox' } elseif ($mm -match 'Amazon EC2|Google Compute') { 'Chmura' } else { '' }
        $sys.IsVirtual = [bool]$sys.Hypervisor
    } catch { $errs.Add("System: $($_.Exception.Message)") }
    # Gość Hyper-V: host i nazwa maszyny z usług integracji (wymiana KVP host → gość); aktualne także po migracji na żywo
    $sys.HvHost = ''; $sys.HvVmName = ''; $sys.HvVmId = ''
    try {
        $gp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -ErrorAction Stop
        $sys.HvHost   = if ($gp.PhysicalHostNameFullyQualified) { "$($gp.PhysicalHostNameFullyQualified)" } else { "$($gp.PhysicalHostName)" }
        $sys.HvVmName = "$($gp.VirtualMachineName)"
        $sys.HvVmId   = "$($gp.VirtualMachineId)".Trim('{}').ToUpper()
        if (-not $sys.Hypervisor) { $sys.Hypervisor = 'Hyper-V'; $sys.IsVirtual = $true }
    } catch {}
    try { $sys.PageFiles = (@(Get-CimInstance Win32_PageFileUsage | ForEach-Object { "$($_.Name) $($_.AllocatedBaseSize) MB (szczyt $($_.PeakUsage) MB)" }) -join '; ') } catch { $sys.PageFiles = '' }
    $sys.ResourceExhaustion = 0
    try { $sys.ResourceExhaustion = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Resource-Exhaustion-Detector'; Id = 2004; StartTime = $since } -MaxEvents 500 -ErrorAction SilentlyContinue).Count } catch {}

    # ── Czas ── (typ źródła z rejestru W32Time: NT5DS / NTP / NoSync / AllSync – wartości niezależne od języka)
    try {
        $w32 = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' -ErrorAction Stop
        $sys.TimeSource = "$($w32.Type)"; $sys.NtpServer = "$($w32.NtpServer)"
    } catch { $sys.TimeSource = ''; $sys.NtpServer = '' }
    $hvts = $false
    try {
        # gość Hyper-V: usługa vmictimesync działa tylko w maszynie wirtualnej z usługami integracji
        $vts = Get-Service vmictimesync -ErrorAction SilentlyContinue
        $vtp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\VMICTimeProvider' -ErrorAction SilentlyContinue
        $hvts = ($vts -and "$($vts.Status)" -eq 'Running' -and (-not $vtp -or $vtp.Enabled -ne 0))
    } catch {}
    $sys.HvTimeSync = [bool]$hvts
    # Ostrzeżenia usługi czasu: 36 (brak synchronizacji od doby), 47 (brak odpowiedzi ręcznie podanego serwera NTP), 129 i 134 (nie można
    # ustalić źródła domenowego / ręcznego). PDC bez działającego NTP chodzi na własnym zegarze, a z nim cała domena (i stacja) – porównanie
    # zegarów ze stacją tego nie pokaże. Bez nawiasów klamrowych: Get-SnapshotSummary wycina System prostym wyrażeniem.
    $sys.TimeSyncWarn = 0; $sys.TimeSyncNoSync = 0; $sys.TimeSyncLast = ''
    try {
        $tsw = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Time-Service'; Id = 36, 47, 129, 134; StartTime = $since } -MaxEvents 200 -ErrorAction SilentlyContinue)
        $sys.TimeSyncWarn = $tsw.Count; $sys.TimeSyncNoSync = @($tsw | Where-Object { $_.Id -eq 36 }).Count
        if ($tsw.Count) { $sys.TimeSyncLast = "$(D $tsw[0].TimeCreated), zdarzenie $($tsw[0].Id): $(Short $tsw[0].Message 200)" -replace '[{}]', '' }
    } catch {}
    # Kontroler domeny głównej lasu: tylko PDC tej domeny potrzebuje zewnętrznego źródła NTP (PDC domen podrzędnych biorą czas z hierarchii domen)
    if ($sys.IsDC) { try { $rdse = New-Object System.DirectoryServices.DirectoryEntry -ArgumentList 'LDAP://RootDSE'; $sys.ForestRoot = ("$($rdse.InvokeGet('rootDomainNamingContext'))" -eq "$($rdse.InvokeGet('defaultNamingContext'))"); $rdse.Dispose() } catch {} }

    $pr = @()
    try {
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pr += 'CBS' }
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pr += 'Windows Update' }
        $a = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName').ComputerName
        $b = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName').ComputerName
        if ($a -ne $b) { $pr += 'zmiana nazwy komputera' }
    } catch {}
    $sys.PendingReboot = ($pr -join ', ')
    $timings['System'] = [math]::Round($sw.Elapsed.TotalSeconds, 1)

    # ── Aktualizacje ──
    $hfAll = @(S '' 'Aktualizacje' {
        Get-HotFix | ForEach-Object {
            # Surowa wartość WMI (M/d/yyyy albo FILETIME szesnastkowo) parsowana niezależnie od języka – w PS 4.0 właściwość
            # InstalledOn parsuje datę w kulturze stacji przekazanej przez WinRM (pl-PL: dzień i miesiąc zamienione)
            $dt = $null; $raw = ''
            try { $raw = "$($_.psbase['InstalledOn'])" } catch {}
            if ($raw -match '^\d{1,2}/\d{1,2}/\d{4}$') { try { $dt = [datetime]::ParseExact($raw, 'M/d/yyyy', [Globalization.CultureInfo]::InvariantCulture) } catch {} }
            elseif ($raw -match '^[0-9A-Fa-f]{16}$') { try { $dt = [datetime]::FromFileTime([Convert]::ToInt64($raw, 16)) } catch {} }
            if (-not $dt) { try { $dt = $_.InstalledOn } catch {} }
            [pscustomobject]@{ HotFixID = $_.HotFixID; Description = $_.Description; InstalledOn = $(D $dt); InstalledBy = $_.InstalledBy; _dt = $dt }
        }
    })
    $hfSorted = @($hfAll | Sort-Object _dt -Descending)
    $lastHf   = $hfSorted | Where-Object { $_._dt } | Select-Object -First 1
    $sys.LastHotfix     = if ($lastHf) { D $lastHf._dt } else { '' }
    $sys.LastHotfixDays = if ($lastHf) { [int]($now - $lastHf._dt).TotalDays } else { -1 }
    # pełna lista KB (rosnąco, po przecinku) – stacja wylicza z niej brakujące poprawki, gdy system nie podaje numeru poprawki (UBR)
    $sys.HotFixIds      = (@($hfAll | ForEach-Object { "$($_.HotFixID)".Trim().ToUpperInvariant() } | Where-Object { $_ -match '^KB\d+$' } | Sort-Object -Unique) -join ',')
    # Get-HotFix jest zbierany zawsze (zasila pole "Ostatnia aktualizacja"), lista KB tylko gdy sekcja Updates jest włączona
    $updates = @()
    if (Want 'Updates') { $updates = @($hfSorted | Select-Object -First 30 HotFixID, Description, InstalledOn, InstalledBy) }

    try { $sys.WSUS = "$((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction Stop).WUServer)" } catch { $sys.WSUS = '' }
    $features = @()
    $t0 = $sw.Elapsed.TotalSeconds
    try { if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) { $features = @(Get-WindowsFeature) } } catch {}
    $timings['Role i funkcje'] = [math]::Round($sw.Elapsed.TotalSeconds - $t0, 1)
    $sys.Roles = (@($features | Where-Object { $_.Installed -and $_.FeatureType -eq 'Role' } | ForEach-Object { $_.DisplayName }) -join ', ')
    # Zestawienie infrastruktury (raport Hyper-V): zainstalowane role, usługi ról i funkcje z listy wybranych – nazwy techniczne (Name), niezależne od języka systemu
    $roleWant = @('AD-Domain-Services', 'AD-Certificate', 'ADCS-Cert-Authority', 'ADCS-Web-Enrollment', 'ADCS-Online-Cert', 'ADCS-Enroll-Web-Pol', 'ADCS-Enroll-Web-Svc', 'ADCS-Device-Enrollment', 'ADFS-Federation', 'ADLDS', 'ADRMS',
        'DNS', 'DHCP', 'NPAS', 'RemoteAccess', 'DirectAccess-VPN', 'Routing', 'Web-Application-Proxy', 'NLB', 'WDS', 'UpdateServices', 'VolumeActivation', 'Web-Server', 'Web-Ftp-Server', 'SMTP-Server',
        'FS-FileServer', 'FS-DFS-Namespace', 'FS-DFS-Replication', 'FS-Resource-Manager', 'FS-Data-Deduplication', 'FS-iSCSITarget-Server', 'FS-NFS-Service', 'Print-Services', 'Print-Server',
        'Remote-Desktop-Services', 'RDS-RD-Server', 'RDS-Connection-Broker', 'RDS-Gateway', 'RDS-Licensing', 'RDS-Web-Access', 'RDS-Virtualization', 'Hyper-V', 'Failover-Clustering', 'Storage-Replica', 'Containers', 'Windows-Server-Backup')
    $sys.RoleKeys = [string[]]@($features | Where-Object { $_.Installed -and $roleWant -contains "$($_.Name)" } | ForEach-Object { "$($_.Name)" })
    $sys.IsHyperV  = [bool](Get-Service vmms -ErrorAction SilentlyContinue)
    try { $sys.TimeZone = [TimeZoneInfo]::Local.Id } catch { $sys.TimeZone = '' }   # Get-TimeZone jest dopiero w PS 5.1
    $sys.PSVersion = $PSVersionTable.PSVersion.ToString()
    # Aktywacja Windows (licencja systemu): stan, kanał (Retail/OEM/KMS/MAK/AVMA) i dni do końca okresu (KMS: do wygaśnięcia aktywacji)
    $sys.LicenseStatus = ''; $sys.LicenseStatusId = $null; $sys.LicenseChannel = ''; $sys.LicenseGraceDays = $null; $sys.KmsHost = ''
    $t0 = $sw.Elapsed.TotalSeconds
    try {
        $lp = @(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" -ErrorAction Stop |
                Where-Object { "$($_.Name)" -like 'Windows*' } | Sort-Object LicenseStatus -Descending)
        $lic = @($lp | Where-Object { [int]$_.LicenseStatus -eq 1 }) + @($lp) | Select-Object -First 1
        if ($lic) {
            $lsMap = @{ 0 = 'brak aktywacji'; 1 = 'aktywowany'; 2 = 'okres prolongaty (OOB)'; 3 = 'okres prolongaty (zmiana sprzętu)'; 4 = 'okres prolongaty (nieoryginalny)'; 5 = 'powiadomienia (brak aktywacji)'; 6 = 'przedłużona prolongata' }
            $sys.LicenseStatusId = [int]$lic.LicenseStatus
            $sys.LicenseStatus   = if ($lsMap.ContainsKey([int]$lic.LicenseStatus)) { $lsMap[[int]$lic.LicenseStatus] } else { "kod $($lic.LicenseStatus)" }
            $m = [regex]::Match("$($lic.Description)", '([A-Z_]+) channel')
            $sys.LicenseChannel  = if ($m.Success) { $m.Groups[1].Value } else { Short "$($lic.Description)" 80 }
            if ([int64]$lic.GracePeriodRemaining -gt 0) { $sys.LicenseGraceDays = [math]::Round([int64]$lic.GracePeriodRemaining / 1440, 1) }
            $sys.KmsHost = if ($lic.KeyManagementServiceMachine) { "$($lic.KeyManagementServiceMachine)" } elseif ($lic.DiscoveredKeyManagementServiceMachineName) { "$($lic.DiscoveredKeyManagementServiceMachineName)" } else { '' }
        }
    } catch { $errs.Add("Aktywacja Windows: $($_.Exception.Message)") }
    $timings['Aktywacja Windows'] = [math]::Round($sw.Elapsed.TotalSeconds - $t0, 1)
    # Win32_Service raz na skan: konfiguracja bezpieczeństwa, usługi według PID i sekcja Usługi (wyliczenie usług trwa w starszych systemach do 1,5 s)
    $svcCim = @(); $svcCimErr = $null
    try { $svcCim = @(Get-CimInstance Win32_Service) } catch { $svcCimErr = $_ }
    # Aplikacje serwerowe rozpoznane po nazwach usług (niezależnych od języka systemu) do zestawienia infrastruktury: „klucz|instancja|stan”
    $appPat = [ordered]@{ '^(MSSQLSERVER)$' = 'SQL'; '^MSSQL\$([^#]+)$' = 'SQL'; '^SQLSERVERAGENT$' = 'SQLAgent'; '^SQLAgent\$([^#]+)$' = 'SQLAgent'; '^(?:SQLServerReportingServices|ReportServer)$' = 'SSRS'; '^ReportServer\$(.+)$' = 'SSRS'
        '^PowerBIReportServer$' = 'PBIRS'; '^MSSQLServerOLAPService$' = 'SSAS'; '^MSOLAP\$(.+)$' = 'SSAS'; '^MsDtsServer(\d*)$' = 'SSIS'; '^(?:MSExchangeIS|MSExchangeTransport)$' = 'Exchange'; '^SPTimerV4$' = 'SharePoint'
        '^VeeamBackupSvc$' = 'VeeamBR'; '^VeeamEndpointBackupSvc$' = 'VeeamAgent'; '^SMS_EXECUTIVE$' = 'ConfigMgr'; '^OMSDK$' = 'SCOM'; '^OracleService(.+)$' = 'Oracle'; '^MySQL(\d*)$' = 'MySQL'; '^MariaDB(\d*)$' = 'MariaDB'
        '^postgresql(?:-x64)?-?(\d+(?:\.\d+)?)?' = 'PostgreSQL'; '^MongoDB$' = 'MongoDB'; '^Apache(\d[\d.]*)?$' = 'Apache'; '^Tomcat(\d+)$' = 'Tomcat'; '^nginx$' = 'nginx'; '^docker$' = 'Docker'
        '^BrokerAgent$' = 'CitrixVDA'; '^CitrixBrokerService$' = 'CitrixDDC'; '^Zabbix Agent(?: 2)?$' = 'Zabbix'; '^ADSync$' = 'EntraConnect' }
    $sys.AppServices = [string[]]@()
    try {
        $sys.AppServices = [string[]]@(@(foreach ($sv in $svcCim) {
            $n = "$($sv.Name)"
            foreach ($p in $appPat.Keys) { if ($n -match $p) { $st = if ("$($sv.StartMode)" -eq 'Disabled') { 'Disabled' } else { "$($sv.State)" }; "$($appPat[$p])|$("$($Matches[1])".Trim() -replace '[{}|]', '')|$($st -replace '[{}|]', '')"; break } }
        }) | Sort-Object -Unique)
    } catch {}

    # ── Konfiguracja bezpieczeństwa ──
    $hard = New-Object System.Collections.Generic.List[object]
    function Add-Check($check, $value, $status) { $hard.Add([pscustomobject]@{ Check = $check; Value = "$value"; Status = $status }) }
    $t0 = $sw.Elapsed.TotalSeconds
    if (Want 'Hardening') {

    try {
        $mp = Get-MpComputerStatus
        if (-not $mp.AMServiceEnabled -or "$($mp.AMRunningMode)" -match 'Passive|EDR') {
            $sys.AV = "Defender (tryb: $($mp.AMRunningMode))"
            Add-Check 'Defender' "tryb $($mp.AMRunningMode) – prawdopodobnie inny antywirus" 'Info'
        } else {
            $sys.AV = 'Microsoft Defender'
            Add-Check 'Defender – ochrona w czasie rzeczywistym' $(if ($mp.RealTimeProtectionEnabled) { 'włączona' } else { 'WYŁĄCZONA' }) $(if ($mp.RealTimeProtectionEnabled) { 'OK' } else { 'Krytyczne' })
            $age = [int64]$mp.AntivirusSignatureAge   # UInt32; 4294967295 = brak daty aktualizacji (rzutowanie na [int] rzuciłoby wyjątek)
            Add-Check 'Defender – wiek sygnatur [dni]' $(if ($age -ge 65535) { 'brak daty aktualizacji' } else { $age }) $(if ($age -le 3) { 'OK' } elseif ($age -le 7) { 'Uwaga' } else { 'Krytyczne' })
            Add-Check 'Defender – dni od szybkiego skanu' $(if ([int64]$mp.QuickScanAge -ge 65535) { 'nigdy' } else { $mp.QuickScanAge }) $(if ($mp.QuickScanAge -le 14) { 'OK' } else { 'Info' })   # 4294967295 = skanu nie było
            if ($null -ne $mp.IsTamperProtected) { Add-Check 'Defender – ochrona przed naruszeniami' $(if ($mp.IsTamperProtected) { 'włączona' } else { 'wyłączona' }) $(if ($mp.IsTamperProtected) { 'OK' } else { 'Info' }) }
        }
    } catch { $sys.AV = 'brak danych z Defendera'; Add-Check 'Antywirus' 'Defender niedostępny (inny AV lub starszy system)' 'Info' }

    try {
        foreach ($p in (Get-NetFirewallProfile -PolicyStore ActiveStore)) {
            $on = "$($p.Enabled)" -eq 'True'
            Add-Check "Zapora – profil $($p.Name)" $(if ($on) { 'włączona' } else { 'wyłączona' }) $(if ($on) { 'OK' } else { 'Uwaga' })
        }
    } catch { $errs.Add("Konfiguracja bezpieczeństwa: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]") }
    try {
        # CIM zamiast Get-SmbServerConfiguration – moduł SmbShare zgłasza błąd, gdy brak jego pliku lokalizacji w języku sesji
        $smb = Get-CimInstance -Namespace root\Microsoft\Windows\SMB -ClassName MSFT_SmbServerConfiguration
        Add-Check 'SMBv1 (serwer)' $(if ($smb.EnableSMB1Protocol) { 'włączony' } else { 'wyłączony' }) $(if ($smb.EnableSMB1Protocol) { 'Uwaga' } else { 'OK' })
        Add-Check 'Wymagane podpisywanie SMB (serwer)' $(if ($smb.RequireSecuritySignature) { 'tak' } else { 'nie – możliwe przekazanie (relay) uwierzytelnienia NTLM do tego serwera' }) $(if ($smb.RequireSecuritySignature) { 'OK' } elseif ($sys.IsDC) { 'Uwaga' } else { 'Zalecenie' })
    } catch { $errs.Add("Konfiguracja bezpieczeństwa – SMB: $($_.Exception.Message) ($($_.CategoryInfo.Reason)) [linia $($_.InvocationInfo.ScriptLineNumber)]") }
    try {
        $ts    = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        $rdp   = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        $tsP   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
        function TsV([string]$Name, $Local) { $v = RegV $tsP $Name; if ($null -ne $v) { $v } else { $Local } }   # zasady GPO mają pierwszeństwo
        $rdpOn = ("$(TsV 'fDenyTSConnections' $ts.fDenyTSConnections)" -eq '0')
        Add-Check 'Pulpit zdalny (RDP)' $(if ($rdpOn) { "włączony, port $($rdp.PortNumber)" } else { 'wyłączony' }) 'Info'
        if ($rdpOn) {
            $nla = "$(TsV 'UserAuthentication' $rdp.UserAuthentication)" -eq '1'
            Add-Check 'RDP – uwierzytelnianie NLA' $(if ($nla) { 'wymagane' } else { 'NIE wymagane' }) $(if ($nla) { 'OK' } else { 'Uwaga' })
            if ("$(TsV 'SecurityLayer' $rdp.SecurityLayer)" -eq '0') { Add-Check 'RDP – warstwa zabezpieczeń' 'natywne szyfrowanie RDP bez TLS (SecurityLayer = 0) – klient nie weryfikuje tożsamości serwera' 'Uwaga' }
            if ("$(TsV 'MinEncryptionLevel' $rdp.MinEncryptionLevel)" -eq '1') { Add-Check 'RDP – poziom szyfrowania' 'niski (MinEncryptionLevel = 1)' 'Uwaga' }
        }
    } catch { $errs.Add("Konfiguracja bezpieczeństwa: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]") }
    try {
        $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $lm  = $lsa.LmCompatibilityLevel
        # klient wysyła tylko NTLMv2 od poziomu 3; kontroler domeny odrzuca NTLMv1 i LM dopiero przy poziomie 5
        $lmTxt = if ($null -eq $lm) { 'domyślny (3 – wysyła tylko NTLMv2)' } else { "$lm" }
        $lmN = if ($null -eq $lm) { 3 } else { [int]$lm }
        Add-Check 'Poziom uwierzytelniania LAN Manager' $(if ($sys.IsDC -and $lmN -ge 3 -and $lmN -lt 5) { "$lmTxt – kontroler przyjmuje logowania NTLMv1 (dopiero 5 je odrzuca)" } else { $lmTxt }) $(if ($lmN -lt 3) { 'Uwaga' } elseif ($sys.IsDC -and $lmN -lt 5) { 'Zalecenie' } else { 'OK' })
        # stan faktyczny także bez wpisu w rejestrze (np. włączona w UEFI): Wininit zapisuje zdarzenie 12 przy starcie LSASS jako procesu chronionego
        $ppl = $lsa.RunAsPPL -ge 1
        if (-not $ppl) { try { $ppl = [bool]@(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Wininit'; Id = 12; StartTime = $os.LastBootUpTime.AddMinutes(-5) } -MaxEvents 1 -ErrorAction Stop).Count } catch { } }
        Add-Check 'Ochrona LSA (RunAsPPL) – przed odczytem haseł z pamięci' $(if ($ppl) { 'włączona' } else { 'wyłączona' }) $(if ($ppl) { 'OK' } else { 'Zalecenie' })
    } catch { $errs.Add("Konfiguracja bezpieczeństwa: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]") }
    try {
        $wd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -ErrorAction SilentlyContinue
        # bez wartości UseLogonCredential WDigest przechowuje hasła w systemach starszych niż Windows Server 2012 R2 (kompilacja 9600), także z KB2871997
        $wdv  = $wd.UseLogonCredential
        $wdOn = if ($null -ne $wdv) { "$wdv" -eq '1' } else { $sys.BuildNumber -and [int]$sys.BuildNumber -lt 9600 }
        Add-Check 'WDigest – hasła w pamięci' $(if ($wdOn -and $null -eq $wdv) { 'WŁĄCZONE (domyślnie przed Windows Server 2012 R2 – ustaw UseLogonCredential = 0)' } elseif ($wdOn) { 'WŁĄCZONE' } else { 'wyłączone' }) $(if ($wdOn) { 'Krytyczne' } else { 'OK' })
    } catch { $errs.Add("Konfiguracja bezpieczeństwa: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]") }
    try {
        $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        if ("$($wl.AutoAdminLogon)" -eq '1') { Add-Check 'Automatyczne logowanie' "włączone ($($wl.DefaultUserName))" $(if ($wl.DefaultPassword) { 'Krytyczne' } else { 'Uwaga' }) }
        else { Add-Check 'Automatyczne logowanie' 'wyłączone' 'OK' }
    } catch { $errs.Add("Konfiguracja bezpieczeństwa: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]") }
    try {
        $uac = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        Add-Check 'UAC (EnableLUA)' $(if ($uac.EnableLUA -eq 0) { 'wyłączony' } else { 'włączony' }) $(if ($uac.EnableLUA -eq 0) { 'Uwaga' } else { 'OK' })
    } catch { $errs.Add("Konfiguracja bezpieczeństwa: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]") }
    try {
        $llmnr = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -ErrorAction SilentlyContinue
        Add-Check 'LLMNR' $(if ($llmnr.EnableMulticast -eq 0) { 'wyłączony' } else { 'włączony – możliwe podszywanie się i przechwytywanie skrótów NTLM' }) $(if ($llmnr.EnableMulticast -eq 0) { 'OK' } else { 'Zalecenie' })
    } catch { $errs.Add("Konfiguracja bezpieczeństwa: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]") }
    if ($sys.IsDC) {
        try {
            $sp = Get-Service Spooler -ErrorAction SilentlyContinue
            Add-Check 'Bufor wydruku na kontrolerze domeny' "$($sp.Status)" $(if ("$($sp.Status)" -eq 'Running') { 'Uwaga' } else { 'OK' })
        } catch { $errs.Add("Konfiguracja bezpieczeństwa: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]") }
    } else {
        $laps = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS') -or (Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS')
        Add-Check 'LAPS (polityka)' $(if ($laps) { 'wykryto' } else { 'nie wykryto' }) $(if ($laps) { 'OK' } else { 'Info' })
    }
    # Przestarzałe protokoły SChannel (strona serwera). Oceniamy tylko jawne wpisy w rejestrze – brak wpisu = domyślne zachowanie danej wersji systemu
    foreach ($proto in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
        try {
            $pk  = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$proto\Server" -ErrorAction SilentlyContinue
            $bad = if ($proto -like 'SSL*') { 'Krytyczne' } else { 'Uwaga' }
            if ($pk -and $null -ne $pk.Enabled -and [int64]$pk.Enabled -eq 0) { Add-Check "Protokół $proto (serwer)" 'wyłączony' 'OK' }
            elseif ($pk -and $null -ne $pk.Enabled) { Add-Check "Protokół $proto (serwer)" 'włączony jawnie w rejestrze' $bad }
            elseif ($pk -and $null -ne $pk.DisabledByDefault -and [int64]$pk.DisabledByDefault -eq 1) { Add-Check "Protokół $proto (serwer)" 'domyślnie wyłączony (DisabledByDefault)' 'OK' }
            else { Add-Check "Protokół $proto (serwer)" 'brak wpisu w rejestrze – domyślne ustawienie systemu' 'Info' }
        } catch { $errs.Add("Konfiguracja bezpieczeństwa: $proto – $($_.Exception.Message)") }
    }
    # ── Dalsze utwardzenie: tylko odczyt rejestru, usług i WMI. Status 'Zalecenie' = warto poprawić (w analizie jedna zbiorcza informacja
    #    na serwer), 'Uwaga'/'Krytyczne' = realne ryzyko. Brak wpisu w rejestrze oceniamy według domyślnego zachowania danej wersji systemu.
    $osB = [int]$sys.BuildNumber   # 9600 = 2012 R2, 14393 = 2016, 17763 = 2019, 20348 = 2022, 26100 = 2025
    $svcAll = $svcCim
    function Svc([string]$Name) { $svcAll | Where-Object { $_.Name -eq $Name } | Select-Object -First 1 }
    function HErr([string]$What, $E) { $errs.Add("Konfiguracja bezpieczeństwa ($What): $($E.Exception.Message) [linia $($E.InvocationInfo.ScriptLineNumber)]") }
    function Is1($v) { "$v" -eq '1' }

    # SMB – klient: bez wymaganego podpisu możliwe przekazanie (relay) uwierzytelnienia NTLM; sterownik SMBv1 klienta
    try {
        $smbCli = RegV 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'RequireSecuritySignature'
        if (Is1 $smbCli) { Add-Check 'Wymagane podpisywanie SMB (klient)' 'tak' 'OK' }
        elseif ($null -eq $smbCli -and $osB -ge 26100) { Add-Check 'Wymagane podpisywanie SMB (klient)' 'tak (domyślnie od Windows Server 2025)' 'OK' }
        else { Add-Check 'Wymagane podpisywanie SMB (klient)' 'nie' 'Zalecenie' }
        $m10 = RegV 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
        if ($null -ne $m10 -and "$m10" -ne '4') { Add-Check 'SMBv1 (klient, sterownik mrxsmb10)' 'włączony' 'Zalecenie' }
    } catch { HErr 'SMB – klient' $_ }

    # Bufor wydruku poza serwerami wydruku i hostami sesji RDS; Point and Print (PrintNightmare)
    try {
        $spl   = Svc 'Spooler'
        $splOn = [bool]($spl -and $spl.State -eq 'Running')
        if (-not $sys.IsDC -and $splOn) {
            $isPrint = [bool]@($features | Where-Object { $_.Installed -and $_.Name -in 'Print-Services', 'Print-Server', 'RDS-RD-Server' }).Count
            if (-not $isPrint) { try { $isPrint = [bool]@(Get-CimInstance Win32_Printer -Filter 'Shared=TRUE' -ErrorAction Stop).Count } catch { $isPrint = $true } }
            if (-not $isPrint) { Add-Check 'Bufor wydruku (Spooler)' 'działa, choć serwer nie udostępnia drukarek – zbędna powierzchnia ataku' 'Zalecenie' }
        }
        $ppK = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
        $ppR = RegV $ppK 'RestrictDriverInstallationToAdministrators'
        $ppW = (Is1 (RegV $ppK 'NoWarningNoElevationOnInstall')) -or ("$(RegV $ppK 'UpdatePromptSettings')" -in '1', '2')
        if ("$ppR" -eq '0' -and $ppW) { Add-Check 'Point and Print' 'zwykły użytkownik zainstaluje sterownik drukarki bez ostrzeżenia i bez uprawnień administratora (PrintNightmare, CVE-2021-34527)' $(if ($splOn) { 'Krytyczne' } else { 'Uwaga' }) }
        elseif ("$ppR" -eq '0') { Add-Check 'Point and Print' 'instalacja sterowników drukarek dozwolona dla zwykłych użytkowników (RestrictDriverInstallationToAdministrators = 0)' 'Uwaga' }
    } catch { HErr 'bufor wydruku' $_ }

    # Aktualizacje: WSUS przez HTTP, wyłączona usługa Windows Update
    try {
        $wuK = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        $wuS = "$(RegV $wuK 'WUServer')".Trim()
        if ($wuS -and (Is1 (RegV "$wuK\AU" 'UseWUServer'))) {
            if ($wuS -match '^http://') { Add-Check 'WSUS – połączenie' "$wuS – HTTP bez szyfrowania (możliwe podstawienie aktualizacji w sieci; zalecane HTTPS)" 'Zalecenie' }
            else { Add-Check 'WSUS – połączenie' $wuS 'OK' }
        }
        $wua = Svc 'wuauserv'
        if ($wua -and $wua.StartMode -eq 'Disabled') { Add-Check 'Usługa Windows Update' 'wyłączona – serwer nie zainstaluje poprawek' 'Uwaga' }
    } catch { HErr 'aktualizacje' $_ }

    # Urząd certyfikacji (AD CS): ESC6 (SAN z wniosku), ESC11 (wnioski RPC bez szyfrowania), ESC8 (rejestracja przez WWW)
    try {
        if (Svc 'CertSvc') {
            foreach ($ca in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration' -ErrorAction SilentlyContinue)) {
                $caN = $ca.PSChildName
                $ef  = RegV "$($ca.PSPath)\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy" 'EditFlags'
                $ifl = $ca.GetValue('InterfaceFlags')
                if ($null -ne $ef) {
                    if (([int64]$ef -band 0x40000) -ne 0) { Add-Check "Urząd certyfikacji $caN – nazwa alternatywna (SAN) z wniosku" 'DOZWOLONA (EDITF_ATTRIBUTESUBJECTALTNAME2) – wnioskujący może uzyskać certyfikat na dowolne konto, np. administratora domeny (ESC6)' 'Krytyczne' }
                    else { Add-Check "Urząd certyfikacji $caN – nazwa alternatywna (SAN) z wniosku" 'niedozwolona' 'OK' }
                }
                if ($null -ne $ifl) {
                    if (([int64]$ifl -band 0x200) -eq 0) { Add-Check "Urząd certyfikacji $caN – szyfrowanie wniosków RPC" 'nie wymagane (brak IF_ENFORCEENCRYPTICERTREQUEST) – możliwe przekazanie uwierzytelnienia NTLM do usługi certyfikatów (ESC11)' 'Uwaga' }
                    else { Add-Check "Urząd certyfikacji $caN – szyfrowanie wniosków RPC" 'wymagane' 'OK' }
                }
            }
            $web = @($features | Where-Object { $_.Installed -and $_.Name -in 'ADCS-Web-Enrollment', 'ADCS-Enroll-Web-Svc' } | ForEach-Object { $_.Name })
            if ($web.Count) { Add-Check 'Urząd certyfikacji – rejestracja przez WWW' "$($web -join ', ') – bez wymuszonego HTTPS i rozszerzonej ochrony uwierzytelniania (EPA) podatna na przekazanie NTLM (ESC8)" 'Zalecenie' }
        }
    } catch { HErr 'urząd certyfikacji' $_ }

    # Dostęp anonimowy, NTLM/LM, LDAP, bezpieczny kanał, konta lokalne w sieci
    try {
        $lsaK = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $srvK = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $nlK  = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
        if (Is1 (RegV $lsaK 'EveryoneIncludesAnonymous')) { Add-Check 'Dostęp anonimowy – grupa Wszyscy obejmuje anonimowych' 'tak (EveryoneIncludesAnonymous = 1)' 'Uwaga' }
        if ("$(RegV $lsaK 'RestrictAnonymousSAM')" -eq '0') { Add-Check 'Dostęp anonimowy – wyliczanie kont SAM' 'dozwolone (RestrictAnonymousSAM = 0)' 'Uwaga' }
        $ra = RegV $lsaK 'RestrictAnonymous'
        Add-Check 'Dostęp anonimowy – wyliczanie kont i udziałów' $(if ($null -ne $ra -and [int64]$ra -ge 1) { "ograniczone (RestrictAnonymous = $ra)" } else { 'domyślne (RestrictAnonymous = 0)' }) 'Info'
        if ("$(RegV $srvK 'RestrictNullSessAccess')" -eq '0') { Add-Check 'Sesje anonimowe (null session)' 'nieograniczone (RestrictNullSessAccess = 0)' 'Uwaga' }
        $nss = @(RegV $srvK 'NullSessionShares' | Where-Object { "$_".Trim() })
        if ($nss.Count) { Add-Check 'Udziały dostępne anonimowo (NullSessionShares)' ($nss -join ', ') 'Uwaga' }
        if ("$(RegV $lsaK 'NoLMHash')" -eq '0') { Add-Check 'Skróty haseł LM' 'przechowywane (NoLMHash = 0) – łatwe do złamania' 'Uwaga' }
        if ("$(RegV 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity')" -eq '0') { Add-Check 'Podpisywanie LDAP (klient)' 'wyłączone (LDAPClientIntegrity = 0)' 'Uwaga' }
        if (Is1 (RegV $nlK 'DisablePasswordChange')) { Add-Check 'Hasło konta komputera w domenie' 'automatyczna zmiana wyłączona (DisablePasswordChange = 1)' 'Uwaga' }
        if ("$(RegV $nlK 'RequireSignOrSeal')" -eq '0') { Add-Check 'Bezpieczny kanał Netlogon' 'podpisywanie i szyfrowanie nie są wymagane (RequireSignOrSeal = 0)' 'Uwaga' }
        if (-not $sys.IsDC -and (Is1 (RegV 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LocalAccountTokenFilterPolicy'))) {
            Add-Check 'Zdalne logowanie kontami lokalnymi' "pełne uprawnienia administratora przez sieć (LocalAccountTokenFilterPolicy = 1)$(if (-not $laps) { ' bez LAPS – to samo hasło na wielu serwerach ułatwia ruch boczny (pass-the-hash)' })" $(if ($laps) { 'Zalecenie' } else { 'Uwaga' })
        }
        $cl = "$(RegV 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount')"
        if ($cl -match '^\d+$' -and [int]$cl -gt 10) { Add-Check 'Zapamiętane logowania domenowe (CachedLogonsCount)' $cl 'Info' }
    } catch { HErr 'dostęp anonimowy i NTLM' $_ }

    # Podniesienie uprawnień: AlwaysInstallElevated, kolejność ładowania bibliotek, niecytowane ścieżki usług
    try {
        if (Is1 (RegV 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated')) { Add-Check 'Instalator Windows – AlwaysInstallElevated' 'włączone – pakiet MSI użytkownika instaluje się z uprawnieniami SYSTEM' 'Uwaga' }
        if ("$(RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode')" -eq '0') { Add-Check 'Bezpieczne wyszukiwanie bibliotek DLL' 'wyłączone (SafeDllSearchMode = 0)' 'Uwaga' }
        $uq = New-Object System.Collections.Generic.List[string]
        foreach ($s in $svcAll) {
            $p = "$($s.PathName)".Trim()
            if (-not $p -or $p.StartsWith('"')) { continue }
            # tylko Windows i C:\Program Files (domyślnie bez prawa zapisu dla użytkowników) – pozostałe ścieżki są ostrzeżeniem w analizie usług
            if ($p -match '^(?i)([a-z]:\\.+?\.exe)' -and $Matches[1] -match '\s' -and $p -match '^([a-z]:\\Windows|c:\\Program Files( \(x86\))?)\\') { $uq.Add("$($s.Name)") }
        }
        if ($uq.Count) { Add-Check 'Niecytowane ścieżki usług ze spacją' "$(Short ($uq -join ', ') 300) – przy prawie zapisu do folderu nadrzędnego możliwe uruchomienie cudzego pliku jako usługa" 'Zalecenie' }
    } catch { HErr 'podniesienie uprawnień' $_ }

    # PowerShell: rejestrowanie bloków skryptów (stan faktyczny: przy włączonym rejestrowaniu sam ten skan zostawia w dzienniku
    # zdarzenie 4104 na poziomie Verbose; bez niego zapisywane są tylko bloki uznane za podejrzane – poziom Warning), moduły, transkrypcja
    try {
        $psK = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
        $sbl = $false
        if ($PSVersionTable.PSVersion.Major -ge 5) {
            try { $sbl = [bool]@(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; Level = 5; StartTime = $now.AddHours(-6) } -MaxEvents 1 -ErrorAction Stop).Count } catch { }
        }
        $txt = if ($PSVersionTable.PSVersion.Major -lt 5) { 'niedostępne w PowerShell 4.0 (wymagany WMF 5.1)' } elseif ($sbl) { 'włączone' } else { 'wyłączone – zapisywane są tylko bloki uznane przez PowerShell za podejrzane' }
        Add-Check 'PowerShell – rejestrowanie bloków skryptów' $txt $(if ($sbl) { 'OK' } else { 'Zalecenie' })
        $oth = @(); if (Is1 (RegV "$psK\ModuleLogging" 'EnableModuleLogging')) { $oth += 'moduły' }; if (Is1 (RegV "$psK\Transcription" 'EnableTranscripting')) { $oth += 'transkrypcja' }
        Add-Check 'PowerShell – rejestrowanie modułów i transkrypcja' $(if ($oth.Count) { $oth -join ', ' } else { 'wyłączone' }) 'Info'
    } catch { HErr 'PowerShell' $_ }

    # Credential Guard / integralność pamięci (VBS) – Windows Server 2016+, bez kontrolerów domeny (tam nieobsługiwany)
    if ($osB -ge 14393 -and -not $sys.IsDC) {
        try {
            $dg = Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
            $vbsRun = @(@($dg.SecurityServicesRunning) | ForEach-Object { [int]$_ })
            $cg = $vbsRun -contains 1
            Add-Check 'Credential Guard (izolacja poświadczeń)' $(if ($cg) { 'działa' } elseif ([int]$dg.VirtualizationBasedSecurityStatus -eq 0) { 'nie działa (zabezpieczenia oparte na wirtualizacji wyłączone)' } else { 'nie działa' }) $(if ($cg) { 'OK' } else { 'Info' })
            if ($vbsRun -contains 2) { Add-Check 'Integralność pamięci (HVCI)' 'działa' 'OK' }
        } catch { }
    }

    # Rozpoznawanie nazw podatne na podszywanie: NetBIOS (NBT-NS), mDNS, WPAD
    try {
        $nb = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' -ErrorAction Stop | Where-Object { [int]$_.TcpipNetbiosOptions -ne 2 } | ForEach-Object { "$($_.Description)" })
        Add-Check 'NetBIOS przez TCP/IP (NBT-NS)' $(if ($nb.Count) { "włączony: $(Short ($nb -join ', ') 150) – możliwe podszywanie się i przechwytywanie skrótów NTLM" } else { 'wyłączony' }) $(if ($nb.Count) { 'Zalecenie' } else { 'OK' })
    } catch { HErr 'NetBIOS' $_ }
    if ($osB -ge 17763) {
        try {
            Add-Check 'mDNS' $(if ("$(RegV 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS')" -eq '0') { 'wyłączony' } else { 'włączony (domyślnie)' }) 'Info'
            Add-Check 'Automatyczne wykrywanie proxy (WPAD) w WinHTTP' $(if (Is1 (RegV 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' 'DisableWpad')) { 'wyłączone' } else { 'włączone (domyślnie)' }) 'Info'
        } catch { HErr 'mDNS/WPAD' $_ }
    }

    # SChannel: słabe szyfry (nazwy kluczy zawierają „/”, dlatego podklucze otwieramy bezpośrednio), .NET 4 i silna kryptografia
    try {
        $weak = @(); $wOff = @()
        try {
            $ck = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers' -ErrorAction Stop
            foreach ($c in $ck.GetSubKeyNames()) {
                if ($c -notmatch '^(RC4|NULL|DES|Triple DES)') { continue }
                $sk = $ck.OpenSubKey($c); $v = $null
                if ($sk) { $v = $sk.GetValue('Enabled'); $sk.Close() }
                if ($null -eq $v) { continue }
                if ([int64]$v -eq 0) { $wOff += $c } else { $weak += $c }
            }
        } catch { }
        if ($weak.Count) { Add-Check 'SChannel – słabe szyfry (RC4, 3DES, DES, NULL)' "włączone jawnie: $($weak -join ', ')" 'Uwaga' }
        elseif ($wOff.Count) { Add-Check 'SChannel – słabe szyfry (RC4, 3DES, DES, NULL)' "wyłączone jawnie: $($wOff -join ', ')" 'OK' }
        else { Add-Check 'SChannel – słabe szyfry (RC4, 3DES, DES, NULL)' 'brak wpisów – domyślne ustawienia systemu' 'Info' }
        $sc = Is1 (RegV 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319' 'SchUseStrongCrypto')
        Add-Check '.NET 4 – silna kryptografia (SchUseStrongCrypto)' $(if ($sc) { 'włączona' } else { 'nie ustawiona – starsze aplikacje .NET mogą łączyć się przez TLS 1.0' }) $(if ($sc) { 'OK' } else { 'Info' })
    } catch { HErr 'SChannel' $_ }

    # WinRM: ruch nieszyfrowany, uwierzytelnianie Basic, TrustedHosts '*' (zasady GPO; konfigurację lokalną czytamy przez WSMan:, gdy dostępny)
    try {
        $wrP = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM'
        function WsmV([string]$p) { try { "$((Get-Item -LiteralPath "WSMan:\localhost\$p" -ErrorAction Stop).Value)" } catch { '' } }
        $unenc = (Is1 (RegV "$wrP\Service" 'AllowUnencryptedTraffic')) -or ((WsmV 'Service\AllowUnencrypted') -eq 'true')
        $basic = (Is1 (RegV "$wrP\Service" 'AllowBasic')) -or ((WsmV 'Service\Auth\Basic') -eq 'true')
        if ($unenc) { Add-Check 'WinRM (usługa) – ruch nieszyfrowany' 'dozwolony (AllowUnencrypted)' 'Uwaga' }
        if ($basic) { Add-Check 'WinRM (usługa) – uwierzytelnianie Basic' 'włączone – hasło przesyłane w postaci jawnej przy HTTP' 'Uwaga' }
        $th = if (Is1 (RegV "$wrP\Client" 'TrustedHosts')) { "$(RegV "$wrP\Client" 'TrustedHostsList')" } else { WsmV 'Client\TrustedHosts' }
        if ("$th".Trim() -eq '*') { Add-Check 'WinRM (klient) – TrustedHosts' "'*' – poświadczenia NTLM mogą trafić do dowolnego, także podstawionego serwera" 'Uwaga' }
    } catch { HErr 'WinRM' $_ }

    # Secure Boot i certyfikaty Microsoft 2023 (certyfikaty 2011 wygasają w 2026 r.)
    try {
        $sbOn = "$(RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled')"
        if ($sbOn -eq '1') {
            $sbK = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing'
            $sbs = "$(RegV $sbK 'UEFICA2023Status')"
            $sbe = RegV $sbK 'UEFICA2023Error'
            if ($null -ne $sbe -and "$sbe" -ne '0') {
                $sbeTxt = try { '0x{0:X8}' -f ([int64]$sbe -band 4294967295) } catch { "$sbe" }
                Add-Check 'Secure Boot – certyfikaty 2023' "błąd aktualizacji $sbeTxt$(if ($sbs) { " (stan: $sbs)" }) – szczegóły w dzienniku System (zdarzenia Secure Boot)" 'Uwaga'
            }
            elseif ($sbs -eq 'Updated') { Add-Check 'Secure Boot – certyfikaty 2023' 'zaktualizowane' 'OK' }
            elseif ($sbs) { Add-Check 'Secure Boot – certyfikaty 2023' "stan: $sbs – sprawdź, czy aktualizacja jest zaplanowana; bez certyfikatów 2023 menedżer rozruchu po wygaśnięciu certyfikatów 2011 nie dostanie poprawek bezpieczeństwa" 'Zalecenie' }
            else { Add-Check 'Secure Boot – certyfikaty 2023' 'brak informacji o aktualizacji – zainstaluj bieżące aktualizacje' 'Info' }
        }
        elseif ($sbOn -eq '0') { Add-Check 'Secure Boot' 'wyłączony' 'Info' }
    } catch { HErr 'Secure Boot' $_ }

    # Łagodzenia Spectre/Meltdown wyłączone ręcznie (bity 0–1 FeatureSettingsOverride); na hoście Hyper-V to ryzyko dla wszystkich maszyn
    try {
        $fso = RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'FeatureSettingsOverride'
        if ($null -ne $fso -and ([int64]$fso -band 3) -ne 0) { Add-Check 'Łagodzenia Spectre/Meltdown' "wyłączone (FeatureSettingsOverride = $fso)" $(if ($sys.IsHyperV) { 'Uwaga' } else { 'Info' }) }
    } catch { HErr 'Spectre/Meltdown' $_ }

    # BitLocker – tylko serwery fizyczne
    if (-not $sys.IsVirtual) {
        try {
            $bv = @(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'" -ErrorAction Stop)
            if ($bv.Count) { $bOn = [int]$bv[0].ProtectionStatus -eq 1; Add-Check 'BitLocker – dysk systemowy' $(if ($bOn) { 'włączony' } else { 'wyłączony' }) $(if ($bOn) { 'OK' } else { 'Info' }) }
        } catch { Add-Check 'BitLocker – dysk systemowy' 'funkcja BitLocker niezainstalowana' 'Info' }
    }
    $ps2 = $features | Where-Object { $_.Name -eq 'PowerShell-V2' } | Select-Object -First 1
    if ($ps2) { Add-Check 'Silnik PowerShell 2.0 (obejście logowania skryptów)' $(if ($ps2.Installed) { 'zainstalowany' } else { 'niezainstalowany' }) $(if ($ps2.Installed) { 'Uwaga' } else { 'OK' }) }
    $timings['Konfiguracja bezpieczeństwa'] = [math]::Round($sw.Elapsed.TotalSeconds - $t0, 1)
    }   # Want 'Hardening'

    # ── Dyski ──
    $disks = @(S 'Disks' 'Dyski' {
        Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object { $_.Size -gt 0 } | ForEach-Object {
            [pscustomobject]@{
                Drive = $_.DeviceID; Label = $_.VolumeName
                SizeGB = [math]::Round($_.Size / 1GB, 1); FreeGB = [math]::Round($_.FreeSpace / 1GB, 1)
                FreePct = [math]::Round($_.FreeSpace / $_.Size * 100, 1)
            }
        }
        # Wolumeny zamontowane w folderach (bez litery dysku). Wolumeny CSV klastra raportuje tylko ich właściciel (sekcja Hyper-V)
        Get-CimInstance Win32_Volume -Filter 'DriveType=3' | Where-Object {
            $_.Name -and $_.Capacity -gt 0 -and $_.Name -notmatch '^[A-Za-z]:\\$' -and $_.Name -notlike '\\?\*' -and "$($_.FileSystem)" -ne 'CSVFS'
        } | ForEach-Object {
            [pscustomobject]@{
                Drive = $_.Name.TrimEnd('\'); Label = $_.Label
                SizeGB = [math]::Round($_.Capacity / 1GB, 1); FreeGB = [math]::Round($_.FreeSpace / 1GB, 1)
                FreePct = [math]::Round($_.FreeSpace / $_.Capacity * 100, 1)
            }
        }
    })

    # ── Sieć ──
    $network = @(S 'Network' 'Sieć' {
        $np = @{}
        try { foreach ($c in @(Get-NetConnectionProfile -ErrorAction Stop)) { $np[[int]$c.InterfaceIndex] = "$($c.NetworkCategory)" } } catch {}
        # adresy, bramy i serwery DNS – po jednym zapytaniu dla wszystkich kart (zamiast trzech na każdą kartę)
        $ipAll  = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
        $gwAll  = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
        $dnsAll = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
        foreach ($a in (Get-NetAdapter)) {
            $ips = @($ipAll | Where-Object { $_.InterfaceIndex -eq $a.ifIndex })
            $gw  = @($gwAll | Where-Object { $_.InterfaceIndex -eq $a.ifIndex } | Select-Object -ExpandProperty NextHop)
            $dns = @($dnsAll | Where-Object { $_.InterfaceIndex -eq $a.ifIndex } | ForEach-Object { $_.ServerAddresses })
            [pscustomobject]@{
                Adapter = $a.Name; Description = $a.InterfaceDescription; Status = "$($a.Status)"; Profile = "$($np[[int]$a.ifIndex])"
                MAC = $a.MacAddress; Speed = "$($a.LinkSpeed)"
                IPv4 = (@($ips | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) -join ', ')
                DHCP = $(if ($ips | Where-Object { "$($_.PrefixOrigin)" -eq 'Dhcp' }) { 'Tak' } else { 'Nie' })
                Gateway = ($gw -join ', '); DNS = ($dns -join ', ')
            }
        }
    })

    # ── Procesy / usługi wg PID ──
    $procNames = @{}; try { Get-Process | ForEach-Object { $procNames[[int]$_.Id] = $_.ProcessName } } catch {}
    $svcByPid  = @{}
    foreach ($s in $svcCim) { $spid = [int]$s.ProcessId; if ($spid -gt 0) { if ($svcByPid.ContainsKey($spid)) { $svcByPid[$spid] += ",$($s.Name)" } else { $svcByPid[$spid] = "$($s.Name)" } } }
    function PName($id) { $n = $procNames[[int]$id]; if ($n) { $n } else { "PID $id" } }
    function PSvc($id)  { Short $svcByPid[[int]$id] 80 }

    # ── Porty nasłuchujące ──
    $listenPorts = @{}
    # potrzebne do ustalenia kierunku połączeń także wtedy, gdy sekcja Listening jest pominięta
    $listenTcp = @(); $listenErr = $null   # jedno zapytanie także dla sekcji Porty; jej błąd zgłasza sama sekcja
    try { $listenTcp = @(Get-NetTCPConnection -State Listen) } catch { $listenErr = $_ }
    foreach ($lc in $listenTcp) { $listenPorts[[int]$lc.LocalPort] = $true }
    $listening = @(S 'Listening' 'Porty' {
        if ($listenErr) { throw $listenErr }
        $listenTcp | Group-Object LocalPort, OwningProcess | ForEach-Object {
            $f = $_.Group[0]
            $listenPorts[[int]$f.LocalPort] = $true
            $addrs = @($_.Group.LocalAddress | Sort-Object -Unique)
            $scope = if ($addrs | Where-Object { $_ -in '0.0.0.0', '::' }) { 'Wszystkie interfejsy' }
                     elseif (-not ($addrs | Where-Object { $_ -notmatch '^(127\.|::1$)' })) { 'Tylko lokalnie' }
                     else { 'Wybrane adresy' }
            [pscustomobject]@{ Proto = 'TCP'; Port = [int]$f.LocalPort; Address = ($addrs -join ', '); Scope = $scope; Process = (PName $f.OwningProcess); Service = (PSvc $f.OwningProcess); PID = [int]$f.OwningProcess }
        }
        Get-NetUDPEndpoint | Where-Object { $_.LocalPort -lt 49152 -and $_.LocalAddress -notmatch '^(127\.|::1$)' } | Group-Object LocalPort, OwningProcess | ForEach-Object {
            $f = $_.Group[0]
            $addrs = @($_.Group.LocalAddress | Sort-Object -Unique)
            $scope = if ($addrs | Where-Object { $_ -in '0.0.0.0', '::' }) { 'Wszystkie interfejsy' } else { 'Wybrane adresy' }
            [pscustomobject]@{ Proto = 'UDP'; Port = [int]$f.LocalPort; Address = ($addrs -join ', '); Scope = $scope; Process = (PName $f.OwningProcess); Service = (PSvc $f.OwningProcess); PID = [int]$f.OwningProcess }
        }
    })
    $listening = @($listening | Sort-Object Proto, Port)

    # ── Aktywne połączenia ──
    # Agregacja przez hashtabelę (O(n)) – Group-Object w PowerShell 4/5.1 bardzo zwalnia przy tysiącach połączeń (DC, serwery plików, RDS)
    $connections = @(S 'Connections' 'Połączenia' {
        $agg = @{}
        foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)) {
            $ra = "$($c.RemoteAddress)" -replace '^::ffff:', ''
            if ($ra -match '^(127\.|::1$|0\.0\.0\.0)') { continue }
            $in = $listenPorts.ContainsKey([int]$c.LocalPort)
            $port = if ($in) { [int]$c.LocalPort } else { [int]$c.RemotePort }
            $key = "$in|$ra|$port|$($c.OwningProcess)"
            $e = $agg[$key]
            if ($e) { $e.Count++ } else { $agg[$key] = @{ In = $in; Remote = $ra; Port = $port; P = [int]$c.OwningProcess; Count = 1 } }
        }
        foreach ($e in @($agg.Values | Sort-Object { $_.Count } -Descending | Select-Object -First 400)) {
            [pscustomobject]@{
                Direction = $(if ($e.In) { 'Przychodzące' } else { 'Wychodzące' }); Remote = $e.Remote
                RemotePort = $(if ($e.In) { $null } else { $e.Port }); LocalPort = $(if ($e.In) { $e.Port } else { $null })
                Network = $(if ($e.Remote -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|fe80:|f[cd][0-9a-f]{2}:)') { 'Prywatna' } else { 'Publiczna' })
                Process = (PName $e.P); Service = (PSvc $e.P); Count = $e.Count
            }
        }
    })

    # ── Usługi ──
    $vendorCache = @{}
    $services = @(S 'Services' 'Usługi' {
        if ($svcCimErr) { throw $svcCimErr }
        foreach ($s in $svcCim) {
            $raw = "$($s.PathName)"
            $exe = $raw
            if ($raw -match '^\s*"([^"]+)"') { $exe = $Matches[1] }
            elseif ($raw -match '^\s*(.+?\.exe)(\s|$)') { $exe = $Matches[1] }
            $exe = [Environment]::ExpandEnvironmentVariables($exe) -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', "$env:SystemRoot\"
            if (-not $vendorCache.ContainsKey($exe)) {
                $v = ''; try { $v = (Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo.CompanyName } catch {}
                $vendorCache[$exe] = "$v"
            }
            $vendor   = $vendorCache[$exe]
            $isMs     = $vendor -match 'Microsoft'
            $acct     = "$($s.StartName)"
            $builtin  = $acct -match '^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\|$)'
            $unquoted = ($raw -notmatch '^\s*"') -and ($exe -match '\s') -and ($exe -notmatch '^[A-Za-z]:\\Windows\\')
            $mode     = "$($s.StartMode)"; if ($s.DelayedAutoStart) { $mode += ' (opóźniony)' }
            $autoStop = ($s.StartMode -eq 'Auto' -and $s.State -ne 'Running')
            if ((-not $isMs) -or $autoStop -or (-not $builtin) -or $unquoted) {
                [pscustomobject]@{
                    Name = $s.Name; DisplayName = $s.DisplayName; State = "$($s.State)"; StartMode = $mode; Account = $acct
                    # zatrzymana usługa automatyczna: kod wyjścia (1067 = awaria procesu, 1066/N = błąd zgłoszony przez usługę) i start wyzwalany zdarzeniem (klucz TriggerInfo)
                    ExitCode = $(if (-not $autoStop) { '' } elseif ([int64]$s.ExitCode -eq 1066 -and $s.ServiceSpecificExitCode) { "1066/$($s.ServiceSpecificExitCode)" } else { "$($s.ExitCode)" })
                    Trigger = $(if ($autoStop -and (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\TriggerInfo")) { 'Tak' } else { '' })
                    Vendor = $vendor; Microsoft = $(if ($isMs) { 'Tak' } else { 'Nie' }); Unquoted = $(if ($unquoted) { 'Tak' } else { '' }); Path = (Hide-Secret $raw)
                }
            }
        }
    })
    $services = @($services | Sort-Object Microsoft, Name)

    # ── Harmonogram zadań ──
    $okCodes = '0x0', '0x41300', '0x41301', '0x41302', '0x41303', '0x41304', '0x41325'
    $resText = @{
        '0x0' = 'OK'; '0x1' = 'Błąd (kod 1)'; '0x2' = 'Nie znaleziono pliku'; '0x41300' = 'Gotowe'; '0x41301' = 'W trakcie'
        '0x41302' = 'Wyłączone'; '0x41303' = 'Jeszcze nie uruchomione'; '0x41304' = 'Brak kolejnych uruchomień'
        '0x41306' = 'Przerwane (limit czasu / zatrzymane)'; '0x41325' = 'W kolejce'; '0x8004131F' = 'Poprzednia instancja nadal działa'
        '0x800710E0' = 'Odmowa (warunki lub uprawnienia)'; '0x80070002' = 'Nie znaleziono pliku'; '0x80070005' = 'Odmowa dostępu'
        '0x8007052E' = 'Błędny login lub hasło'; '0xC000013A' = 'Przerwane (zamknięcie aplikacji)'; '0xFFFD0000' = 'Błąd skryptu PowerShell'
    }
    # Zadania z \Microsoft\ (setki wbudowanych) pomijamy – poza tymi, które nie wyglądają na wbudowane: host skryptów
    # (np. zadania Register-ScheduledJob) albo program spoza katalogu Windows bez metadanych Microsoftu. Tam też bywa ukryte obce zadanie
    function MsTaskOdd($t) {
        foreach ($a in @($t.Actions)) {
            if (-not $a.Execute) { continue }   # obsługa COM
            $x = "$($a.Execute) $($a.Arguments)"
            if ($x -match '\\system32\\(silcollector\.cmd|calluxxprovider\.vbs)\b' -and $x -notmatch '[&|]') { continue }   # wbudowane: Software Inventory Logging, Menedżer serwera
            if ($x -match '(^|[\\"\s])(powershell|pwsh|wscript|cscript|mshta|cmd)(\.exe)?("|\s|$)') { return $true }
            $exe = [Environment]::ExpandEnvironmentVariables("$($a.Execute)".Trim().Trim('"'))
            if ($exe -notmatch '\\') { $exe = "$env:SystemRoot\System32\$exe" }
            if ($exe -like "$env:SystemRoot\*") { continue }
            if (-not $vendorCache.ContainsKey($exe)) { $v = ''; try { $v = (Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo.CompanyName } catch {}; $vendorCache[$exe] = "$v" }
            if ($vendorCache[$exe] -notmatch 'Microsoft') { return $true }
        }
        $false
    }
    $tasks = @(S 'Tasks' 'Zadania' {
        Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -or (MsTaskOdd $_) } | ForEach-Object {
            $t = $_
            $info = $null; try { $info = $t | Get-ScheduledTaskInfo -ErrorAction Stop } catch {}
            $hex = ''
            if ($info) { $hex = '0x{0:X}' -f [uint32]$info.LastTaskResult }
            $last = if ($info -and $info.LastRunTime -and $info.LastRunTime.Year -gt 2000) { D $info.LastRunTime } else { '' }
            $next = if ($info -and $info.NextRunTime -and $info.NextRunTime.Year -gt 2000) { D $info.NextRunTime } else { '' }
            $runAs = if ($t.Principal.UserId) { $t.Principal.UserId } else { $t.Principal.GroupId }
            $acts = (@($t.Actions | ForEach-Object { if ($_.Execute) { ("$($_.Execute) $($_.Arguments)").Trim() } else { 'Obsługa COM' } }) -join ' | ')
            $state = "$($t.State)"
            [pscustomobject]@{
                Path = "$($t.TaskPath)$($t.TaskName)"; State = $state; RunAs = $runAs; LastRun = $last; Result = $hex
                ResultText = $(if ($resText.ContainsKey($hex)) { $resText[$hex] } elseif ($hex) { 'Kod błędu' } else { '' })
                Failed = $(if ($hex -and $last -and ($okCodes -notcontains $hex) -and $state -ne 'Disabled') { 'Tak' } else { '' })
                NextRun = $next; Author = $t.Author; Action = (Hide-Secret $acts)
            }
        }
    })

    # ── Zdarzenia System / Application ──
    $levels = if ($IncludeWarnings) { 1, 2, 3 } else { 1, 2 }
    $truncated = New-Object System.Collections.Generic.List[string]   # dzienniki, w których osiągnięto limit pobieranych zdarzeń
    $events = @(S 'Events' 'Zdarzenia' {
        $evLogs = @('System', 'Application')
        if ($sys.IsHyperV) { foreach ($l in 'Microsoft-Windows-Hyper-V-VMMS-Admin', 'Microsoft-Windows-Hyper-V-Worker-Admin') { try { if (Get-WinEvent -ListLog $l -ErrorAction Stop) { $evLogs += $l } } catch {} } }
        # osobny limit dla każdego dziennika – zalew błędów w System (np. DCOM 10016) nie ukryje błędów Application i Hyper-V
        $ev = @(foreach ($l in $evLogs) {
            # dziennik, którego nie da się odczytać (brak uprawnień, uszkodzenie), trafia do błędów i nie zatrzymuje pozostałych
            $part = @(try { EvRead -Log $l -Level $levels -Since $since -Max $MaxEvents } catch { $errs.Add("Zdarzenia – dziennik $l`: $($_.Exception.Message)") })
            if ($part.Count -ge $MaxEvents) { $truncated.Add("$l (od $(D $part[-1].TimeCreated))") }
            $part
        })
        $ev | Group-Object LogName, ProviderName, Id | ForEach-Object {
            $g = @($_.Group | Sort-Object TimeCreated -Descending)
            $f = $g[0]
            [pscustomobject]@{
                Log = $f.LogName
                Level = $(switch ($f.Level) { 1 { 'Krytyczny' } 2 { 'Błąd' } 3 { 'Ostrzeżenie' } default { "$($f.Level)" } })
                Source = $f.ProviderName; Id = $f.Id; Count = $g.Count
                First = $(D $g[-1].TimeCreated); Last = $(D $f.TimeCreated); Message = $(Short $(try { $f.FormatDescription() } catch { '' }) 400)
            }
        } | Sort-Object @{ e = { if ($_.Level -eq 'Krytyczny') { 0 } else { 1 } } }, @{ e = 'Count'; Descending = $true }
    })

    # ── Restarty ──
    $restarts = @(S 'Restarts' 'Restarty' {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1074, 6008, 41; StartTime = $since } -MaxEvents 100 -ErrorAction SilentlyContinue |
            Where-Object { $_.Id -ne 41 -or $_.ProviderName -eq 'Microsoft-Windows-Kernel-Power' } | ForEach-Object {
                $type = switch ($_.Id) { 1074 { 'Zaplanowany restart / wyłączenie' } 6008 { 'Nieoczekiwane wyłączenie' } 41 { 'Reset bez poprawnego zamknięcia (Kernel-Power)' } }
                [pscustomobject]@{ Time = $(D $_.TimeCreated); Id = $_.Id; Type = $type; Detail = $(Short $_.Message 300) }
            }
    })

    # ── Przestoje: okna wyłączenie → start z dziennika System (dane zdarzeń są niezależne od języka systemu) ──
    #   Kernel-General 12/13 – start / zamknięcie systemu (czas w EventData), EventLog 6005/6006 – start / zatrzymanie dziennika,
    #   EventLog 6008 – poprzednie zamknięcie było nieoczekiwane (czas w danych binarnych: SYSTEMTIME lokalny, potem UTC),
    #   Kernel-Power 41 – restart bez poprawnego zamknięcia, User32 1074 – kto i dlaczego zainicjował wyłączenie lub restart
    $downtime = @(S 'Downtime' 'Przestoje' {
        # Dane zdarzenia przez ChildNodes: pola bez atrybutu Name (np. 6008) adapter XML PowerShella zwraca jako zwykłe napisy
        $xd = {
            param($e)
            $h = @{ _bin = '' }
            try {
                $ed = ([xml]$e.ToXml()).Event.EventData
                if ($ed -is [System.Xml.XmlElement]) {
                    $i = 0
                    foreach ($dn in @($ed.ChildNodes)) {
                        if ($dn.LocalName -eq 'Data') { $n = $dn.GetAttribute('Name'); if (-not $n) { $n = "_$i" }; $h[$n] = $dn.InnerText; $i++ }
                        elseif ($dn.LocalName -eq 'Binary') { $h['_bin'] = $dn.InnerText }
                    }
                }
            } catch {}
            $h
        }
        # czas w EventData ma do 9 cyfr ułamka sekundy – .NET przyjmuje najwyżej 7
        $parseTime = { param($t) if ("$t") { try { ([datetime]::Parse(("$t" -replace '(\.\d{7})\d+', '$1'), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)).ToLocalTime() } catch { $null } } else { $null } }
        $ev = @(EvRead -Log 'System' -Id 12, 13, 41, 1074, 6005, 6006, 6008 -Since ($since.AddDays(-2)) -Max 3000 | Sort-Object TimeCreated)
        $boots = New-Object System.Collections.Generic.List[object]
        $stops = New-Object System.Collections.Generic.List[object]
        $crash = New-Object System.Collections.Generic.List[object]
        $init  = New-Object System.Collections.Generic.List[object]
        foreach ($e in $ev) {
            $p = "$($e.ProviderName)"
            if ($e.Id -eq 12 -and $p -eq 'Microsoft-Windows-Kernel-General') {
                $d = & $xd $e; $t = & $parseTime $d['StartTime']; if (-not $t) { $t = $e.TimeCreated }
                $boots.Add(@{ T = $t; Src = 'KG' })
            } elseif ($e.Id -eq 6005 -and $p -eq 'EventLog') {
                $boots.Add(@{ T = $e.TimeCreated; Src = 'EL' })
            } elseif ($e.Id -eq 13 -and $p -eq 'Microsoft-Windows-Kernel-General') {
                $d = & $xd $e; $t = & $parseTime $d['StopTime']; if (-not $t) { $t = $e.TimeCreated }
                $stops.Add(@{ T = $t; Kind = 'clean' })
            } elseif ($e.Id -eq 6006 -and $p -eq 'EventLog') {
                $stops.Add(@{ T = $e.TimeCreated; Kind = 'clean' })
            } elseif ($e.Id -eq 6008 -and $p -eq 'EventLog') {
                $d = & $xd $e; $t = $null; $b = "$($d['_bin'])" -replace '\s', ''
                if ($b.Length -ge 64) {
                    try {
                        $by = New-Object byte[] 32
                        for ($i = 0; $i -lt 32; $i++) { $by[$i] = [Convert]::ToByte($b.Substring($i * 2, 2), 16) }
                        $t = (New-Object DateTime -ArgumentList ([BitConverter]::ToUInt16($by, 16)), ([BitConverter]::ToUInt16($by, 18)), ([BitConverter]::ToUInt16($by, 22)),
                              ([BitConverter]::ToUInt16($by, 24)), ([BitConverter]::ToUInt16($by, 26)), ([BitConverter]::ToUInt16($by, 28)), ([DateTimeKind]::Utc)).ToLocalTime()
                    } catch { $t = $null }
                }
                if (-not $t) { try { $t = [datetime]::Parse((("$($d['_1']) $($d['_0'])") -replace '[‎‏]', '').Trim()) } catch { $t = $null } }
                if ($t -and ($t -gt $e.TimeCreated -or $t -lt $e.TimeCreated.AddDays(-400))) { $t = $null }
                $crash.Add(@{ T = $e.TimeCreated; Prev = $t; Kind = '6008'; Code = '' })
                if ($t) { $stops.Add(@{ T = $t; Kind = 'unexpected' }) }
            } elseif ($e.Id -eq 41 -and $p -eq 'Microsoft-Windows-Kernel-Power') {
                $d = & $xd $e
                $crash.Add(@{ T = $e.TimeCreated; Prev = $null; Kind = '41'; Code = "$($d['BugcheckCode'])" })
            } elseif ($e.Id -eq 1074 -and $p -match 'User32') {
                $d = & $xd $e
                $proc = "$($d['param1'])" -replace '\s*\(.*\)\s*$', ''
                $init.Add(@{ T = $e.TimeCreated; Who = (("$($proc.Split('\')[-1]) – $($d['param7'])").Trim(' –')); Why = ((@("$($d['param5'])", "$($d['param3'])", "$($d['param6'])") | Where-Object { $_.Trim() }) -join '; ') })
            }
        }
        # Starty: Kernel-General 12, a gdy go brak (starsze systemy) – 6005 (nie dubluj tego samego startu)
        $kg = @($boots | Where-Object { $_.Src -eq 'KG' })
        $bootList = @($kg) + @($boots | Where-Object { $_.Src -eq 'EL' } | Where-Object { $b = $_; -not ($kg | Where-Object { [math]::Abs(($_.T - $b.T).TotalMinutes) -lt 10 }) })
        $bootList = @($bootList | Sort-Object { $_.T })
        $prevBoot = $null
        foreach ($b in $bootList) {
            $lo = if ($prevBoot) { $prevBoot.T } else { [datetime]::MinValue }
            $prevBoot = $b
            if ($b.T -lt $since) { continue }
            $s = @($stops | Where-Object { $_.T -le $b.T -and $_.T -gt $lo } | Sort-Object { $_.T })
            $s = if ($s.Count) { $s[-1] } else { $null }
            $cr = @($crash | Where-Object { $_.T -ge $b.T.AddMinutes(-2) -and $_.T -le $b.T.AddMinutes(20) })
            $code = @($cr | Where-Object { $_.Code -and $_.Code -ne '0' } | ForEach-Object { $_.Code })[0]
            if (-not $s) { $p6008 = @($cr | Where-Object { $_.Prev })[0]; if ($p6008) { $s = @{ T = $p6008.Prev; Kind = 'unexpected' } } }
            $n = 0L
            if ($code -and [int64]::TryParse("$code", [ref]$n)) { $code = '0x{0:X}' -f $n }   # BugcheckCode jest dziesiętny (209 = 0xD1)
            $type = if ($code) { "Awaria systemu (BSOD, kod $code)" } elseif ($cr.Count -or ($s -and $s.Kind -eq 'unexpected')) { 'Nieoczekiwane wyłączenie' }
                    elseif ($s) { 'Planowe' } else { 'Start systemu (brak danych o zamknięciu)' }
            $who = $null
            if ($s) { $who = @($init | Where-Object { $_.T -le $s.T.AddMinutes(2) -and $_.T -ge $s.T.AddMinutes(-60) } | Sort-Object { $_.T })[-1] }
            [pscustomobject]@{
                Down = $(if ($s) { D $s.T } else { '' }); Up = $(D $b.T)
                DowntimeMin = $(if ($s) { [math]::Round(($b.T - $s.T).TotalMinutes, 1) } else { $null })
                Type = $type; Initiator = $(if ($who) { $who.Who } else { '' }); Reason = $(if ($who) { Short $who.Why 200 } else { '' })
            }
        }
    })
    $downtime = @($downtime | Sort-Object Up -Descending)

    # ── Zdarzenia bezpieczeństwa ──
    function EvData($e) {
        $h = @{}
        try {
            $x = [xml]$e.ToXml()
            if ($x.Event.EventData -and $x.Event.EventData.Data) { foreach ($d in @($x.Event.EventData.Data)) { if ($d.Name) { $h[$d.Name] = $d.'#text' } } }
            elseif ($x.Event.UserData) { foreach ($n in $x.Event.UserData.FirstChild.ChildNodes) { $h[$n.LocalName] = $n.InnerText } }
        } catch {}
        $h
    }
    $secNames = @{
        4625 = 'Nieudane logowanie'; 4771 = 'Nieudane uwierzytelnienie Kerberos'; 4740 = 'Zablokowanie konta'
        4720 = 'Utworzenie konta'; 4726 = 'Usunięcie konta'; 4722 = 'Włączenie konta'; 4724 = 'Reset hasła'
        4728 = 'Dodanie do grupy globalnej'; 4732 = 'Dodanie do grupy lokalnej'; 4756 = 'Dodanie do grupy uniwersalnej'
        1102 = 'Wyczyszczenie dziennika Security'; 104 = 'Wyczyszczenie dziennika'; 4698 = 'Utworzenie zadania harmonogramu'
        4697 = 'Instalacja usługi'; 7045 = 'Instalacja usługi'
    }
    $secEvents = @(S 'SecurityEvents' 'Bezpieczeństwo' {
        $list = @()
        # rzadkie, ważne zdarzenia osobno – atak na hasła (tysiące 4625/4771) nie może wypchnąć z limitu np. wyczyszczenia dziennika (1102)
        $rare = @(EvRead -Log 'Security' -Id 4740, 4720, 4726, 4722, 4724, 4728, 4732, 4756, 1102, 4698, 4697 -Since $since -Max $MaxEvents)
        if ($rare.Count -ge $MaxEvents) { $truncated.Add("Security – zmiany kont i grup, usługi, zadania (od $(D $rare[-1].TimeCreated))") }
        # po wyczyszczeniu dziennika 1102 jest jego najstarszym rekordem (pierwszym odciętym przez limit) – odczyt jednego rekordu od początku nie zależy od limitu
        if (-not @($rare | Where-Object { $_.Id -eq 1102 }).Count) { $rare += @(EvRead -Log 'Security' -Oldest | Where-Object { $_.Id -eq 1102 -and $_.TimeCreated -ge $since }) }
        $list += $rare
        $noisy = @(EvRead -Log 'Security' -Id 4625, 4771 -Since $since -Max $MaxEvents)
        if ($noisy.Count -ge $MaxEvents) { $truncated.Add("Security 4625/4771 (od $(D $noisy[-1].TimeCreated))") }
        $list += $noisy
        # wyczyszczenie dziennika (104) osobno – seria instalacji usług (7045) nie wypchnie go z limitu
        $list += @(EvRead -Log 'System' -Id 104 -Since $since -Max 300 | Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Eventlog' })
        $list += @(EvRead -Log 'System' -Id 7045 -Since $since -Max 300)
        $fails = New-Object System.Collections.Generic.List[object]; $rows = New-Object System.Collections.Generic.List[object]
        foreach ($e in $list) {
            $d = EvData $e
            if ($e.Id -eq 4625) {
                $fails.Add([pscustomobject]@{ Id = 4625; Account = "$($d.TargetDomainName)\$($d.TargetUserName)"; Source = ("$($d.IpAddress) $($d.WorkstationName)").Trim(' -'); T = $e.TimeCreated; Detail = "typ logowania $($d.LogonType), status $($d.SubStatus)" })
                continue
            }
            if ($e.Id -eq 4771) {
                $fails.Add([pscustomobject]@{ Id = 4771; Account = "$($d.TargetUserName)"; Source = ("$($d.IpAddress)" -replace '^::ffff:', ''); T = $e.TimeCreated; Detail = "status $($d.Status)" })
                continue
            }
            $acc = ''; $by = "$($d.SubjectUserName)"; $src = ''; $det = ''; $gsid = ''
            switch ($e.Id) {
                { $_ -in 4720, 4726, 4722, 4724 } { $acc = "$($d.TargetDomainName)\$($d.TargetUserName)" }
                4740 { $acc = "$($d.TargetUserName)"; $src = "$($d.TargetDomainName)" }
                { $_ -in 4728, 4732, 4756 } { $acc = $(if ($d.MemberName -and $d.MemberName -ne '-') { $d.MemberName } else { $d.MemberSid }); $det = "grupa: $($d.TargetUserName)"; $gsid = "$($d.TargetSid)" }
                104  { $det = "dziennik: $($d.Channel)" }
                4698 { $det = "$($d.TaskName)" }
                4697 { $det = "$($d.ServiceName) -> " + (Hide-Secret "$($d.ServiceFileName)") }
                7045 { $det = "$($d.ServiceName) -> " + (Hide-Secret "$($d.ImagePath)"); $acc = "$($d.AccountName)"; $by = '' }
            }
            # _GroupSid (pole wewnętrzne, niewidoczne w tabelach): analiza odróżnia po nim grupy uprzywilejowane od zwykłych niezależnie od języka nazw
            $rows.Add([pscustomobject]@{ Time = $(D $e.TimeCreated); Id = $e.Id; Event = $secNames[$e.Id]; Account = $acc; By = $by; Source = $src; Count = 1; Detail = $det; _GroupSid = $gsid })
        }
        # Agregacja przez hashtabelę (O(n)) – Group-Object w PowerShell 4/5.1 bardzo zwalnia przy tysiącach różnych par konto/źródło (rozpylanie haseł)
        $agg = @{}
        foreach ($f in $fails) {
            $k = "$($f.Id)|$($f.Account)|$($f.Source)"; $g = $agg[$k]
            if ($g) { $g.N++; if ($f.T -gt $g.Last.T) { $g.Last = $f }; if ($f.T -lt $g.First) { $g.First = $f.T } } else { $agg[$k] = @{ Last = $f; First = $f.T; N = 1 } }
        }
        $grp = @(foreach ($g in $agg.Values) { [pscustomobject]@{ Time = $(D $g.Last.T); Id = $g.Last.Id; Event = $secNames[$g.Last.Id]; Account = $g.Last.Account; By = ''; Source = $g.Last.Source; Count = $g.N; Detail = "$($g.Last.Detail); pierwsze: $(D $g.First)" } })
        foreach ($x in $grp) { $rows.Add($x) }
        $rows | Sort-Object @{ e = { if ($_.Id -in 4625, 4771) { 1 } else { 0 } } }, @{ e = 'Count'; Descending = $true }
    })

    # ── Oprogramowanie ──
    $software = @(S 'Software' 'Oprogramowanie' {
        foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
            if (-not (Test-Path $k)) { continue }
            Get-ChildItem $k -ErrorAction SilentlyContinue | ForEach-Object {
                $p = $null; try { $p = $_ | Get-ItemProperty -ErrorAction Stop } catch { return }
                if (-not $p.DisplayName -or $p.SystemComponent -eq 1 -or $p.ParentKeyName -or $p.ReleaseType) { return }
                $idate = ''; $idays = $null
                if ("$($p.InstallDate)" -match '^\d{8}$') {
                    try { $dt = [datetime]::ParseExact("$($p.InstallDate)", 'yyyyMMdd', $null); $idate = $dt.ToString('yyyy-MM-dd'); $idays = [int]($now - $dt).TotalDays } catch {}
                }
                [pscustomobject]@{
                    Name = "$($p.DisplayName)".Trim(); Version = "$($p.DisplayVersion)"; Publisher = "$($p.Publisher)"
                    InstallDate = $idate; InstallDays = $idays; Arch = $(if ($k -match 'WOW6432Node') { 'x86' } else { 'x64' }); Location = "$($p.InstallLocation)"
                }
            }
        }
    })
    $software = @($software | Sort-Object Name, Version, Arch -Unique)   # bez Arch wersje x86 i x64 zlewały się w jeden wiersz

    # ── Grupy uprzywilejowane ──
    $admins = @(S 'Admins' 'Grupy' {
        foreach ($sid in 'S-1-5-32-544', 'S-1-5-32-555', 'S-1-5-32-580') {
            try {
                $gname = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
                $grp = [ADSI]"WinNT://$env:COMPUTERNAME/$gname,group"
                foreach ($m in @($grp.psbase.Invoke('Members'))) {
                    # obiekt ADSI członka owinięty w DirectoryEntry (ścieżka i klasa bez odwołań przez refleksję)
                    $de    = New-Object System.DirectoryServices.DirectoryEntry -ArgumentList $m
                    $path  = "$($de.Path)"
                    $cls   = "$($de.SchemaClassName)"
                    $parts = ($path -replace '^WinNT://', '').Split('/')
                    $name  = if ($parts.Count -ge 3) { "$($parts[-2])\$($parts[-1])" } elseif ($parts.Count -eq 2) { "$($parts[0])\$($parts[1])" } else { $parts[0] }
                    # SID członka: rozpoznanie grup „wszyscy”/„użytkownicy domeny” niezależnie od języka nazw
                    $msid = ''
                    if ($name -match '^S-1-\d') { $msid = $name }
                    else {
                        try { $msid = (New-Object System.Security.Principal.SecurityIdentifier -ArgumentList ([byte[]]$de.InvokeGet('objectSid')), 0).Value } catch { }
                        if (-not $msid) { try { $msid = (New-Object System.Security.Principal.NTAccount -ArgumentList $name).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { } }
                    }
                    [pscustomobject]@{ Group = $gname; Member = $name; Type = $(if ($cls -eq 'Group') { 'Grupa' } elseif ($cls -eq 'User') { 'Użytkownik' } else { "$cls" }); SID = $msid; GroupSID = $sid }
                }
            } catch { $failedKeys.Add('Admins'); $errs.Add("Grupy ($sid): $($_.Exception.Message)") }
        }
    })

    # ── Konta lokalne ──
    $localUsers = @()
    if (-not $sys.IsDC) {
        $localUsers = @(S 'LocalUsers' 'Konta lokalne' {
            if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
                Get-LocalUser | ForEach-Object {
                    [pscustomobject]@{
                        Name = $_.Name; Enabled = $(if ($_.Enabled) { 'Tak' } else { 'Nie' }); LastLogon = $(D $_.LastLogon); PasswordLastSet = $(D $_.PasswordLastSet)
                        PasswordNeverExpires = $(if (-not $_.PasswordExpires) { 'Tak' } else { '' }); Description = $_.Description; SID = "$($_.SID)"
                    }
                }
            } else {
                Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | ForEach-Object {
                    $pls = ''
                    try { $pa = (New-Object System.DirectoryServices.DirectoryEntry -ArgumentList "WinNT://$env:COMPUTERNAME/$($_.Name),user").InvokeGet('PasswordAge'); if ($null -ne $pa) { $pls = D ($now.AddSeconds(-[double]$pa)) } } catch { }
                    [pscustomobject]@{
                        Name = $_.Name; Enabled = $(if ($_.Disabled) { 'Nie' } else { 'Tak' }); LastLogon = ''; PasswordLastSet = $pls
                        PasswordNeverExpires = $(if (-not $_.PasswordExpires) { 'Tak' } else { '' }); Description = $_.Description; SID = $_.SID
                    }
                }
            }
        })
    }

    # ── Udziały ──
    $shares = @(S 'Shares' 'Udziały' {
        # CIM zamiast Get-SmbShare/Get-SmbShareAccess (moduł SmbShare zgłasza błąd, gdy brak jego pliku lokalizacji w języku sesji)
        # GetAccessControlEntries – ta sama metoda, której używa Get-SmbShareAccess (tylko odczyt); błędy zbiorczo, jeden wpis na serwer
        $acTxt = @{ 0 = 'Allow'; 1 = 'Deny' }; $arTxt = @{ 0 = 'Full'; 1 = 'Change'; 2 = 'Read'; 3 = 'Custom' }
        # Grupy obejmujące (prawie) wszystkich – po SID, niezależnie od języka nazw: Wszyscy, Anonim, Sieć, Użytkownicy uwierzytelnieni,
        # Użytkownicy, Użytkownicy/Goście/Komputery domeny. Nazwa konta → SID z pamięcią podręczną (tłumaczenie bywa zapytaniem do domeny)
        $sidOf = @{}
        function BroadSid([string]$Acct) {
            if (-not $sidOf.ContainsKey($Acct)) { $v = ''; if ($Acct -match '^S-1-\d') { $v = $Acct } else { try { $v = (New-Object System.Security.Principal.NTAccount($Acct)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { } }; $sidOf[$Acct] = $v }
            $v = $sidOf[$Acct]
            ($v -in 'S-1-1-0', 'S-1-5-7', 'S-1-5-2', 'S-1-5-11', 'S-1-5-32-545') -or ($v -match '^S-1-5-21-[\d-]+-51[345]$')
        }
        function SidName([string]$Sid) { try { (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { $Sid } }
        $accFail = New-Object System.Collections.Generic.List[string]; $accWhy = New-Object System.Collections.Generic.List[string]
        Get-CimInstance -Namespace root\Microsoft\Windows\SMB -ClassName MSFT_SmbShare | Where-Object { $_.Name -notmatch '^(ADMIN\$|IPC\$|print\$|[A-Z]\$)$' } | ForEach-Object {
            $sh = $_; $acc = @()
            try {
                # Invoke-CimMethod włącza strumieniowanie wyniku: wpisy ACL przychodzą jako osobne obiekty (ItemValue) albo w całości (Output)
                $cimr = @(Invoke-CimMethod -InputObject $sh -MethodName GetAccessControlEntries -ErrorAction Stop)
                $rv = @($cimr | ForEach-Object { $_.ReturnValue } | Where-Object { $_ })
                if ($rv.Count) { throw "GetAccessControlEntries zwróciła kod $($rv[0])" }
                $acc = @(@($cimr | ForEach-Object { if ($null -ne $_.ItemValue) { $_.ItemValue } else { $_.Output } }) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ AccountName = "$($_.AccountName)"; AccessControlType = $acTxt[[int]$_.AccessControlType]; AccessRight = $arTxt[[int]$_.AccessRight] } })
            }
            catch { $accFail.Add("$($sh.Name)"); $accWhy.Add("$($_.Exception.Message) ($($_.CategoryInfo.Reason))") }
            $bw  = @($acc | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and "$($_.AccessRight)" -in 'Full', 'Change' -and (BroadSid $_.AccountName) } | ForEach-Object { $_.AccountName } | Select-Object -Unique)
            $ewTxt = ''
            if ($bw.Count -and "$($sh.ShareType)" -notmatch '^(1|2|3|PrintQueue|CommDevice|IPC)$') {
                # NTFS folderu głównego (odczyt samej listy DACL). Zmiana cudzych plików: zapis danych dziedziczony na pliki, pełne prawa ogólne
                # albo zmiana uprawnień/właściciela. Sam zapis danych w folderze (domyślne dziedziczenie z katalogu głównego dysku) = tylko nowe pliki
                $nf = $null; $nc = $null
                try {
                    $rules = @([IO.Directory]::GetAccessControl($sh.Path, [System.Security.AccessControl.AccessControlSections]::Access).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and ([int]$_.FileSystemRights -band 0x500C0002) -and (BroadSid "$($_.IdentityReference.Value)") })
                    $nf = @($rules | Where-Object { ([int]$_.FileSystemRights -band 0x500C0000) -or ([int]$_.InheritanceFlags -band 2) } | ForEach-Object { SidName "$($_.IdentityReference.Value)" } | Select-Object -Unique)
                    $nc = @($rules | ForEach-Object { SidName "$($_.IdentityReference.Value)" } | Select-Object -Unique)
                } catch { }
                $ewTxt = if ($null -eq $nc) { "udział, NTFS nieodczytany: $($bw -join ', ')" } elseif ($nf.Count) { "udział i NTFS: $($nf -join ', ')" } elseif ($nc.Count) { "udział i NTFS (tworzenie plików): $($nc -join ', ')" } else { "tylko udział: $($bw -join ', ')" }
            }
            [pscustomobject]@{
                Name = $sh.Name; Path = $sh.Path; Description = $sh.Description
                Access = (@($acc | ForEach-Object { "$($_.AccountName): $($_.AccessControlType) $($_.AccessRight)" }) -join '; ')
                EveryoneWrite = $ewTxt
            }
        }
        if ($accFail.Count) { $errs.Add("Udziały – uprawnienia: $($accWhy[0]); nie odczytano dla $($accFail.Count) udziałów: $((@($accFail) | Select-Object -First 5) -join ', ')$(if ($accFail.Count -gt 5) { ', …' })") }
    })

    # ── Autostart ──
    $autostart = @(S 'Autostart' 'Autostart' {
        foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                       'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
                       'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run') {
            if (-not (Test-Path $k)) { continue }
            $rk = Get-Item -LiteralPath $k
            foreach ($vn in @($rk.GetValueNames())) {
                if ($vn) { [pscustomobject]@{ Location = ($k -replace '^HKLM:\\', 'HKLM\'); Name = $vn; Command = (Hide-Secret "$($rk.GetValue($vn))") } }
            }
        }
        $sf = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'
        if (Test-Path $sf) {
            # skrót .lnk: cel i argumenty – podmiana celu zmienia klucz porównania (CreateShortcut tylko czyta plik, bez Save nic nie zapisuje)
            $wsh = $null; try { $wsh = New-Object -ComObject WScript.Shell } catch { }
            Get-ChildItem $sf -File -Force | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
                $cmd = $_.FullName
                if ($wsh -and $_.Extension -eq '.lnk') { try { $lnk = $wsh.CreateShortcut($_.FullName); if ($lnk.TargetPath) { $cmd = "$($lnk.TargetPath) $($lnk.Arguments)".Trim() } } catch { } }
                [pscustomobject]@{ Location = 'Folder Autostart (wszyscy)'; Name = $_.Name; Command = (Hide-Secret $cmd) }
            }
        }
        $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        if ($wl.Userinit -and $wl.Userinit -notmatch '^[A-Za-z]:\\Windows\\system32\\userinit\.exe,?$') { [pscustomobject]@{ Location = 'Winlogon'; Name = 'Userinit'; Command = "$($wl.Userinit)" } }
        if ($wl.Shell -and $wl.Shell -ne 'explorer.exe') { [pscustomobject]@{ Location = 'Winlogon'; Name = 'Shell'; Command = "$($wl.Shell)" } }
        # Rzadziej używane miejsca autostartu całej maszyny (tylko odczyt rejestru): Debugger w Image File Execution Options (uruchamiany
        # zamiast programu, np. sethc.exe na ekranie logowania), MonitorProcess w SilentProcessExit, AppInit_DLLs (gdy włączone),
        # polecenia Session Manager przy starcie systemu (poza sprawdzaniem dysków autochk) i pakiety LSA spoza listy domyślnej
        foreach ($ik in @(@{ K = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'; L = 'IFEO (Debugger)'; V = 'Debugger' }, @{ K = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'; L = 'IFEO 32-bit (Debugger)'; V = 'Debugger' }, @{ K = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'; L = 'SilentProcessExit (MonitorProcess)'; V = 'MonitorProcess' })) {
            foreach ($sk in @(Get-ChildItem -LiteralPath $ik.K -ErrorAction SilentlyContinue)) {
                $dbg = ''; try { $dbg = "$($sk.GetValue($ik.V))".Trim() } catch { }
                if ($dbg) { [pscustomobject]@{ Location = $ik.L; Name = $sk.PSChildName; Command = (Hide-Secret $dbg) } }
            }
        }
        foreach ($wk in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
            $ai = "$(RegV $wk 'AppInit_DLLs')".Trim()
            if ($ai -and "$(RegV $wk 'LoadAppInit_DLLs')" -eq '1') { [pscustomobject]@{ Location = $(if ($wk -like '*WOW6432Node*') { 'AppInit_DLLs 32-bit' } else { 'AppInit_DLLs' }); Name = 'AppInit_DLLs'; Command = $ai } }
        }
        foreach ($vn in 'BootExecute', 'SetupExecute', 'Execute') {
            foreach ($be in @(RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' $vn)) { if ("$be".Trim() -and "$be" -notmatch '^\s*autocheck\s+autochk\b') { [pscustomobject]@{ Location = 'Session Manager'; Name = $vn; Command = "$be".Trim() } } }
        }
        $lsaDef = 'msv1_0', 'scecli', 'rassfm', 'kerberos', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts', 'livessp'
        foreach ($lp in @(@{ K = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; V = 'Authentication Packages' }, @{ K = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; V = 'Notification Packages' }, @{ K = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; V = 'Security Packages' }, @{ K = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig'; V = 'Security Packages' })) {
            foreach ($pk in @(@(RegV $lp.K $lp.V) | ForEach-Object { "$_" -split '[\s,]+' } | ForEach-Object { $_.Trim('"') } | Where-Object { $_ -and $lsaDef -notcontains $_ } | Select-Object -Unique)) {
                [pscustomobject]@{ Location = $(if ($lp.K -like '*\OSConfig') { 'LSA (OSConfig)' } else { 'LSA' }); Name = $lp.V; Command = $pk }
            }
        }
    })

    # ── Certyfikaty ──
    $certs = @(S 'Certificates' 'Certyfikaty' {
        # WebHosting: certyfikaty powiązań IIS (SNI, centralny magazyn certyfikatów) – magazyn istnieje tylko z IIS 8+
        $stores = @('My'); if (Test-Path 'Cert:\LocalMachine\WebHosting') { $stores += 'WebHosting' }
        foreach ($st in $stores) {
            Get-ChildItem "Cert:\LocalMachine\$st" | ForEach-Object {
                # certyfikat z samym SAN (np. ACME) ma pusty podmiot – pokazujemy nazwy DNS
                $sub = "$($_.Subject)"; if (-not $sub) { $dn = @(foreach ($x in @($_.DnsNameList)) { if ("$x") { "$x" } }); if ($dn.Count) { $sub = "SAN: $(@($dn | Select-Object -First 3) -join ', ')$(if ($dn.Count -gt 3) { ', …' })" } }
                [pscustomobject]@{
                    Subject = $sub; Issuer = $_.Issuer; NotAfter = $(D $_.NotAfter); DaysLeft = [int]($_.NotAfter - $now).TotalDays
                    PrivateKey = $(if ($_.HasPrivateKey) { 'Tak' } else { 'Nie' }); Thumbprint = $_.Thumbprint; Store = $st
                }
            }
        }
    })
    $certs = @($certs | Sort-Object DaysLeft)

    # ── Foldery ──
    $execExt = '.exe', '.dll', '.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.js', '.hta', '.msi', '.scr', '.jar'
    # UWAGA: zmienne w PowerShell nie rozróżniają wielkości liter – $folders to ten sam [string[]]$Folders z param(),
    # dlatego wynik ląduje w $folderRows (inaczej obiekty zamieniały się w napisy "@{Folder=...}")
    $folderRows = @(S 'Folders' 'Foldery' {
        foreach ($f in $Folders) {
            $p = [Environment]::ExpandEnvironmentVariables($f)
            if (-not (Test-Path -LiteralPath $p)) { continue }
            # Wszerz, do 3 poziomów, najwyżej 20 000 plików: zaniedbany C:\Windows\Temp potrafi mieć setki tysięcy plików
            # (pełne wyliczenie przekraczało limit pamięci sesji WinRM i cały serwer wyglądał na niedostępny)
            $cap = 20000; $count = 0; $total = [int64]0; $execCount = 0; $capped = $false; $deep = $false
            $top = New-Object System.Collections.Generic.List[object]
            $queue = New-Object System.Collections.Generic.Queue[object]
            $queue.Enqueue(@((New-Object IO.DirectoryInfo $p), 0))
            while ($queue.Count -and -not $capped) {
                $di, $lvl = $queue.Dequeue()
                # EnumerateFiles/EnumerateDirectories (.NET 4) wyliczają strumieniowo – GetFiles() budował najpierw tablicę WSZYSTKICH plików katalogu,
                # więc limit nie chronił przed płaskim katalogiem z milionem plików
                try {
                    foreach ($x in $di.EnumerateFiles()) {
                        $count++; $total += $x.Length
                        if ($execExt -contains $x.Extension.ToLower()) { $execCount++ }
                        $top.Add($x)
                        if ($top.Count -ge 400) { $keep = @($top | Sort-Object LastWriteTime -Descending | Select-Object -First 50); $top.Clear(); foreach ($k in $keep) { $top.Add($k) } }
                        if ($count -ge $cap) { $capped = $true; break }
                    }
                } catch { }
                if ($capped) { break }
                if ($lvl -lt 3) { try { foreach ($sd in $di.EnumerateDirectories()) { $queue.Enqueue(@($sd, ($lvl + 1))) } } catch { } }
                elseif (-not $deep) { try { foreach ($sd in $di.EnumerateDirectories()) { $deep = $true; break } } catch { } }
            }
            [pscustomobject]@{ Folder = $p; File = "[podsumowanie] plików: $count$(if ($capped) { '+ (przerwano liczenie)' } elseif ($deep) { ' (bez podfolderów głębszych niż 3 poziomy)' }), wykonywalnych/skryptów: $execCount"; SizeKB = [math]::Round($total / 1KB); Modified = ''; Executable = $(if ($execCount) { "$execCount" } else { '' }) }
            $root = $p.TrimEnd('\').Length
            $top | Sort-Object LastWriteTime -Descending | Select-Object -First 50 | ForEach-Object {
                [pscustomobject]@{
                    Folder = $p; File = $_.FullName.Substring($root).TrimStart('\'); SizeKB = [math]::Round($_.Length / 1KB, 1)
                    Modified = $(D $_.LastWriteTime); Executable = $(if ($execExt -contains $_.Extension.ToLower()) { 'Tak' } else { '' })
                }
            }
        }
    })

    # ── Hyper-V ──
    # Get-VM, dyski i informacje VHD zbierane RAZ (Get-VHD otwiera plik dysku – przy kilkudziesięciu maszynach to najwolniejsza część skanu hosta)
    # Sekcja Klaster jest w tym bloku (pojemność hosta potrzebna do testu N+1) – zbierana także przy odznaczonych sekcjach maszyn
    $hyperv = @(); $checkpoints = @(); $vmStorage = @(); $clusterRows = @(); $csvList = $null
    if ($sys.IsHyperV -and ((Want 'HyperV') -or (Want 'Checkpoints') -or (Want 'VMStorage') -or (Want 'Cluster'))) {
        $t0 = $sw.Elapsed.TotalSeconds
        $vms = @(); $hdAll = @(); $snaps = @(); $vhdCache = @{}; $kvp = @{}; $nics = @{}; $since2 = @{}
        $sys.HvVmms = "$((Get-Service vmms -ErrorAction SilentlyContinue).Status)"
        if (-not (Get-Command Get-VM -ErrorAction SilentlyContinue)) { $errs.Add('Hyper-V: brak modułu PowerShell Hyper-V na hoście (Install-WindowsFeature Hyper-V-PowerShell)') }
        else { try { $vms = @(Get-VM -ErrorAction Stop) } catch { $errs.Add("Hyper-V: $($_.Exception.Message)") } }
        if ($vms.Count) {
            # Błąd jednej maszyny (np. przeniesionej na inny węzeł albo usuniętej w trakcie skanu) nie kasuje danych pozostałych;
            # gdy nie ma żadnych danych, sekcja jest niezebrana (stacja nie porównuje jej i nie traktuje pustej listy jako stanu)
            function HvPart([string]$What, $E, [string]$Key, [int]$Got) { $E = @($E | Where-Object { $_ }); if ($E.Count) { $errs.Add("Hyper-V ($What): $(@($E)[0].Exception.Message)$(if (@($E).Count -gt 1) { " (+$(@($E).Count - 1))" })"); if ($Key -and -not $Got -and (Want $Key)) { $failedKeys.Add($Key) } } }
            $hvE = $null; try { $hdAll = @(Get-VMHardDiskDrive -VM $vms -ErrorAction SilentlyContinue -ErrorVariable hvE) } catch { $hvE = @($_) }; HvPart 'dyski' $hvE 'VMStorage' $hdAll.Count
            $hvE = $null; try { $snaps = @(Get-VMSnapshot -VM $vms -ErrorAction SilentlyContinue -ErrorVariable hvE) } catch { $hvE = @($_) }; HvPart 'checkpointy' $hvE 'Checkpoints' $snaps.Count
            $hvE = $null; try { foreach ($n in @(Get-VMNetworkAdapter -VM $vms -ErrorAction SilentlyContinue -ErrorVariable hvE)) { $k = "$($n.VMId)".ToUpper(); if (-not $nics.ContainsKey($k)) { $nics[$k] = @() }; $nics[$k] += $n } } catch { $hvE = @($_) }; HvPart 'karty sieciowe' $hvE '' 1
            # Od kiedy maszyna jest w obecnym stanie (np. wyłączona od 40 dni = prawdopodobnie wycofana)
            try { foreach ($cs2 in @(Get-CimInstance -Namespace 'root\virtualization\v2' -ClassName Msvm_ComputerSystem -ErrorAction Stop)) { if ($cs2.TimeOfLastStateChange) { $since2["$($cs2.Name)".ToUpper()] = $cs2.TimeOfLastStateChange } } } catch {}
            # Wymiana KVP (usługi integracji): system gościa, FQDN i adresy IP – jedna kwerenda dla wszystkich maszyn
            try {
                foreach ($kc in @(Get-CimInstance -Namespace 'root\virtualization\v2' -ClassName Msvm_KvpExchangeComponent -ErrorAction Stop)) {
                    $h = @{}
                    foreach ($item in @($kc.GuestIntrinsicExchangeItems)) {
                        try {
                            $x = [xml]$item
                            $nm = @($x.INSTANCE.PROPERTY | Where-Object { $_.NAME -eq 'Name' })[0].VALUE
                            $dt = @($x.INSTANCE.PROPERTY | Where-Object { $_.NAME -eq 'Data' })[0].VALUE
                            if ($nm) { $h["$nm"] = "$dt" }
                        } catch {}
                    }
                    $kvp["$($kc.SystemName)".ToUpper()] = $h
                }
            } catch {}
        }
        # Dyski na udziałach SMB pomijamy (Get-VHD przez WinRM nie ma dostępu do udziału – podwójny przeskok), dyski fizyczne (pass-through) też
        function VhdInfo([string]$p) {
            if (-not $p -or $p.StartsWith('\\')) { return $null }
            if (-not $vhdCache.ContainsKey($p)) { $v = $null; try { $v = Get-VHD -Path $p -ErrorAction Stop } catch {}; $vhdCache[$p] = $v }
            $vhdCache[$p]
        }
        # Łańcuch dysków różnicowych (checkpointy): suma rozmiarów plików i głębokość łańcucha
        function VhdChain([string]$p) {
            $size = [double]0; $depth = 0; $known = $false
            while ($p -and $depth -lt 64) { $v = VhdInfo $p; if (-not $v) { break }; $size += [double]$v.FileSize; $known = $true; $depth++; $p = "$($v.ParentPath)" }
            @{ Size = $size; Depth = $depth; Known = $known }
        }
        $hdByVm = @{}; foreach ($hd in $hdAll) { $k = "$($hd.VMId)".ToUpper(); if (-not $hdByVm.ContainsKey($k)) { $hdByVm[$k] = @() }; $hdByVm[$k] += $hd }
        $snByVm = @{}; foreach ($sn in $snaps) { $k = "$($sn.VMId)".ToUpper(); $snByVm[$k] = 1 + [int]$snByVm[$k] }

        # Pojemność hosta (wartości liczbowe w System – progi ocenia stacja). Obciążenie CPU hosta liczy hiperwizor
        # (Win32_Processor w partycji nadrzędnej widzi tylko system hosta, nie maszyny); pierwszy odczyt licznika bywa zerowy.
        try {
            $hq = "SELECT PercentTotalRunTime FROM Win32_PerfFormattedData_HvStats_HyperVHypervisorLogicalProcessor WHERE Name='_Total'"
            [void](Get-CimInstance -Query $hq -ErrorAction Stop); Start-Sleep -Milliseconds 1000
            $sys.HvCpuLoad = [int](@(Get-CimInstance -Query $hq -ErrorAction Stop)[0].PercentTotalRunTime)
        } catch {}
        try {
            $vh = Get-VMHost -ErrorAction Stop
            $sys.HvLogicalCpus  = [int]$vh.LogicalProcessorCount
            $sys.HvNumaSpanning = [bool]$vh.NumaSpanningEnabled
            $sys.HvVhdPath      = "$($vh.VirtualHardDiskPath)"
        } catch {}
        # repliki (Hyper-V Replica) są z założenia wyłączone – nie liczą się do pojemności
        $prim = @($vms | Where-Object { "$($_.ReplicationMode)" -notmatch 'Replica' })
        $run = @($prim | Where-Object { "$($_.State)" -like 'Running*' })
        $sys.HvVmTotal       = $prim.Count
        $sys.HvVmRunning     = $run.Count
        $sys.HvVmReplicas    = $vms.Count - $prim.Count
        $sys.HvVcpuRunning   = [int](@($run | ForEach-Object { [int]$_.ProcessorCount }) | Measure-Object -Sum).Sum
        $sys.HvVcpuTotal     = [int](@($prim | ForEach-Object { [int]$_.ProcessorCount }) | Measure-Object -Sum).Sum
        $sys.HvRamAssignedGB = [math]::Round([double](@($run | ForEach-Object { [double]$_.MemoryAssigned }) | Measure-Object -Sum).Sum / 1GB, 1)
        # RAM startowy maszyn, które działają albo same startują z hostem – czy wszystkie wstaną po restarcie hosta
        $sys.HvRamStartupGB  = [math]::Round([double](@($prim | Where-Object { "$($_.State)" -like 'Running*' -or "$($_.AutomaticStartAction)" -ne 'Nothing' } | ForEach-Object { [double]$_.MemoryStartup }) | Measure-Object -Sum).Sum / 1GB, 1)

        # Klaster pracy awaryjnej: nazwa, węzły (wolumeny CSV w sekcji Dyski – osobny blok za sekcjami Hyper-V)
        $sys.HvCluster = ''; $sys.HvClusterNodes = ''; $sys.HvClusterNodeCount = 0; $clOk = $false
        try { $sys.HvCluster = "$((Get-ItemProperty 'HKLM:\Cluster' -ErrorAction Stop).ClusterName)" } catch {}
        $clSvc = "$((Get-Service ClusSvc -ErrorAction SilentlyContinue).Status)"
        if ((Get-Command Get-ClusterNode -ErrorAction SilentlyContinue) -and $clSvc -eq 'Running') {
            try {
                $sys.HvCluster = "$((Get-Cluster -ErrorAction Stop).Name)"
                $cnodes = @(Get-ClusterNode -ErrorAction Stop); $clOk = $true
                $sys.HvClusterNodes = (@($cnodes | ForEach-Object { "$($_.Name) ($($_.State))" }) -join ', ')
                $sys.HvClusterNodeCount = $cnodes.Count
                # Sekcja Klaster: ten sam obraz z każdego węzła – stacja ocenia ją raz na klaster (węzeł reprezentujący)
                if (Want 'Cluster') {
                    $t0c = $sw.Elapsed.TotalSeconds
                    try {
                        foreach ($n in $cnodes) { $clusterRows += [pscustomobject]@{ Type = 'Węzeł'; Name = "$($n.Name)"; State = "$($n.State)"; Owner = ''; Detail = $(if ("$($n.DrainStatus)") { "opróżnianie: $($n.DrainStatus)" } else { '' }) } }
                        $csvList = @(Get-ClusterSharedVolume -ErrorAction Stop)
                        foreach ($csv in $csvList) {
                            $vi = @($csv.SharedVolumeInfo)[0]; $pt = if ($vi) { $vi.Partition } else { $null }
                            $clusterRows += [pscustomobject]@{ Type = 'CSV'; Name = "$($csv.Name) $(if ($vi) { $vi.FriendlyVolumeName })".Trim(); State = "$($csv.State)"; Owner = "$($csv.OwnerNode.Name)"
                                Detail = $(if ($pt -and $pt.Size) { "wolne $([math]::Round($pt.FreeSpace / 1GB, 1)) z $([math]::Round($pt.Size / 1GB, 1)) GB ($([math]::Round($pt.FreeSpace / $pt.Size * 100, 1))%)$(if ($vi.MaintenanceMode) { ', tryb konserwacji' })" } else { '' }) }
                        }
                        foreach ($g in @(Get-ClusterGroup -ErrorAction Stop | Where-Object { "$($_.GroupType)" -eq 'VirtualMachine' -and "$($_.State)" -ne 'Online' })) {
                            $clusterRows += [pscustomobject]@{ Type = 'Rola VM'; Name = "$($g.Name)"; State = "$($g.State)"; Owner = "$($g.OwnerNode.Name)"; Detail = '' }
                        }
                        try { $q = Get-ClusterQuorum -ErrorAction Stop; if ($q.QuorumResource) { $clusterRows += [pscustomobject]@{ Type = 'Kworum'; Name = "$($q.QuorumResource.Name)"; State = "$($q.QuorumResource.State)"; Owner = "$($q.QuorumResource.OwnerNode.Name)"; Detail = "$($q.QuorumType)" } } } catch {}
                    } catch { $failedKeys.Add('Cluster'); $errs.Add("Klaster (sekcja): $($_.Exception.Message)") }
                    $timings['Klaster'] = [math]::Round($sw.Elapsed.TotalSeconds - $t0c, 1)
                }
            } catch { $errs.Add("Klaster: $($_.Exception.Message)") }
        }
        # Węzeł bez odczytanego stanu klastra (brak modułu, zatrzymana usługa, błąd odczytu) nie może reprezentować klastra na stacji
        if ($sys.HvCluster -and -not $clOk -and (Want 'Cluster')) {
            $failedKeys.Add('Cluster')
            if (-not (Get-Command Get-ClusterNode -ErrorAction SilentlyContinue)) { $errs.Add("Klaster $($sys.HvCluster): brak modułu PowerShell FailoverClusters na węźle – stan klastra nieodczytany (Install-WindowsFeature RSAT-Clustering-PowerShell)") }
            elseif ($clSvc -ne 'Running') { $errs.Add("Klaster $($sys.HvCluster): usługa klastra (ClusSvc) nie działa$(if ($clSvc) { " ($clSvc)" }) – stan klastra nieodczytany") }
        }

        $hyperv = @(S 'HyperV' 'Hyper-V' {
            foreach ($vm in $vms) {
                $id   = "$($vm.VMId)".ToUpper()
                $g    = $kvp[$id]; if (-not $g) { $g = @{} }
                $os   = "$($g['OSName'])".Trim()
                $size = 0; $known = $false; $depth = 0
                foreach ($hd in @($hdByVm[$id])) { if ($hd -and $hd.Path -and $null -eq $hd.DiskNumber) { $ch = VhdChain $hd.Path; if ($ch.Known) { $size += $ch.Size; $known = $true; $depth = [Math]::Max($depth, $ch.Depth) } } }
                $na   = @($nics[$id] | Where-Object { $_ })
                $ips  = @($na | ForEach-Object { @($_.IPAddresses) } | Where-Object { $_ -and $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notmatch '^169\.254\.' })
                if (-not $ips.Count -and $g['NetworkAddressIPv4']) { $ips = @("$($g['NetworkAddressIPv4'])" -split ';' | Where-Object { $_ }) }
                [pscustomobject]@{
                    Name = $vm.Name; State = "$($vm.State)"; Status = "$($vm.Status)"; Heartbeat = "$($vm.Heartbeat)"; UptimeDays = [math]::Round($vm.Uptime.TotalDays, 1)
                    StateSince = $(if ($since2.ContainsKey($id)) { D $since2[$id] } else { '' })
                    CPU = $vm.ProcessorCount; CpuUsage = $vm.CPUUsage; MemGB = [math]::Round($vm.MemoryAssigned / 1GB, 1); MemStartupGB = [math]::Round($vm.MemoryStartup / 1GB, 1)
                    MemMinGB = $(if ($vm.DynamicMemoryEnabled) { [math]::Round($vm.MemoryMinimum / 1GB, 1) } else { $null }); MemMaxGB = $(if ($vm.DynamicMemoryEnabled) { [math]::Round($vm.MemoryMaximum / 1GB, 1) } else { $null }); MemDemandGB = [math]::Round($vm.MemoryDemand / 1GB, 1)
                    DynamicMem = $(if ($vm.DynamicMemoryEnabled) { 'Tak' } else { 'Nie' }); Gen = $vm.Generation; Version = "$($vm.Version)"
                    Replication = "$($vm.ReplicationHealth)"; ReplicationMode = "$($vm.ReplicationMode)"
                    Checkpoints = [int]$snByVm[$id]; CheckpointType = "$($vm.CheckpointType)"
                    AutoStart = "$($vm.AutomaticStartAction)"; AutoStop = "$($vm.AutomaticStopAction)"; IntegrationServices = "$($vm.IntegrationServicesState)"
                    IntegrationVersion = $(if ($g['IntegrationServicesVersion']) { "$($g['IntegrationServicesVersion'])" } else { "$($vm.IntegrationServicesVersion)" })
                    GuestOS = ("$os $($g['OSVersion'])").Trim(); GuestFQDN = "$($g['FullyQualifiedDomainName'])"; GuestIP = ($ips -join ', ')
                    Linux = $(if ($os -and $os -notmatch 'Windows') { 'Tak' } else { '' })
                    Clustered = $(if ($vm.IsClustered) { 'Tak' } else { '' })
                    Switch = (@($na | ForEach-Object { if ($_.SwitchName) { "$($_.SwitchName)" } else { '(odłączona)' } } | Sort-Object -Unique) -join ', ')
                    DisksGB = $(if ($known) { [math]::Round($size / 1GB, 1) } else { $null }); ChainDepth = $depth; Path = $vm.Path; Id = $id
                }
            }
        })
        $checkpoints = @(S 'Checkpoints' 'Checkpointy' {
            foreach ($sn in $snaps) {
                [pscustomobject]@{ VM = $sn.VMName; Name = $sn.Name; Created = $(D $sn.CreationTime); AgeDays = [math]::Round(($now - $sn.CreationTime).TotalDays, 1); Type = "$($sn.SnapshotType)"; Parent = "$($sn.ParentSnapshotName)" }
            }
        })
        $checkpoints = @($checkpoints | Sort-Object AgeDays -Descending)
        # Dyski VM: ile mogą jeszcze urosnąć dyski dynamiczne/różnicowe względem wolnego miejsca na wolumenie (także CSV)
        $vmStorage = @(S 'VMStorage' 'Hyper-V: dyski VM' {
            $vols = @(Get-CimInstance Win32_Volume -Filter 'DriveType=3' | Where-Object { $_.Name } | Sort-Object { $_.Name.Length } -Descending)
            foreach ($hd in $hdAll) {
                if (-not $hd.Path -or $null -ne $hd.DiskNumber) { continue }   # dysk fizyczny (pass-through)
                $v    = VhdInfo $hd.Path
                $vol  = $vols | Where-Object { $hd.Path.StartsWith($_.Name, [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
                $type = if ($v) { "$($v.VhdType)" } elseif ($hd.Path.StartsWith('\\')) { 'udział SMB' } else { 'nieznany' }
                [pscustomobject]@{
                    VM = $hd.VMName; Disk = $hd.Path; Type = $type
                    CurrentGB = $(if ($v) { [math]::Round($v.FileSize / 1GB, 1) } else { $null })
                    MaxGB     = $(if ($v) { [math]::Round($v.Size / 1GB, 1) } else { $null })
                    GrowthGB  = $(if ($v -and $type -ne 'Fixed') { [math]::Round([math]::Max([double]0, [double]($v.Size - $v.FileSize)) / 1GB, 1) } else { 0 })
                    Volume    = $(if ($vol) { $vol.Name } elseif ($hd.Path -match '^(\\\\[^\\]+\\[^\\]+)') { $Matches[1] } else { '' })
                    VolumeFreeGB = $(if ($vol) { [math]::Round($vol.FreeSpace / 1GB, 1) } else { $null })
                    OnSystemDrive = $(if ($hd.Path.StartsWith("$env:SystemDrive\", [StringComparison]::OrdinalIgnoreCase)) { 'Tak' } else { '' })
                }
            }
        })
        $timings['Hyper-V (razem)'] = [math]::Round($sw.Elapsed.TotalSeconds - $t0, 1)
    }

    # Wolumeny CSV klastra w sekcji Dyski (sekcja Dyski pomija CSVFS) – na każdym węźle klastra, także bez Hyper-V (Scale-Out File Server, SQL)
    # i przy odznaczonych sekcjach Hyper-V; wolumen raportuje tylko węzeł-właściciel (bez powtórzeń z każdego węzła)
    if ((Want 'Disks') -and (Get-Command Get-ClusterSharedVolume -ErrorAction SilentlyContinue) -and "$((Get-Service ClusSvc -ErrorAction SilentlyContinue).Status)" -eq 'Running') {
        try {
            if ($null -eq $csvList) { $csvList = @(Get-ClusterSharedVolume -ErrorAction Stop) }
            foreach ($csv in $csvList) {
                if ("$($csv.OwnerNode.Name)" -ne $env:COMPUTERNAME) { continue }
                foreach ($vi in @($csv.SharedVolumeInfo)) {
                    $pt = $vi.Partition
                    if (-not $pt -or -not $pt.Size) { continue }
                    $disks += [pscustomobject]@{
                        Drive = "$($vi.FriendlyVolumeName)"; Label = "CSV: $($csv.Name) ($($csv.State))"
                        SizeGB = [math]::Round($pt.Size / 1GB, 1); FreeGB = [math]::Round($pt.FreeSpace / 1GB, 1)
                        FreePct = [math]::Round($pt.FreeSpace / $pt.Size * 100, 1)
                    }
                }
            }
        } catch { $errs.Add("Dyski (wolumeny CSV klastra): $($_.Exception.Message)") }   # bez Failed 'Disks': dyski lokalne zebrane, historia zapełniania je zapisuje
    }

    # ── Dzienniki zdarzeń: rozmiar, tryb i ile dni faktycznie obejmują ──
    $eventLogs = @(S 'EventLogs' 'Dzienniki' {
        foreach ($ln in 'Security', 'System', 'Application') {
            $l = Get-WinEvent -ListLog $ln -ErrorAction Stop
            $old = $null; try { $old = (Get-WinEvent -LogName $ln -MaxEvents 1 -Oldest -ErrorAction Stop).TimeCreated } catch {}
            [pscustomobject]@{
                Log = $ln; MaxSizeMB = [math]::Round($l.MaximumSizeInBytes / 1MB); UsedMB = [math]::Round($l.FileSize / 1MB)
                Mode = "$($l.LogMode)"; Records = [int64]$l.RecordCount; Full = $(if ($l.IsLogFull) { 'Tak' } else { '' })
                Oldest = $(D $old); CoveredDays = $(if ($old) { [math]::Round(($now - $old).TotalDays, 1) } else { $null })
            }
        }
    })

    # ── Polityka audytu (auditpol /backup: GUID podkategorii i wartość 0–3 są niezależne od języka) ──
    $auditMap = @{ 0 = 'Brak'; 1 = 'Sukces'; 2 = 'Niepowodzenie'; 3 = 'Sukces i niepowodzenie' }
    $auditPolicy = @(S 'AuditPolicy' 'Polityka audytu' {
        $tmp = Join-Path $env:TEMP ("sr_audit_{0}.csv" -f [guid]::NewGuid())
        try {
            $null = & { $ErrorActionPreference = 'Continue'; & auditpol.exe /backup "/file:$tmp" 2>&1 }
            if (-not (Test-Path -LiteralPath $tmp)) { throw "auditpol /backup nie utworzył pliku (kod $LASTEXITCODE)" }
            foreach ($line in @(Get-Content -LiteralPath $tmp | Select-Object -Skip 1)) {
                $m = [regex]::Match($line, ',\{([0-9A-Fa-f-]{36})\},')
                if (-not $m.Success) { continue }   # opcje audytu bez GUID
                $head = @($line.Substring(0, $m.Index) -split ',', 3)
                $v = 0; [void][int]::TryParse($line.Substring($line.LastIndexOf(',') + 1).Trim(), [ref]$v)
                [pscustomobject]@{ Subcategory = $(if ($head.Count -ge 3) { $head[2] } else { '' }); Guid = $m.Groups[1].Value.ToUpper(); Setting = $auditMap[$v]; Value = $v }
            }
        } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    })

    # ── Awarie systemu: BSOD (zdarzenie 1001 BugCheck) i pliki zrzutów ──
    $crashes = @(S 'Crashes' 'Awarie systemu' {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001; StartTime = $since } -MaxEvents 50 -ErrorAction SilentlyContinue |
            Where-Object { $_.ProviderName -in 'Microsoft-Windows-WER-SystemErrorReporting', 'BugCheck' } | ForEach-Object {
                $code = ''; try { $code = "$(@(([xml]$_.ToXml()).Event.EventData.Data)[0].'#text')" } catch {}
                [pscustomobject]@{ Time = $(D $_.TimeCreated); Type = 'BSOD (BugCheck)'; Code = $code; Detail = $(Short $_.Message 300); AgeDays = [math]::Round(($now - $_.TimeCreated).TotalDays, 1) }
            }
        $dumps = @()
        $md = Join-Path $env:SystemRoot 'Minidump'
        if (Test-Path -LiteralPath $md) { $dumps += @(Get-ChildItem -LiteralPath $md -Filter *.dmp -File -Force -ErrorAction SilentlyContinue) }
        $full = Join-Path $env:SystemRoot 'MEMORY.DMP'
        if (Test-Path -LiteralPath $full) { $dumps += @(Get-Item -LiteralPath $full -Force) }
        $dumps | Sort-Object LastWriteTime -Descending | Select-Object -First 10 | ForEach-Object {
            [pscustomobject]@{
                Time = $(D $_.LastWriteTime); Type = $(if ($_.Name -eq 'MEMORY.DMP') { 'Pełny zrzut pamięci' } else { 'Minizrzut' }); Code = ''
                Detail = "$($_.FullName), $([math]::Round($_.Length / 1MB, 1)) MB"; AgeDays = [math]::Round(($now - $_.LastWriteTime).TotalDays, 1)
            }
        }
    })

    # ── Kopie zapasowe: Windows Server Backup (Get-WBSummary) i zadania Veeam (zdarzenie 190 w dziennikach Veeam) ──
    # Wynik zadania Veeam z poziomu zdarzenia (4 = sukces, 3 = ostrzeżenie, 2 = błąd) – niezależnie od języka; okres co najmniej 31 dni
    $backups = @(S 'Backup' 'Kopie zapasowe' {
        if (Get-Command Get-WBSummary -ErrorAction SilentlyContinue) {
            $wb = $null; try { $wb = Get-WBSummary } catch {}   # usługa kopii nieskonfigurowana – brak danych to nie błąd sekcji
            $pol = $null; try { $pol = Get-WBPolicy } catch {}
            if ($wb -and ($pol -or $wb.LastBackupTime -gt [datetime]'2000-01-01')) {
                $okT  = if ($wb.LastSuccessfulBackupTime -gt [datetime]'2000-01-01') { $wb.LastSuccessfulBackupTime } else { $null }
                $runT = if ($wb.LastBackupTime -gt [datetime]'2000-01-01') { $wb.LastBackupTime } else { $null }
                $nxT  = if ($wb.NextBackupTime -gt [datetime]'2000-01-01') { $wb.NextBackupTime } else { $null }
                $hr   = [int64]$wb.LastBackupResultHR
                [pscustomobject]@{
                    Product = 'Windows Server Backup'; Job = $(if ($pol) { 'harmonogram' } else { 'kopia jednorazowa' })
                    LastRun = $(D $runT); LastResult = $(if (-not $runT) { '' } elseif ($hr -eq 0) { 'Sukces' } else { 'Błąd' })
                    LastSuccess = $(D $okT); SuccessAgeDays = $(if ($okT) { [math]::Round(($now - $okT).TotalDays, 1) } else { $null })
                    RunAgeDays = $(if ($runT) { [math]::Round(($now - $runT).TotalDays, 1) } else { $null })
                    Runs = $null; Failures = $null; NextRun = $(D $nxT); Target = Short "$($wb.LastBackupTarget)" 120
                    Detail = $(if ($hr -ne 0 -and $runT) { 'kod błędu 0x{0:X8}' -f ($hr -band 0xFFFFFFFFL) } else { "wersje kopii: $($wb.NumberOfVersions)" })
                }
            }
        }
        $bSince = $now.AddDays(-[math]::Max($Days, 31))
        foreach ($ln in 'Veeam Agent', 'Veeam Backup') {
            if (-not (Get-WinEvent -ListLog $ln -ErrorAction SilentlyContinue)) { continue }
            $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $ln; Id = 190; StartTime = $bSince } -MaxEvents 2000 -ErrorAction SilentlyContinue)
            $ev | Group-Object { $m = [regex]::Match("$($_.Message)", "'([^']+)'"); if ($m.Success) { $m.Groups[1].Value } else { '(zadanie)' } } | ForEach-Object {
                $g    = @($_.Group | Sort-Object TimeCreated -Descending)
                $ok   = @($g | Where-Object { $_.Level -eq 4 } | Select-Object -First 1)
                $last = $g[0]
                [pscustomobject]@{
                    Product = $(if ($ln -eq 'Veeam Agent') { 'Veeam Agent' } else { 'Veeam Backup & Replication' }); Job = $_.Name
                    LastRun = $(D $last.TimeCreated); LastResult = $(switch ([int]$last.Level) { 4 { 'Sukces' } 3 { 'Ostrzeżenie' } default { 'Błąd' } })
                    LastSuccess = $(if ($ok.Count) { D $ok[0].TimeCreated } else { '' }); SuccessAgeDays = $(if ($ok.Count) { [math]::Round(($now - $ok[0].TimeCreated).TotalDays, 1) } else { $null })
                    RunAgeDays = [math]::Round(($now - $last.TimeCreated).TotalDays, 1)
                    Runs = $g.Count; Failures = @($g | Where-Object { $_.Level -le 2 }).Count; NextRun = ''; Target = ''; Detail = $(Short $last.Message 300)
                }
            }
        }
    })

    # ── Zdrowie dysków: dyski fizyczne (Storage) i zdarzenia błędów dyskowych ──
    # Moduł Storage zamienia kody na angielskie nazwy (niezależne od języka systemu); obsługujemy oba warianty
    $hsMap = @{ '0' = 'OK'; 'Healthy' = 'OK'; '1' = 'Ostrzeżenie'; 'Warning' = 'Ostrzeżenie'; '2' = 'Awaria'; 'Unhealthy' = 'Awaria'; '5' = 'Nieznany'; 'Unknown' = 'Nieznany' }
    $opMap = @{ '2' = 'OK'; 'OK' = 'OK'; '3' = 'zdegradowany'; 'Degraded' = 'zdegradowany'; '5' = 'przewidywana awaria'; 'Predictive Failure' = 'przewidywana awaria'
                '6' = 'błąd'; 'Error' = 'błąd'; '7' = 'błąd nienaprawialny'; 'Non-Recoverable Error' = 'błąd nienaprawialny'; '10' = 'zatrzymany'; 'Stopped' = 'zatrzymany'
                '11' = 'w serwisie'; 'In Service' = 'w serwisie'; '13' = 'utrata komunikacji'; 'Lost Communication' = 'utrata komunikacji' }
    # Dyski fizyczne raz na skan – dla sekcji Zdrowie dysków i Sprzęt i konfiguracja (ta sama lista i ten sam filtr S2D, liczniki niezawodności czytane raz).
    # Storage Spaces Direct: Get-PhysicalDisk na węźle z pulą klastrową widzi dyski WSZYSTKICH węzłów – bierzemy tylko podłączone do tego węzła
    # (jeden uszkodzony dysk nie daje problemu na każdym węźle); bez węzła magazynu albo przy błędzie – wszystkie dyski jak dotąd.
    # Błąd wyliczenia zgłasza sekcja Zdrowie dysków; sekcja Sprzęt czyta wtedy dyski z Win32_DiskDrive. $pdPartial – filtr węzła S2D się nie udał (lista z dyskami wszystkich węzłów)
    $pools = @(); $clPool = 0; $pdAll = @(); $pdErr = $null; $pdPartial = $false
    if ((Want 'DiskHealth') -or (Want 'Hardware')) {
        $t0 = $sw.Elapsed.TotalSeconds
        if (Get-Command Get-StoragePool -ErrorAction SilentlyContinue) { try { $pools = @(Get-StoragePool -IsPrimordial $false -ErrorAction SilentlyContinue) } catch { } }   # brak pul: błąd „nie znaleziono” modułu Storage
        $clPool = @($pools | Where-Object { $_.IsClustered }).Count
        if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
            try {
                $pds = $null
                if ($clPool -and (Get-Command Get-StorageNode -ErrorAction SilentlyContinue)) {
                    try {
                        $stn = @(Get-StorageNode -ErrorAction Stop | Where-Object { "$($_.Name)" -eq $env:COMPUTERNAME -or "$($_.Name)" -like "$env:COMPUTERNAME.*" })
                        $seen = @{}   # węzeł bywa widoczny w kilku podsystemach magazynu – bez powtórzeń dysków
                        if ($stn.Count) { $pds = @($stn | Get-PhysicalDisk -PhysicallyConnected -ErrorAction Stop | Where-Object { $k = "$($_.UniqueId)|$($_.SerialNumber)"; if ($k -eq '|') { $k = "$($_.ObjectId)" }; if ($seen.ContainsKey($k)) { $false } else { $seen[$k] = 1; $true } }) }
                    } catch { $pds = $null; $pdPartial = $true }
                }
                if (-not $pds) { $pds = @(Get-PhysicalDisk) }
                # licznik niezawodności (zużycie, temperatura, godziny pracy, błędy) – brak dla dysków wirtualnych i woluminów kontrolera RAID
                $pdAll = @(foreach ($pd in $pds) { $rc = $null; try { $rc = $pd | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}; @{ D = $pd; R = $rc } })
            } catch { $pdErr = $_; $pdAll = @() }
        }
        $timings['Dyski fizyczne'] = [math]::Round($sw.Elapsed.TotalSeconds - $t0, 1)
    }

    # ── Sprzęt i konfiguracja: komputer, procesory, pamięć, kontrolery, dyski, karty sieciowe, system ──
    # Value – dane stałe, porównywane ze skanem poprzednim (wymiana dysku albo modułu RAM, inny procesor, aktualizacja BIOS, nowa karta sieciowa);
    # Live – wartości zmienne (stan i zużycie dysku, temperatura, stan łącza, obciążenie), bez porównania. W maszynie wirtualnej to, co widzi gość: platforma,
    # vCPU, pamięć i dyski wirtualne (model procesora i MAC zależą od hosta – w Live). Każda grupa osobno: błąd jednej nie kasuje pozostałych,
    # ale sekcja jest wtedy niezebrana (niepełna lista dałaby w porównaniu fałszywe „Usunięte”). Bez nawiasów klamrowych w tekstach –
    # Get-SnapshotSummary wycina sekcję prostym wyrażeniem (ostatnie znane dane serwera bez połączenia)
    $hardware = @(S 'Hardware' 'Sprzęt i konfiguracja' {
        $virt = [bool]$sys.IsVirtual
        function HwRow([string]$G, [string]$I, $V, $L = '') { [pscustomobject]@{ Group = $G; Item = ("$I" -replace '[{}]', '' -replace '\s+', ' ').Trim(); Value = ("$V" -replace '[{}]', '' -replace '\s+', ' ').Trim(); Live = ("$L" -replace '[{}]', '' -replace '\s+', ' ').Trim() } }
        function HwPart([string]$G, [scriptblock]$B) { try { & $B } catch { $failedKeys.Add('Hardware'); $errs.Add("Sprzęt i konfiguracja ($G): $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]") } }
        function HwJ([object[]]$A, [string]$Sep = ' · ') { (@($A | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join $Sep) }
        # pojemność: maszyna fizyczna – jednostki dziesiętne jak na etykiecie dysku (960 GB, 1.92 TB), wirtualna – binarne jak w konfiguracji maszyny (127 GB)
        function HwSz($b) { $b = [double]$b; if ($b -le 0) { '' } elseif ($virt) { "$([math]::Round($b / 1GB)) GB" } elseif ($b -ge 1e12) { "$([math]::Round($b / 1e12, 2)) TB" } else { "$([math]::Round($b / 1e9)) GB" } }
        # „2 × SSD 960 GB SAS” w kolejności pierwszego wystąpienia (Group-Object sortuje grupy)
        function HwCnt([object[]]$A, [string]$Sep) { $h = [ordered]@{}; foreach ($k in @($A | Where-Object { $_ })) { $h["$k"] = 1 + [int]$h["$k"] }; (@(foreach ($k in $h.Keys) { "$($h[$k]) × $k" }) -join $Sep) }
        function HwSn($v) { $v = "$v".Trim(); if ($v -and $v -notmatch '^(0+|None|N/A|Not Specified|Default string|To be filled.*|System Serial Number|SerNum\d*|Unknown|.*NotProvided.*)$') { $v } else { '' } }

        HwPart 'Komputer' {
            $c = if ($cs) { $cs } else { Get-CimInstance Win32_ComputerSystem }
            $bios = @(Get-CimInstance Win32_BIOS)[0]
            $enc = @(Get-CimInstance Win32_SystemEnclosure)[0]
            $plat = if ($virt) { "maszyna wirtualna ($($sys.Hypervisor))" } elseif ($sys.IsHyperV) { 'serwer fizyczny, host Hyper-V' } else { 'serwer fizyczny' }
            HwRow 'Komputer' 'Platforma' $plat $(if ($sys.HvHost) { "host: $($sys.HvHost)" })
            HwRow 'Komputer' 'Producent' $c.Manufacturer
            HwRow 'Komputer' 'Model' $c.Model
            $sku = HwSn $c.SystemSKUNumber; if ($sku -and $sku -ne "$($c.Model)".Trim()) { HwRow 'Komputer' 'Numer produktu (SKU)' $sku }
            $sn = HwSn $bios.SerialNumber; if (-not $sn) { $sn = HwSn $enc.SerialNumber }
            HwRow 'Komputer' 'Numer seryjny' $(if ($sn) { $sn } else { 'brak' })
            if (-not $virt) {
                $chMap = @{ 1 = 'inna'; 2 = 'nieznany'; 3 = 'desktop'; 4 = 'desktop (niski)'; 6 = 'mini tower'; 7 = 'tower (wieża)'; 8 = 'przenośny'; 9 = 'laptop'; 10 = 'notebook'; 13 = 'all-in-one'; 15 = 'kompaktowy'; 17 = 'obudowa główna serwera'; 23 = 'rack'; 24 = 'zamknięta (sealed-case)'; 25 = 'wielowęzłowa (multi-node)'; 28 = 'blade'; 29 = 'obudowa blade'; 35 = 'mini PC' }
                if ($enc) { HwRow 'Komputer' 'Typ obudowy' (@(@($enc.ChassisTypes) | Where-Object { $null -ne $_ } | ForEach-Object { $n = [int]$_; if ($chMap.ContainsKey($n)) { $chMap[$n] } else { "typ $n" } }) -join ', ') }
                $bb = @(Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue)[0]
                if ($bb) { HwRow 'Komputer' 'Płyta główna' (HwJ @($bb.Manufacturer, $bb.Product, $(if ("$($bb.Version)".Trim()) { "wersja $($bb.Version)" }))) }
            }
            $bd = ''; if ($bios.ReleaseDate) { try { $bd = ([datetime]$bios.ReleaseDate).ToString('yyyy-MM-dd') } catch {} }
            $bv = HwJ @($bios.Manufacturer, $bios.SMBIOSBIOSVersion) ' '; if ($bd) { $bv += " ($bd)" }
            HwRow 'Komputer' 'BIOS / UEFI' $bv
            # PEFirmwareType (1 = BIOS, 2 = UEFI) zapisuje Windows PE – w zainstalowanym systemie zwykle go nie ma (np. Windows Server 2025 w Azure). Wtedy
            # Confirm-SecureBootUEFI: wynik (Secure Boot włączony/wyłączony) tylko w UEFI, w BIOS błąd „platforma nieobsługiwana”; bez uprawnień albo modułu –
            # wartość UEFISecureBootEnabled (klucz SecureBoot\State jest tylko przy rozruchu UEFI). $env:firmware_type to zmienna dynamiczna cmd.exe – w PowerShell pusta
            $fwt = "$(RegV 'HKLM:\SYSTEM\CurrentControlSet\Control' 'PEFirmwareType')"; $sbe = RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
            if ($fwt -ne '1' -and $fwt -ne '2') {
                try { $sbc = Confirm-SecureBootUEFI -ErrorAction Stop; if ($sbc -is [bool]) { $fwt = '2'; if ($null -eq $sbe) { $sbe = [int]$sbc } } } catch [System.PlatformNotSupportedException] { $fwt = '1' } catch { }
                if ($fwt -ne '1' -and $fwt -ne '2' -and $null -ne $sbe) { $fwt = '2' }
            }
            $bm = if ($fwt -eq '2') { 'UEFI' } elseif ($fwt -eq '1') { 'BIOS (legacy)' } else { 'nieznany' }
            if ($fwt -eq '2' -and $null -ne $sbe) { $bm += $(if ("$sbe" -eq '1') { ', Secure Boot włączony' } else { ', Secure Boot wyłączony' }) }
            HwRow 'Komputer' 'Tryb rozruchu' $bm
            $tpm = $null; try { $tpm = @(Get-CimInstance -Namespace 'root/cimv2/Security/MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction SilentlyContinue)[0] } catch {}
            if ($tpm) {
                $spec = ("$($tpm.SpecVersion)" -split ',')[0].Trim()
                HwRow 'Komputer' 'TPM' (HwJ @("TPM $spec", $tpm.ManufacturerIdTxt, $(if ($tpm.ManufacturerVersion) { "firmware $($tpm.ManufacturerVersion)" }))) $(if ($tpm.IsEnabled_InitialValue -eq $false) { 'wyłączony' } elseif ($tpm.IsActivated_InitialValue -eq $false) { 'nieaktywny' } else { 'włączony' })
            } else { HwRow 'Komputer' 'TPM' 'nie wykryto' }
        }

        HwPart 'Procesor' {
            $p = @(if ($cpu) { $cpu } else { Get-CimInstance Win32_Processor })
            $cores = [int](($p | Measure-Object NumberOfCores -Sum).Sum); $thr = [int](($p | Measure-Object NumberOfLogicalProcessors -Sum).Sum)
            if ($virt) { HwRow 'Procesor' 'Razem' "vCPU: $thr (gniazda: $($p.Count), rdzenie: $cores)" }
            else { HwRow 'Procesor' 'Razem' ("gniazda: $($p.Count) · rdzenie fizyczne: $cores · wątki: $thr" + $(if ($thr -gt $cores) { ' · wielowątkowość (HT/SMT) włączona' })) }
            $i = 0
            foreach ($x in $p) {
                $i++
                $it = HwSn $x.SocketDesignation; if (-not $it) { $it = "CPU $i" }
                $cnt = "rdzenie: $($x.NumberOfCores), wątki: $($x.NumberOfLogicalProcessors)"
                $mhz = if ($x.MaxClockSpeed) { "maks. $($x.MaxClockSpeed) MHz" } else { '' }
                $ld = if ($null -ne $x.LoadPercentage) { "obciążenie $($x.LoadPercentage)%" } else { '' }
                # maszyna wirtualna: model i taktowanie procesora hosta (migracja na inny host to nie zmiana konfiguracji maszyny)
                if ($virt) { HwRow 'Procesor' $it $cnt (HwJ @($x.Name, $mhz, $ld) ', ') }
                else { HwRow 'Procesor' $it (HwJ @($x.Name, $cnt, $mhz)) (HwJ @($(if ($x.CurrentClockSpeed) { "taktowanie $($x.CurrentClockSpeed) MHz" }), $ld) ', ') }
            }
        }

        HwPart 'Pamięć' {
            $mods = @(Get-CimInstance Win32_PhysicalMemory | Where-Object { [double]$_.Capacity -gt 0 })
            $tot = [math]::Round([double](($mods | Measure-Object Capacity -Sum).Sum) / 1GB)
            $use = "użycie $($sys.RamUsedPct)%, wolne $($sys.RamFreeGB) GB"
            # maszyna wirtualna: bez modułów (gniazda pamięci wirtualnej nic nie mówią); gość Hyper-V – pamięć bywa dynamiczna, więc ilość w Live
            if ($virt -and "$($sys.Hypervisor)" -eq 'Hyper-V') { HwRow 'Pamięć' 'Razem' 'przydział hosta Hyper-V (pamięć może być dynamiczna)' "$($sys.RamGB) GB widoczne w systemie, $use" }
            elseif ($virt) { HwRow 'Pamięć' 'Razem' "$(if ($tot) { $tot } else { $sys.RamGB }) GB" $use }
            elseif (-not $mods.Count) { HwRow 'Pamięć' 'Razem' "$($sys.RamGB) GB widoczne w systemie, moduły nieodczytane (SMBIOS)" $use }
            else {
                # typ: SMBIOSMemoryType (Windows Server 2016+), starsze systemy – MemoryType
                $smt = @{ 18 = 'DDR'; 19 = 'DDR2'; 20 = 'DDR2 FB-DIMM'; 24 = 'DDR3'; 26 = 'DDR4'; 27 = 'LPDDR'; 28 = 'LPDDR2'; 29 = 'LPDDR3'; 30 = 'LPDDR4'; 34 = 'DDR5'; 35 = 'LPDDR5' }
                $omt = @{ 20 = 'DDR'; 21 = 'DDR2'; 22 = 'DDR2 FB-DIMM'; 24 = 'DDR3'; 26 = 'DDR4' }
                $arr = @(Get-CimInstance Win32_PhysicalMemoryArray -ErrorAction SilentlyContinue | Where-Object { $null -eq $_.Use -or [int]$_.Use -eq 3 })   # 3 = pamięć systemowa
                $slots = [int](($arr | Measure-Object MemoryDevices -Sum).Sum)
                $maxKb = [double]0; foreach ($a in $arr) { $maxKb += $(if ([double]$a.MaxCapacityEx -gt 0) { [double]$a.MaxCapacityEx } else { [double]$a.MaxCapacity }) }
                $dupLoc = @($mods | Group-Object DeviceLocator | Where-Object { $_.Count -gt 1 }).Count
                # producent jako kod JEDEC (np. 00CE00B300CE) – najczęstsi producenci po nazwie
                $jedec = [ordered]@{ '^(00|80)?CE(00)?[0-9A-F]*$' = 'Samsung'; '^(00|80)?AD(00)?[0-9A-F]*$' = 'SK hynix'; '^(00|80)?2C(00)?[0-9A-F]*$' = 'Micron'; '^(01|80)?98(00)?[0-9A-F]*$' = 'Kingston' }
                $rows = @(); $desc = @()
                foreach ($m in $mods) {
                    $t = [int]$m.SMBIOSMemoryType; $type = if ($smt.ContainsKey($t)) { $smt[$t] } elseif ($omt.ContainsKey([int]$m.MemoryType)) { $omt[[int]$m.MemoryType] } else { '' }
                    $spd = if ([int]$m.ConfiguredClockSpeed -gt 0) { [int]$m.ConfiguredClockSpeed } else { [int]$m.Speed }
                    $gb = [math]::Round([double]$m.Capacity / 1GB)
                    $d1 = HwJ @("$gb GB", $type, $(if ($spd) { "$spd MT/s" })) ' '
                    $desc += $d1
                    $slot = if ($dupLoc) { HwJ @($m.BankLabel, $m.DeviceLocator) ' ' } else { "$($m.DeviceLocator)".Trim() }
                    if (-not $slot) { $slot = "moduł $($desc.Count)" }
                    $msn = HwSn $m.SerialNumber
                    $mf = "$($m.Manufacturer)".Trim(); foreach ($j in $jedec.Keys) { if ($mf -match $j) { $mf = $jedec[$j]; break } }
                    $rows += HwRow 'Pamięć' $slot (HwJ @($d1, $mf, $m.PartNumber, $(if ($msn) { "nr ser. $msn" })))
                }
                $mx = if ($maxKb -gt 0) { "maks. $([math]::Round($maxKb / 1MB)) GB" } else { '' }
                HwRow 'Pamięć' 'Razem' (HwJ @("$tot GB", $(if ($slots) { "moduły: $($mods.Count) z $slots gniazd" } else { "moduły: $($mods.Count)" }), $mx)) $use
                $cfg = HwCnt $desc ' + '
                if ($cfg) { HwRow 'Pamięć' 'Moduły' ($cfg + $(if ($slots -ge $mods.Count -and $slots) { " (wolne gniazda: $($slots - $mods.Count))" })) }
                $rows | Select-Object -First 64
                if ($rows.Count -gt 64) { HwRow 'Pamięć' '(więcej)' "i $($rows.Count - 64) kolejnych modułów" }
            }
        }

        HwPart 'Kontrolery dysków' {
            # kontrolery RAID / HBA / NVMe; bez kontrolerów programowych (Storage Spaces, inicjator iSCSI) i USB (UAS – jest tylko z podłączonym dyskiem USB, np. kopii);
            # nazwy zależą od języka systemu, więc także według sterownika; AHCI z Win32_IDEController
            $ctl = @(@(Get-CimInstance Win32_SCSIController) + @(Get-CimInstance Win32_IDEController -ErrorAction SilentlyContinue | Where-Object { "$($_.Name)" -match 'AHCI|SATA|RAID|NVM' }) | Where-Object { $_ -and "$($_.Name)" -notmatch 'Storage Spaces|iSCSI Initiator|Virtual Drive Enumerator' -and "$($_.DriverName)" -notmatch '^(spaceport|iScsiPrt|vdrvroot|UASPStor|USBSTOR)$' })
            $ctl | Group-Object { "$($_.Name)|$($_.Manufacturer)|$($_.DriverName)" } | Sort-Object Name | Select-Object -First 24 | ForEach-Object {
                $x = $_.Group[0]
                HwRow 'Kontrolery dysków' $x.Name (HwJ @($(if ("$($x.Manufacturer)" -ne "$($x.Name)") { $x.Manufacturer }), $(if ($x.DriverName) { "sterownik $($x.DriverName)" }), $(if ($_.Count -gt 1) { "liczba: $($_.Count)" }))) (@($_.Group | ForEach-Object { "$($_.Status)" } | Where-Object { $_ } | Sort-Object -Unique) -join ', ')
            }
        }

        HwPart 'Dyski' {
            $mtMap = @{ '0' = ''; 'Unspecified' = ''; '3' = 'HDD'; '4' = 'SSD'; '5' = 'SCM' }
            $btMap = @{ '1' = 'SCSI'; '2' = 'ATAPI'; '3' = 'ATA'; '4' = 'IEEE 1394'; '5' = 'SSA'; '6' = 'Fibre Channel'; '7' = 'USB'; '8' = 'RAID'; '9' = 'iSCSI'; '10' = 'SAS'; '11' = 'SATA'; '12' = 'SD'; '13' = 'MMC'; '14' = 'Virtual'; '15' = 'File Backed Virtual'; '16' = 'Storage Spaces'; '17' = 'NVMe'; '18' = 'SCM'; '19' = 'UFS' }
            $rows = @(); $sum = @()
            # lista z innego źródła (Win32_DiskDrive po błędzie Get-PhysicalDisk) albo z dyskami wszystkich węzłów S2D – sekcja niezebrana (bez porównania:
            # każdy dysk byłby „Usunięty” i „Nowy” teraz i w następnym skanie); błąd zgłasza Zdrowie dysków, a gdy ta sekcja jest pominięta – ta grupa
            if ($pdErr -or $pdPartial) { $failedKeys.Add('Hardware'); if ($pdErr -and -not (Want 'DiskHealth')) { $errs.Add("Sprzęt i konfiguracja (Dyski): Get-PhysicalDisk – $($pdErr.Exception.Message); dyski odczytane z Win32_DiskDrive") } }
            if ($pdAll.Count) {
                # dyski USB (np. rotowane dyski kopii) i zamontowane pliki VHD (kopie zapasowe hosta) to nie konfiguracja serwera – bez nich porównanie nie zgłasza każdej rotacji
                foreach ($x in @($pdAll | Sort-Object { [double]("0" + ("$($_.D.DeviceId)" -replace '\D', '')) })) {
                    $pd = $x.D; $rc = $x.R
                    $mt = "$($pd.MediaType)"; $med = if ($mtMap.ContainsKey($mt)) { $mtMap[$mt] } else { $mt }
                    $bt = "$($pd.BusType)"; $bus = if ($btMap.ContainsKey($bt)) { $btMap[$bt] } else { $bt }
                    if ($bus -in 'USB', 'File Backed Virtual') { continue }
                    $hs = "$($pd.HealthStatus)"; $dsn = HwSn $pd.SerialNumber
                    $rows += HwRow 'Dyski' "Dysk $($pd.DeviceId)" (HwJ @($pd.FriendlyName, $med, $bus, (HwSz $pd.Size), $(if ($dsn) { "nr ser. $dsn" }), $(if ("$($pd.FirmwareVersion)".Trim()) { "firmware $($pd.FirmwareVersion)" }))) (HwJ @($(if ($hs) { "stan $(if ($hsMap.ContainsKey($hs)) { $hsMap[$hs] } else { $hs })" }), $(if ($rc -and $null -ne $rc.Wear -and $med -ne 'HDD') { "zużycie $($rc.Wear)%" }), $(if ($rc -and $rc.Temperature) { "$($rc.Temperature) °C" }), $(if ($rc -and $rc.PowerOnHours) { "$($rc.PowerOnHours) h pracy" })) ', ')
                    $sum += HwJ @($med, (HwSz $pd.Size), $bus) ' '
                }
            } else {
                # bez modułu Storage albo po błędzie Get-PhysicalDisk: dyski z WMI (typ nośnika nieznany); bez dysków USB i nośników wymiennych
                # (dysk USB z UAS ma InterfaceType SCSI, a MediaType „External hard disk media”)
                foreach ($dd in @(Get-CimInstance Win32_DiskDrive | Where-Object { "$($_.InterfaceType)" -ne 'USB' -and "$($_.MediaType)" -notmatch 'External|Removable' } | Sort-Object Index)) {
                    $dsn = HwSn $dd.SerialNumber
                    $rows += HwRow 'Dyski' "Dysk $($dd.Index)" (HwJ @($dd.Model, $dd.InterfaceType, (HwSz $dd.Size), $(if ($dsn) { "nr ser. $dsn" }), $(if ("$($dd.FirmwareRevision)".Trim()) { "firmware $($dd.FirmwareRevision)" }))) $(if ("$($dd.Status)".Trim()) { "stan $($dd.Status)" })
                    $sum += HwJ @((HwSz $dd.Size), $dd.InterfaceType) ' '
                }
            }
            HwRow 'Dyski' 'Razem' $(if ($sum.Count) { HwCnt $sum '; ' } else { 'brak' })
            $rows | Select-Object -First 48
            if ($rows.Count -gt 48) { HwRow 'Dyski' '(więcej)' "i $($rows.Count - 48) kolejnych dysków" }
        }

        HwPart 'Karty sieciowe' {
            # karty fizyczne (w maszynie wirtualnej – karty syntetyczne/vmxnet); bez zespołów, vEthernet i kart wirtualnych
            $na = @()
            if (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) { $na = @(Get-NetAdapter -Physical | Sort-Object Name | ForEach-Object { @{ N = "$($_.Name)"; D = "$($_.InterfaceDescription)"; M = "$($_.MacAddress)"; S = "$($_.Status)"; L = "$($_.LinkSpeed)" } }) }
            else { $na = @(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' | Where-Object { $_.NetConnectionID } | Sort-Object NetConnectionID | ForEach-Object { @{ N = "$($_.NetConnectionID)"; D = "$($_.Name)"; M = "$($_.MACAddress)"; S = $(if ([int]$_.NetConnectionStatus -eq 2) { 'Up' } else { "kod $($_.NetConnectionStatus)" }); L = $(if ([double]$_.Speed -gt 0) { "$([math]::Round([double]$_.Speed / 1e9, 1)) Gbps" } else { '' }) } }) }
            foreach ($a in @($na | Select-Object -First 24)) {
                $st = switch ($a.S) { 'Up' { HwJ @('połączona', $a.L) ', ' } 'Disconnected' { 'rozłączona' } 'Disabled' { 'wyłączona' } default { $a.S } }
                # MAC karty maszyny wirtualnej bywa dynamiczny (przydziela host) – w Live
                if ($virt) { HwRow 'Karty sieciowe' $a.N $a.D (HwJ @($st, "MAC $($a.M)") ', ') }
                else { HwRow 'Karty sieciowe' $a.N (HwJ @($a.D, "MAC $($a.M)")) $st }
            }
        }

        HwPart 'System' {
            $o = if ($os) { $os } else { Get-CimInstance Win32_OperatingSystem }
            $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
            HwRow 'System' 'Edycja' ("$($o.Caption)" + $(if ("$($cv.InstallationType)" -eq 'Server Core') { ' (Server Core)' }))
            $dv = if ($cv.DisplayVersion) { "$($cv.DisplayVersion)" } elseif ($cv.ReleaseId) { "$($cv.ReleaseId)" } else { '' }
            if ($dv) { HwRow 'System' 'Wersja' $dv }
            # numer poprawki (UBR) zmienia się co miesiąc – w Live, porównywana jest kompilacja bazowa
            HwRow 'System' 'Kompilacja' $o.Version $(if ($sys.Build -ne "$($o.Version)") { $sys.Build })
            HwRow 'System' 'Data instalacji' $sys.OSInstallDate
            $lic = "$($sys.LicenseStatus)"; if ($lic -and $sys.LicenseChannel) { $lic += " ($($sys.LicenseChannel))" }
            if ($lic) { HwRow 'System' 'Aktywacja' $lic (HwJ @($(if ($null -ne $sys.LicenseGraceDays) { "pozostało dni: $($sys.LicenseGraceDays)" }), $(if ($sys.KmsHost) { "KMS: $($sys.KmsHost)" })) ', ') }
            $lang = "$($o.OSLanguage)"; try { $lang = [Globalization.CultureInfo]::GetCultureInfo([int]$o.OSLanguage).Name } catch {}
            $mui = @($o.MUILanguages | Where-Object { $_ })
            if ($mui.Count -gt 1) { $lang += ' (pakiety językowe: ' + ($mui -join ', ') + ')' }
            HwRow 'System' 'Język systemu' $lang
        }
    })

    $diskHealth = @(S 'DiskHealth' 'Zdrowie dysków' {
        function OpText($v) { (@(@($v) | Where-Object { "$_" } | ForEach-Object { if ($opMap.ContainsKey("$_")) { $opMap["$_"] } else { "$_" } }) -join ', ') }
        if ($pdErr) { throw $pdErr }
        if ($pdAll.Count) {
            foreach ($x in $pdAll) {
                $pd  = $x.D; $rc = $x.R
                $hs  = "$($pd.HealthStatus)"
                $ops = OpText $pd.OperationalStatus
                $unc = if ($rc -and ($null -ne $rc.ReadErrorsUncorrected -or $null -ne $rc.WriteErrorsUncorrected)) { [int64]$rc.ReadErrorsUncorrected + [int64]$rc.WriteErrorsUncorrected } else { $null }
                [pscustomobject]@{
                    Source = 'Dysk fizyczny'; Id = $null; Name = "$($pd.FriendlyName) ($($pd.MediaType), $($pd.BusType), $([math]::Round($pd.Size / 1GB)) GB)"
                    Health = $(if ($hsMap.ContainsKey($hs)) { $hsMap[$hs] } else { $hs })
                    WearPct = $(if ($rc -and $rc.Wear) { [int]$rc.Wear } else { $null }); TempC = $(if ($rc -and $rc.Temperature) { [int]$rc.Temperature } else { $null })
                    UncorrectedErrors = $unc; PowerOnHours = $(if ($rc -and $rc.PowerOnHours) { [int64]$rc.PowerOnHours } else { $null })
                    Count = $null; Last = ''; Detail = "stan: $ops"
                }
            }
        }
        # Pule i dyski wirtualne Storage Spaces / S2D: po awarii dysku dysk wirtualny traci odporność (Degraded, naprawa), choć dyski fizyczne są już OK.
        # Pulę klastrową (S2D, wspólna półka JBOD) raportuje tylko właściciel zasobu puli w klastrze (bez powtórzeń z każdego węzła)
        if ($pools.Count) {
            $own = $true
            if ($clPool -and (Get-Command Get-ClusterResource -ErrorAction SilentlyContinue)) { try { $own = [bool]@(Get-ClusterResource -ErrorAction Stop | Where-Object { ("$($_.ResourceType)" -eq 'Storage Pool' -or "$($_.ResourceType.Name)" -eq 'Storage Pool') -and "$($_.OwnerNode.Name)" -eq $env:COMPUTERNAME }).Count } catch { $own = $true } }
            foreach ($sp in $pools) {
                if ($sp.IsClustered -and -not $own) { continue }
                $hs = "$($sp.HealthStatus)"
                [pscustomobject]@{
                    Source = 'Pula Storage Spaces'; Id = $null; Name = "$($sp.FriendlyName) ($([math]::Round($sp.Size / 1GB)) GB, przydzielone $([math]::Round($sp.AllocatedSize / 1GB)) GB)"
                    Health = $(if ($hsMap.ContainsKey($hs)) { $hsMap[$hs] } else { $hs }); WearPct = $null; TempC = $null; UncorrectedErrors = $null; PowerOnHours = $null
                    Count = $null; Last = ''; Detail = "stan: $(OpText $sp.OperationalStatus)$(if ($sp.IsReadOnly) { ', tylko do odczytu' })"
                }
                $vds = @(); try { $vds = @($sp | Get-VirtualDisk -ErrorAction SilentlyContinue) } catch { }
                foreach ($vd in $vds) {
                    $hs = "$($vd.HealthStatus)"
                    [pscustomobject]@{
                        Source = 'Dysk wirtualny (Storage Spaces)'; Id = $null; Name = "$($vd.FriendlyName) ($($vd.ResiliencySettingName), $([math]::Round($vd.Size / 1GB)) GB, pula $($sp.FriendlyName))"
                        Health = $(if ($hsMap.ContainsKey($hs)) { $hsMap[$hs] } else { $hs }); WearPct = $null; TempC = $null; UncorrectedErrors = $null; PowerOnHours = $null
                        Count = $null; Last = ''; Detail = "stan: $(OpText $vd.OperationalStatus)"
                    }
                }
            }
        }
        # disk 7 (uszkodzony blok), 51 (błąd stronicowania), 153/157 (ponowienie/usunięcie I/O), Ntfs 55/98 (uszkodzenie systemu plików), 129 (reset urządzenia przez sterownik)
        # Tylko błędy i ostrzeżenia już w zapytaniu: Ntfs 98 „wolumin jest w dobrym stanie” (każde zamontowanie kopii VSS) i inni dostawcy nie wypierają
        # prawdziwych błędów z limitu. 129 osobno, bez usługi czasu (W32Time ma częste ostrzeżenie o tym samym identyfikatorze).
        $dCap = [Math]::Max(1000, $MaxEvents)
        $dRaw = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7, 51, 55, 98, 153, 157; Level = 1, 2, 3; StartTime = $since } -MaxEvents $dCap -ErrorAction SilentlyContinue)
        $q129 = "<QueryList><Query Id='0' Path='System'><Select Path='System'>*[System[(EventID=129) and (Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) &lt;= $([int64]$Days * 86400000)]]]</Select><Suppress Path='System'>*[System[Provider[@Name='Microsoft-Windows-Time-Service']]]</Suppress></Query></QueryList>"
        $d129 = @(Get-WinEvent -FilterXml ([xml]$q129) -MaxEvents $dCap -ErrorAction SilentlyContinue)
        if ($dRaw.Count -ge $dCap) { $truncated.Add("System – zdarzenia dyskowe (od $(D $dRaw[-1].TimeCreated))") }
        if ($d129.Count -ge $dCap) { $truncated.Add("System – resety urządzeń, ID 129 (od $(D $d129[-1].TimeCreated))") }
        $dEv = @(@($dRaw | Where-Object { $_.ProviderName -match '^(disk|Ntfs|Microsoft-Windows-Ntfs)$' }) + $d129)
        $dEv | Group-Object ProviderName, Id | ForEach-Object {
            $g = @($_.Group | Sort-Object TimeCreated -Descending)
            [pscustomobject]@{
                Source = "Zdarzenie $($g[0].ProviderName)"; Id = $g[0].Id; Name = ''; Health = ''; WearPct = $null; TempC = $null; UncorrectedErrors = $null; PowerOnHours = $null
                Count = $g.Count; Last = $(D $g[0].TimeCreated); Detail = $(Short $g[0].Message 300)
            }
        }
    })

    # ── Kontroler domeny: SYSVOL, replikacja AD, zdarzenia replikacji, LDAP ──
    $dcRows = @()
    if ($sys.IsDC) {
        $dcRows = @(S 'DomainController' 'Kontroler domeny' {
            $ck = { param($c, $v, $st) [pscustomobject]@{ Check = $c; Value = "$v"; Status = $st } }
            $dfsr = @(); $dfsrErr = ''
            try { $dfsr = @(Get-CimInstance -Namespace root/microsoftdfs -ClassName DfsrReplicatedFolderInfo -Filter "ReplicationGroupName='Domain System Volume'" -ErrorAction Stop) } catch { $dfsrErr = $_.Exception.Message }
            if ($dfsr.Count) {
                $stMap = @{ 0 = 'niezainicjowany'; 1 = 'zainicjowany'; 2 = 'synchronizacja początkowa'; 3 = 'automatyczne odzyskiwanie'; 4 = 'normalny'; 5 = 'BŁĄD' }
                foreach ($f in $dfsr) {
                    $st = [int]$f.State
                    & $ck "SYSVOL (DFSR) – $($f.ReplicatedFolderName)" "$($stMap[$st]) ($st)" $(if ($st -eq 4) { 'OK' } elseif ($st -eq 5) { 'Krytyczne' } else { 'Uwaga' })
                }
            } else {
                # brak stanu DFSR to FRS tylko wtedy, gdy działa usługa NtFrs (na 2019+ FRS nie istnieje); inaczej zatrzymana DFSR albo uszkodzony dostawca WMI
                $frs = "$((Get-Service NtFrs -ErrorAction SilentlyContinue).Status)"; $dsv = "$((Get-Service DFSR -ErrorAction SilentlyContinue).Status)"
                if ($frs -eq 'Running') { & $ck 'SYSVOL' 'replikacja przez przestarzałą usługę FRS (migracja: dfsrmig)' 'Uwaga' }
                else { & $ck 'SYSVOL (DFSR)' "brak stanu replikacji SYSVOL – usługa DFSR: $(if ($dsv) { $dsv } else { 'brak' })$(if ($dfsrErr) { "; WMI: $(Short $dfsrErr 150)" })" $(if ($dsv -ne 'Running') { 'Krytyczne' } else { 'Uwaga' }) }
            }
            # SysvolReady = 0: kontroler nie udostępnia SYSVOL i NETLOGON (np. nieukończona synchronizacja początkowa DFSR, nieudane odtwarzanie)
            if ("$(RegV 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SysvolReady')" -eq '0') { & $ck 'SYSVOL – udostępnianie (SysvolReady)' '0 – kontroler nie udostępnia SYSVOL ani NETLOGON; klienci uwierzytelnieni przez ten DC nie pobiorą zasad grupy ani skryptów logowania' 'Krytyczne' }

            Import-Module ActiveDirectory -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
            if (Get-Command Get-ADReplicationPartnerMetadata -ErrorAction SilentlyContinue) {
                try {
                    # wszystkie partycje (bez -Partition tylko domyślna: błędy Configuration, Schema i stref DNS AD byłyby niewidoczne); starszy moduł – tylko domyślna
                    $pm = @(); try { $pm = @(Get-ADReplicationPartnerMetadata -Target $env:COMPUTERNAME -Partition * -ErrorAction Stop) } catch { $pm = @(Get-ADReplicationPartnerMetadata -Target $env:COMPUTERNAME -ErrorAction Stop) }
                    if (-not $pm.Count) { & $ck 'Replikacja AD' 'brak partnerów replikacji (jedyny kontroler domeny?)' 'Info' }
                    foreach ($grp in @($pm | Group-Object { "$($_.Partner)" })) {
                        $partner = "$($grp.Name)" -replace '^CN=NTDS Settings,CN=([^,]+),.*$', '$1'
                        # wiersz na partnera: stan najgorszej partycji (z błędem i najdawniejszym sukcesem)
                        $bad = @($grp.Group | Where-Object { [int]$_.ConsecutiveReplicationFailures -gt 0 -or [int64]$_.LastReplicationResult -ne 0 })
                        $p = @(@(if ($bad.Count) { $bad } else { $grp.Group }) | Sort-Object { if ($_.LastReplicationSuccess) { [datetime]$_.LastReplicationSuccess } else { [datetime]::MinValue } })[0]
                        $fails = [int]$p.ConsecutiveReplicationFailures
                        $age = if ($p.LastReplicationSuccess) { ($now - $p.LastReplicationSuccess).TotalHours } else { 1e6 }
                        $parts = (@($bad | ForEach-Object { "$($_.Partition)" -replace '^(?:DC|CN)=([^,]+).*$', '$1' } | Sort-Object -Unique) -join ', ')
                        & $ck "Replikacja AD z $partner" "ostatni sukces: $(D $p.LastReplicationSuccess), błędy z rzędu: $fails, wynik: $($p.LastReplicationResult)$(if ($parts) { "; partycje z błędami: $parts" })" $(if (-not $bad.Count) { 'OK' } elseif ($age -gt 24) { 'Krytyczne' } else { 'Uwaga' })
                    }
                } catch { & $ck 'Replikacja AD' "nie udało się odczytać: $($_.Exception.Message)" 'Info' }
            } else { & $ck 'Replikacja AD' 'brak modułu ActiveDirectory – pominięto' 'Info' }

            $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Directory Service'; Id = 1311, 1388, 1925, 1988, 2042, 2087, 2088; StartTime = $since } -MaxEvents 500 -ErrorAction SilentlyContinue)
            $ev += @(Get-WinEvent -FilterHashtable @{ LogName = 'DFS Replication'; Id = 2213, 4012, 5002, 5008; StartTime = $since } -MaxEvents 500 -ErrorAction SilentlyContinue)
            foreach ($g in @($ev | Group-Object LogName, Id)) {
                $f = @($g.Group | Sort-Object TimeCreated -Descending)[0]
                & $ck "Zdarzenie $($f.LogName) $($f.Id)" "×$($g.Count), ostatnio $(D $f.TimeCreated): $(Short $f.Message 200)" $(if ($f.Id -in 1988, 2042, 2213, 4012) { 'Krytyczne' } else { 'Uwaga' })
            }
            if (-not $ev.Count) { & $ck 'Zdarzenia replikacji (Directory Service, DFS Replication)' "brak błędów z $Days dni" 'OK' }

            $ntds = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction SilentlyContinue
            $li = $ntds.LDAPServerIntegrity; $cb = $ntds.LdapEnforceChannelBinding
            & $ck 'LDAP – wymagane podpisywanie (LDAPServerIntegrity)' $(if ($null -eq $li) { 'brak wpisu – domyślne ustawienie systemu' } elseif ($li -ge 2) { "$li (wymagane)" } else { "$li (niewymagane)" }) $(if ($null -eq $li) { 'Info' } elseif ($li -ge 2) { 'OK' } else { 'Uwaga' })
            & $ck 'LDAP – channel binding (LdapEnforceChannelBinding)' $(if ($null -eq $cb) { 'brak wpisu – domyślne ustawienie systemu' } elseif ($cb -ge 2) { "$cb (zawsze)" } elseif ($cb -eq 1) { "$cb (gdy obsługiwane)" } else { "$cb (nigdy)" }) $(if ($null -eq $cb) { 'Info' } elseif ($cb -ge 1) { 'OK' } else { 'Uwaga' })

            # Netlogon (Zerologon): od lutego 2021 bezpieczny kanał jest wymuszany; wyjątki z zasad grupy osłabiają ochronę
            $nlv = RegV 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'VulnerableChannelAllowList'
            if ($nlv) { & $ck 'Netlogon – wyjątki od bezpiecznego kanału (Zerologon)' "VulnerableChannelAllowList: $(Short "$nlv" 200)" 'Uwaga' }
            # Kerberos RC4 (CVE-2026-20833): zdarzenia KDCSVC 201–209 wskazują konta i usługi, które po wymuszeniu AES przestaną działać
            $kdc = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 201, 202, 203, 204, 205, 206, 207, 208, 209; StartTime = $since } -MaxEvents 500 -ErrorAction SilentlyContinue | Where-Object { "$($_.ProviderName)" -match 'Kerberos-Key-Distribution|KDC' })
            if ($kdc.Count) {
                $blk = @($kdc | Where-Object { $_.Id -in 203, 204, 208, 209 }).Count
                $ids = (@($kdc | Group-Object Id | Sort-Object Name | ForEach-Object { "$($_.Name) ×$($_.Count)" }) -join ', ')
                & $ck 'Kerberos – konta i usługi wymagające RC4 (zdarzenia KDCSVC 201–209)' "$ids$(if ($blk) { ' – część uwierzytelnień jest już blokowana' } else { ' – przestaną działać po wymuszeniu AES' }); ostatnio: $(Short $kdc[0].Message 200)" $(if ($blk) { 'Krytyczne' } else { 'Uwaga' })
            }
        })
    }

    # ── Role aplikacyjne: SQL Server, IIS, DHCP, DNS (tylko gdy rola jest zainstalowana) ──
    # _Kind: Check = sprawdzenie ze statusem; SqlDb = baza SQL (status ustala stacja wg progów kopii); DhcpScope = zakres DHCP (zajętość, progi na stacji)
    $appRoles = @(S 'AppRoles' 'Role aplikacyjne' {
        $ar = { param($role, $c, $v, $st, $kind = 'Check', $pct = $null, $bd = $null, $lh = $null, $rec = '', $state = '')
                [pscustomobject]@{ Role = $role; Check = $c; Value = "$v"; Status = $st; _Kind = $kind; _Pct = $pct; _BackupDays = $bd; _LogHours = $lh; _Recovery = $rec; _DbState = $state } }

        # SQL Server: instancje z rejestru, wersja i koniec wsparcia, usługi; bazy i kopie z msdb, jeśli konto skanujące ma login w SQL
        $sqlEnd = @{ 10 = '2019-07-09'; 11 = '2022-07-12'; 12 = '2024-07-09'; 13 = '2026-07-14'; 14 = '2027-10-12'; 15 = '2030-01-08'; 16 = '2033-01-11' }
        $sqlNames = @{ 10 = '2008/2008 R2'; 11 = '2012'; 12 = '2014'; 13 = '2016'; 14 = '2017'; 15 = '2019'; 16 = '2022'; 17 = '2025' }
        # nazwy instancji to nazwy wartości klucza rejestru (GetValueNames), bez wyliczania właściwości obiektu
        $ik = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction SilentlyContinue
        foreach ($in in @(if ($ik) { $ik.GetValueNames() })) {
            $id = "$($ik.GetValue($in))"
            $setup = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$id\Setup" -ErrorAction SilentlyContinue
            $ver = "$($setup.PatchLevel)"; if (-not $ver) { $ver = "$($setup.Version)" }
            $maj = 0; [void][int]::TryParse(("$ver" -split '\.')[0], [ref]$maj)
            $label = if ($in -eq 'MSSQLSERVER') { 'SQL (domyślna)' } else { "SQL\$in" }
            $endTxt = ''; $st = 'OK'
            if ($sqlEnd.ContainsKey($maj)) {
                $end = [datetime]::ParseExact($sqlEnd[$maj], 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
                $dl = [int]($end - $now).TotalDays
                $endTxt = if ($dl -lt 0) { "; wsparcie zakończone $($sqlEnd[$maj])" } else { "; wsparcie do $($sqlEnd[$maj])" }
                $st = if ($dl -lt 0) { 'Krytyczne' } elseif ($dl -le 365) { 'Uwaga' } else { 'OK' }
            }
            & $ar 'SQL Server' "$label – wersja" "SQL Server $($sqlNames[$maj]) $($setup.Edition), $ver$endTxt" $st
            $svc = if ($in -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { "MSSQL`$$in" }
            $agt = if ($in -eq 'MSSQLSERVER') { 'SQLSERVERAGENT' } else { "SQLAgent`$$in" }
            foreach ($sn in $svc, $agt) {
                $sv = Get-CimInstance Win32_Service -Filter "Name='$($sn -replace "'", "''")'" -ErrorAction SilentlyContinue
                if (-not $sv) { continue }
                $bad = "$($sv.StartMode)" -eq 'Auto' -and "$($sv.State)" -ne 'Running'
                $exp = "$($setup.Edition)" -like 'Express*' -and $sn -eq $agt
                & $ar 'SQL Server' "$label – usługa $sn" "$($sv.State), uruchamianie $($sv.StartMode), konto $($sv.StartName)" $(if ($bad -and -not $exp) { if ($sn -eq $svc) { 'Krytyczne' } else { 'Uwaga' } } else { 'OK' })
            }
            $dbs = $null
            try {
                $srvName = if ($in -eq 'MSSQLSERVER') { '.' } else { ".\$in" }
                $cn = New-Object System.Data.SqlClient.SqlConnection "Server=$srvName;Integrated Security=SSPI;Connect Timeout=5;Application Name=ServerReview"
                try {
                    $cn.Open()
                    $cmd = $cn.CreateCommand(); $cmd.CommandTimeout = 30
                    $cmd.CommandText = "SELECT d.name, d.state_desc, d.recovery_model_desc, " +
                        "(SELECT MAX(b.backup_finish_date) FROM msdb.dbo.backupset b WHERE b.database_name = d.name AND b.type IN ('D','I')) AS last_data, " +
                        "(SELECT MAX(b.backup_finish_date) FROM msdb.dbo.backupset b WHERE b.database_name = d.name AND b.type = 'L') AS last_log " +
                        "FROM sys.databases d WHERE d.name <> 'tempdb' AND d.source_database_id IS NULL"
                    $dbs = New-Object System.Data.DataTable
                    [void](New-Object System.Data.SqlClient.SqlDataAdapter $cmd).Fill($dbs)
                } finally { $cn.Dispose() }
            } catch { & $ar 'SQL Server' "$label – bazy danych" "nie odczytano (konto skanujące bez loginu w SQL albo instancja zatrzymana): $(Short $_.Exception.Message 160)" 'Info' }
            foreach ($r in @($dbs.Rows)) {
                if (-not $r) { continue }
                $ld = if ($r['last_data'] -is [DBNull]) { $null } else { [datetime]$r['last_data'] }
                $ll = if ($r['last_log'] -is [DBNull]) { $null } else { [datetime]$r['last_log'] }
                $rec = "$($r['recovery_model_desc'])"
                $val = "stan $($r['state_desc']), model $rec, kopia danych: $(if ($ld) { D $ld } else { 'nigdy' })$(if ($rec -ne 'SIMPLE') { ", kopia dziennika: $(if ($ll) { D $ll } else { 'nigdy' })" })"
                & $ar 'SQL Server' "$label – baza $($r['name'])" $val '' 'SqlDb' $null $(if ($ld) { [math]::Round(($now - $ld).TotalDays, 1) } else { $null }) $(if ($ll) { [math]::Round(($now - $ll).TotalHours, 1) } else { $null }) $rec "$($r['state_desc'])"
            }
        }

        # IIS: witryny i pule aplikacji (stan), certyfikaty powiązań HTTPS
        if ((Get-Service W3SVC -ErrorAction SilentlyContinue) -and (Get-Command Get-Website -ErrorAction SilentlyContinue)) {
            foreach ($ws in @(Get-Website)) {
                $auto = $true; try { $auto = [bool]$ws.serverAutoStart } catch {}
                $bs = @($ws.bindings.Collection | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" })
                & $ar 'IIS' "Witryna $($ws.name)" "$($ws.state); $(Short ($bs -join ', ') 160)" $(if ("$($ws.state)" -ne 'Started' -and $auto) { 'Uwaga' } else { 'OK' })
                foreach ($b in @($ws.bindings.Collection | Where-Object { $_.protocol -eq 'https' -and $_.certificateHash })) {
                    $store = if ($b.certificateStoreName) { "$($b.certificateStoreName)" } else { 'My' }
                    $cert = Get-Item -LiteralPath "Cert:\LocalMachine\$store\$($b.certificateHash)" -ErrorAction SilentlyContinue
                    if (-not $cert) { & $ar 'IIS' "Witryna $($ws.name) – certyfikat $($b.bindingInformation)" "brak certyfikatu $($b.certificateHash) w magazynie $store" 'Krytyczne'; continue }
                    $dl = [int]($cert.NotAfter - $now).TotalDays
                    & $ar 'IIS' "Witryna $($ws.name) – certyfikat $($b.bindingInformation)" "$(Short $cert.Subject 100), ważny do $(D $cert.NotAfter) ($dl dni)" $(if ($dl -lt 0) { 'Krytyczne' } elseif ($dl -le 30) { 'Uwaga' } else { 'OK' })
                }
            }
            foreach ($ap in @(Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue)) {
                $auto = $true; try { $auto = [bool]$ap.autoStart } catch {}
                & $ar 'IIS' "Pula aplikacji $($ap.Name)" "$($ap.State), .NET $($ap.managedRuntimeVersion), tożsamość $($ap.processModel.identityType)" $(if ("$($ap.State)" -ne 'Started' -and $auto) { 'Uwaga' } else { 'OK' })
            }
        }

        # DHCP: zajętość zakresów (progi na stacji) i stan przełączania awaryjnego
        if ((Get-Service DHCPServer -ErrorAction SilentlyContinue) -and (Get-Command Get-DhcpServerv4Scope -ErrorAction SilentlyContinue)) {
            $stats = @{}; foreach ($x in @(Get-DhcpServerv4ScopeStatistics -ErrorAction SilentlyContinue)) { $stats["$($x.ScopeId)"] = $x }
            foreach ($sc in @(Get-DhcpServerv4Scope)) {
                $x = $stats["$($sc.ScopeId)"]
                $pct = if ($x) { [math]::Round([double]$x.PercentageInUse, 1) } else { $null }
                $act = "$($sc.State)" -eq 'Active'
                & $ar 'DHCP' "Zakres $($sc.ScopeId) $($sc.Name)" "$(if (-not $act) { 'nieaktywny; ' })zajęte $(if ($x) { "$pct% ($($x.InUse) z $([int64]$x.InUse + [int64]$x.Free)), wolne $($x.Free)" } else { '?' })" $(if ($act) { '' } else { 'Info' }) $(if ($act) { 'DhcpScope' } else { 'Check' }) $pct
            }
            foreach ($fo in @(Get-DhcpServerv4Failover -ErrorAction SilentlyContinue)) {
                & $ar 'DHCP' "Przełączanie awaryjne $($fo.Name)" "partner $($fo.PartnerServer), tryb $($fo.Mode), stan $($fo.State)" $(if ("$($fo.State)" -eq 'Normal') { 'OK' } else { 'Uwaga' })
            }
        }

        # DNS: przekierowania, oczyszczanie (scavenging), strefy z niezabezpieczoną aktualizacją dynamiczną
        if ((Get-Service DNS -ErrorAction SilentlyContinue) -and (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue)) {
            $fw = $null; try { $fw = Get-DnsServerForwarder -ErrorAction Stop } catch {}
            if ($fw) { & $ar 'DNS' 'Przekierowania (forwarders)' $(if (@($fw.IPAddress).Count) { (@($fw.IPAddress | ForEach-Object { "$_" }) -join ', ') } else { 'brak – rozwiązywanie przez serwery główne (root hints)' }) 'OK' }
            $scv = $null; try { $scv = Get-DnsServerScavenging -ErrorAction Stop } catch {}
            if ($scv) { & $ar 'DNS' 'Oczyszczanie przestarzałych rekordów (scavenging)' $(if ($scv.ScavengingState) { "włączone, co $($scv.ScavengingInterval)" } else { 'wyłączone – stare rekordy dynamiczne nie są usuwane' }) $(if ($scv.ScavengingState) { 'OK' } else { 'Info' }) }
            foreach ($z in @(Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated -and "$($_.ZoneType)" -eq 'Primary' -and $_.ZoneName -ne 'TrustAnchors' })) {
                $du = "$($z.DynamicUpdate)"
                $ag = $null; try { $ag = (Get-DnsServerZoneAging -Name $z.ZoneName -ErrorAction Stop).AgingEnabled } catch {}
                & $ar 'DNS' "Strefa $($z.ZoneName)" "aktualizacje dynamiczne: $du$(if ($z.IsDsIntegrated) { ', zintegrowana z AD' }), starzenie rekordów: $(if ($ag) { 'tak' } elseif ($null -eq $ag) { '?' } else { 'nie' })" $(if ($du -eq 'NonsecureAndSecure') { 'Uwaga' } else { 'OK' })
            }
        }
    })

    # ── Active Directory: bezpieczeństwo domeny (zbiera każdy kontroler domeny; stacja ocenia raz na domenę – PDC albo pierwszy DC) ──
    # Tylko odczyt LDAP przez ADSI, bez modułu ActiveDirectory. Warunki są zapisane filtrami LDAP, a z wyników bierzemy samą ścieżkę
    # obiektu (nazwę CN) – narzędzie nie odczytuje haseł ani atrybutów poufnych. Limit czasu całego bloku: 90 s.
    $adSec = @()
    if ($sys.IsDC) {
        $adSec = @(S 'ADSecurity' 'Active Directory' {
            $adT0 = $sw.Elapsed.TotalSeconds
            $adState = @{ Cut = $false }
            function AdRow($c, $v, $st) { [pscustomobject]@{ Check = $c; Value = "$v"; Status = $st } }
            function LdapEsc([string]$s) { $s.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29') }
            function CnOf([string]$Path) { if ($Path -match '^LDAP://(?:[^/=]+/)?CN=((?:\\.|[^,\\])+)') { $Matches[1] -replace '\\(.)', '$1' } else { $Path } }
            function DnOf([string]$Path) { ($Path -replace '^LDAP://(?:[^/=]+/)?', '') -replace '\\/', '/' }
            function FileTimeAgo([int]$DaysAgo) { $now.AddDays(-$DaysAgo).ToFileTimeUtc() }
            # Wynik: tablica obiektów { Name, DN } (przypisuj bez @(), bo funkcja zwraca tablicę jako jeden obiekt)
            function AdFind([string]$Filter, [string]$Base = $defNC, [string]$Scope = 'Subtree') {
                if (($sw.Elapsed.TotalSeconds - $adT0) -gt 90) { $adState.Cut = $true; throw 'pominięto – przekroczony limit 90 s sprawdzeń AD' }
                $root = New-Object System.DirectoryServices.DirectoryEntry -ArgumentList "LDAP://$Base"
                $s = New-Object System.DirectoryServices.DirectorySearcher -ArgumentList $root, $Filter, ([string[]]@('cn'))
                $s.PageSize = 500; $s.SearchScope = $Scope; $s.ClientTimeout = New-TimeSpan -Seconds 60
                $out = New-Object System.Collections.Generic.List[object]
                $res = $null
                try { $res = $s.FindAll(); foreach ($r in $res) { $out.Add([pscustomobject]@{ Name = (CnOf $r.Path); DN = (DnOf $r.Path) }) } }
                finally { if ($res) { $res.Dispose() }; $s.Dispose(); $root.Dispose() }
                , ([object[]]$out.ToArray())
            }
            function Names($a, [int]$n = 8) { $t = (@($a | Select-Object -First $n | ForEach-Object { $_.Name }) -join ', '); if (@($a).Count -gt $n) { $t += " (+$(@($a).Count - $n))" }; $t }
            # przecinek: wartość binarna (byte[]) i wielowartościowa wracają w całości, a nie rozwinięte na elementy
            function AdGet([string]$Dn, [string]$Attr) { try { , (New-Object System.DirectoryServices.DirectoryEntry -ArgumentList ('LDAP://' + $Dn.Replace('/', '\/'))).InvokeGet($Attr) } catch { $null } }
            function AdList([string]$Dn, [string]$Attr) { $v = AdGet $Dn $Attr; @(@($v) | Where-Object { $_ }) }   # atrybut wielowartościowy jako płaska tablica
            function SidOf($b) { try { (New-Object System.Security.Principal.SecurityIdentifier -ArgumentList ([byte[]]$b), 0).Value } catch { '' } }
            function AccOf([string]$Sid) { try { (New-Object System.Security.Principal.SecurityIdentifier -ArgumentList $Sid).Translate([System.Security.Principal.NTAccount]).Value } catch { $Sid } }
            function Try-Ad([string]$What, [scriptblock]$Block) { try { & $Block } catch { AdRow $What "nie udało się sprawdzić: $($_.Exception.Message)" 'Info' } }

            $rootDse = New-Object System.DirectoryServices.DirectoryEntry -ArgumentList 'LDAP://RootDSE'
            $defNC  = "$($rootDse.InvokeGet('defaultNamingContext'))"
            $cfgNC  = "$($rootDse.InvokeGet('configurationNamingContext'))"
            $schNC  = "$($rootDse.InvokeGet('schemaNamingContext'))"
            $rootNC = "$($rootDse.InvokeGet('rootDomainNamingContext'))"
            $dom    = New-Object System.DirectoryServices.DirectoryEntry -ArgumentList "LDAP://$defNC"
            $domSid = SidOf $dom.InvokeGet('objectSid')
            $isRoot = ($rootNC -eq $defNC)
            $rootSid = if ($isRoot) { $domSid } else { SidOf (AdGet $rootNC 'objectSid') }
            if (-not $rootSid) {
                try {
                    foreach ($a in @((New-Object System.DirectoryServices.DirectoryEntry -ArgumentList "LDAP://$cfgNC").ObjectSecurity.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
                        if ("$($a.IdentityReference)" -match '^(S-1-5-21-\d+-\d+-\d+)-519$') { $rootSid = $Matches[1]; break }
                    }
                } catch { }
            }
            $dnsDom = (@($defNC -split ',' | ForEach-Object { $_ -replace '^DC=', '' }) -join '.')
            $usr = '(objectCategory=person)(objectClass=user)'
            $en  = '(!(userAccountControl:1.2.840.113556.1.4.803:=2))'
            function Uac([int]$v) { "(userAccountControl:1.2.840.113556.1.4.803:=$v)" }
            function InChain([string]$Dn) { "(memberOf:1.2.840.113556.1.4.1941:=$(LdapEsc $Dn))" }
            function GroupDn([string]$Flt, [string]$Base = $defNC) { $g = AdFind $Flt $Base; if ($g.Count) { $g[0].DN } else { '' } }

            # Grupy uprzywilejowane (po SID – niezależnie od języka nazw). Konta uprzywilejowane = członkowie (także zagnieżdżeni)
            # Administratorów (obejmuje Administratorów domeny i przedsiębiorstwa), Administratorów schematu i grup operatorów.
            $grpDef = @(
                @{ F = '(objectSid=S-1-5-32-544)'; N = 'Administratorzy (wbudowana)'; Big = 15; Priv = $true }
                @{ F = "(objectSid=$domSid-512)"; N = 'Administratorzy domeny'; Big = 10 }
                @{ F = "(objectSid=$rootSid-519)"; N = 'Administratorzy przedsiębiorstwa'; Big = 5; Root = $true }
                @{ F = "(objectSid=$rootSid-518)"; N = 'Administratorzy schematu'; Empty = $true; Root = $true; Priv = $true }
                @{ F = '(objectSid=S-1-5-32-548)'; N = 'Operatorzy kont'; Empty = $true; Priv = $true }
                @{ F = '(objectSid=S-1-5-32-549)'; N = 'Operatorzy serwerów'; Empty = $true; Priv = $true }
                @{ F = '(objectSid=S-1-5-32-550)'; N = 'Operatorzy drukowania'; Empty = $true; Priv = $true }
                @{ F = '(objectSid=S-1-5-32-551)'; N = 'Operatorzy kopii zapasowych'; Priv = $true }
                @{ F = '(&(objectClass=group)(sAMAccountName=DnsAdmins))'; N = 'DnsAdmins'; Empty = $true }
            )
            $privDn = New-Object System.Collections.Generic.List[string]
            $cut90 = FileTimeAgo 90
            $created90 = $now.AddDays(-90).ToUniversalTime().ToString('yyyyMMddHHmmss') + '.0Z'
            foreach ($g in $grpDef) {
                if ($g.Root -and -not $isRoot) { continue }
                Try-Ad "Grupa $($g.N)" {
                    $gdn = GroupDn $g.F $(if ($g.Root) { $rootNC } else { $defNC })
                    if (-not $gdn) { return }
                    if ($g.Priv) { $privDn.Add($gdn) }
                    $m    = AdFind "(&$usr$(InChain $gdn)$en)"
                    $off  = AdFind "(&$usr$(InChain $gdn)$(Uac 2))"
                    $idle = AdFind "(&$usr$(InChain $gdn)$en(!(objectSid=$domSid-500))(|(lastLogonTimestamp<=$cut90)(&(!(lastLogonTimestamp=*))(whenCreated<=$created90))))"
                    # konta komputerów, gMSA/MSA i obce podmioty (konta z domen zaufanych, SID jako nazwa) – zapytania o osoby ich nie obejmują
                    $npm  = @((AdFind "(&(|(objectClass=user)(objectClass=foreignSecurityPrincipal))(!(objectCategory=person))$(InChain $gdn))") | ForEach-Object { if ("$($_.Name)" -match '^S-1-\d') { [pscustomobject]@{ Name = (AccOf $_.Name); DN = $_.DN } } else { $_ } })
                    $txt = "$($m.Count) aktywnych kont$(if ($m.Count) { ": $(Names $m 10)" })$(if ($off.Count) { "; wyłączone: $($off.Count)" })$(if ($idle.Count) { "; nieużywane od 90 dni: $(Names $idle 5)" })"
                    if ($npm.Count) { $txt += "; konta komputerów, usług (gMSA/MSA) i z innych domen: $(Names $npm 5)" }
                    $st = if (($g.Big -and $m.Count -gt $g.Big) -or $idle.Count -or $npm.Count) { 'Uwaga' } elseif ($g.Empty -and $m.Count) { 'Zalecenie' } else { 'Info' }
                    if ($g.Empty -and ($m.Count -or $npm.Count)) { $txt += ' – grupa powinna być pusta (uprawnienia bliskie administratorowi domeny)' }
                    if ($idle.Count) { $txt += ' – nieużywane konta uprzywilejowane wyłącz albo usuń z grupy' }
                    if ($npm.Count) { $txt += ' – konto komputera lub usługi w grupie uprzywilejowanej to znana technika utrwalenia dostępu; sprawdź, czy to zamierzone' }
                    AdRow "Grupa uprzywilejowana: $($g.N)" $txt $st
                }
            }
            $privOr = if ($privDn.Count) { '(|' + (@($privDn | ForEach-Object { InChain $_ }) -join '') + ')' } else { '(objectSid=S-1-0-0)' }
            # Lista kont uprzywilejowanych (DOMENA\sAMAccountName, do 500) – stacja szuka ich wśród kont usług i zadań wszystkich serwerów
            Try-Ad 'Konta uprzywilejowane – lista' {
                if (-not ($domSid -and "$(AccOf "$domSid-512")" -match '^([^\\]+)\\')) { return }   # nazwa NetBIOS domeny z nazwy grupy Administratorzy domeny
                $nb = $Matches[1]
                $sys.PrivAccounts = (@((AdFind "(&(objectClass=user)$en$privOr)") | Select-Object -First 500 | ForEach-Object { "$(AdGet $_.DN 'sAMAccountName')" } | Where-Object { $_ -and $_ -notmatch '[{}]' } | ForEach-Object { "$nb\$_" }) -join ',')
            }

            Try-Ad 'Hasło konta krbtgt' {
                $age = 'krócej niż 180 dni'; $st = 'OK'
                foreach ($d in 1825, 730, 365, 180) { $x = AdFind "(&(objectSid=$domSid-502)(pwdLastSet<=$(FileTimeAgo $d)))"; if ($x.Count) { $age = "ponad $d dni"; $st = $(if ($d -ge 365) { 'Uwaga' } else { 'Zalecenie' }); break } }
                AdRow 'Hasło konta krbtgt' "zmienione $age temu$(if ($st -ne 'OK') { ' – zmień je dwukrotnie (odstęp ≥ 10 h); stare hasło ułatwia trwałe „złote bilety” (golden ticket)' })" $st
            }
            Try-Ad 'Delegowanie nieograniczone' {
                $c = AdFind "(&(objectCategory=computer)$(Uac 524288)(!$(Uac 8192))$en)"
                $u = AdFind "(&$usr$(Uac 524288)$en)"
                if ($c.Count -or $u.Count) { AdRow 'Delegowanie nieograniczone (poza kontrolerami domeny)' "$(if ($c.Count) { "komputery: $(Names $c)" })$(if ($c.Count -and $u.Count) { '; ' })$(if ($u.Count) { "konta użytkowników: $(Names $u)" }) – przejęcie takiego serwera daje bilety każdego, kto się z nim łączy (także kontrolerów domeny)" 'Krytyczne' }
                else { AdRow 'Delegowanie nieograniczone (poza kontrolerami domeny)' 'brak' 'OK' }
            }
            Try-Ad 'Delegowanie do kontrolerów domeny' {
                $dcs = AdFind "(&(objectCategory=computer)$(Uac 8192))"
                $parts = New-Object System.Collections.Generic.List[string]
                # klasa usługi w bilecie S4U2Proxy nie jest chroniona – delegowanie do DOWOLNEJ usługi kontrolera daje dostęp np. do cifs/ldap
                foreach ($d in $dcs) { $n = LdapEsc $d.Name; foreach ($pat in "*/$n", "*/$($n).*", "*/$($n):*") { $parts.Add("(msDS-AllowedToDelegateTo=$pat)") } }
                $parts.Add('(msDS-AllowedToDelegateTo=krbtgt/*)')
                $toDc = if ($parts.Count) { AdFind "(&(|$($parts -join ''))(!$(Uac 8192)))" } else { @() }
                $rbcd = AdFind "(&(|(&(objectCategory=computer)$(Uac 8192))(objectSid=$domSid-502))(msDS-AllowedToActOnBehalfOfOtherIdentity=*))"
                $t2a  = AdFind "(&$(Uac 16777216)(!$(Uac 67108864))$en)"   # bez RODC (0x4000000) – mają przejście protokołu z definicji
                if ($toDc.Count) { AdRow 'Delegowanie ograniczone do usług kontrolera domeny' "$(Names $toDc) – konto może podszyć się pod dowolnego użytkownika wobec kontrolera domeny" 'Krytyczne' }
                if ($rbcd.Count) { AdRow 'Delegowanie oparte na zasobach (RBCD) na kontrolerze domeny lub krbtgt' "$(Names $rbcd) – ustawione msDS-AllowedToActOnBehalfOfOtherIdentity" 'Krytyczne' }
                if ($t2a.Count) { AdRow 'Delegowanie z przejściem protokołu (dowolne uwierzytelnienie)' "$(Names $t2a) – sprawdź, do jakich usług delegują" 'Uwaga' }
                if (-not ($toDc.Count -or $rbcd.Count -or $t2a.Count)) { AdRow 'Delegowanie do kontrolerów domeny i przejście protokołu' 'brak' 'OK' }
                # RBCD na pozostałych obiektach: zwykle świadoma konfiguracja, ale także popularna technika przejęcia serwera (do przeglądu)
                $rbAll = @((AdFind '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)') | Where-Object { $d = $_.DN; -not @($rbcd | Where-Object { $_.DN -eq $d }).Count })
                if ($rbAll.Count) { AdRow 'Delegowanie oparte na zasobach (RBCD) – obiekty do przeglądu' "$(Names $rbAll) – sprawdź, komu pozwolono działać w imieniu użytkowników wobec tych serwerów" 'Info' }
            }
            Try-Ad 'Prawa replikacji (DCSync) i kontrola nad domeną' {
                $gca = [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
                $okSid = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-9', "$domSid-512", "$domSid-516", "$domSid-498", "$domSid-521", "$rootSid-498", "$rootSid-519")
                $bad = @{}; $sync = @{}
                foreach ($ace in @($dom.ObjectSecurity.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
                    if ("$($ace.AccessControlType)" -ne 'Allow' -or ([int]$ace.PropagationFlags -band 2)) { continue }   # wpis tylko dla obiektów podrzędnych (InheritOnly)
                    if (-not $rootSid -and "$($ace.IdentityReference)" -match '^S-1-5-21-\d+-\d+-\d+-(519|498)$' -and -not "$($ace.IdentityReference)".StartsWith("$domSid-")) { continue }   # SID lasu nieustalony
                    $sidv = "$($ace.IdentityReference)"
                    if ($okSid -contains $sidv) { continue }
                    $rt = [int64]$ace.ActiveDirectoryRights
                    $what = @()
                    if (($rt -band 0xF01FF) -eq 0xF01FF) { $what += 'pełna kontrola' }
                    elseif (($rt -band 0x100) -and ($ace.ObjectType -eq $gca -or $ace.ObjectType -eq [guid]::Empty)) { $what += 'replikacja haseł (DCSync)' }
                    if ($rt -band 0x40000) { $what += 'zmiana uprawnień' }
                    if ($rt -band 0x80000) { $what += 'przejęcie własności' }
                    if (-not $what.Count) { continue }
                    $acc = AccOf $sidv
                    $txt = "$acc ($((@($what) | Select-Object -Unique) -join ', '))"
                    if ($acc -match '\\(MSOL_|AAD_|Sync_|ADSyncMSA|provAgentgMSA)') { $sync[$acc] = $txt } else { $bad[$acc] = $txt }
                }
                if ($bad.Count) { AdRow 'Prawa replikacji (DCSync) i kontrola nad obiektem domeny' "$(@($bad.Values | Sort-Object) -join '; ') – podmiot spoza grup administracyjnych może pobrać skróty haseł wszystkich kont" 'Krytyczne' }
                else { AdRow 'Prawa replikacji (DCSync) i kontrola nad obiektem domeny' 'tylko domyślne grupy administracyjne i kontrolery domeny' 'OK' }
                if ($sync.Count) { AdRow 'Prawa replikacji – synchronizacja z Entra ID' "$(@($sync.Values | Sort-Object) -join '; ') – oczekiwane dla Entra Connect / Cloud Sync; chroń te serwery jak kontroler domeny" 'Info' }
            }
            Try-Ad 'Konta bez wstępnego uwierzytelniania Kerberos' {
                $a = AdFind "(&$usr$(Uac 4194304)$en)"
                $p = AdFind "(&$usr$(Uac 4194304)$en$privOr)"
                if ($a.Count) { AdRow 'Konta bez wstępnego uwierzytelniania Kerberos (AS-REP roasting)' "$(Names $a)$(if ($p.Count) { "; uprzywilejowane: $(Names $p)" }) – skrót hasła można pobrać bez logowania i łamać offline" $(if ($p.Count) { 'Krytyczne' } else { 'Uwaga' }) }
                else { AdRow 'Konta bez wstępnego uwierzytelniania Kerberos (AS-REP roasting)' 'brak' 'OK' }
            }
            Try-Ad 'Konta uprzywilejowane z SPN' {
                $p = AdFind "(&$usr(servicePrincipalName=*)$en$privOr(!(objectSid=$domSid-502)))"
                $a = AdFind "(&$usr(servicePrincipalName=*)$en(!(objectSid=$domSid-502)))"
                if ($p.Count) { AdRow 'Konta uprzywilejowane z SPN (Kerberoasting)' "$(Names $p) – każdy użytkownik domeny pobierze bilet i złamie hasło offline; użyj gMSA albo wyjmij konto z grup uprzywilejowanych" 'Krytyczne' }
                else { AdRow 'Konta uprzywilejowane z SPN (Kerberoasting)' 'brak' 'OK' }
                if ($a.Count) { AdRow 'Konta użytkowników z SPN' "$($a.Count): $(Names $a) – wymagają długich, losowych haseł (lepiej gMSA)" 'Info' }
            }
            Try-Ad 'Słabe ustawienia haseł kont' {
                $rev = AdFind "(&$usr$(Uac 128)$en)"
                $nrq = AdFind "(&$usr$(Uac 32)(!$(Uac 2048))$en)"
                $des = AdFind "(&$usr$(Uac 2097152)$en)"
                $rc4 = AdFind "(&$usr$en(msDS-SupportedEncryptionTypes=*)(!(msDS-SupportedEncryptionTypes=0))(!(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.804:=24)))"
                $pne = AdFind "(&$usr$(Uac 65536)$en$privOr)"
                $dsc = AdFind "(&$usr$en(|(description=*hasło*)(description=*haslo*)(description=*password*)(description=*pass:*)(description=*pass=*)(description=*pwd*)(info=*hasło*)(info=*password*)))"
                $upw = AdFind "(&$usr(|(userPassword=*)(unixUserPassword=*)))"
                AdRow 'Hasła zapisane odwracalnie' $(if ($rev.Count) { "$(Names $rev) – hasło można odczytać jawnym tekstem" } else { 'brak kont' }) $(if ($rev.Count) { 'Uwaga' } else { 'OK' })
                AdRow 'Konta, które mogą mieć puste hasło (PASSWD_NOTREQD)' $(if ($nrq.Count) { Names $nrq } else { 'brak kont' }) $(if ($nrq.Count) { 'Uwaga' } else { 'OK' })
                if ($des.Count) { AdRow 'Konta tylko z szyfrowaniem DES' (Names $des) 'Uwaga' }
                if ($rc4.Count) { AdRow 'Konta bez szyfrowania AES w Kerberos (tylko RC4/DES)' "$(Names $rc4) – po wymuszeniu AES (2026) przestaną działać, a RC4 ułatwia łamanie haseł" 'Uwaga' }
                if ($pne.Count) { AdRow 'Konta uprzywilejowane z hasłem bez wygasania' (Names $pne 10) 'Zalecenie' }
                if ($dsc.Count) { AdRow 'Słowo „hasło/password” w opisie konta' "$(Names $dsc) – sprawdź, czy opis nie zawiera hasła (opis może czytać każdy użytkownik domeny)" 'Uwaga' }
                if ($upw.Count) { AdRow 'Wypełniony atrybut userPassword / unixUserPassword' "$(Names $upw) – atrybut bywa czytelny dla zwykłych użytkowników" 'Uwaga' }
            }
            Try-Ad 'Wbudowane konto Administrator domeny' {
                $x = AdFind "(&(objectSid=$domSid-500)$en(pwdLastSet<=$(FileTimeAgo 365)))"
                if ($x.Count) { AdRow 'Wbudowane konto Administrator domeny' "$($x[0].Name): włączone, hasło starsze niż rok – nadaj długie hasło przechowywane w sejfie (konto awaryjne)" 'Uwaga' }
            }
            Try-Ad 'Historia SID (sIDHistory)' {
                $h = AdFind '(sIDHistory=*)'
                if ($h.Count) {
                    $hi = New-Object System.Collections.Generic.List[string]
                    foreach ($o in @($h | Select-Object -First 50)) {
                        $hv = AdGet $o.DN 'sIDHistory'
                        $hl = @(); if ($hv -is [byte[]]) { $hl = @(, $hv) } elseif ($hv) { $hl = @($hv | Where-Object { $_ }) }   # jedna wartość = tablica bajtów, kilka = tablica tablic
                        foreach ($b in $hl) {
                            $sv = SidOf $b
                            if ($sv -match '-(500|512|516|518|519)$' -or $sv -eq 'S-1-5-32-544' -or ($domSid -and $sv.StartsWith("$domSid-"))) { $hi.Add("$($o.Name) ($sv)") }
                        }
                    }
                    AdRow 'Historia SID (sIDHistory)' $(if ($hi.Count) { "uprzywilejowany albo z tej samej domeny SID w historii: $(@($hi | Select-Object -First 8) -join ', ') – typowa technika utrwalenia dostępu" } else { "$($h.Count) obiektów (pozostałość po migracji): $(Names $h 5)" }) $(if ($hi.Count) { 'Krytyczne' } else { 'Info' })
                }
            }
            Try-Ad 'Ustawienia domeny' {
                $maq = AdGet $defNC 'ms-DS-MachineAccountQuota'
                if ($null -ne $maq) { AdRow 'Dołączanie komputerów przez zwykłych użytkowników (MachineAccountQuota)' $maq $(if ([int]$maq -gt 0) { 'Zalecenie' } else { 'OK' }) }
                $mpl = [int](AdGet $defNC 'minPwdLength'); $lot = [int](AdGet $defNC 'lockoutThreshold')
                AdRow 'Minimalna długość hasła (zasady domeny)' $mpl $(if ($mpl -lt 8) { 'Uwaga' } elseif ($mpl -lt 12) { 'Zalecenie' } else { 'OK' })
                AdRow 'Blokada konta po błędnych hasłach (zasady domeny)' $(if ($lot -gt 0) { "po $lot próbach" } else { 'wyłączona – możliwe zgadywanie haseł bez ograniczeń' }) $(if ($lot -gt 0) { 'OK' } else { 'Zalecenie' })
                $dfl = AdGet $defNC 'msDS-Behavior-Version'
                $lvl = @{ 0 = '2000'; 1 = '2003 interim'; 2 = '2003'; 3 = '2008'; 4 = '2008 R2'; 5 = '2012'; 6 = '2012 R2'; 7 = '2016'; 10 = '2025' }
                if ($null -ne $dfl) { AdRow 'Poziom funkcjonalny domeny' "Windows Server $($lvl[[int]$dfl])" $(if ([int]$dfl -le 3) { 'Uwaga' } elseif ([int]$dfl -lt 6) { 'Zalecenie' } else { 'OK' }) }
                $rb = (AdList "CN=Partitions,$cfgNC" 'msDS-EnabledFeature') -join ';'
                AdRow 'Kosz Active Directory' $(if ($rb -match 'Recycle Bin Feature') { 'włączony' } else { 'wyłączony – usuniętych obiektów nie da się odtworzyć z atrybutami' }) $(if ($rb -match 'Recycle Bin Feature') { 'OK' } else { 'Zalecenie' })
                $dsh = "$(AdGet "CN=Directory Service,CN=Windows NT,CN=Services,$cfgNC" 'dSHeuristics')"
                if ($dsh.Length -ge 7 -and $dsh[6] -eq '2') { AdRow 'Anonimowe operacje LDAP (dSHeuristics)' "dozwolone ($dsh)" 'Uwaga' }
                $pre = (AdList (GroupDn '(objectSid=S-1-5-32-554)') 'member') -join ';'
                if ($pre -match 'CN=S-1-5-7,|CN=S-1-1-0,') { AdRow 'Grupa „Dostęp zgodny z systemami starszymi niż Windows 2000”' 'zawiera Logowanie anonimowe albo Wszystkich – anonimowy odczyt katalogu' 'Uwaga' }
                $pu = AdList (GroupDn "(objectSid=$domSid-525)") 'member'
                if ([int]$dfl -ge 6) { AdRow 'Grupa Użytkownicy chronieni' $(if ($pu.Count) { "$($pu.Count) członków" } else { 'pusta – konta administratorów nie korzystają z dodatkowej ochrony (bez NTLM, delegowania i zapamiętywania poświadczeń)' }) $(if ($pu.Count) { 'OK' } else { 'Zalecenie' }) }
            }
            # Kopia zapasowa AD: NTDS zapisuje zdarzenie 2089 raz dziennie dla każdej partycji bez kopii w progu „Backup Latency Threshold”
            # (domyślnie połowa czasu życia tombstone). Stan kopii jest replikowany – wystarczy dziennik jednego kontrolera (ocena raz na domenę).
            Try-Ad 'Kopia zapasowa Active Directory' {
                $bk = @(Get-WinEvent -FilterHashtable @{ LogName = 'Directory Service'; Id = 2089; StartTime = $since } -MaxEvents 100 -ErrorAction SilentlyContinue)
                $bkp = @($bk | ForEach-Object { if ("$($_.Message)" -match '\b(?:CN|DC)=[^\s,]+(?:,(?:CN|DC)=[^\s,]+)*') { $Matches[0] } } | Select-Object -Unique)
                AdRow 'Kopia zapasowa Active Directory (zdarzenie 2089)' $(if ($bk.Count) { "brak kopii zapasowej w progu opóźnienia$(if ($bkp.Count) { ", partycje: $(@($bkp | Select-Object -First 5) -join '; ')" }) (ostatnio $(D $bk[0].TimeCreated)) – bez aktualnej kopii stanu systemu kontrolera nie da się odtworzyć domeny po awarii lub ataku" } else { "brak ostrzeżeń z $Days dni" }) $(if ($bk.Count) { 'Uwaga' } else { 'OK' })
            }
            Try-Ad 'Zaufania' {
                foreach ($t in (AdFind '(objectClass=trustedDomain)' "CN=System,$defNC")) {
                    $ta = [int](AdGet $t.DN 'trustAttributes'); $td = [int](AdGet $t.DN 'trustDirection'); $tp = "$(AdGet $t.DN 'trustPartner')"
                    if ($ta -band 0x20) { continue }   # w obrębie lasu
                    $dir = switch ($td) { 1 { 'przychodzące' } 2 { 'wychodzące' } 3 { 'dwukierunkowe' } default { "$td" } }
                    $kind = if ($ta -band 0x8) { 'lasu' } else { 'zewnętrzne' }
                    $risk = @()
                    if (($td -band 2) -and -not ($ta -band 0x8) -and -not ($ta -band 0x4)) { $risk += 'filtrowanie SID wyłączone' }
                    if (($td -band 2) -and ($ta -band 0x8) -and ($ta -band 0x40)) { $risk += 'historia SID dozwolona' }
                    if ($ta -band 0x800) { $risk += 'delegowanie biletów TGT przez zaufanie' }
                    AdRow "Zaufanie z $tp" "$kind, $dir$(if ($risk.Count) { " – $($risk -join ', ') (konta zaufanej domeny mogą podszyć się pod administratorów tej domeny)" })" $(if ($risk.Count) { 'Uwaga' } else { 'Info' })
                }
            }
            Try-Ad 'LAPS' {
                $sch = AdFind '(|(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime)(lDAPDisplayName=msLAPS-PasswordExpirationTime))' $schNC 'OneLevel'
                $attrs = @(); foreach ($a in $sch) { if ($a.Name -match 'AdmPwd') { $attrs += 'ms-Mcs-AdmPwdExpirationTime' } else { $attrs += 'msLAPS-PasswordExpirationTime' } }
                $srvF = "(objectCategory=computer)(operatingSystem=Windows*Server*)(!$(Uac 8192))(!$(Uac 67108864))(!(servicePrincipalName=MSClusterVirtualServer/*))$en"
                if (-not $attrs.Count) { AdRow 'LAPS – hasła lokalnych administratorów serwerów' 'schemat bez atrybutów LAPS – LAPS niewdrożony; to samo hasło administratora na wielu serwerach ułatwia ruch boczny' 'Zalecenie' }
                else {
                    $all  = AdFind "(&$srvF)"
                    $has  = AdFind "(&$srvF(|$(@($attrs | ForEach-Object { "($_=*)" }) -join '')))"
                    # po migracji ze starego LAPS na Windows LAPS stary atrybut zostaje z dawną datą – „nie rotuje” tylko, gdy żaden nie jest aktualny
                    $old7 = FileTimeAgo 7
                    $stale = AdFind "(&$srvF(lastLogonTimestamp>=$(FileTimeAgo 14))(|$(@($attrs | ForEach-Object { "($_=*)" }) -join ''))$(@($attrs | ForEach-Object { "(!($_>=$old7))" }) -join ''))"
                    $hasN = @{}; foreach ($h in $has) { $hasN[$h.DN] = 1 }
                    $miss = @($all | Where-Object { -not $hasN.ContainsKey($_.DN) })
                    $pct = if ($all.Count) { [math]::Round(100 * $has.Count / $all.Count) } else { 100 }
                    AdRow 'LAPS – pokrycie serwerów' "$($has.Count) z $($all.Count) serwerów ($pct%)$(if ($miss.Count) { "; bez LAPS: $(Names $miss 8)" })" $(if ($pct -lt 80) { 'Uwaga' } elseif ($miss.Count) { 'Zalecenie' } else { 'OK' })
                    if ($stale.Count) { AdRow 'LAPS – hasło nie jest zmieniane' "$(Names $stale 8) – działające serwery z hasłem po terminie ważności (agent LAPS nie działa albo nie ma uprawnień)" 'Uwaga' }
                }
            }
            Try-Ad 'Nieaktywne konta komputerów' {
                $st = AdFind "(&(objectCategory=computer)$en(lastLogonTimestamp<=$cut90)(!$(Uac 8192)))"
                if ($st.Count) { AdRow 'Nieaktywne konta komputerów (90 dni)' "$($st.Count): $(Names $st 6) – wyłącz albo usuń" 'Info' }
            }

            # SYSVOL (pliki lokalne kontrolera): hasła w preferencjach zasad grupy (cpassword – klucz jest publiczny) i w skryptach
            Try-Ad 'SYSVOL' {
                $svRoot = "$(RegV 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SysVol')"
                if (-not $svRoot) { $svRoot = Join-Path $env:SystemRoot 'SYSVOL\sysvol' }
                $base = Join-Path $svRoot $dnsDom
                if (-not (Test-Path -LiteralPath $base)) { AdRow 'SYSVOL – hasła w plikach' "nie znaleziono folderu $base" 'Info'; return }
                # najpierw scripts (NETLOGON – najczęstsze miejsce haseł), potem Policies; z plików .ini tylko scripts.ini / psscripts.ini (parametry skryptów)
                $files = @(@(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue | Sort-Object { $_.Name -ne 'scripts' }) | ForEach-Object { if ($_.PSIsContainer) { Get-ChildItem -LiteralPath $_.FullName -Recurse -ErrorAction SilentlyContinue } else { $_ } } | Where-Object { -not $_.PSIsContainer -and $_.Length -lt 2MB -and ($_.Extension -match '^\.(xml|bat|cmd|vbs|ps1|kix)$' -or $_.Name -match '^(ps)?scripts\.ini$') } | Select-Object -First 5000)
                $gpp = New-Object System.Collections.Generic.List[string]; $scr = New-Object System.Collections.Generic.List[string]; $alp = New-Object System.Collections.Generic.List[string]
                foreach ($f in $files) {
                    $t = ''; try { $t = [IO.File]::ReadAllText($f.FullName) } catch { continue }
                    $rel = $f.FullName.Substring($base.Length).TrimStart('\')
                    # Registry.xml: wartość DefaultPassword (autologowanie Winlogon) zapisana jawnym tekstem w atrybucie value
                    if ($f.Extension -eq '.xml') { if ($t -match 'cpassword="[^"]+"') { $gpp.Add($rel) }; if ($t -match '(?i)<(?=[^>]*\sname="DefaultPassword")(?=[^>]*\svalue="[^"]+")') { $alp.Add($rel) } }
                    elseif ($f.Extension -match '^\.(bat|cmd|vbs|ps1|kix|ini)$' -and $t -match '(?im)(\bnet\s+use\b[^\r\n]*\s/user:\S+|^\s*\d+Parameters\s*=[^\r\n]*/user:\S+|\bpassword\s*[=:]\s*(?!(Read-Host|Get-|Import-|ConvertTo-|ConvertFrom-|New-Object|InputBox)\b)["'']?[^\s"''%$(]{4,}|-AsPlainText\b)') { $scr.Add($rel) }
                }
                # limit 5000 plików: brak znalezisk nie oznacza „OK”, gdy części plików nie przejrzano
                AdRow 'SYSVOL – hasła w preferencjach zasad grupy (cpassword)' $(if ($gpp.Count) { "$($gpp.Count) plików: $(@($gpp | Select-Object -First 5) -join ', ') – hasło odszyfruje każdy użytkownik domeny; usuń preferencję i zmień hasło" } elseif ($files.Count -ge 5000) { "brak w sprawdzonych plikach – sprawdzono tylko pierwsze $($files.Count) plików (limit), pozostałych nie przejrzano" } else { "brak (sprawdzono $($files.Count) plików)" }) $(if ($gpp.Count) { 'Krytyczne' } elseif ($files.Count -ge 5000) { 'Info' } else { 'OK' })
                if ($alp.Count) { AdRow 'SYSVOL – hasło autologowania w preferencjach rejestru (DefaultPassword)' "$($alp.Count) plików: $(@($alp | Select-Object -First 5) -join ', ') – hasło zapisane jawnym tekstem czyta każdy użytkownik domeny; usuń preferencję i zmień hasło" 'Krytyczne' }
                if ($scr.Count) { AdRow 'SYSVOL – możliwe hasła w skryptach' "$(@($scr | Select-Object -First 6) -join ', ')$(if ($scr.Count -gt 6) { " (+$($scr.Count - 6))" }) – skrypty czyta każdy użytkownik domeny" 'Uwaga' }
                # Zasady haseł (szyfrowanie odwracalne, złożoność): obowiązujące na kontrolerze = zasady domeny z wygrywającego GPO
                # (secedit /export do pliku tymczasowego, usuwanego od razu); gdy się nie uda – Default Domain Policy z SYSVOL
                $tx = ''; $src = 'zasady domeny'
                $tmp = Join-Path $env:TEMP ("sr_sec_{0}.inf" -f [guid]::NewGuid().ToString('N'))
                try { & "$env:SystemRoot\System32\secedit.exe" /export /cfg $tmp /areas SECURITYPOLICY /quiet 2>$null | Out-Null; if (Test-Path -LiteralPath $tmp) { $tx = [IO.File]::ReadAllText($tmp) } } catch { } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
                if ($tx -notmatch '(?im)^\s*PasswordComplexity\s*=') {
                    $inf = Join-Path $base 'Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
                    if (Test-Path -LiteralPath $inf) { $tx = [IO.File]::ReadAllText($inf); $src = 'Default Domain Policy' }
                }
                if ($tx -match '(?im)^\s*ClearTextPassword\s*=\s*1') { AdRow 'Zasady domeny – hasła zapisywane odwracalnie' "włączone ($src, ClearTextPassword = 1)" 'Krytyczne' }
                if ($tx -match '(?im)^\s*PasswordComplexity\s*=\s*0') { AdRow 'Zasady domeny – złożoność haseł' "wyłączona ($src)" 'Uwaga' }
            }
            if ($adState.Cut) { AdRow 'Active Directory – limit czasu' 'część sprawdzeń pominięto (limit 90 s – bardzo duża domena albo wolny katalog)' 'Info' }
        })
    }

    # ── Ekspozycja: reguły zapory wpuszczające porty wrażliwe (lista portów przychodzi ze stacji: $Config.ExposedPorts) ──
    $exposure = @(S 'Exposure' 'Ekspozycja' {
        $ports = @($ExposedPorts | ForEach-Object { "$_" })
        $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow)
        # Rozrost reguł zapory (np. RDS: reguły aplikacji dopisywane przy każdym logowaniu użytkownika) – filtry wszystkich reguł to minuty
        # i setki MB pamięci sesji (serwer przekraczał limit czasu); sekcja niezebrana, żeby porównanie nie pokazało usuniętych reguł
        if ($rules.Count -gt 20000) { $failedKeys.Add('Exposure'); $errs.Add("Ekspozycja: $($rules.Count) włączonych reguł przychodzących zapory – pominięto analizę (rozrost reguł spowalnia też logowanie; na hostach RDS: DeleteUserAppContainersOnLogoff)"); return }
        $pf = @{};  foreach ($x in @(Get-NetFirewallPortFilter -PolicyStore ActiveStore -All)) { $pf[$x.InstanceID] = $x }
        $af = @{};  foreach ($x in @(Get-NetFirewallAddressFilter -PolicyStore ActiveStore -All)) { $af[$x.InstanceID] = $x }
        $apf = @{}; foreach ($x in @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -All)) { $apf[$x.InstanceID] = $x }
        foreach ($r in $rules) {
            $p = $pf[$r.InstanceID]; if (-not $p) { continue }
            $lp   = @($p.LocalPort | ForEach-Object { "$_" })
            $prog = "$($apf[$r.InstanceID].Program)"
            $hit  = @($lp | Where-Object { $ports -contains $_ })
            foreach ($rg in @($lp | Where-Object { $_ -match '^\d+-\d+$' })) { $lo, $hi = $rg.Split('-'); $hit += @($ports | Where-Object { [int]$_ -ge [int]$lo -and [int]$_ -le [int]$hi }) }
            if ($lp -contains 'RPCEPMap' -and $ports -contains '135') { $hit += '135' }
            # reguły aplikacji Sklepu (AppContainer) mają Program=Any, ale dotyczą tylko danego pakietu – pomijamy je
            $allPorts = ($lp -contains 'Any' -and ($prog -eq 'Any' -or -not $prog) -and "$($p.Protocol)" -in 'Any', 'TCP' -and -not "$($apf[$r.InstanceID].Package)")
            if (-not ($hit.Count -or $allPorts)) { continue }
            $ra = @($af[$r.InstanceID].RemoteAddress | ForEach-Object { "$_" })
            $anyAddr = ($ra -contains 'Any' -or $ra -contains 'Internet')
            $prof = [int]$r.Profile
            [pscustomobject]@{
                Rule = $r.DisplayName; Ports = $(if ($allPorts) { 'wszystkie' } else { (@($hit | Sort-Object -Unique) -join ', ') }); Protocol = "$($p.Protocol)"
                Profiles = "$($r.Profile)"; RemoteAddress = ($ra -join ', '); Program = $prog
                Public = $(if (($prof -eq 0 -or ($prof -band 4)) -and $anyAddr) { 'Tak' } else { '' })
            }
        }
    })

    # ── Mechanizmy trwałości: subskrypcje WMI i wykluczenia Defendera ──
    $persistence = @(S 'Persistence' 'Trwałość' {
        foreach ($f in @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction SilentlyContinue)) {
            [pscustomobject]@{ Type = 'WMI – filtr zdarzeń'; Name = "$($f.Name)"; Detail = "$($f.Query)" }
        }
        foreach ($c in @(Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue)) {
            $cls = $c.CimClass.CimClassName
            $det = switch ($cls) {
                'CommandLineEventConsumer'  { Hide-Secret ("$($c.CommandLineTemplate) $($c.ExecutablePath)".Trim()) }
                'ActiveScriptEventConsumer' { if ($c.ScriptFileName) { "$($c.ScriptFileName)" } else { Short (Hide-Secret "$($c.ScriptText)") 300 } }
                default                     { '' }
            }
            [pscustomobject]@{ Type = "WMI – konsument ($cls)"; Name = "$($c.Name)"; Detail = "$det" }
        }
        foreach ($b in @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue)) {
            [pscustomobject]@{ Type = 'WMI – powiązanie'; Name = "$($b.Filter.Name) -> $($b.Consumer.Name)"; Detail = '' }
        }
        if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
            $mpp = $null; try { $mpp = Get-MpPreference -ErrorAction Stop } catch {}
            if ($mpp) {
                $exl = @(@{ V = $mpp.ExclusionPath; T = 'ścieżka' }, @{ V = $mpp.ExclusionProcess; T = 'proces' }, @{ V = $mpp.ExclusionExtension; T = 'rozszerzenie' }, @{ V = $mpp.ExclusionIpAddress; T = 'adres IP' })
                foreach ($pair in $exl) {
                    foreach ($x in @($pair.V)) { if ($x -and "$x" -notlike 'N/A*') { [pscustomobject]@{ Type = "Defender – wykluczenie ($($pair.T))"; Name = "$x"; Detail = '' } } }
                }
            }
        }
    })

    # ── Sesje użytkowników ──
    $sessions = @(S 'Sessions' 'Sesje' {
        $out = & { $ErrorActionPreference = 'SilentlyContinue'; quser.exe 2>$null }
        @($out) | Select-Object -Skip 1 | ForEach-Object {
            $c = (("$_" -replace '^>', ' ').Trim()) -split '\s{2,}'
            if ($c.Count -ge 6) { [pscustomobject]@{ User = $c[0]; Session = $c[1]; Id = $c[2]; State = $c[3]; Idle = $c[4]; LogonTime = $c[5] } }
            elseif ($c.Count -eq 5) { [pscustomobject]@{ User = $c[0]; Session = ''; Id = $c[1]; State = $c[2]; Idle = $c[3]; LogonTime = $c[4] } }
        }
    })

    # PS 5.1: @(List[object]) wewnątrz literału [pscustomobject]@{} rzuca "Argument types do not match" – konwersja wcześniej
    $hardening = [object[]]$hard.ToArray()
    $sys.CollectedUtc = [DateTime]::UtcNow.ToString('o')   # do wyliczenia różnicy czasu względem stacji skanującej
    $errList   = [string[]]$errs.ToArray()
    [pscustomobject]@{
        System         = [pscustomobject]$sys
        Hardware       = $hardware
        Hardening      = $hardening
        Disks          = $disks
        Network        = $network
        Listening      = $listening
        Connections    = $connections
        Services       = $services
        Tasks          = $tasks
        Events         = $events
        Restarts       = $restarts
        SecurityEvents = $secEvents
        Software       = $software
        Updates        = $updates
        Admins         = $admins
        LocalUsers     = $localUsers
        Shares         = $shares
        Autostart      = $autostart
        Certificates   = $certs
        Folders        = $folderRows
        HyperV         = $hyperv
        Checkpoints    = $checkpoints
        Sessions       = $sessions
        EventLogs      = $eventLogs
        AuditPolicy    = $auditPolicy
        Crashes        = $crashes
        Backup         = $backups
        AppRoles       = $appRoles
        DiskHealth     = $diskHealth
        DomainController = $dcRows
        ADSecurity     = $adSec
        Exposure       = $exposure
        Persistence    = $persistence
        VMStorage      = $vmStorage
        Downtime       = $downtime
        Cluster        = [object[]]@($clusterRows)
        Timings        = [object[]]@($timings.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { [pscustomobject]@{ Section = $_.Key; Sec = $_.Value } })
        Skipped        = [string[]]@($SkipSections | Where-Object { $_ })
        Failed         = [string[]]@($failedKeys | Select-Object -Unique)
        Truncated      = [string[]]$truncated.ToArray()
        Errors         = $errList
        Days           = $Days
        DurationSec    = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        CollectorVersion = 3   # zmiana formatu wierszy porównywanych sekcji = nowy numer (stacja nie porównuje migawek różnych wersji)
    } | ConvertTo-Json -Depth 4 -Compress
    # Czas serwera PO serializacji – stacja liczy różnicę zegarów bez czasu budowania JSON (przy dużych serwerach to sekundy)
    '@@SRTIME@@' + [DateTime]::UtcNow.ToString('o')
    } catch {
        $ii = $_.InvocationInfo
        [pscustomobject]@{ Fatal = "$($_.Exception.Message) [linia $($ii.ScriptLineNumber): $("$($ii.Line)".Trim())]" } | ConvertTo-Json -Compress
    }
}
#endregion

#region ── Weryfikacja stanu: lekki skrypt uruchamiany zdalnie (kilka sekund na serwer) ─────────
# Osobny od kolektora: tylko bieżący stan (usługi, zdarzenia z 1 h i 24 h, obciążenie, dyski, role), bez migawek i porównań. Wyłącznie odczyt,
# zgodny z PowerShell 4.0, bez treści uznawanych przez PowerShell za podejrzane (kontrola CI: Content – także w komentarzach). Każdy blok
# w osobnym try: błąd jednego sprawdzenia trafia do Errors, a wynik (jeden obiekt JSON) wraca zawsze; za nim znacznik czasu serwera (różnica zegarów).
$HealthCollector = {
    param([int]$MaxEvents = 5000, [int]$CertDays = 14)
    $ProgressPreference = 'SilentlyContinue'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $now = Get-Date
    $errs = New-Object System.Collections.Generic.List[string]
    $r = [ordered]@{ HealthVersion = 1; ComputerName = "$env:COMPUTERNAME" }
    function E([string]$Name, $Er) { $errs.Add("$Name`: $($Er.Exception.Message)") }
    function Short([string]$s, [int]$n) { $s = "$s" -replace '\s+', ' '; if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s.Trim() } }
    function D($dt) { if ($dt) { try { ([datetime]$dt).ToString('yyyy-MM-dd HH:mm') } catch { "$dt" } } else { '' } }
    function Msg($e) { try { "$($e.FormatDescription())" } catch { '' } }
    # Zdarzenia wprost przez EventLogReader, od najnowszych, bez formatowania treści (jak EvRead w kolektorze). Filtr XPath tylko po poziomie
    # (i ID), bez czasu: z filtrem czasu czytnik przeszukuje cały dziennik, gdy w oknie jest mniej niż $Max zdarzeń (powiększone dzienniki
    # kontrolerów domeny – dziesiątki sekund); odczyt kończy pierwszy rekord starszy niż $Since. Brak dziennika: wyjątek już w konstruktorze czytnika
    function Open-Ev([string]$Log, [string]$XPath) {
        $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery -ArgumentList $Log, ([System.Diagnostics.Eventing.Reader.PathType]::LogName), $XPath
        $q.ReverseDirection = $true
        New-Object System.Diagnostics.Eventing.Reader.EventLogReader -ArgumentList $q
    }
    function Read-Ev([string]$Log, [string]$XPath, [int]$Max, [datetime]$Since) {
        $rd = Open-Ev $Log $XPath
        $n = 0
        try { while ($n -lt $Max) { $e = $rd.ReadEvent(); if (-not $e) { break }; if ($e.TimeCreated -and $e.TimeCreated -lt $Since) { break }; $e; $n++ } } finally { $rd.Dispose() }
    }
    try {
    # Usługi: jedno zapytanie – od niego zależy też, które moduły ładujemy (przed ErrorActionPreference = 'Stop', jak w kolektorze)
    $svc = @(); $byName = @{}; $svcOk = $false
    try { $svc = @(Get-CimInstance Win32_Service -OperationTimeoutSec 20 -ErrorAction Stop); foreach ($s in $svc) { $byName["$($s.Name)"] = $s }; $svcOk = $true } catch { E 'Usługi' $_ }
    $running = { param($n) $s = $byName[$n]; [bool]($s -and "$($s.State)" -eq 'Running') }
    foreach ($m in 'Storage', 'NetAdapter', 'NetTCPIP') { Import-Module $m -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null }
    if ($byName['vmms']) { Import-Module Hyper-V -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null }
    if (& $running 'ClusSvc') { Import-Module FailoverClusters -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null }
    if (& $running 'W3SVC') { Import-Module WebAdministration -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null }
    # moduł ActiveDirectory bez dysku AD: (jego utworzenie łączy się z usługami sieci Web AD i trwa kilka sekund)
    if ($byName['NTDS']) { $env:ADPS_LoadDefaultDrive = '0'; Import-Module ActiveDirectory -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null }
    $ErrorActionPreference = 'Stop'

    # ── System: uptime, pamięć, rola w domenie ──
    try {
        $os = Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15
        $cs = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 15
        $r.OS = "$($os.Caption)".Trim(); $r.Build = "$($os.Version)"; $r.Model = "$($cs.Manufacturer) $($cs.Model)".Trim()
        $r.LastBoot = D $os.LastBootUpTime
        $r.UptimeHours = [math]::Round(($now - $os.LastBootUpTime).TotalHours, 1)
        $r.RamGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1); $r.RamFreeGB = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
        if ($os.TotalVisibleMemorySize) { $r.RamPct = [int](100 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize * 100) }
        if ($os.TotalVirtualMemorySize) { $r.CommitPct = [int](100 - $os.FreeVirtualMemory / $os.TotalVirtualMemorySize * 100) }
        $r.Domain = "$($cs.Domain)"; $r.DomainRoleId = [int]$cs.DomainRole; $r.IsDC = ([int]$cs.DomainRole -ge 4)
        $r.LogicalCpus = [int]$cs.NumberOfLogicalProcessors
    } catch { E 'System' $_ }
    $r.PSVersion = "$($PSVersionTable.PSVersion)"

    # ── CPU: średnia z 3 pomiarów co ok. 1 s (licznik _Total – pierwszy odczyt bywa zerowy); procesy: różnica czasu procesora
    #    z Get-Process w tym samym okresie (szybciej niż klasa wydajności procesów WMI i bez zależności od liczników wydajności) ──
    $p0 = @{}; $t0 = $sw.Elapsed
    try { foreach ($p in @(Get-Process)) { if ($p.Id) { try { $p0[[int]$p.Id] = $p.TotalProcessorTime.Ticks } catch { } } } } catch { E 'Procesy' $_ }
    $cq = "SELECT PercentProcessorTime FROM Win32_PerfFormattedData_PerfOS_Processor WHERE Name='_Total'"
    try {
        [void](Get-CimInstance -Query $cq -OperationTimeoutSec 15)
        $smp = New-Object System.Collections.Generic.List[int]
        for ($i = 0; $i -lt 3; $i++) { Start-Sleep -Milliseconds 1000; $smp.Add([int](@(Get-CimInstance -Query $cq -OperationTimeoutSec 15)[0].PercentProcessorTime)) }
        $r.CpuSamples = $smp.ToArray(); $r.CpuPct = [int][math]::Round(($smp | Measure-Object -Average).Average)
    } catch {
        # liczniki wydajności uszkodzone albo wyłączone: chwilowe obciążenie z Win32_Processor
        $ce = $_
        try { Start-Sleep -Milliseconds 1000; $r.CpuPct = [int](@(Get-CimInstance Win32_Processor -OperationTimeoutSec 15) | Measure-Object LoadPercentage -Average).Average; $r.CpuSource = 'Win32_Processor' } catch { E 'CPU' $ce }
    }
    try {
        $el = [double]($sw.Elapsed - $t0).Ticks; $nc = [Math]::Max(1, [int]$r.LogicalCpus)
        $pl = @(foreach ($p in @(Get-Process)) {
            if (-not $p.Id) { continue }
            $c = $null
            if ($el -gt 0 -and $p0.ContainsKey([int]$p.Id)) { try { $c = [math]::Round(($p.TotalProcessorTime.Ticks - $p0[[int]$p.Id]) / $el / $nc * 100, 1) } catch { } }
            [pscustomobject]@{ Name = "$($p.ProcessName)"; Pid = [int]$p.Id; Cpu = $c; MB = [math]::Round([double]$p.WorkingSet64 / 1MB) }
        })
        $r.TopCpu = @($pl | Where-Object { $null -ne $_.Cpu } | Sort-Object Cpu -Descending | Select-Object -First 3)
        $r.TopMem = @($pl | Sort-Object MB -Descending | Select-Object -First 3)
    } catch { E 'Procesy' $_ }

    # ── Wolumeny lokalne (litery i punkty montowania; wolumeny CSV – niżej, raportuje je właściciel) ──
    $vols = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($v in @(Get-CimInstance Win32_Volume -Filter 'DriveType=3' -OperationTimeoutSec 15)) {
            if (-not $v.Name -or -not $v.Capacity -or "$($v.Name)" -like '\\?\*' -or "$($v.FileSystem)" -eq 'CSVFS') { continue }
            $vols.Add([pscustomobject]@{ Drive = "$($v.Name)".TrimEnd('\'); Label = "$($v.Label)"; SizeGB = [math]::Round($v.Capacity / 1GB, 1); FreeGB = [math]::Round($v.FreeSpace / 1GB, 1); FreePct = [math]::Round($v.FreeSpace / $v.Capacity * 100, 1); Csv = $false })
        }
    } catch { E 'Dyski' $_ }

    # ── Usługi automatyczne niedziałające (filtr pomijanych usług, start wyzwalany zdarzeniem i kody wyjścia – na stacji); bez listy usług – brak wyniku, nie zero ──
    if ($svcOk) { try {
        $r.AutoStopped = @(foreach ($s in $svc) {
            if ("$($s.StartMode)" -ne 'Auto' -or "$($s.State)" -eq 'Running') { continue }
            # opóźniony start: właściwość DelayedAutoStart ma Win32_Service od Windows Server 2016 – wcześniej wartość DelayedAutostart w kluczu usługi (odczyt)
            $dly = $s.DelayedAutoStart
            if ($null -eq $dly) { $dly = $false; try { $v = (Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)").GetValue('DelayedAutostart'); $dly = ($null -ne $v -and [int64]$v -eq 1) } catch { } }
            [pscustomobject]@{
                Name = "$($s.Name)"; DisplayName = "$($s.DisplayName)"; State = "$($s.State)"; Delayed = [bool]$dly
                ExitCode = $(if ([int64]$s.ExitCode -eq 1066 -and $s.ServiceSpecificExitCode) { "1066/$($s.ServiceSpecificExitCode)" } else { "$($s.ExitCode)" })
                Trigger = [bool](Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\TriggerInfo")
            }
        })
    } catch { E 'Usługi automatyczne' $_ } }

    # ── Kluczowe usługi ról (tylko obecne na serwerze i niewyłączone); Sev: crit – zatrzymana to problem krytyczny, warn – ostrzeżenie ──
    if ($svcOk) { try {
        $key = New-Object System.Collections.Generic.List[object]
        function K([string]$Role, [string]$Name, [string]$Sev = 'crit', [switch]$AutoOnly) {
            $s = $byName[$Name]
            if (-not $s -or "$($s.StartMode)" -eq 'Disabled' -or ($AutoOnly -and "$($s.StartMode)" -ne 'Auto')) { return }
            $key.Add([pscustomobject]@{ Role = $Role; Name = "$($s.Name)"; DisplayName = "$($s.DisplayName)"; State = "$($s.State)"; StartMode = "$($s.StartMode)"; Sev = $Sev })
        }
        if ($r.IsDC -or $byName['NTDS']) {
            # replikacja SYSVOL: NtFrs tylko, gdy działa albo nie ma (włączonej) usługi DFSR – po migracji do DFSR (2012 R2, 2016) usługa NtFrs zostaje,
            # zatrzymana; w innym razie DFSR (jak w analizie skanu: SYSVOL na FRS, gdy działa NtFrs)
            $ds = $byName['DFSR']; $frs = (& $running 'NtFrs') -or -not $ds -or "$($ds.StartMode)" -eq 'Disabled'
            foreach ($n in 'NTDS', 'Netlogon', 'Kdc', $(if ($frs) { 'NtFrs' } else { 'DFSR' }), 'W32Time') { K 'AD DS' $n }; K 'AD DS' 'ADWS' 'warn'
        }
        K 'DNS' 'DNS'
        # WAS ma zwykle start ręczny i rusza jako zależność W3SVC – oceniana tylko przy W3SVC uruchamianej automatycznie
        K 'IIS' 'W3SVC'; if ("$($byName['W3SVC'].StartMode)" -eq 'Auto') { K 'IIS' 'WAS' }
        foreach ($s in @($svc | Where-Object { "$($_.Name)" -eq 'MSSQLSERVER' -or "$($_.Name)" -like 'MSSQL$*' } | Sort-Object Name)) {
            K 'SQL Server' "$($s.Name)" 'crit' -AutoOnly
            K 'SQL Server' $(if ("$($s.Name)" -eq 'MSSQLSERVER') { 'SQLSERVERAGENT' } else { 'SQLAgent$' + "$($s.Name)".Substring(6) }) 'warn' -AutoOnly
        }
        K 'DHCP' 'DHCPServer'
        K 'Hyper-V' 'vmms'
        K 'Klaster' 'ClusSvc' 'crit' -AutoOnly
        K 'AD CS' 'CertSvc' 'crit' -AutoOnly
        K 'WSUS' 'WsusService' 'warn' -AutoOnly
        # serwer wydruku: udostępnione drukarki (atrybut 0x8 w rejestrze bufora – odczyt bez działającej usługi Spooler)
        $shared = 0
        try { foreach ($pk in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers' -ErrorAction Stop)) { $a = $pk.GetValue('Attributes'); if ($null -ne $a -and ([int64]$a -band 8)) { $shared++ } } } catch { }
        $r.SharedPrinters = $shared
        if ($shared) { K 'Serwer wydruku' 'Spooler' }
        K 'Zarządzanie' 'WinRM'
        $r.KeyServices = $key.ToArray()
        $r.Roles = [string[]]@($key | Where-Object { $_.Role -ne 'Zarządzanie' } | ForEach-Object { $_.Role } | Select-Object -Unique)
    } catch { E 'Kluczowe usługi' $_ } }

    # ── Oczekujący restart (te same klucze co kolektor) i oczekujące operacje na plikach (PendingFileRenameOperations) ──
    try {
        $pr = @()
        if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pr += 'CBS' }
        if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pr += 'Windows Update' }
        $a = "$((Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName').GetValue('ComputerName'))"
        $b = "$((Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName').GetValue('ComputerName'))"
        if ($a -and $b -and $a -ne $b) { $pr += 'zmiana nazwy komputera' }
        $r.PendingReboot = [string[]]$pr
        $pf = (Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').GetValue('PendingFileRenameOperations')
        $r.PendingFileRename = @($pf | Where-Object { "$_".Trim() }).Count
    } catch { E 'Oczekujący restart' $_ }

    # ── Zdarzenia System i Application z 24 h: jedno zapytanie XPath na dziennik (poziomy 1–3), od najnowszych do pierwszego starszego niż doba, z limitem; treść formatowana
    #    tylko dla przykładów. Alarmy (tylko System): dysk, NTFS, WHEA, nieoczekiwane wyłączenie, BSOD, awarie usług ──
    $alarmIds = @{ 'disk' = @(7, 51, 153); 'ntfs' = @(55, 98, 137); 'microsoft-windows-ntfs' = @(55, 98, 137); 'microsoft-windows-whea-logger' = @(17, 18, 19, 47)
                   'microsoft-windows-kernel-power' = @(41); 'eventlog' = @(6008); 'microsoft-windows-wer-systemerrorreporting' = @(1001); 'bugcheck' = @(1001); 'service control manager' = @(7031, 7034) }
    $alarm = @{}
    function AddAlarm($e) {
        $p = "$($e.ProviderName)"; $id = [int]$e.Id; $ai = $alarmIds[$p.ToLowerInvariant()]
        if (-not $ai -or $ai -notcontains $id) { return }
        $k = "$p|$id"; $g = $alarm[$k]
        if (-not $g) { $g = @{ Source = $p; Id = $id; N = 0; Last = $e.TimeCreated; Rec = $e }; $alarm[$k] = $g }
        $g.N++
    }
    $since1 = $now.AddHours(-1); $since24 = $now.AddHours(-24)
    $xp = '*[System[(Level=1 or Level=2 or Level=3)]]'
    $logs = New-Object System.Collections.Generic.List[object]
    $sysCapped = $false
    foreach ($lg in 'System', 'Application') {
        try {
            $c = @{ C1 = 0; E1 = 0; W1 = 0; C24 = 0; E24 = 0; W24 = 0 }; $grp = @{}; $n = 0; $oldest = $null
            foreach ($e in @(Read-Ev $lg $xp $MaxEvents $since24)) {
                $n++; $t = $e.TimeCreated; $lv = [int]$e.Level; $h1 = ($t -ge $since1); $oldest = $t
                if ($lv -le 1) { $c.C24++; if ($h1) { $c.C1++ } } elseif ($lv -eq 2) { $c.E24++; if ($h1) { $c.E1++ } } else { $c.W24++; if ($h1) { $c.W1++ } }
                $k = "$($e.ProviderName)|$($e.Id)"; $g = $grp[$k]
                if (-not $g) { $g = @{ Source = "$($e.ProviderName)"; Id = [int]$e.Id; N = 0; Lv = $lv; Last = $t; Rec = $e }; $grp[$k] = $g }
                $g.N++; if ($lv -lt $g.Lv) { $g.Lv = $lv }
                if ($lg -eq 'System') { AddAlarm $e }
            }
            $capped = ($n -ge $MaxEvents)
            if ($lg -eq 'System') { $sysCapped = $capped }
            # trzy najczęstsze źródła i do trzech źródeł zdarzeń krytycznych spoza nich (ustalenie o zdarzeniach krytycznych odsyła do szczegółów)
            $srt = @($grp.Values | Sort-Object @{ e = { $_.N }; Descending = $true }, @{ e = { $_.Lv } })
            $top = @(@($srt | Select-Object -First 3) + @($srt | Select-Object -Skip 3 | Where-Object { $_.Lv -le 1 } | Select-Object -First 3) | ForEach-Object { [pscustomobject]@{ Source = $_.Source; Id = $_.Id; Count = $_.N; Level = $_.Lv; Last = (D $_.Last); Message = (Short (Msg $_.Rec) 220) } })
            $logs.Add([pscustomobject]@{ Log = $lg; C1 = $c.C1; E1 = $c.E1; W1 = $c.W1; C24 = $c.C24; E24 = $c.E24; W24 = $c.W24; Read = $n; Capped = $capped
                                         Oldest = (D $oldest); CoveredHours = $(if ($capped -and $oldest) { [math]::Round(($now - $oldest).TotalHours, 1) } else { 24 }); Top = $top })
        } catch { E "Zdarzenia ($lg)" $_ }
    }
    $r.Events = $logs.ToArray()
    # limit osiągnięty w System: zdarzenia alarmowe osobnym, wąskim zapytaniem z całej doby (inaczej zalew ostrzeżeń mógłby je ukryć)
    if ($sysCapped) {
        try {
            $ids = (@($alarmIds.Values | ForEach-Object { $_ } | Sort-Object -Unique | ForEach-Object { "EventID=$_" }) -join ' or ')
            $alarm = @{}
            foreach ($e in @(Read-Ev 'System' "*[System[(Level=1 or Level=2 or Level=3) and ($ids)]]" 1000 $since24)) { AddAlarm $e }
        } catch { E 'Zdarzenia alarmowe' $_ }
    }
    $r.Alarms = @($alarm.Values | Sort-Object @{ e = { $_.Last }; Descending = $true } | ForEach-Object { [pscustomobject]@{ Source = $_.Source; Id = $_.Id; Count = $_.N; Last = (D $_.Last); Message = (Short (Msg $_.Rec) 220) } })

    # ── Dyski fizyczne poza stanem Healthy (S2D: tylko dyski podłączone do tego węzła, jak w kolektorze) ──
    if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
        try {
            $pds = $null
            if ((Get-Command Get-StorageNode -ErrorAction SilentlyContinue) -and @(Get-StoragePool -IsPrimordial $false -ErrorAction SilentlyContinue | Where-Object { $_.IsClustered }).Count) {
                try {
                    $stn = @(Get-StorageNode -ErrorAction Stop | Where-Object { "$($_.Name)" -eq $env:COMPUTERNAME -or "$($_.Name)" -like "$env:COMPUTERNAME.*" })
                    $seen = @{}
                    if ($stn.Count) { $pds = @($stn | Get-PhysicalDisk -PhysicallyConnected -ErrorAction Stop | Where-Object { $k = "$($_.UniqueId)|$($_.SerialNumber)"; if ($seen.ContainsKey($k)) { $false } else { $seen[$k] = 1; $true } }) }
                } catch { $pds = $null }
            }
            if ($null -eq $pds) { $pds = @(Get-PhysicalDisk -ErrorAction Stop) }
            $pds = @($pds | Where-Object { "$($_.BusType)" -ne 'USB' })
            $r.PhysicalDiskCount = $pds.Count
            # stan liczbowy (0, 1, 2, 5) zamieniany na nazwę jak w skanie; stacja ocenia tylko Warning i Unhealthy (Unknown – tylko w szczegółach)
            $hsn = @{ '0' = 'Healthy'; '1' = 'Warning'; '2' = 'Unhealthy'; '5' = 'Unknown' }
            $r.PhysicalDisksBad = @(foreach ($pdk in $pds) {
                $hs = "$($pdk.HealthStatus)"; if ($hsn.ContainsKey($hs)) { $hs = $hsn[$hs] } elseif (-not $hs) { $hs = 'Unknown' }
                if ($hs -eq 'Healthy') { continue }
                [pscustomobject]@{ Name = "$($pdk.FriendlyName)"; Serial = "$($pdk.SerialNumber)".Trim(); Media = "$($pdk.MediaType)"; Health = $hs; Status = (@($pdk.OperationalStatus) -join ', '); Usage = "$($pdk.Usage)" }
            })
        } catch { E 'Dyski fizyczne' $_ }
    }

    # ── Karty sieciowe fizyczne; dla niedziałających: czy mają ręcznie ustawiony adres IPv4 (karta używana, a nie wolny port) ──
    if (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) {
        try {
            $r.Adapters = @(foreach ($a in @(Get-NetAdapter -Physical -ErrorAction Stop)) {
                $st = "$($a.Status)"; $cfg = $false
                if ($st -ne 'Up' -and $st -ne 'Disabled') { try { $cfg = [bool]@(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction Stop | Where-Object { "$($_.PrefixOrigin)" -eq 'Manual' }).Count } catch { } }
                [pscustomobject]@{ Name = "$($a.Name)"; Description = "$($a.InterfaceDescription)"; Status = $st; Speed = "$($a.LinkSpeed)"; Configured = $cfg }
            })
        } catch { E 'Karty sieciowe' $_ }
    }

    # ── Certyfikaty komputera (LocalMachine\My z kluczem prywatnym): wygasające w ciągu $CertDays dni albo wygasłe w ostatnich 30 dniach,
    #    bez następcy (inny certyfikat z tym samym podmiotem ważny dłużej) ──
    try {
        $all = @(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\My' -ErrorAction Stop | Where-Object { $_.HasPrivateKey })
        $r.Certs = @(foreach ($c in $all) {
            $dl = [int][math]::Floor(($c.NotAfter - $now).TotalDays)
            if ($dl -gt $CertDays -or $dl -lt -30) { continue }
            if (@($all | Where-Object { $_.Subject -eq $c.Subject -and $_.Thumbprint -ne $c.Thumbprint -and $_.NotAfter -gt $now.AddDays($CertDays) }).Count) { continue }
            $sub = "$($c.Subject)"; if (-not $sub) { try { $sub = (@($c.DnsNameList | ForEach-Object { "$($_.Unicode)" }) -join ', ') } catch { } }
            [pscustomobject]@{ Subject = (Short $sub 120); Issuer = (Short "$($c.Issuer)" 80); NotAfter = (D $c.NotAfter); DaysLeft = $dl; Thumbprint = "$($c.Thumbprint)" }
        })
    } catch { E 'Certyfikaty' $_ }

    # ── Hyper-V: maszyny w stanie krytycznym, wstrzymane, zapisane albo działające bez heartbeatu (Windows albo system nieznany); opis (Why) bez
    #    zmiennego stanu i kodu heartbeatu – są w polach State i Heartbeat (opis trafia do ustalenia i jego klucza wyciszenia) ──
    if ($byName['vmms']) {
        if (Get-Command Get-VM -ErrorAction SilentlyContinue) {
            try {
                $vms = @(Get-VM -ErrorAction Stop)
                $prim = @($vms | Where-Object { "$($_.ReplicationMode)" -notmatch 'Replica' })
                $bad = @(foreach ($vm in $vms) {
                    $st = "$($vm.State)"; $hb = "$($vm.Heartbeat)"; $sev = ''; $why = ''
                    if ($st -like '*Critical') { $sev = 'crit'; $why = 'w stanie krytycznym – Hyper-V nie ma dostępu do plików maszyny (wolumen albo CSV niedostępny lub pełny)' }
                    elseif ($st -eq 'Paused') { $sev = 'crit'; $why = 'wstrzymana (Paused) – najczęściej brak miejsca na wolumenie z jej dyskami' }
                    elseif ($st -eq 'Saved' -and "$($vm.ReplicationMode)" -notmatch 'Replica') { $sev = 'warn'; $why = 'w stanie zapisanym (Saved)' }
                    elseif ($st -like 'Running*' -and $vm.Uptime.TotalMinutes -gt 10 -and $hb -match '^(LostCommunication|NoContact|Error)') {
                        # system gościa z usług integracji (KVP) – Linux bez heartbeatu to nie zawieszenie (jak w analizie skanu)
                        $gos = ''
                        try {
                            foreach ($kc in @(Get-CimInstance -Namespace 'root\virtualization\v2' -ClassName Msvm_KvpExchangeComponent -Filter "SystemName='$($vm.VMId)'" -OperationTimeoutSec 10)) {
                                foreach ($it in @($kc.GuestIntrinsicExchangeItems)) { $x = [xml]$it; if ("$(@($x.INSTANCE.PROPERTY | Where-Object { $_.NAME -eq 'Name' })[0].VALUE)" -eq 'OSName') { $gos = "$(@($x.INSTANCE.PROPERTY | Where-Object { $_.NAME -eq 'Data' })[0].VALUE)" } }
                            }
                        } catch { }
                        if (-not $gos -or $gos -match 'Windows') { $sev = 'warn'; $why = 'działa, ale nie odpowiada na heartbeat – system gościa może być zawieszony' }
                    }
                    if ($sev) { [pscustomobject]@{ Name = "$($vm.Name)"; State = $st; Heartbeat = $hb; Sev = $sev; Why = $why } }
                })
                $r.HyperV = [pscustomobject]@{ Total = $prim.Count; Running = @($prim | Where-Object { "$($_.State)" -like 'Running*' }).Count; Replicas = $vms.Count - $prim.Count; Bad = $bad }
            } catch { E 'Hyper-V' $_ }
        } else { $errs.Add('Hyper-V: brak modułu PowerShell Hyper-V na hoście (Install-WindowsFeature Hyper-V-PowerShell)') }
    }

    # ── Klaster: węzły poza Up, wolumeny CSV poza Online, role Failed / PartialOnline; wolne miejsce CSV raportuje właściciel wolumenu ──
    if (& $running 'ClusSvc') {
        if (Get-Command Get-ClusterNode -ErrorAction SilentlyContinue) {
            try {
                $nodes = @(Get-ClusterNode -ErrorAction Stop)
                $csvs = @(); try { $csvs = @(Get-ClusterSharedVolume -ErrorAction Stop) } catch { E 'Klaster (CSV)' $_ }
                $grps = @(Get-ClusterGroup -ErrorAction Stop)
                $cn = ''; try { $cn = "$((Get-Cluster -ErrorAction Stop).Name)" } catch { }
                $r.Cluster = [pscustomobject]@{
                    Name = $cn; Nodes = $nodes.Count; Csv = $csvs.Count; Groups = $grps.Count
                    NodesBad = @($nodes | Where-Object { "$($_.State)" -ne 'Up' } | ForEach-Object { [pscustomobject]@{ Name = "$($_.Name)"; State = "$($_.State)" } })
                    CsvBad = @($csvs | Where-Object { "$($_.State)" -ne 'Online' } | ForEach-Object { [pscustomobject]@{ Name = "$($_.Name)"; State = "$($_.State)"; Owner = "$($_.OwnerNode.Name)" } })
                    GroupsBad = @($grps | Where-Object { "$($_.State)" -eq 'Failed' -or "$($_.State)" -eq 'PartialOnline' } | ForEach-Object { [pscustomobject]@{ Name = "$($_.Name)"; State = "$($_.State)"; Owner = "$($_.OwnerNode.Name)"; Type = "$($_.GroupType)" } })
                }
                foreach ($cv in $csvs) {
                    if ("$($cv.OwnerNode.Name)" -ne $env:COMPUTERNAME) { continue }
                    foreach ($vi in @($cv.SharedVolumeInfo)) { $pt = $vi.Partition; if ($pt -and $pt.Size) { $vols.Add([pscustomobject]@{ Drive = "$($vi.FriendlyVolumeName)"; Label = "CSV $($cv.Name)"; SizeGB = [math]::Round($pt.Size / 1GB, 1); FreeGB = [math]::Round($pt.FreeSpace / 1GB, 1); FreePct = [math]::Round($pt.FreeSpace / $pt.Size * 100, 1); Csv = $true }) } }
                }
            } catch { E 'Klaster' $_ }
        } else { $errs.Add('Klaster: brak modułu PowerShell FailoverClusters na węźle (Install-WindowsFeature RSAT-Clustering-PowerShell)') }
    }
    $r.Volumes = $vols.ToArray()

    # ── Kontroler domeny: udziały SYSVOL i NETLOGON, SysvolReady, błędy replikacji AD (moduł ActiveDirectory) i błędy dzienników replikacji z 24 h ──
    if ($r.IsDC) {
        $dc = [ordered]@{ ReplSource = 'zdarzenia' }
        try {
            $sh = @(Get-CimInstance Win32_Share -Filter "Name='SYSVOL' OR Name='NETLOGON'" -OperationTimeoutSec 15)
            $dc.Sysvol = [bool]@($sh | Where-Object { "$($_.Name)" -eq 'SYSVOL' }).Count; $dc.Netlogon = [bool]@($sh | Where-Object { "$($_.Name)" -eq 'NETLOGON' }).Count
        } catch { E 'Kontroler domeny (udziały)' $_ }
        try { $v = (Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters').GetValue('SysvolReady'); if ($null -ne $v) { $dc.SysvolReady = [int]$v } } catch { }
        if (Get-Command Get-ADReplicationFailure -ErrorAction SilentlyContinue) {
            try {
                $dc.ReplFailures = @(Get-ADReplicationFailure -Target $env:COMPUTERNAME -ErrorAction Stop | Where-Object { [int]$_.FailureCount -gt 0 } | ForEach-Object {
                    [pscustomobject]@{ Partner = ("$($_.Partner)" -replace '^CN=NTDS Settings,CN=([^,]+),.*$', '$1'); Count = [int]$_.FailureCount; First = (D $_.FirstFailureTime); LastError = [int64]$_.LastError; Type = "$($_.FailureType)" } })
                $dc.ReplSource = 'Get-ADReplicationFailure'
            } catch { E 'Replikacja AD' $_ }
        }
        foreach ($x in @{ L = 'Directory Service'; K = 'DsErrors' }, @{ L = 'DFS Replication'; K = 'DfsrErrors' }) {
            try {
                $ev = @(Read-Ev $x.L '*[System[(Level=1 or Level=2)]]' 500 $since24)
                $dc[$x.K] = $ev.Count
                if ($ev.Count) { $dc["$($x.K)Last"] = "$(D $ev[0].TimeCreated), ID $($ev[0].Id): $(Short (Msg $ev[0]) 200)" }
            } catch { if ($_.Exception.GetBaseException().GetType().Name -ne 'EventLogNotFoundException') { E "Kontroler domeny ($($x.L))" $_ } }   # brak dziennika (np. SYSVOL na FRS) to nie błąd; New-Object opakowuje wyjątek konstruktora w MethodInvocationException
        }
        $r.Dc = [pscustomobject]$dc
    }

    # ── IIS: zatrzymane witryny i pule aplikacji uruchamiane automatycznie ──
    if ((& $running 'W3SVC') -and (Get-Command Get-Website -ErrorAction SilentlyContinue)) {
        try {
            $iis = New-Object System.Collections.Generic.List[object]
            foreach ($ws in @(Get-Website)) { $auto = $true; try { $auto = [bool]$ws.serverAutoStart } catch { }; if ("$($ws.state)" -ne 'Started' -and $auto) { $iis.Add([pscustomobject]@{ Type = 'Witryna'; Name = "$($ws.name)"; State = "$($ws.state)" }) } }
            foreach ($ap in @(Get-ChildItem IIS:\AppPools -ErrorAction Stop)) { $auto = $true; try { $auto = [bool]$ap.autoStart } catch { }; if ("$($ap.State)" -ne 'Started' -and $auto) { $iis.Add([pscustomobject]@{ Type = 'Pula aplikacji'; Name = "$($ap.Name)"; State = "$($ap.State)" }) } }
            $r.Iis = $iis.ToArray()
        } catch { E 'IIS' $_ }
    }
    } catch { $errs.Add("Weryfikacja: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]") }

    $r.Errors = [string[]]@($errs | Select-Object -Unique)
    $r.DurationSec = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    $r.CollectedUtc = [DateTime]::UtcNow.ToString('o')
    $j = $null
    try { $j = [pscustomobject]$r | ConvertTo-Json -Depth 6 -Compress } catch { $j = '{"HealthVersion":1,"Errors":[' + (ConvertTo-Json ("Weryfikacja (JSON): $($_.Exception.Message)") -Compress) + ']}' }
    $j
    # czas serwera po serializacji – stacja liczy różnicę zegarów (jak przy skanie)
    '@@SRTIME@@' + [DateTime]::UtcNow.ToString('o')
}
#endregion

#region ── Funkcje wykonywane w wątkach tła (skan, diagnostyka, wczytywanie migawek) ─
# Funkcje z tego regionu działają zarówno w wątku okna, jak i w pulach wątków tła – ich treść jest wklejana do
# skryptu wątku ($script:WorkerScript), więc mogą korzystać tylko z siebie nawzajem i z parametrów (bez $script:/$Config/$ui).

function Read-SnapshotText([string]$Path) {
    # Migawki: .json (starsze) albo .json.gz (skompresowane)
    if ($Path.EndsWith('.gz', [StringComparison]::OrdinalIgnoreCase)) {
        $fs = [IO.File]::OpenRead($Path)
        try {
            $gz = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
            $sr = New-Object IO.StreamReader($gz, [Text.Encoding]::UTF8)
            try { return $sr.ReadToEnd() } finally { $sr.Dispose() }
        } finally { $fs.Dispose() }
    }
    [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
}

function Write-SnapshotText([string]$Path, [string]$Text) {
    # Zapis przez plik tymczasowy: wczytywanie migawek nigdy nie trafi na plik zapisany do połowy. Po błędzie (pełny dysk) albo
    # przerwaniu wątku plik .tmp jest usuwany – indeks migawek go nie widzi, więc porządki by go nie usunęły (a folder skanu by został).
    $bytes = (New-Object Text.UTF8Encoding $false).GetBytes($Text)
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))   # folder skanu mógł zniknąć (porządki innej instancji)
    $tmp = "$Path.tmp"
    $done = $false
    try {
        $fs = [IO.File]::Create($tmp)
        try {
            if ($Path.EndsWith('.gz', [StringComparison]::OrdinalIgnoreCase)) {
                $gz = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionLevel]::Optimal)
                try { $gz.Write($bytes, 0, $bytes.Length) } finally { $gz.Dispose() }
            } else { $fs.Write($bytes, 0, $bytes.Length) }
        } finally { $fs.Dispose() }
        # istniejący plik (pamięć podręczna CVE) podmieniany jednym wywołaniem – awaria w trakcie nie zostawia braku pliku;
        # system plików bez ReplaceFile (część udziałów sieciowych) – jak dotąd: usunięcie i przeniesienie
        if (-not [IO.File]::Exists($Path)) { [IO.File]::Move($tmp, $Path) }
        else { try { [IO.File]::Replace($tmp, $Path, $null) } catch { [IO.File]::Delete($Path); [IO.File]::Move($tmp, $Path) } }
        $done = $true
    } finally { if (-not $done) { try { [IO.File]::Delete($tmp) } catch {} } }
}

function ConvertFrom-ServerJson([string]$Json, [string[]]$ArrayKeys) {
    # Sekcje tablicowe zawsze jako tablice (także puste) + kolumna Flag do kolorowania wierszy
    $d = $Json | ConvertFrom-Json
    $present = [string[]]@($d.PSObject.Properties | ForEach-Object { $_.Name })   # sekcje faktycznie obecne w danych (starsze migawki nie mają nowych sekcji)
    foreach ($k in $ArrayKeys) {
        $rows = @()
        if ($d.PSObject.Properties[$k]) { $rows = @($d.$k | Where-Object { $null -ne $_ }) }
        foreach ($r in $rows) {
            # PSNoteProperty zamiast Add-Member – kilkukrotnie szybciej przy tysiącach wierszy
            if ($r -is [System.Management.Automation.PSCustomObject] -and -not $r.PSObject.Properties['Flag']) { $r.PSObject.Properties.Add([System.Management.Automation.PSNoteProperty]::new('Flag', '')) }
        }
        $d | Add-Member -NotePropertyName $k -NotePropertyValue $rows -Force
    }
    $d | Add-Member -NotePropertyName _Present -NotePropertyValue $present -Force
    $d
}

function Merge-PrevSections {
    <#
        Porównanie po sekcji pominiętej albo niezebranej: jeśli w poprzedniej migawce danej sekcji nie ma (odznaczona w ustawieniach,
        błąd zbierania, starsza wersja), a w bieżącym skanie jest – bierzemy ją z najnowszej starszej migawki, w której była zebrana.
        Dzięki temu zmiany z okresu, gdy sekcja była pominięta, nie giną. $Older: udane migawki starsze niż poprzednia (od najnowszej).
    #>
    param($Cur, $Prev, [string[]]$Older, [string[]]$Keys, [string[]]$ArrayKeys)
    if (-not $Cur -or -not $Prev -or -not @($Older).Count) { return $Prev }
    $has = { param($o, $k) (@($o.PSObject.Properties['Skipped'].Value) -notcontains $k) -and (@($o.PSObject.Properties['Failed'].Value) -notcontains $k) -and (@($o.PSObject.Properties['_Present'].Value) -contains $k) }
    $need = New-Object System.Collections.Generic.List[string]
    foreach ($k in $Keys) { if ((& $has $Cur $k) -and -not (& $has $Prev $k)) { $need.Add($k) } }
    if (-not $need.Count) { return $Prev }
    $verC = "$($Cur.PSObject.Properties['CollectorVersion'].Value)"
    if ("$($Prev.PSObject.Properties['CollectorVersion'].Value)" -ne $verC) { return $Prev }   # i tak nie porównujemy
    $from = @{}
    # lista nazw sekcji z tablicy najwyższego poziomu („Skipped”/„Failed” są za wszystkimi sekcjami, więc ostatnie wystąpienie)
    $names = { param($n) $m = [regex]::Match($t, '"' + $n + '":\[([^\]]*)\]', [Text.RegularExpressions.RegexOptions]::RightToLeft); if ($m.Success) { @([regex]::Matches($m.Groups[1].Value, '"([^"]*)"') | ForEach-Object { $_.Groups[1].Value }) } else { @() } }
    foreach ($f in @($Older)) {
        if (-not $need.Count) { break }
        $t = $null
        try { $t = Read-SnapshotText $f } catch { continue }
        # Wstępnie z tekstu, bez parsowania całej migawki (sekcja nowa albo długo pominięta nie występuje w żadnej starszej):
        # inna wersja kolektora = koniec; brak klucza potrzebnej sekcji albo sekcja pominięta/niezebrana = następna migawka.
        # Bez numeru wersji (uszkodzony plik, bardzo stara migawka, znacznik niedostępności) – jak dotąd, pełne parsowanie.
        $mv = [regex]::Match($t, '"CollectorVersion":\s*(\d+)', [Text.RegularExpressions.RegexOptions]::RightToLeft)
        if ($mv.Success) {
            if ($mv.Groups[1].Value -ne $verC) { break }
            $skp = & $names 'Skipped'; $fld = & $names 'Failed'
            if (-not @($need.ToArray() | Where-Object { $t.Contains('"' + $_ + '":') -and $skp -notcontains $_ -and $fld -notcontains $_ }).Count) { continue }
        }
        $o = $null
        try { $o = ConvertFrom-ServerJson $t $ArrayKeys } catch { continue }
        if ($o.PSObject.Properties['Offline'] -and $o.Offline) { continue }
        if ("$($o.PSObject.Properties['CollectorVersion'].Value)" -ne $verC) { break }   # starsze migawki mają inny format wierszy
        $date = ([IO.File]::GetLastWriteTime($f)).ToString('yyyy-MM-dd HH:mm')
        foreach ($k in @($need.ToArray())) {
            if (& $has $o $k) { $Prev | Add-Member -NotePropertyName $k -NotePropertyValue @($o.$k) -Force; $from[$k] = $date; [void]$need.Remove($k) }
        }
    }
    if ($from.Count) {
        # sekcje dołożone ze starszej migawki nie są już „pominięte” ani „niezebrane”
        $Prev | Add-Member -NotePropertyName Skipped -NotePropertyValue ([string[]]@(@($Prev.PSObject.Properties['Skipped'].Value) | Where-Object { $_ -and -not $from.ContainsKey("$_") })) -Force
        $Prev | Add-Member -NotePropertyName Failed -NotePropertyValue ([string[]]@(@($Prev.PSObject.Properties['Failed'].Value) | Where-Object { $_ -and -not $from.ContainsKey("$_") })) -Force
        $Prev | Add-Member -NotePropertyName _Present -NotePropertyValue ([string[]]@(@($Prev._Present) + @($from.Keys) | Select-Object -Unique)) -Force
        $Prev | Add-Member -NotePropertyName _PrevFrom -NotePropertyValue $from -Force
    }
    $Prev
}

function Add-DiskHistory {
    <#
        Historia zajętości dysków zapisywana w każdej migawce (DiskHistory): punkty z poprzedniej migawki + bieżący pomiar.
        Z historii stacja wylicza tempo ubywania miejsca i prognozę zapełnienia. Starsze dni: jeden (ostatni) punkt dysku na dzień.
        Poprzednia migawka sprzed tej funkcji nie ma historii – jej dyski są pierwszym punktem (czas = data pliku).
    #>
    param($Cur, $Prev, [string]$PrevFile, [int]$MaxDays = 90)
    $pts = New-Object System.Collections.Generic.List[object]
    if ($Prev -and -not ($Prev.PSObject.Properties['Offline'] -and $Prev.Offline)) {
        if ($Prev.PSObject.Properties['DiskHistory']) { foreach ($p in @($Prev.DiskHistory)) { if ($p -and $p.T) { $pts.Add($p) } } }
        elseif ($PrevFile -and (Test-Path -LiteralPath $PrevFile)) {
            $t = ([IO.File]::GetLastWriteTime($PrevFile)).ToString('yyyy-MM-dd HH:mm')
            foreach ($r in @($Prev.Disks)) { if ($r -and $r.Drive) { $pts.Add([pscustomobject]@{ T = $t; Drive = "$($r.Drive)"; SizeGB = $r.SizeGB; FreeGB = $r.FreeGB }) } }
        }
    }
    $now = Get-Date
    if (@($Cur.PSObject.Properties['Skipped'].Value) -notcontains 'Disks' -and @($Cur.PSObject.Properties['Failed'].Value) -notcontains 'Disks') {
        $t = $now.ToString('yyyy-MM-dd HH:mm')
        foreach ($r in @($Cur.Disks)) { if ($r -and $r.Drive) { $pts.Add([pscustomobject]@{ T = $t; Drive = "$($r.Drive)"; SizeGB = $r.SizeGB; FreeGB = $r.FreeGB }) } }
    }
    $min = $now.AddDays(-$MaxDays).ToString('yyyy-MM-dd HH:mm'); $today = $now.ToString('yyyy-MM-dd')
    # format yyyy-MM-dd HH:mm porównuje się poprawnie jako tekst
    [object[]]@($pts | Where-Object { "$($_.T)" -ge $min } | Group-Object { if ("$($_.T)".StartsWith($today)) { "$($_.Drive)|$($_.T)" } else { "$($_.Drive)|$("$($_.T)".Substring(0, 10))" } } |
        ForEach-Object { @($_.Group | Sort-Object T)[-1] } | Sort-Object Drive, T)
}

function Get-SnapshotSummary([string]$Path) {
    # Skrót ostatniej udanej migawki (system, adres IP, host Hyper-V) bez parsowania całego pliku – dla serwerów bez połączenia
    $t = Read-SnapshotText $Path
    $sys = $null
    $m = [regex]::Match($t, '"System":(\{[^{}]*\})')
    if ($m.Success) { try { $sys = $m.Groups[1].Value | ConvertFrom-Json } catch {} }
    $ip = [regex]::Match($t, '"IPv4":"(\d[^"/]*)')
    # sekcja Sprzęt (płaskie wiersze bez nawiasów klamrowych w tekstach) – inwentaryzacja sprzętu pokazuje ostatnie znane dane serwera bez połączenia
    $hw = @()
    $mh = [regex]::Match($t, '"Hardware":(\[(?:\{[^{}]*\},?)*\])')
    if ($mh.Success) { try { $hw = @(($mh.Groups[1].Value | ConvertFrom-Json) | Where-Object { $_ }) } catch {} }
    [pscustomobject]@{
        ScannedAt = ([IO.File]::GetLastWriteTime($Path)).ToString('yyyy-MM-dd HH:mm')
        System    = $sys
        IPv4      = $(if ($ip.Success) { $ip.Groups[1].Value } else { '' })
        Hardware  = $hw
    }
}

function Test-RemotingTransportError($Err) {
    # Błąd połączenia WinRM (sesja nie powstała albo zerwała się) – a nie błąd zgłoszony przez polecenie wykonane na serwerze
    if (-not $Err) { return $false }
    ($Err.Exception -is [System.Management.Automation.Remoting.PSRemotingTransportException]) -or ("$($Err.FullyQualifiedErrorId)" -match 'PSSessionStateBroken|PSSessionOpenFailed')
}

function Add-SnapshotErrors([string]$Json, [string[]]$Errors) {
    # Dopisanie błędów do tablicy Errors wyniku kolektora (ostatnia tablica „Errors” w JSON – pola za nią są liczbami)
    $i = $Json.LastIndexOf('"Errors":[')
    if ($i -lt 0 -or -not @($Errors).Count) { return $Json }
    $p = $i + 10
    $items = (@($Errors | ForEach-Object { ConvertTo-Json "$_" -Compress })) -join ','
    $Json.Substring(0, $p) + $items + $(if ($Json[$p] -ne ']') { ',' } else { '' }) + $Json.Substring($p)
}

function Get-WinRmErrorInfo {
    <#
        Klasyfikacja błędu połączenia WinRM. Najpierw kody (HRESULT / kod błędu WinRM / FullyQualifiedErrorId) – są niezależne
        od języka systemu; dopiero potem słowa kluczowe komunikatu (polskie i angielskie).
    #>
    param([string]$Message, [string]$ErrorId, [string]$Code)
    $m  = "$Message"
    $id = "$ErrorId"
    $codes = New-Object System.Collections.Generic.List[string]
    if ($Code) { $codes.Add($Code.ToUpperInvariant().Replace('0X', '0x')) }
    foreach ($x in [regex]::Matches($m, '0x[0-9A-Fa-f]{8}')) { $codes.Add($x.Value.ToUpperInvariant().Replace('0X', '0x')) }
    $has = { param([string[]]$List) foreach ($c in $List) { if ($codes.Contains($c)) { return $true } }; $false }
    $r = @{ Class = 'Unknown'; Code = $(if ($codes.Count) { $codes[0] } else { '' }); Cause = 'Połączenie WinRM nie powiodło się'; Remedy = 'Sprawdź komunikat błędu i stan WinRM na serwerze: Test-WSMan <serwer>, Get-Service WinRM.' }
    if ($id -match '^SrTimeout') {
        $r.Class = 'Timeout'; $r.Cause = 'Przekroczono limit czasu skanu jednego serwera – serwer odpowiadał, ale zbieranie danych trwało za długo'
        $r.Remedy = 'Zwiększ „Limit czasu jednego serwera” w ustawieniach albo odznacz najwolniejsze sekcje (Czas zbierania sekcji w szczegółach serwera).'
    }
    elseif ($id -match '^CollectorFatal') {
        $r.Class = 'Remote'; $r.Cause = 'Kolektor przerwał pracę na serwerze'; $r.Remedy = 'Szczegóły błędu poniżej. Pozostałe serwery nie są tym dotknięte; zgłoś błąd z treścią komunikatu.'
    }
    elseif ($id -match '^LogonFailure' -or (& $has '0x8009030C', '0x8007052E', '0x0000052E') -or $m -match 'user name or password is incorrect|nazwa użytkownika lub hasło') {
        $r.Class = 'Auth'; $r.Cause = 'Błędne poświadczenia (login lub hasło)'; $r.Remedy = 'Sprawdź konto wybrane przyciskiem „Konto” (blokada konta, wygasłe hasło).'
    }
    elseif ($id -match '^AccessDenied' -or (& $has '0x80070005', '0x00000005') -or $m -match 'Access is denied|Odmowa dostępu') {
        $r.Class = 'Auth'; $r.Cause = 'Odmowa dostępu – konto nie ma uprawnień do zdalnego PowerShell na serwerze'
        $r.Remedy = 'Konto musi należeć do lokalnych Administratorów serwera (lub Remote Management Users). Dla kont lokalnych potrzebne jest LocalAccountTokenFilterPolicy = 1.'
    }
    elseif (& $has '0x80090322') {
        $r.Class = 'Kerberos'; $r.Cause = 'Błąd Kerberos: niewłaściwa nazwa usługi (SPN) – zduplikowany SPN HTTP/<serwer>, alias DNS (CNAME) albo nieaktualny wpis DNS wskazujący inny komputer'
        $r.Remedy = 'setspn -Q HTTP/<serwer> (duplikaty usuń), łącz się po nazwie z rekordu A, sprawdź rekord PTR (wiersz „DNS odwrotny”).'
    }
    elseif (& $has '0x80090311') {
        $r.Class = 'Kerberos'; $r.Cause = 'Kerberos: brak dostępnego kontrolera domeny albo relacji zaufania z domeną serwera'
        $r.Remedy = 'Sprawdź łączność stacji z kontrolerem domeny i zaufanie między domenami; dla serwera spoza domeny użyj TrustedHosts i jawnego konta.'
    }
    elseif (& $has '0x80090324') {
        $r.Class = 'Kerberos'; $r.Cause = 'Kerberos: różnica czasu między stacją a serwerem przekracza tolerancję (domyślnie 5 minut)'
        $r.Remedy = 'Sprawdź synchronizację czasu (w32tm /query /status) na serwerze i na stacji.'
    }
    elseif (& $has '0x8009030E', '0x80090303') {
        $r.Class = 'Kerberos'; $r.Cause = 'Kerberos: brak biletu dla serwera (nieznany serwer docelowy, inna domena bez zaufania albo konto lokalne stacji)'
        $r.Remedy = 'Uruchom program na koncie domenowym albo podaj konto przyciskiem „Konto”; dla serwera spoza domeny – TrustedHosts.'
    }
    # po kodach Kerberos/logowania: angielski komunikat błędu Kerberos też wspomina TrustedHosts
    elseif ($id -match 'CannotUseIPAddress' -or $m -match 'TrustedHosts') {
        $r.Class = 'TrustedHosts'; $r.Cause = 'Połączenie po adresie IP wymaga wpisu w TrustedHosts i jawnego konta (Kerberos nie działa z adresem IP)'
        $r.Remedy = 'Dodaj serwer po nazwie DNS albo: Set-Item WSMan:\localhost\Client\TrustedHosts -Value <IP> -Concatenate i wybierz konto przyciskiem „Konto”.'
    }
    elseif ($id -match '^ComputerNotFound' -or $m -match 'cannot be resolved|could not be resolved|nie można rozpoznać|nie można rozwiązać|No such host is known|Ten host nie jest znany') {
        $r.Class = 'Dns'; $r.Cause = 'Nazwa serwera nie jest rozwiązywana w DNS'; $r.Remedy = 'Sprawdź pisownię i rekord A w DNS. Jeśli serwer wycofano – usuń go z listy.'
    }
    elseif ($m -match 'concurrent shells|maximum number of .*shells|MaxShellsPerUser|MaxConcurrentUsers|jednoczesnych powłok|maksymalną liczbę') {
        $r.Class = 'Limit'; $r.Cause = 'Przekroczony limit jednoczesnych powłok WinRM dla konta (MaxShellsPerUser / MaxConcurrentUsers)'
        $r.Remedy = 'Zamknij zalegające sesje albo zwiększ limit: winrm set winrm/config/winrs @{MaxShellsPerUser="30"}.'
    }
    elseif ($m -match 'did not return a proper response|MaxMemoryPerShellMB|OutOfMemory|out of memory|za mało pamięci|brak pamięci') {
        $r.Class = 'Remote'; $r.Cause = 'Proces WinRM na serwerze przerwał pracę (najczęściej limit pamięci powłoki MaxMemoryPerShellMB)'
        $r.Remedy = 'Zwiększ limit: winrm set winrm/config/winrs @{MaxMemoryPerShellMB="2048"} albo odznacz duże sekcje (Oprogramowanie, Połączenia, Zdarzenia).'
    }
    elseif ($m -match 'MaxEnvelopeSize|exceeded allowed maximum|przekroczył.*maksymaln') {
        $r.Class = 'Remote'; $r.Cause = 'Przekroczony limit rozmiaru danych WinRM'; $r.Remedy = 'Odznacz największe sekcje albo zwiększ MaxEnvelopeSizekb na serwerze.'
    }
    elseif ($m -match 'HTTP status code (of )?(\d{3})|kod stanu HTTP (\d{3})') {
        $n = if ($Matches[2]) { $Matches[2] } else { $Matches[3] }
        $r.Class = 'WinRM'; $r.Cause = "Usługa WinRM odpowiedziała kodem HTTP $n"
        $r.Remedy = $(if ($n -eq '403') { 'Żądanie odrzucone – sprawdź uprawnienia WinRM (RootSDDL) i czy po drodze nie ma serwera proxy.' } else { 'Usługa WinRM na serwerze jest przeciążona lub w błędzie – zrestartuj usługę WinRM (Restart-Service WinRM).' })
    }
    elseif ($id -match '^(CannotConnect|WinRMOperationTimeout)' -or (& $has '0x80338012', '0x80338126', '0x80338029', '0x803381B9') -or
            $m -match 'cannot connect to the destination|firewall exception|computer is accessible over the network|nie może połączyć|zapor') {
        $r.Class = 'Network'; $r.Cause = 'Brak połączenia z usługą WinRM'
        $r.Remedy = 'Sprawdź, czy serwer działa, czy port 5985 jest otwarty i czy usługa WinRM działa (wyniki prób poniżej).'
    }
    [pscustomobject]$r
}

function Get-AdComputerInfo([string]$Name) {
    # Konto komputera w AD: istnieje? włączone? kiedy ostatnio logowało się do domeny? Szukamy w domenie stacji, a nazwy FQDN
    # z innej domeny lasu – najpierw w tamtej domenie. Konto o tej samej nazwie NetBIOS, ale z inną nazwą DNS, to nie ten serwer.
    $r = [ordered]@{ Found = $false; Enabled = $null; LastLogonDays = $null; PwdAgeDays = $null; OS = ''; DN = ''; Domain = ''; Error = '' }
    if ($Name -match '^\d{1,3}(\.\d{1,3}){3}$' -or $Name.Contains(':')) { $r.Error = 'adres IP'; return [pscustomobject]$r }
    try {
        $esc = { param($v) ($v -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29') }
        $short = $Name.Split('.')[0]
        $nb = $short.Substring(0, [Math]::Min(15, $short.Length))   # sAMAccountName komputera: nazwa NetBIOS (najwyżej 15 znaków) + $
        $fq = $Name.Contains('.')
        $roots = @('')
        if ($fq -and $Name.Substring($Name.IndexOf('.') + 1) -ne "$env:USERDNSDOMAIN") {
            # tylko domena lasu, której nazwa jest sufiksem nazwy serwera (dowolny sufiks DNS = próby połączenia LDAP z hostem spoza AD)
            $sfx = $Name.Substring($Name.IndexOf('.') + 1)
            try { $r.Domain = "$(@([System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest().Domains | ForEach-Object { "$($_.Name)" } | Where-Object { $_ -ne "$env:USERDNSDOMAIN" -and ($sfx -eq $_ -or $sfx.EndsWith(".$_", [StringComparison]::OrdinalIgnoreCase)) } | Sort-Object Length -Descending)[0])" } catch {}
            if ($r.Domain) { $roots = @("LDAP://$($r.Domain)", '') }
        }
        $flt = if ($fq) { "(dNSHostName=$(& $esc $Name))" } else { "(dNSHostName=$(& $esc $short).*)" }
        $p = $null; $bestSc = 0; $other = ''
        foreach ($root in $roots) {
            try {
                $ds = if ($root) { New-Object System.DirectoryServices.DirectorySearcher (New-Object System.DirectoryServices.DirectoryEntry $root) } else { New-Object System.DirectoryServices.DirectorySearcher }
                $ds.Filter = "(&(objectCategory=computer)(|(sAMAccountName=$(& $esc $nb)`$)$flt))"
                $ds.ClientTimeout = [TimeSpan]::FromSeconds(8)
                $ds.ServerTimeLimit = [TimeSpan]::FromSeconds(8)
                [void]$ds.PropertiesToLoad.AddRange([string[]]@('useraccountcontrol', 'lastlogontimestamp', 'pwdlastset', 'operatingsystem', 'distinguishedname', 'dnshostname'))
                $all = $ds.FindAll()
                try {
                    foreach ($h in $all) {
                        $dns = if ($h.Properties['dnshostname'].Count) { "$($h.Properties['dnshostname'][0])" } else { '' }
                        # 3 = nazwa DNS konta zgodna z nazwą serwera, 1 = konto bez nazwy DNS (nie da się sprawdzić), 0 = inny komputer
                        $sc = if (-not $dns) { 1 } elseif (($fq -and $dns -eq $Name) -or (-not $fq -and $dns.Split('.')[0] -eq $short)) { 3 } else { 0 }
                        if (-not $sc) { $other = $dns }
                        if ($sc -gt $bestSc) { $p = $h.Properties; $bestSc = $sc }
                    }
                } finally { $all.Dispose() }
            } catch { if ($root) { continue }; throw }   # domena z nazwy serwera nieosiągalna – zostaje domena stacji
            if ($null -ne $p -or $other) { break }
        }
        if ($null -eq $p -and $other) { $r.Error = "konto $nb`$ należy do komputera $other (inny komputer o tej samej nazwie NetBIOS albo serwer ma inną nazwę DNS)" }
        if ($null -ne $p) {
            $r.Found = $true
            $r.Enabled = -not ([int64]$p['useraccountcontrol'][0] -band 2)
            if ($p['lastlogontimestamp'].Count) { $r.LastLogonDays = [int]((Get-Date) - [datetime]::FromFileTime([int64]$p['lastlogontimestamp'][0])).TotalDays }
            # hasło konta komputera zmienia się samo co 30 dni – starsze znaczy: maszyna długo wyłączona albo zerwany kanał zabezpieczeń
            if ($p['pwdlastset'].Count -and [int64]$p['pwdlastset'][0] -gt 0) { $r.PwdAgeDays = [int]((Get-Date) - [datetime]::FromFileTime([int64]$p['pwdlastset'][0])).TotalDays }
            if ($p['operatingsystem'].Count) { $r.OS = "$($p['operatingsystem'][0])" }
            $r.DN = "$($p['distinguishedname'][0])"
        }
    } catch { $r.Error = $_.Exception.Message }
    [pscustomobject]$r
}

function Get-HttpSpnOwners([string]$Name) {
    # Kerberos 0x80090322: najczęściej SPN HTTP/<serwer> zarejestrowany na innym koncie (pula aplikacji IIS, konto usługi SSRS) –
    # kontroler domeny szyfruje bilet kluczem tamtego konta i WinRM go odrzuca. Szukamy w katalogu globalnym (cały las).
    $short = $Name.Split('.')[0]
    $esc = { param($v) ($v -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29') }
    $spns = @("HTTP/$Name", "HTTP/$short", "HTTP/$($Name):5985", "HTTP/$($short):5985") | Select-Object -Unique
    $root = $null
    try { $root = New-Object System.DirectoryServices.DirectoryEntry ('GC://' + [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest().Name) } catch { }
    $ds = if ($root) { New-Object System.DirectoryServices.DirectorySearcher($root) } else { New-Object System.DirectoryServices.DirectorySearcher }
    $ds.Filter = '(|' + (($spns | ForEach-Object { "(servicePrincipalName=$(& $esc $_))" }) -join '') + ')'
    $ds.ClientTimeout = [TimeSpan]::FromSeconds(8)
    $ds.ServerTimeLimit = [TimeSpan]::FromSeconds(8)
    [void]$ds.PropertiesToLoad.AddRange([string[]]@('samaccountname', 'serviceprincipalname'))
    $out = New-Object System.Collections.Generic.List[object]
    $res = $ds.FindAll()
    try {
        foreach ($h in $res) {
            $sam = "$($h.Properties['samaccountname'][0])"
            if ($sam -eq "$($short.Substring(0, [Math]::Min(15, $short.Length)))`$") { continue }   # konto samego komputera (nazwa NetBIOS: najwyżej 15 znaków) – tak ma być
            $own = @($h.Properties['serviceprincipalname'] | Where-Object { $spns -contains "$_" })
            $out.Add([pscustomobject]@{ Account = $sam; Spn = ($own -join ', ') })
        }
    } finally { $res.Dispose() }
    [object[]]$out.ToArray()
}

function Test-WinRmPort([string]$Target, [int]$TimeoutMs, [int]$Port = 5985) {
    # Szybki test portu WinRM przed skanem: open | refused | timeout | unknown (unknown = nie wiadomo, skanujemy normalnie)
    $addrs = @()
    $ipa = $null
    if ([Net.IPAddress]::TryParse($Target, [ref]$ipa)) { $addrs = @($ipa) }
    else {
        try {
            $ar = [Net.Dns]::BeginGetHostAddresses($Target, $null, $null)
            if (-not $ar.AsyncWaitHandle.WaitOne(3000)) { return 'unknown' }
            $addrs = @([Net.Dns]::EndGetHostAddresses($ar) | Where-Object { -not $_.IsIPv6LinkLocal })
        } catch { return 'unknown' }
    }
    if (-not $addrs.Count) { return 'unknown' }
    $tries = @(foreach ($a in @($addrs | Select-Object -First 4)) {
        $cl = New-Object Net.Sockets.TcpClient($a.AddressFamily)
        $t = $null
        try { $t = $cl.ConnectAsync($a, $Port) } catch { }
        @{ Client = $cl; Task = $t }
    })
    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    try {
        while ($true) {
            $pending = 0
            foreach ($x in $tries) {
                if (-not $x.Task) { continue }
                if (-not $x.Task.IsCompleted) { $pending++ }
                elseif ("$($x.Task.Status)" -eq 'RanToCompletion' -and $x.Client.Connected) { return 'open' }   # wystarczy jeden adres
            }
            if (-not $pending -or [DateTime]::UtcNow -ge $deadline) { break }
            Start-Sleep -Milliseconds 50
        }
        $refused = $false; $tested = $false
        foreach ($x in $tries) {
            if (-not $x.Task) { continue }
            $tested = $true
            if ($x.Task.IsFaulted) {
                $se = $x.Task.Exception.InnerException
                if ($se -is [Net.Sockets.SocketException] -and "$($se.SocketErrorCode)" -eq 'ConnectionRefused') { $refused = $true }
            }
        }
        if (-not $tested) { return 'unknown' }
        if ($refused) { return 'refused' }
        return 'timeout'
    } finally { foreach ($x in $tries) { try { $x.Client.Close() } catch { } } }
}

function Invoke-ConnectionDiagnostics {
    <#
        Diagnostyka niedostępnego serwera ze stacji: DNS (A i PTR), ping, porty TCP (równolegle, z limitem czasu; port 5985 także
        pod kolejnymi adresami z DNS), TrustedHosts (adres IP albo błąd TrustedHosts), konto komputera w AD i klasyfikacja błędu WinRM. Trwa zwykle 2–4 s.
        Wynik: przyczyna i zalecenie (po polsku) + lista sprawdzeń do sekcji „Diagnoza połączenia”.
    #>
    param(
        [string]$Target, [string]$ErrorText = '', [string]$ErrorId = '', [string]$ErrorCode = '',
        [int[]]$Ports = @(5985, 5986, 135, 445, 3389), [int]$TimeoutMs = 2000, [bool]$CheckAd = $true
    )
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $Ports = [int[]]@(@(5985) + @($Ports | Where-Object { $_ -and $_ -ne 5985 }))   # 5985 zawsze – od niego zależy wniosek
    $checks = New-Object System.Collections.Generic.List[object]
    $add = { param($c, $res, $st) $checks.Add([pscustomobject]@{ Check = $c; Value = "$res"; Status = $st }) }
    $portNames = @{ 5985 = 'WinRM HTTP'; 5986 = 'WinRM HTTPS'; 135 = 'RPC'; 445 = 'SMB'; 3389 = 'RDP'; 22 = 'SSH'; 80 = 'HTTP'; 443 = 'HTTPS' }
    $cls = Get-WinRmErrorInfo -Message $ErrorText -ErrorId $ErrorId -Code $ErrorCode
    if ($ErrorText) { & $add 'Błąd połączenia' (($ErrorText -replace '\s+', ' ').Trim()) 'Błąd' }

    # ── Nazwa i DNS ──
    $isIp = ($Target -match '^\d{1,3}(\.\d{1,3}){3}$' -or $Target.Contains(':'))
    $ips = @(); $dnsOk = $true; $ptr = ''
    if ($isIp) {
        $ips = @($Target)
        & $add 'Nazwa' 'adres IP – Kerberos niedostępny, potrzebny wpis TrustedHosts i jawne konto' 'Info'
    } else {
        try {
            $ar = [Net.Dns]::BeginGetHostAddresses($Target, $null, $null)
            if ($ar.AsyncWaitHandle.WaitOne([Math]::Max(3000, $TimeoutMs * 2))) {
                $addrs = @([Net.Dns]::EndGetHostAddresses($ar))
                $ips = @($addrs | Where-Object { "$($_.AddressFamily)" -eq 'InterNetwork' } | ForEach-Object { $_.ToString() })
                if (-not $ips.Count) { $ips = @($addrs | ForEach-Object { $_.ToString() }) }
            } else { & $add 'DNS' 'brak odpowiedzi serwera DNS w limicie czasu' 'Błąd' }
        } catch {
            $msg = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
            & $add 'DNS' "nie można rozwiązać nazwy: $msg" 'Błąd'
        }
        if ($ips.Count) { & $add 'DNS' ($ips -join ', ') 'OK' } else { $dnsOk = $false }
        if ($ips.Count) {
            # PTR wskazujący inny komputer = nieaktualny wpis DNS (adres przejęty przez inną maszynę) – częsta przyczyna błędów Kerberos
            try {
                $ar2 = [Net.Dns]::BeginGetHostEntry($ips[0], $null, $null)
                if ($ar2.AsyncWaitHandle.WaitOne($TimeoutMs)) { $ptr = "$([Net.Dns]::EndGetHostEntry($ar2).HostName)" }
            } catch {}
            if ($ptr -and $ptr -ne $ips[0]) {
                $same = $ptr.Split('.')[0] -eq $Target.Split('.')[0]
                & $add 'DNS odwrotny (PTR)' "$($ips[0]) → $ptr" $(if ($same) { 'OK' } else { 'Uwaga' })
            } else { $ptr = ''; & $add 'DNS odwrotny (PTR)' "brak rekordu PTR dla $($ips[0])" 'Info' }
        }
    }

    # ── Ping i porty TCP (równolegle) ──
    $ip = if ($ips.Count) { $ips[0] } else { $null }
    $pingOk = $false; $state = @{}; $w = $null; $moved = $false
    # stan próby TCP: open | refused | unreach | timeout | error; nazwa stanu do opisu
    $tcpState = { param($x) if (-not $x.Task) { 'error' } elseif ("$($x.Task.Status)" -eq 'RanToCompletion' -and $x.Client.Connected) { 'open' } elseif ($x.Task.IsFaulted) { $se = $x.Task.Exception.InnerException; if ($se -is [Net.Sockets.SocketException] -and "$($se.SocketErrorCode)" -eq 'ConnectionRefused') { 'refused' } else { 'unreach' } } else { 'timeout' } }
    $stName = { param($s) switch ("$s") { 'open' { 'otwarty' } 'refused' { 'zamknięty' } 'unreach' { 'nieosiągalny' } 'error' { '?' } default { 'brak odp.' } } }
    if ($ip) {
        $pinger = $null; $pingTask = $null; $tcp = @(); $alt = @()
        try { $pinger = New-Object Net.NetworkInformation.Ping; $pingTask = $pinger.SendPingAsync($ip, $TimeoutMs) } catch {}
        # gniazdo w rodzinie adresu: domyślny TcpClient w .NET Framework obsługuje tylko IPv4 (adres IPv6 = żadna próba portu)
        $fam = [Net.Sockets.AddressFamily]::InterNetwork; $pa = $null
        if ([Net.IPAddress]::TryParse("$ip", [ref]$pa)) { $fam = $pa.AddressFamily }
        foreach ($port in $Ports) {
            $cl = New-Object Net.Sockets.TcpClient($fam)
            $task = $null; try { $task = $cl.ConnectAsync($ip, [int]$port) } catch {}
            $tcp += , @{ Port = [int]$port; Client = $cl; Task = $task }
        }
        # kilka adresów w DNS (karta zaplecza zarejestrowana w DNS, nieaktualny rekord A): port 5985 także pod kolejnymi (najwyżej 3),
        # jak we wstępnym teście portu – pierwszy adres bywa martwy, choć serwer działa
        foreach ($altIp in @($ips | Select-Object -Skip 1 -First 3)) {
            $afam = [Net.Sockets.AddressFamily]::InterNetwork; $aa = $null
            if ([Net.IPAddress]::TryParse("$altIp", [ref]$aa)) { $afam = $aa.AddressFamily }
            $cl = New-Object Net.Sockets.TcpClient($afam)
            $task = $null; try { $task = $cl.ConnectAsync("$altIp", 5985) } catch {}
            $alt += , @{ Ip = "$altIp"; Client = $cl; Task = $task }
        }
        $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs + 250)
        foreach ($tk in @(@($pingTask) + @($tcp | ForEach-Object { $_.Task }) + @($alt | ForEach-Object { $_.Task }) | Where-Object { $_ })) {
            $left = [int][Math]::Max(0, ($deadline - [DateTime]::UtcNow).TotalMilliseconds)
            try { [void]$tk.Wait($left) } catch {}
        }
        if ($pingTask -and "$($pingTask.Status)" -eq 'RanToCompletion' -and "$($pingTask.Result.Status)" -eq 'Success') {
            $pingOk = $true; & $add 'Ping (ICMP)' "odpowiada ($($pingTask.Result.RoundtripTime) ms)" 'OK'
        } else { & $add 'Ping (ICMP)' 'brak odpowiedzi (ICMP bywa blokowany przez zaporę – samo w sobie nie przesądza)' 'Uwaga' }
        foreach ($x in $tcp) {
            $st = & $tcpState $x
            $state[$x.Port] = $st
            try { $x.Client.Close() } catch {}
            $label = "TCP $($x.Port)$(if ($portNames.ContainsKey($x.Port)) { " ($($portNames[$x.Port]))" })"
            switch ($st) {
                'open'    { & $add $label 'otwarty' $(if ($x.Port -eq 5985) { 'OK' } else { 'Info' }) }
                'refused' { & $add $label 'zamknięty – host odrzuca połączenie (działa, ale nic nie nasłuchuje)' $(if ($x.Port -eq 5985) { 'Błąd' } else { 'Info' }) }
                'unreach' { & $add $label 'host lub sieć nieosiągalne' 'Błąd' }
                'error'   { & $add $label 'nie udało się wykonać próby' 'Info' }
                default   { & $add $label 'brak odpowiedzi w limicie czasu (filtrowany przez zaporę albo host wyłączony)' $(if ($x.Port -eq 5985) { 'Błąd' } else { 'Uwaga' }) }
            }
        }
        $w = $state[5985]
        if ($alt.Count) {
            # wniosek z adresu, pod którym WinRM odpowiada najlepiej (otwarty > zamknięty > brak odpowiedzi)
            $rank = @{ open = 2; refused = 1 }
            $lst = @("$ip $(& $stName $w) (ping i porty powyżej)")
            foreach ($x in $alt) {
                $st = & $tcpState $x
                try { $x.Client.Close() } catch {}
                $lst += "$($x.Ip) $(& $stName $st)"
                if ([int]$rank[$st] -gt [int]$rank["$w"]) { $ip = $x.Ip; $w = $st }
            }
            $moved = $ip -ne $ips[0]
            & $add 'DNS: kilka adresów (TCP 5985)' "$($lst -join '; ')$(if ($moved) { " – WinRM odpowiada pod $ip, a nie pod pierwszym adresem z DNS: nieaktualny rekord A albo zarejestrowana w DNS karta zaplecza (kopie, iSCSI, migracja)" })" $(if ($moved) { 'Uwaga' } else { 'Info' })
        }
        if ($pinger) { try { $pinger.Dispose() } catch {} }
    }

    # ── TrustedHosts (połączenia po adresie IP albo błąd TrustedHosts: serwer po nazwie spoza domeny, uwierzytelnianie NTLM) ──
    $inTh = $false
    if ($isIp -or $cls.Class -eq 'TrustedHosts') {
        $th = ''
        try { $th = "$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client' -ErrorAction Stop).trusted_hosts)" } catch {}
        try { $pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' -ErrorAction Stop; if ($pol.TrustedHosts -eq 1 -and $pol.TrustedHostsList) { $th = "$th,$($pol.TrustedHostsList)" } } catch {}
        foreach ($e in ($th -split ',')) { $e = $e.Trim(); if ($e -and ($e -eq '*' -or $Target -like $e)) { $inTh = $true } }
        & $add 'TrustedHosts (stacja)' $(if ($inTh) { "zawiera $Target" } elseif ($th.Trim(',')) { "brak $Target (lista: $($th.Trim(',')))" } else { 'lista pusta' }) $(if ($inTh) { 'OK' } else { 'Uwaga' })
    }

    # ── Konto komputera w AD ──
    $ad = $null
    if ($CheckAd -and -not $isIp) {
        $ad = Get-AdComputerInfo $Target
        if ($ad.Error) { & $add 'Konto komputera w AD' "nie sprawdzono: $($ad.Error)" 'Info' }
        elseif (-not $ad.Found) { & $add 'Konto komputera w AD' "nie znaleziono w $(if ($ad.Domain) { "domenie $($ad.Domain) ani w domenie stacji" } else { 'domenie stacji' }) (serwer spoza domeny albo usunięty)" 'Uwaga' }
        else {
            $txt = "$(if ($ad.Enabled) { 'włączone' } else { 'WYŁĄCZONE' })$(if ($null -ne $ad.LastLogonDays) { ", ostatnie logowanie do domeny ≈ $($ad.LastLogonDays) dni temu" })$(if ($null -ne $ad.PwdAgeDays) { ", hasło konta zmienione $($ad.PwdAgeDays) dni temu" }), $($ad.OS)"
            & $add 'Konto komputera w AD' $txt $(if (-not $ad.Enabled -or $ad.LastLogonDays -gt 30 -or $ad.PwdAgeDays -gt 60) { 'Uwaga' } else { 'OK' })
        }
    }

    # ── Zduplikowany SPN HTTP/<serwer> (Kerberos 0x80090322) ──
    $spnOwners = @()
    if (-not $isIp -and ("$ErrorText $ErrorCode" -match '0x80090322')) {
        try {
            $spnOwners = @(Get-HttpSpnOwners $Target)
            if ($spnOwners.Count) { foreach ($o in $spnOwners) { & $add 'Zduplikowany SPN' "$($o.Spn) zarejestrowany na koncie $($o.Account)" 'Błąd' } }
            else { & $add 'SPN HTTP/' 'brak SPN HTTP/ serwera na innych kontach' 'OK' }
        } catch { & $add 'SPN HTTP/' "nie sprawdzono: $($_.Exception.Message)" 'Info' }
    }

    # ── Wniosek: najpierw sieć (czy serwer w ogóle żyje), potem WinRM, potem uwierzytelnianie ──
    $alive = $pingOk -or @($state.Values | Where-Object { $_ -in 'open', 'refused' }).Count -gt 0 -or $w -in 'open', 'refused'
    $cause = $cls.Cause; $remedy = $cls.Remedy; $class = $cls.Class
    if ($class -eq 'TrustedHosts' -and -not $isIp) {
        # ten sam błąd WinRM dla serwera dodanego po nazwie: spoza domeny stacji (albo stacja poza domeną) – uwierzytelnianie inne niż Kerberos
        $cause = 'Serwer spoza domeny stacji (albo bez relacji zaufania) – logowanie inne niż Kerberos (NTLM, konto lokalne serwera) wymaga wpisu nazwy serwera w TrustedHosts stacji i jawnego konta'
        $remedy = "Na stacji (jako administrator): Set-Item WSMan:\localhost\Client\TrustedHosts -Value $Target -Concatenate i wybierz konto przyciskiem " + '„Konto”.'
    }
    if ($class -eq 'TrustedHosts' -and $inTh) { $remedy = "$Target jest już na liście TrustedHosts stacji – wybierz jawne konto przyciskiem " + '„Konto” (konto lokalne serwera albo konto jego domeny).' }
    if ($class -in 'Timeout', 'Remote' -and $ErrorId -match '^(SrTimeout|CollectorFatal)' -and $alive) { }
    elseif (-not $isIp -and -not $dnsOk) {
        $class = 'Dns'; $cause = 'Nazwa serwera nie jest rozwiązywana w DNS'
        $remedy = 'Sprawdź pisownię i rekord A w DNS. Jeśli serwer wycofano – usuń go z listy.'
    }
    elseif ($ip -and -not $alive) {
        $class = 'Offline'; $cause = 'Serwer nie odpowiada w sieci – prawdopodobnie wyłączony, odłączony od sieci albo całkowicie blokowany przez zaporę'
        $remedy = 'Sprawdź, czy serwer działa (konsola, iLO/iDRAC, host Hyper-V) i czy jest osiągalny z tej stacji (routing, VLAN, zapora sieciowa).'
    }
    elseif ($w -eq 'refused') {
        $class = 'WinRM'; $cause = 'Serwer działa, ale port WinRM 5985 jest zamknięty – usługa WinRM zatrzymana albo brak listenera HTTP'
        $remedy = 'Na serwerze: Enable-PSRemoting -Force (albo winrm quickconfig); sprawdź usługę: Get-Service WinRM.'
    }
    elseif ($w -in 'timeout', 'unreach') {
        $class = 'Firewall'; $cause = 'Serwer odpowiada, ale WinRM (TCP 5985) jest blokowany – zapora na serwerze albo w sieci'
        $remedy = 'Włącz regułę zapory „Windows Remote Management (HTTP-In)” dla profilu Domena albo odblokuj 5985 na zaporze sieciowej.'
    }
    elseif ($w -eq 'open' -and -not $ErrorText) {
        # diagnoza na żądanie działającego serwera – bez błędu połączenia do wyjaśnienia
        $class = 'OK'; $cause = "WinRM jest osiągalny ze stacji (port 5985 otwarty$(if ($moved) { " pod adresem $ip; pod pierwszym adresem z DNS ($($ips[0])) WinRM nie odpowiada" }))"; $remedy = ''
    }
    elseif ($w -eq 'open' -and $moved -and $class -in 'Network', 'Unknown', 'Dns' -and $ErrorId -notmatch '^(CollectorFatal|ParseError|NoData)') {
        $class = 'Dns'; $cause = "WinRM odpowiada pod adresem $ip, ale nie pod pierwszym adresem z DNS ($($ips[0])) – nieaktualny rekord A albo zarejestrowana w DNS karta zaplecza (kopie, iSCSI, migracja)"
        $remedy = 'Usuń nieaktualny rekord A albo wyłącz rejestrację w DNS na karcie zaplecza (właściwości karty: „Zarejestruj adresy tego połączenia w systemie DNS”), potem ipconfig /flushdns na stacji.'
    }
    elseif ($w -eq 'open' -and $class -in 'Network', 'Unknown', 'Dns' -and $ErrorId -notmatch '^(CollectorFatal|ParseError|NoData)') {
        $class = 'WinRM'; $cause = 'WinRM nasłuchuje (port 5985 otwarty), ale sesja nie powstała'
        $remedy = 'Szczegóły w wierszu „Błąd połączenia”. Na serwerze: Test-WSMan, dziennik Microsoft-Windows-WinRM/Operational.'
    }
    if ($spnOwners.Count -and $alive) {
        $o = $spnOwners[0]
        $class = 'Kerberos'; $cause = "Kerberos: SPN $($o.Spn) jest zarejestrowany na koncie $($o.Account) – kontroler domeny szyfruje bilet kluczem tego konta, więc WinRM na serwerze go odrzuca"
        $remedy = "Usuń zduplikowany SPN: setspn -D $(@($o.Spn -split ', ')[0]) $($o.Account) (jeśli usługa na tym koncie potrzebuje SPN HTTP, przenieś ją na inny port lub nazwę)."
    }
    $notes = New-Object System.Collections.Generic.List[string]
    if ($ad -and $ad.Found -and -not $ad.Enabled) { $notes.Add('konto komputera w AD jest wyłączone – serwer prawdopodobnie wycofany') }
    elseif ($ad -and $ad.Found -and $ad.LastLogonDays -gt 30) { $notes.Add("konto komputera nie logowało się do domeny od ok. $($ad.LastLogonDays) dni") }
    elseif ($ad -and $ad.Found -and $ad.PwdAgeDays -gt 60) { $notes.Add("hasło konta komputera nie zmieniło się od $($ad.PwdAgeDays) dni – możliwy zerwany kanał zabezpieczeń (Test-ComputerSecureChannel)") }
    elseif ($ad -and -not $ad.Found -and -not $ad.Error) { $notes.Add('brak konta komputera w AD') }
    if ($ad -and $ad.OS -and $ad.OS -notmatch 'Windows') { $notes.Add("system wg AD: $($ad.OS) – nie jest skanowany") }
    $portTxt = (@($state.Keys | Sort-Object | ForEach-Object { "$_ $(& $stName $state[$_])" }) -join ', ')
    [pscustomobject]@{
        Class = $class; Cause = $cause; Remedy = $remedy; Code = $cls.Code; Notes = ($notes -join '; ')
        Ip = "$ip"; Ptr = $ptr; Ping = $pingOk; Ports = $portTxt; Port5985 = "$w"
        AdFound = $(if ($ad) { $ad.Found } else { $null }); AdEnabled = $(if ($ad) { $ad.Enabled } else { $null })
        AdLastLogonDays = $(if ($ad) { $ad.LastLogonDays } else { $null }); AdOS = $(if ($ad) { $ad.OS } else { '' })
        Checks = [object[]]$checks.ToArray(); DurationSec = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    }
}

# ── Podatności (CVE): dane Microsoft (Security Update Guide) i katalog CISA KEV ──
# Pobierane w wątku tła (Start-CveUpdate) i zapisywane w Cache\cve_*.json.gz; kolejne pobrania są przyrostowe.
# Pobrana treść jest wyłącznie parsowana jako JSON.
function ConvertTo-CveDate($Value) {
    # Data z JSON jako tekst rrrr-MM-dd (Windows PowerShell 5.1 zostawia tekst, PowerShell 7 zamienia go na DateTime)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd') }
    $t = "$Value"
    if ($t.Length -gt 10) { $t.Substring(0, 10) } else { $t }
}

function Get-CveAgeHours($Value) {
    # Wiek znacznika czasu zapisanego w pamięci podręcznej [h]; brak albo nieczytelny = bardzo stary
    try {
        $t = if ($Value -is [datetime]) { $Value.ToUniversalTime() } else { [datetime]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal') }
        ([DateTime]::UtcNow - $t).TotalHours
    } catch { 1e9 }
}

function Invoke-CveApi([string]$Url, [string]$Proxy, [int]$TimeoutSec = 120) {
    # Zapytanie HTTPS zwracające JSON: TLS 1.2 (Windows PowerShell 5.1), proxy z ustawień albo systemowe z poświadczeniami użytkownika
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $p = @{ Uri = $Url; Headers = @{ Accept = 'application/json' }; UseBasicParsing = $true; TimeoutSec = $TimeoutSec; ErrorAction = 'Stop' }
    if ($Proxy) { $p.Proxy = $Proxy; $p.ProxyUseDefaultCredentials = $true }
    else { try { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials } catch { } }
    $r = Invoke-RestMethod @p
    if ($r -is [string]) { $r = $r | ConvertFrom-Json }   # serwer bez nagłówka application/json (np. kopia katalogu KEV na GitHubie)
    $r
}

function ConvertTo-CveRow($V) {
    # Wiersz Security Update Guide → zwarty zapis. Pomijamy wpisy bez poprawki do zainstalowania („Not a Vulnerability”,
    # naprawione po stronie Microsoft). Hot = kompilacja aktualizacji „Hotpatch” (serwery z hotpatchem mają niższy numer poprawki).
    $sev = "$($V.severity)"
    if ($sev -notin 'Critical', 'Important', 'Moderate', 'Low') { return $null }
    if ("$($V.productStatus)" -and "$($V.productStatus)" -ne 'fixed') { return $null }
    if ($V.PSObject.Properties['customerActionRequired'] -and $V.customerActionRequired -eq $false) { return $null }
    $fix = ''; $hot = ''
    $kbs = New-Object System.Collections.Generic.List[string]
    foreach ($k in @($V.kbArticles)) {
        if (-not $k) { continue }
        $an = "$($k.articleName)"
        if ($an -match '^\d{6,8}$' -and -not $kbs.Contains($an)) { $kbs.Add($an) }
        $fb = "$($k.fixedBuildNumber)"
        if ($fb -notmatch '^\d+\.\d+\.\d+\.\d+$') { continue }
        if ("$($k.downloadName)" -match 'Hotpatch') { if (-not $hot -or [version]$fb -lt [version]$hot) { $hot = $fb } }
        elseif (-not $fix -or [version]$fb -lt [version]$fix) { $fix = $fb }
    }
    if (-not $fix) { $fix = $hot; $hot = '' } elseif ($hot -and [version]$hot -ge [version]$fix) { $hot = '' }
    if (-not $fix -and -not $kbs.Count) { return $null }
    $score = 0.0
    [void][double]::TryParse("$($V.baseScore)", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$score)
    $init = ConvertTo-CveDate $V.initialReleaseDate
    $month = if ($init.Length -ge 7) { $init.Substring(0, 7) } else { '' }
    try { $month = [datetime]::ParseExact("$($V.releaseNumber)", 'yyyy-MMM', [Globalization.CultureInfo]::InvariantCulture).ToString('yyyy-MM') } catch { }
    [pscustomobject]@{ Cve = "$($V.cveNumber)"; Sev = $sev; Impact = "$($V.impact)"; Score = $score; Month = $month; Init = $init; Fix = $fix; Hot = $hot; Kb = ($kbs -join ',') }
}

function Sync-CveProduct([string]$Product, [string]$Path, [int]$Months, [int]$RefreshHours, [string]$Proxy, [bool]$Force) {
    # Wiersze Security Update Guide jednego systemu (np. 'Windows Server 2022'). Pobranie przyrostowe: wpisy wydane od ostatniej
    # synchronizacji (z zapasem 40 dni). Poprawione CVE zachowują datę wydania, więc co 7 dni pobierany jest cały okres.
    # Gdy sieć zawiedzie, zostają dane z pliku.
    $now = [DateTime]::UtcNow
    $from = (New-Object DateTime -ArgumentList $now.Year, $now.Month, 1).AddMonths(-$Months).ToString('yyyy-MM-dd')
    $old = $null
    if ([IO.File]::Exists($Path)) { try { $old = Read-SnapshotText $Path | ConvertFrom-Json } catch { $old = $null } }
    # pobranie od początku: brak danych, okres wydłużony w ustawieniach albo minął tydzień od pełnego pobrania
    $full = (-not $old) -or ((ConvertTo-CveDate $old.From) -gt $from) -or ((Get-CveAgeHours $old.PSObject.Properties['FullSynced'].Value) -ge 168)
    if (-not $Force -and -not $full -and (Get-CveAgeHours $old.Synced) -lt $RefreshHours) { return @{ Data = $old; Changed = $false; Note = '' } }
    try {
        $rows = @{}
        $since = $from
        if (-not $full) {
            foreach ($r in @($old.Rows)) { if ($r) { $rows["$($r.Cve)"] = $r } }
            $inc = $now.AddHours(-(Get-CveAgeHours $old.Synced)).AddDays(-40).ToString('yyyy-MM-dd')
            if ($inc -gt $since) { $since = $inc }
        }
        $url = 'https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?$filter=' + [Uri]::EscapeDataString("product eq '$Product' and releaseDate ge $($since)T00:00:00Z")
        $pages = 0
        while ($url) {
            $d = Invoke-CveApi $url $Proxy
            foreach ($v in @($d.value)) { if (-not $v) { continue }; $x = ConvertTo-CveRow $v; if ($x) { $rows[$x.Cve] = $x } }
            $url = "$($d.'@odata.nextLink')"
            $pages++
            if ($pages -ge 500) { throw 'zbyt wiele stron odpowiedzi MSRC' }
        }
        $keep = [object[]]@($rows.Values | Where-Object { (ConvertTo-CveDate $_.Init) -ge $from } | Sort-Object Cve)
        $fs = if ($full) { $now } else { $now.AddHours(-(Get-CveAgeHours $old.PSObject.Properties['FullSynced'].Value)) }
        $data = [pscustomobject]@{ Product = $Product; From = $from; Synced = $now.ToString('yyyy-MM-ddTHH:mm:ssZ'); FullSynced = $fs.ToString('yyyy-MM-ddTHH:mm:ssZ'); Rows = $keep }
        Write-SnapshotText $Path (ConvertTo-Json $data -Depth 4 -Compress)
        @{ Data = $data; Changed = $true; Note = '' }
    } catch {
        if (-not $old) { throw }
        @{ Data = $old; Changed = $false; Note = "nie odświeżono, użyto danych z pamięci podręcznej ($($_.Exception.Message))" }
    }
}

function Sync-CveExploited([string]$Path, [int]$RefreshHours, [string]$Proxy, [bool]$Force) {
    # CVE oznaczone przez Microsoft jako wykorzystywane („exploited”) – krótka lista, pobierana w całości
    $old = $null
    if ([IO.File]::Exists($Path)) { try { $old = Read-SnapshotText $Path | ConvertFrom-Json } catch { $old = $null } }
    if ($old -and -not $Force -and (Get-CveAgeHours $old.Synced) -lt $RefreshHours) { return @{ Data = $old; Changed = $false; Note = '' } }
    try {
        $items = New-Object System.Collections.Generic.List[object]
        $url = 'https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability?$filter=' + [Uri]::EscapeDataString("exploited eq 'Yes'")
        $pages = 0
        while ($url) {
            $d = Invoke-CveApi $url $Proxy
            foreach ($v in @($d.value)) { if ($v -and "$($v.cveNumber)") { $items.Add([pscustomobject]@{ Cve = "$($v.cveNumber)"; Title = "$($v.cveTitle)" }) } }
            $url = "$($d.'@odata.nextLink')"
            $pages++
            if ($pages -ge 100) { throw 'zbyt wiele stron odpowiedzi MSRC' }
        }
        $data = [pscustomobject]@{ Synced = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); Items = [object[]]$items.ToArray() }
        Write-SnapshotText $Path (ConvertTo-Json $data -Depth 3 -Compress)
        @{ Data = $data; Changed = $true; Note = '' }
    } catch {
        if (-not $old) { throw }
        @{ Data = $old; Changed = $false; Note = "nie odświeżono, użyto danych z pamięci podręcznej ($($_.Exception.Message))" }
    }
}

function Sync-CveKev([string]$Path, [int]$RefreshHours, [string]$Proxy, [bool]$Force) {
    # Katalog CISA KEV (podatności znane z rzeczywistych ataków), tylko wpisy Microsoft. Adres CISA, a gdy niedostępny – kopia CISA na GitHubie.
    $old = $null
    if ([IO.File]::Exists($Path)) { try { $old = Read-SnapshotText $Path | ConvertFrom-Json } catch { $old = $null } }
    if ($old -and -not $Force -and (Get-CveAgeHours $old.Synced) -lt $RefreshHours) { return @{ Data = $old; Changed = $false; Note = '' } }
    $err = ''
    foreach ($u in 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json') {
        try {
            $d = Invoke-CveApi $u $Proxy
            $items = [object[]]@(@($d.vulnerabilities) | Where-Object { $_ -and "$($_.vendorProject)" -match 'Microsoft' } | ForEach-Object {
                [pscustomobject]@{ Cve = "$($_.cveID)"; Added = (ConvertTo-CveDate $_.dateAdded); Ransom = "$($_.knownRansomwareCampaignUse)" }
            })
            if (-not $items.Count) { throw 'katalog bez wpisów Microsoft' }
            $data = [pscustomobject]@{ Synced = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); Source = $u; Items = $items }
            Write-SnapshotText $Path (ConvertTo-Json $data -Depth 3 -Compress)
            return @{ Data = $data; Changed = $true; Note = '' }
        } catch { $err += "$($u): $($_.Exception.Message); " }
    }
    if (-not $old) { throw "nie pobrano katalogu KEV ($err)" }
    @{ Data = $old; Changed = $false; Note = "nie odświeżono, użyto danych z pamięci podręcznej ($err)" }
}

function New-CveIndex($Data) {
    # Indeks jednego systemu: grupy wierszy według kompilacji z poprawką (rosnąco) i według miesiąca biuletynu oraz KB → miesiąc.
    # Ocena serwera przegląda kilkanaście grup zamiast tysięcy wierszy.
    $bases = @{}; $hbases = @{}; $hotRevs = @{}; $months = @{}; $kbMonth = @{}; $kbRev = @{}
    foreach ($r in @($Data.Rows)) {
        if (-not $r) { continue }
        $m = "$($r.Month)"
        if (-not $months.ContainsKey($m)) { $months[$m] = New-Object System.Collections.Generic.List[object] }
        $months[$m].Add($r)
        foreach ($k in ("$($r.Kb)" -split ',')) { if ($k -and (-not $kbMonth.ContainsKey($k) -or $kbMonth[$k] -lt $m)) { $kbMonth[$k] = $m } }
        # zwykłe grupy wg Fix; dla serwerów z hotpatchem wg Hot (gdy jest), inaczej Fix
        $hot = if ($r.PSObject.Properties['Hot']) { "$($r.Hot)" } else { '' }
        if ($hot) { $hotRevs[$hot] = 1 }
        foreach ($tg in @(@{ B = $bases; F = "$($r.Fix)" }, @{ B = $hbases; F = $(if ($hot) { $hot } else { "$($r.Fix)" }) })) {
            $p = $tg.F -split '\.'
            if ($p.Count -ne 4) { continue }
            $b = "$($p[0]).$($p[1]).$($p[2])"
            $rev = [int]$p[3]
            if (-not $tg.B.ContainsKey($b)) { $tg.B[$b] = @{} }
            if (-not $tg.B[$b].ContainsKey($rev)) { $tg.B[$b][$rev] = New-Object System.Collections.Generic.List[object] }
            $tg.B[$b][$rev].Add($r)
            # KB → najwyższy numer poprawki, z którym występuje (aktualizacje miesięczne są kumulatywne – metoda KB)
            if ([object]::ReferenceEquals($tg.B, $bases)) { foreach ($k in ("$($r.Kb)" -split ',')) { if ($k -and (-not $kbRev.ContainsKey($k) -or $kbRev[$k] -lt $rev)) { $kbRev[$k] = $rev } } }
        }
    }
    $bOut = @{}; $hOut = @{}
    foreach ($pair in @(@{ In = $bases; Out = $bOut }, @{ In = $hbases; Out = $hOut })) {
        foreach ($b in @($pair.In.Keys)) {
            $src = $pair.In[$b]
            $pair.Out[$b] = [object[]]@(@($src.Keys) | Sort-Object | ForEach-Object { @{ Rev = [int]$_; Rows = [object[]]$src[$_].ToArray(); Crit = 0; Expl = [string[]]@(); Months = [string[]]@() } })
        }
    }
    $mOut = [object[]]@(@($months.Keys) | Sort-Object | ForEach-Object { @{ Month = "$_"; Rows = [object[]]$months[$_].ToArray(); Crit = 0; Expl = [string[]]@(); Months = [string[]]@("$_") } })
    @{ Product = "$($Data.Product)"; From = (ConvertTo-CveDate $Data.From); SyncedAgeH = (Get-CveAgeHours $Data.Synced); Count = @($Data.Rows).Count; Bases = $bOut; HotBases = $hOut; HotRevs = $hotRevs; Months = $mOut; KbMonth = $kbMonth; KbRev = $kbRev }
}

function Set-CveIndexFlags($Index, [hashtable]$Expl, [hashtable]$Kev) {
    # Grupy indeksu: wykorzystywane (Microsoft albo CISA KEV), krytyczne (bez wykorzystywanych) i miesiące biuletynów
    $all = New-Object System.Collections.Generic.List[object]
    foreach ($arr in @(@($Index.Bases.Values) + @($Index.HotBases.Values))) { foreach ($g in $arr) { $all.Add($g) } }
    foreach ($g in $Index.Months) { $all.Add($g) }
    foreach ($g in $all) {
        $crit = 0; $ms = @{}
        $ex = New-Object System.Collections.Generic.List[string]
        foreach ($r in $g.Rows) {
            if ($Expl.ContainsKey($r.Cve) -or $Kev.ContainsKey($r.Cve)) { $ex.Add($r.Cve) } elseif ($r.Sev -eq 'Critical') { $crit++ }
            $ms[$r.Month] = 1
        }
        $g.Crit = $crit; $g.Expl = [string[]]$ex.ToArray(); $g.Months = [string[]]@($ms.Keys)
    }
}

function Sync-CveData([hashtable]$Opt) {
    # Całe odświeżenie danych CVE w jednym zadaniu tła: wykorzystywane (Microsoft, CISA KEV), systemy z floty, indeksy.
    # Opt: Dir, Products (@{ Name; Path }), Months, RefreshHours, Proxy, Force
    $notes = New-Object System.Collections.Generic.List[string]
    $changed = $false
    $h = [int]$Opt.RefreshHours; $f = [bool]$Opt.Force
    $expl = @{}; $kev = @{}
    $age = 0.0   # wiek najstarszego użytego źródła [h]
    try {
        $x = Sync-CveExploited (Join-Path $Opt.Dir 'cve_exploited.json.gz') $h "$($Opt.Proxy)" $f
        if ($x.Changed) { $changed = $true }
        if ($x.Note) { $notes.Add("Microsoft (wykorzystywane): $($x.Note)") }
        $age = [Math]::Max($age, [double](Get-CveAgeHours $x.Data.Synced))
        foreach ($i in @($x.Data.Items)) { if ($i) { $expl["$($i.Cve)"] = "$($i.Title)" } }
    } catch { $notes.Add("Microsoft (wykorzystywane): $($_.Exception.Message)") }
    try {
        $x = Sync-CveKev (Join-Path $Opt.Dir 'cve_kev.json.gz') $h "$($Opt.Proxy)" $f
        if ($x.Changed) { $changed = $true }
        if ($x.Note) { $notes.Add("CISA KEV: $($x.Note)") }
        $age = [Math]::Max($age, [double](Get-CveAgeHours $x.Data.Synced))
        foreach ($i in @($x.Data.Items)) { if ($i) { $kev["$($i.Cve)"] = @{ Added = (ConvertTo-CveDate $i.Added); Ransom = "$($i.Ransom)" } } }
    } catch { $notes.Add("CISA KEV: $($_.Exception.Message)") }
    $products = @{}
    foreach ($p in @($Opt.Products)) {
        if (-not $p) { continue }
        try {
            $x = Sync-CveProduct $p.Name $p.Path ([int]$Opt.Months) $h "$($Opt.Proxy)" $f
            if ($x.Changed) { $changed = $true }
            if ($x.Note) { $notes.Add("$($p.Name): $($x.Note)") }
            $age = [Math]::Max($age, [double](Get-CveAgeHours $x.Data.Synced))
            $ix = New-CveIndex $x.Data
            Set-CveIndexFlags $ix $expl $kev
            $products[$p.Name] = $ix
        } catch { $notes.Add("$($p.Name): $($_.Exception.Message)") }
    }
    @{ Products = $products; Expl = $expl; Kev = $kev; Notes = [string[]]$notes.ToArray(); Changed = $changed; Done = [DateTime]::UtcNow; AgeH = $age }
}

# Treść wątku tła. Tryby: Scan (kolektor + zapis migawki + diagnostyka po błędzie), Diag (sama diagnostyka), Load (migawki z dysku),
# Cve (dane podatności: Sync-CveData)
# (param() musi być pierwszą instrukcją skryptu – funkcje są wstawiane za nim, patrz $script:WorkerScript)
$script:WorkerParams = 'param([string]$Mode, [string]$Target, [hashtable]$Opt, $Sync)'
$script:WorkerBody = @'
$ProgressPreference = 'SilentlyContinue'
$res = [ordered]@{
    Mode = $Mode; Name = $Target; Ok = $false; Data = $null; Prev = $null; Last = $null; Error = ''; ErrorId = ''; ErrorCode = ''
    Diag = $null; SnapFile = ''; SnapError = ''; LatestFile = ''; PrevFile = ''; ScannedAt = ''; DurationSec = 0; ReceivedUtc = $null
}
$sw = [Diagnostics.Stopwatch]::StartNew()
try { $Sync.Started[$Target] = [DateTime]::UtcNow } catch {}
try {
    # Kolektor (skan) i skrypt weryfikacji stanu (Health) są kompilowane na serwerze w try: błąd składni na starszym PowerShell (np. 4.0 na 2012 R2)
    # daje czytelny błąd z wersją PowerShell, a nie „brak połączenia”
    $boot = {
        param([string]$Text, [object[]]$CArgs)
        # PowerShell 2.0 (2008 R2 bez WMF): kolektor się nie skompiluje, a ConvertTo-Json poniżej nie istnieje – komunikat bez poleceń
        if ($PSVersionTable.PSVersion.Major -lt 3) { return ('{"Fatal":"PowerShell ' + $PSVersionTable.PSVersion + ' na serwerze jest za stary – kolektor wymaga PowerShell 4.0 lub nowszego (WMF 5.1)"}') }
        $sb = $null
        try { $sb = [scriptblock]::Create($Text) }
        catch { return ('{"Fatal":' + (ConvertTo-Json ("kolektor nie kompiluje się w PowerShell $($PSVersionTable.PSVersion): $($_.Exception.Message)") -Compress) + '}') }
        if (-not $sb) { return }
        # błąd nieterminujący wypisany poza sekcjami kolektora (np. przez moduł) wraca jako tekst – w strumieniu błędów sesji stacja wzięłaby go za błąd połączenia;
        # JSON czeka na znacznik czasu serwera: znacznik dociera do stacji przed wielomegabajtowym JSON-em (różnica zegarów bez czasu przesyłu danych)
        $held = New-Object System.Collections.ArrayList
        & $sb @CArgs 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) { '@@SRERR@@' + "$($_.CategoryInfo.Reason): $($_.Exception.Message)" }
            elseif ($_ -is [string] -and $_.StartsWith('{')) { [void]$held.Add($_) }
            elseif ($_ -is [string] -and $_.StartsWith('@@SRTIME@@')) { $_; $held.ToArray(); $held.Clear() }
            else { $_ }
        }
        $held.ToArray()
    }
    if ($Mode -eq 'Scan') {
        $json = $null
        $skip = $false
        if ($Opt.Preflight) {
            # Szybki test portu 5985 (dwie próby po ≤ 3 s – pojedynczy pakiet SYN bywa gubiony): wyłączony serwer nie zajmuje wątku
            # przez pełny limit połączenia WinRM. Gdy diagnostyka zastanie port już otwarty – zwykły skan.
            $tmo = [Math]::Min(3000, [int]$Opt.ConnectTimeoutSec * 1000)
            $pf = Test-WinRmPort $Target $tmo
            if ($pf -eq 'timeout') { $pf = Test-WinRmPort $Target $tmo }
            if ($pf -eq 'timeout' -or $pf -eq 'refused') {
                $res.Error = $(if ($pf -eq 'refused') { 'Port WinRM 5985 odrzuca połączenie (wstępny test portu).' } else { 'Port WinRM 5985 nie odpowiada (wstępny test portu, dwie próby).' })
                $res.ErrorId = 'SrPreflight'
                try { $res.Diag = Invoke-ConnectionDiagnostics -Target $Target -ErrorText $res.Error -ErrorId $res.ErrorId -Ports $Opt.DiagPorts -TimeoutMs $Opt.DiagTimeoutMs -CheckAd $true } catch { }
                if ($res.Diag -and $res.Diag.Port5985 -eq 'open') { $res.Error = ''; $res.ErrorId = ''; $res.Diag = $null }
                else { $skip = $true }
            }
        }
        if (-not $skip) { try {
            $so = New-PSSessionOption -OpenTimeout ([int]$Opt.ConnectTimeoutSec * 1000)
            # bez ErrorAction Stop: błąd wypisany na serwerze nie przerywa odbioru danych; błędy połączenia rozpoznajemy po typie (Test-RemotingTransportError)
            $icErr = $null
            $ic = @{ ComputerName = $Target; ScriptBlock = $boot; ArgumentList = @($Opt.CollectorText, [object[]]$Opt.CollectorArgs); SessionOption = $so; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'icErr' }
            if ($Opt.Credential) { $ic.Credential = $Opt.Credential }
            # moment odbioru = przyjście znacznika czasu serwera (wyprzedza JSON, patrz $boot), nie koniec przesyłu danych i zamykania sesji
            $out = @(Invoke-Command @ic | ForEach-Object { if (-not $res.ReceivedUtc -and $_ -is [string] -and $_.StartsWith('@@SRTIME@@')) { $res.ReceivedUtc = [DateTime]::UtcNow }; $_ })
            if (-not $res.ReceivedUtc) { $res.ReceivedUtc = [DateTime]::UtcNow }
            # dane odebrane (albo błąd połączenia): przetwarzanie na stacji (parsowanie, zapis, porównanie) i diagnostyka mają własny limit czasu
            try { $Sync.Started[$Target] = [DateTime]::UtcNow } catch {}
            $strs = @($out | Where-Object { $_ -is [string] })
            $json = $strs | Where-Object { $_.StartsWith('{') } | Select-Object -Last 1
            $mark = $strs | Where-Object { $_.StartsWith('@@SRTIME@@') } | Select-Object -Last 1
            # błędy z serwera: wypisane poza sekcjami kolektora (@@SRERR@@) i błędy sesji inne niż błąd połączenia
            $remote = New-Object System.Collections.Generic.List[string]
            foreach ($s in @($strs | Where-Object { $_.StartsWith('@@SRERR@@') })) { $remote.Add("Kolektor (poza sprawdzeniami): $($s.Substring(9))") }
            $transport = $null
            foreach ($e in @($icErr)) {
                if (-not $e) { continue }
                if (Test-RemotingTransportError $e) { if (-not $transport) { $transport = $e } }
                else { $remote.Add("Sesja PowerShell na serwerze: $($e.CategoryInfo.Reason): $($e.Exception.Message)") }
            }
            if ($json) {
                # dane są: błędy sprawdzeń trafiają do Errors migawki (problem Ostrzeżenie), skan jest udany
                if ($transport) { $remote.Add("Połączenie po odebraniu danych: $($transport.Exception.Message)") }
                if ($remote.Count) { $json = Add-SnapshotErrors $json ([string[]]$remote.ToArray()) }
            }
            elseif ($transport) {
                $res.Error = "$($transport.Exception.Message)"; $res.ErrorId = "$($transport.FullyQualifiedErrorId)"
                $tx = $transport.Exception
                if ($tx -and $tx.PSObject.Properties['ErrorCode'] -and $tx.ErrorCode) { try { $res.ErrorCode = '0x{0:X8}' -f [int]$tx.ErrorCode } catch {} }
            }
            elseif ($remote.Count) { $res.Error = "Kolektor przerwał pracę na serwerze: $($remote[0])"; $res.ErrorId = 'CollectorFatal' }
            else { $res.Error = 'Serwer nie zwrócił danych.'; $res.ErrorId = 'NoData' }
        } catch {
            $res.Error = "$($_.Exception.Message)"
            $res.ErrorId = "$($_.FullyQualifiedErrorId)"
            $ex = $_.Exception
            if ($ex -and $ex.PSObject.Properties['ErrorCode'] -and $ex.ErrorCode) { try { $res.ErrorCode = '0x{0:X8}' -f [int]$ex.ErrorCode } catch {} }
        } }
        if ($json) {
            $d = $null
            try { $d = ConvertFrom-ServerJson $json $Opt.ArrayKeys } catch { $res.Error = "Nie udało się odczytać danych z serwera: $($_.Exception.Message)"; $res.ErrorId = 'ParseError' }
            if (-not $d) { }
            elseif ($d.PSObject.Properties['Fatal']) {
                $res.Error = "Kolektor przerwał pracę na serwerze: $($d.Fatal)"; $res.ErrorId = 'CollectorFatal'
            } else {
                # Różnica czasu serwera względem stacji (moment zebrania danych vs moment odbioru); zapisywana także w migawce
                if ($d.System -and (($d.System.PSObject.Properties['CollectedUtc'] -and $d.System.CollectedUtc) -or $mark)) {
                    try {
                        $cu  = if ($mark) { $mark.Substring(10) } else { $d.System.CollectedUtc }
                        $cu  = if ($cu -is [datetime]) { $cu.ToUniversalTime() } else { [datetime]::Parse("$cu", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() }
                        $off = [math]::Round(($cu - $res.ReceivedUtc).TotalSeconds, 1)
                        $d.System | Add-Member -NotePropertyName TimeOffsetSec -NotePropertyValue $off -Force
                        $json = ([regex]'"System":\{').Replace($json, '"System":{"TimeOffsetSec":' + $off.ToString([Globalization.CultureInfo]::InvariantCulture) + ',', 1)
                    } catch {}
                }
                $res.PrevFile = "$($Opt.PrevFile)"
                if ($Opt.PrevFile) { try { $res.Prev = ConvertFrom-ServerJson (Read-SnapshotText $Opt.PrevFile) $Opt.ArrayKeys } catch {} }
                # historia zajętości dysków (prognoza zapełnienia) przechodzi z migawki do migawki
                try {
                    $hist = Add-DiskHistory $d $res.Prev $Opt.PrevFile
                    if ($hist.Count) {
                        $d | Add-Member -NotePropertyName DiskHistory -NotePropertyValue $hist -Force
                        $json = '{"DiskHistory":' + (ConvertTo-Json -InputObject $hist -Depth 3 -Compress) + ',' + $json.Substring(1)
                    }
                } catch {}
                if ($res.Prev) { try { $res.Prev = Merge-PrevSections $d $res.Prev $Opt.OlderFiles $Opt.DiffKeys $Opt.ArrayKeys } catch {} }
                $file = Join-Path $Opt.SnapDir ($Opt.SafeName + $(if ($Opt.Compress) { '.json.gz' } else { '.json' }))
                # błąd zapisu na stacji (pełny dysk, brak uprawnień) nie oznacza niedostępności serwera – dane zostają w pamięci
                try { Write-SnapshotText $file $json; $res.SnapFile = $file } catch { $res.SnapError = "$($_.Exception.Message)" }
                $res.Data = $d
                $res.Ok = $true
            }
        }
        if (-not $res.Ok -and $res.ErrorId -in 'CollectorFatal', 'ParseError', 'NoData') {
            # serwer odpowiada, ale danych nie ma – diagnostyka sieci nic tu nie wniesie
            $ci = Get-WinRmErrorInfo -Message $res.Error -ErrorId 'CollectorFatal'
            $res.Diag = [pscustomobject]@{ Class = 'Remote'; Cause = "Serwer odpowiada, ale nie udało się zebrać danych: $(($res.Error -replace '\s+', ' ').Trim())"; Remedy = $ci.Remedy; Code = ''; Notes = ''; Ip = ''; Ptr = ''; Ping = $null; Ports = ''; AdFound = $null; AdEnabled = $null; AdLastLogonDays = $null; AdOS = ''; Checks = @(); DurationSec = 0 }
        }
        elseif (-not $res.Ok -and -not $res.Diag) {
            try { $res.Diag = Invoke-ConnectionDiagnostics -Target $Target -ErrorText $res.Error -ErrorId $res.ErrorId -ErrorCode $res.ErrorCode -Ports $Opt.DiagPorts -TimeoutMs $Opt.DiagTimeoutMs -CheckAd $true } catch {}
        }
        if (-not $res.Ok) {
            if ($Opt.LastOnlineFile) { try { $res.Last = Get-SnapshotSummary $Opt.LastOnlineFile } catch {} }
            # Znacznik niedostępności w folderze skanu – po ponownym uruchomieniu programu serwer pokaże się jako niedostępny
            try {
                $mk = [ordered]@{ Offline = $true; Error = $res.Error; ErrorId = $res.ErrorId; ErrorCode = $res.ErrorCode; Diag = $res.Diag; ScannedUtc = [DateTime]::UtcNow.ToString('o'); Days = $Opt.Days }
                $file = Join-Path $Opt.SnapDir ($Opt.SafeName + '.offline.json')
                Write-SnapshotText $file ([pscustomobject]$mk | ConvertTo-Json -Depth 5 -Compress)
                $res.SnapFile = $file
            } catch {}
        }
    }
    elseif ($Mode -eq 'Health') {
        # Weryfikacja stanu: lekki skrypt (Opt.HealthText) przez $boot – te same opcje sesji, poświadczenia, test portu i diagnoza niedostępności
        # co skan; bez migawek. WinRmMs – czas od wywołania do znacznika czasu serwera minus czas samego sprawdzenia (zestawienie sesji i przesył)
        $res.WinRmMs = $null; $res.TimeOffsetSec = $null; $res.Json = ''
        $skip = $false
        if ($Opt.Preflight) {
            $tmo = [Math]::Min(3000, [int]$Opt.ConnectTimeoutSec * 1000)
            $pf = Test-WinRmPort $Target $tmo
            if ($pf -eq 'timeout') { $pf = Test-WinRmPort $Target $tmo }
            if ($pf -eq 'timeout' -or $pf -eq 'refused') {
                $res.Error = $(if ($pf -eq 'refused') { 'Port WinRM 5985 odrzuca połączenie (wstępny test portu).' } else { 'Port WinRM 5985 nie odpowiada (wstępny test portu, dwie próby).' })
                $res.ErrorId = 'SrPreflight'
                try { $res.Diag = Invoke-ConnectionDiagnostics -Target $Target -ErrorText $res.Error -ErrorId $res.ErrorId -Ports $Opt.DiagPorts -TimeoutMs $Opt.DiagTimeoutMs -CheckAd $true } catch { }
                if ($res.Diag -and $res.Diag.Port5985 -eq 'open') { $res.Error = ''; $res.ErrorId = ''; $res.Diag = $null }
                else { $skip = $true }
            }
        }
        if (-not $skip) { try {
            $so = New-PSSessionOption -OpenTimeout ([int]$Opt.ConnectTimeoutSec * 1000)
            $icErr = $null
            $ic = @{ ComputerName = $Target; ScriptBlock = $boot; ArgumentList = @($Opt.HealthText, [object[]]$Opt.HealthArgs); SessionOption = $so; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'icErr' }
            if ($Opt.Credential) { $ic.Credential = $Opt.Credential }
            $t0 = [DateTime]::UtcNow
            $out = @(Invoke-Command @ic | ForEach-Object { if (-not $res.ReceivedUtc -and $_ -is [string] -and $_.StartsWith('@@SRTIME@@')) { $res.ReceivedUtc = [DateTime]::UtcNow }; $_ })
            if (-not $res.ReceivedUtc) { $res.ReceivedUtc = [DateTime]::UtcNow }
            $strs = @($out | Where-Object { $_ -is [string] })
            $json = $strs | Where-Object { $_.StartsWith('{') } | Select-Object -Last 1
            $mark = $strs | Where-Object { $_.StartsWith('@@SRTIME@@') } | Select-Object -Last 1
            $remote = New-Object System.Collections.Generic.List[string]
            foreach ($s in @($strs | Where-Object { $_.StartsWith('@@SRERR@@') })) { $remote.Add("Weryfikacja (poza sprawdzeniami): $($s.Substring(9))") }
            $transport = $null
            foreach ($e in @($icErr)) {
                if (-not $e) { continue }
                if (Test-RemotingTransportError $e) { if (-not $transport) { $transport = $e } }
                else { $remote.Add("Sesja PowerShell na serwerze: $($e.CategoryInfo.Reason): $($e.Exception.Message)") }
            }
            if ($json) {
                $d = $null
                try { $d = $json | ConvertFrom-Json } catch { $res.Error = "Nie udało się odczytać wyniku weryfikacji: $($_.Exception.Message)"; $res.ErrorId = 'ParseError' }
                if (-not $d) { }
                elseif ($d.PSObject.Properties['Fatal']) { $res.Error = "$($d.Fatal)"; $res.ErrorId = 'CollectorFatal' }
                else {
                    # błędy spoza sprawdzeń trafiają do Errors wyniku (ustalenie Ostrzeżenie), sprawdzenie jest udane
                    if ($transport) { $remote.Add("Połączenie po odebraniu danych: $($transport.Exception.Message)") }
                    if ($remote.Count) { $d | Add-Member -NotePropertyName Errors -NotePropertyValue ([string[]]@(@($d.Errors | Where-Object { $_ }) + @($remote))) -Force; $json = ConvertTo-Json -InputObject $d -Depth 8 -Compress }
                    $rs = 0.0; try { $rs = [double]$d.DurationSec } catch { }
                    $res.WinRmMs = [int][Math]::Max(0, ($res.ReceivedUtc - $t0).TotalMilliseconds - $rs * 1000)
                    if ($mark) { try { $cu = [datetime]::Parse($mark.Substring(10), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime(); $res.TimeOffsetSec = [math]::Round(($cu - $res.ReceivedUtc).TotalSeconds, 1) } catch { } }
                    $res.Data = $d; $res.Json = $json; $res.Ok = $true
                }
            }
            elseif ($transport) {
                $res.Error = "$($transport.Exception.Message)"; $res.ErrorId = "$($transport.FullyQualifiedErrorId)"
                $tx = $transport.Exception
                if ($tx -and $tx.PSObject.Properties['ErrorCode'] -and $tx.ErrorCode) { try { $res.ErrorCode = '0x{0:X8}' -f [int]$tx.ErrorCode } catch {} }
            }
            elseif ($remote.Count) { $res.Error = "$($remote[0])"; $res.ErrorId = 'CollectorFatal' }
            else { $res.Error = 'Serwer nie zwrócił danych.'; $res.ErrorId = 'NoData' }
        } catch {
            $res.Error = "$($_.Exception.Message)"
            $res.ErrorId = "$($_.FullyQualifiedErrorId)"
            $ex = $_.Exception
            if ($ex -and $ex.PSObject.Properties['ErrorCode'] -and $ex.ErrorCode) { try { $res.ErrorCode = '0x{0:X8}' -f [int]$ex.ErrorCode } catch {} }
        } }
        if (-not $res.Ok -and $res.ErrorId -in 'CollectorFatal', 'ParseError', 'NoData') {
            # serwer odpowiada (np. PowerShell 2.0, skrypt się nie skompilował) – diagnostyka sieci nic tu nie wniesie
            $ci = Get-WinRmErrorInfo -Message $res.Error -ErrorId 'CollectorFatal'
            $res.Diag = [pscustomobject]@{ Class = 'Remote'; Cause = "Serwer odpowiada, ale weryfikacja się nie powiodła: $(($res.Error -replace '\s+', ' ').Trim())"; Remedy = $ci.Remedy; Code = ''; Notes = ''; Ip = ''; Ptr = ''; Ping = $null; Ports = ''; AdFound = $null; AdEnabled = $null; AdLastLogonDays = $null; AdOS = ''; Checks = @(); DurationSec = 0 }
        }
        elseif (-not $res.Ok -and -not $res.Diag) {
            try { $res.Diag = Invoke-ConnectionDiagnostics -Target $Target -ErrorText $res.Error -ErrorId $res.ErrorId -ErrorCode $res.ErrorCode -Ports $Opt.DiagPorts -TimeoutMs $Opt.DiagTimeoutMs -CheckAd $true } catch {}
        }
    }
    elseif ($Mode -eq 'Diag') {
        $res.Diag = Invoke-ConnectionDiagnostics -Target $Target -ErrorText $Opt.ErrorText -ErrorId $Opt.ErrorId -ErrorCode $Opt.ErrorCode -Ports $Opt.DiagPorts -TimeoutMs $Opt.DiagTimeoutMs -CheckAd $true
        $res.Ok = $true
    }
    elseif ($Mode -eq 'Load') {
        # Opt.Files: migawki serwera od najnowszej (@{ Path; Offline }). Uszkodzony plik (np. przerwany zapis) jest pomijany.
        $files = @($Opt.Files)
        $i = 0
        for (; $i -lt $files.Count; $i++) {
            try { $res.Data = ConvertFrom-ServerJson (Read-SnapshotText $files[$i].Path) $Opt.ArrayKeys; break }
            catch { $res.Error += "Pominięto uszkodzoną migawkę $($files[$i].Path): $($_.Exception.Message). " }
        }
        if ($res.Data) {
            $res.LatestFile = $files[$i].Path
            $res.ScannedAt = ([IO.File]::GetLastWriteTime($files[$i].Path)).ToString('yyyy-MM-dd HH:mm')
            $isOff = $res.Data.PSObject.Properties['Offline'] -and $res.Data.Offline
            for ($j = $i + 1; $j -lt $files.Count; $j++) {
                if ($files[$j].Offline) { continue }
                try {
                    if ($isOff) { $res.Last = Get-SnapshotSummary $files[$j].Path }
                    else {
                        $res.Prev = ConvertFrom-ServerJson (Read-SnapshotText $files[$j].Path) $Opt.ArrayKeys; $res.PrevFile = $files[$j].Path
                        $on = @($Opt.OnlineFiles); $ix = [array]::IndexOf([string[]]$on, [string]$res.PrevFile)
                        if ($ix -ge 0 -and $ix + 1 -lt $on.Count) { try { $res.Prev = Merge-PrevSections $res.Data $res.Prev ([string[]]$on[($ix + 1)..($on.Count - 1)]) $Opt.DiffKeys $Opt.ArrayKeys } catch {} }
                    }
                    break
                } catch { }
            }
            $res.Ok = $true
        }
    }
    elseif ($Mode -eq 'Cve') {
        $res.Data = Sync-CveData $Opt
        $res.Ok = $true
    }
} catch {
    if (-not $res.Error) { $res.Error = "$($_.Exception.Message)" }
}
$res.DurationSec = [math]::Round($sw.Elapsed.TotalSeconds, 1)
[pscustomobject]$res
'@
$script:WorkerFunctionNames = 'Read-SnapshotText', 'Write-SnapshotText', 'ConvertFrom-ServerJson', 'Merge-PrevSections', 'Add-DiskHistory', 'Get-SnapshotSummary', 'Get-WinRmErrorInfo', 'Get-AdComputerInfo', 'Get-HttpSpnOwners', 'Test-WinRmPort', 'Invoke-ConnectionDiagnostics', 'Test-RemotingTransportError', 'Add-SnapshotErrors',
    'ConvertTo-CveDate', 'Get-CveAgeHours', 'Invoke-CveApi', 'ConvertTo-CveRow', 'Sync-CveProduct', 'Sync-CveExploited', 'Sync-CveKev', 'New-CveIndex', 'Set-CveIndexFlags', 'Sync-CveData'
# Pełna definicja funkcji z drzewa składni (razem z deklaracją parametrów)
$script:WorkerScript = $script:WorkerParams + "`n" + ((@($script:WorkerFunctionNames | ForEach-Object { (Get-Item "function:$_").ScriptBlock.Ast.Extent.Text })) -join "`n`n") + "`n" + $script:WorkerBody
#endregion

#region ── Definicje sekcji, nagłówków, ważności ─────────────────────────────────
$script:Sections = @(
    @{ Key = 'Issues';         Header = 'Problemy' }
    @{ Key = 'Diagnostics';    Header = 'Diagnoza połączenia'; Computed = $true }
    @{ Key = 'History';        Header = 'Historia skanów i dostępność'; Computed = $true }
    @{ Key = 'Changes';        Header = 'Zmiany od poprzedniego skanu' }
    @{ Key = 'System';         Header = 'System' }
    @{ Key = 'Hardware';       Header = 'Sprzęt i konfiguracja' }
    @{ Key = 'Hardening';      Header = 'Konfiguracja bezpieczeństwa' }
    @{ Key = 'EventLogs';      Header = 'Dzienniki zdarzeń' }
    @{ Key = 'AuditPolicy';    Header = 'Polityka audytu' }
    @{ Key = 'Disks';          Header = 'Dyski' }
    @{ Key = 'DiskHealth';     Header = 'Zdrowie dysków' }
    @{ Key = 'Services';       Header = 'Usługi' }
    @{ Key = 'Tasks';          Header = 'Harmonogram zadań' }
    @{ Key = 'Events';         Header = 'Błędy w dziennikach' }
    @{ Key = 'SecurityEvents'; Header = 'Zdarzenia bezpieczeństwa' }
    @{ Key = 'Restarts';       Header = 'Restarty' }
    @{ Key = 'Downtime';       Header = 'Przestoje (wyłączenie → start)' }
    @{ Key = 'Crashes';        Header = 'Awarie systemu (BSOD)' }
    @{ Key = 'Backup';         Header = 'Kopie zapasowe' }
    @{ Key = 'Network';        Header = 'Adresacja i karty sieciowe' }
    @{ Key = 'Listening';      Header = 'Porty nasłuchujące' }
    @{ Key = 'Connections';    Header = 'Aktywne połączenia' }
    @{ Key = 'Exposure';       Header = 'Ekspozycja (reguły zapory)' }
    @{ Key = 'Software';       Header = 'Oprogramowanie' }
    @{ Key = 'Updates';        Header = 'Aktualizacje (KB)' }
    @{ Key = 'Cve';            Header = 'Brakujące poprawki Windows (CVE)'; Computed = $true }
    @{ Key = 'Admins';         Header = 'Grupy uprzywilejowane' }
    @{ Key = 'LocalUsers';     Header = 'Konta lokalne' }
    @{ Key = 'Sessions';       Header = 'Sesje użytkowników' }
    @{ Key = 'Shares';         Header = 'Udziały' }
    @{ Key = 'Autostart';      Header = 'Autostart' }
    @{ Key = 'Persistence';    Header = 'Trwałość (WMI, wykluczenia AV)' }
    @{ Key = 'Certificates';   Header = 'Certyfikaty' }
    @{ Key = 'Folders';        Header = 'Foldery' }
    @{ Key = 'DomainController'; Header = 'Kontroler domeny' }
    @{ Key = 'ADSecurity';     Header = 'Active Directory: bezpieczeństwo domeny' }
    @{ Key = 'AppRoles';       Header = 'Role: SQL Server, IIS, DHCP, DNS' }
    @{ Key = 'HvHost';         Header = 'Hyper-V: host i pojemność'; Computed = $true }
    @{ Key = 'Cluster';        Header = 'Klaster Hyper-V' }
    @{ Key = 'HyperV';         Header = 'Hyper-V: maszyny' }
    @{ Key = 'Checkpoints';    Header = 'Hyper-V: checkpointy' }
    @{ Key = 'VMStorage';      Header = 'Hyper-V: dyski VM' }
    @{ Key = 'Timings';        Header = 'Czas zbierania sekcji' }
)
# Sekcje tablicowe z kolektora (Computed = budowane na stacji z innych danych)
$script:ArrayKeys = @($script:Sections | Where-Object { $_.Key -notin 'Issues', 'Changes', 'System' -and -not $_.Computed } | ForEach-Object { $_.Key })

$script:SevMeta = @{
    'Krytyczny'   = @{ Rank = 0; Color = '#FF6B78'; Bg = '#2EFF5C6C'; Flag = 'crit' }
    'Ostrzeżenie' = @{ Rank = 1; Color = '#FFC15E'; Bg = '#2EFFB547'; Flag = 'warn' }
    'Info'        = @{ Rank = 2; Color = '#7DB5FF'; Bg = '#2E60A5FA'; Flag = 'info' }
}

# Co porównujemy między skanami (klucz identyfikujący pozycję)
$script:DiffDefs = [ordered]@{
    Services   = @{ Label = 'usługi';          KeyFn = { param($r) "$($r.Name) [$($r.Account)]" }; Filter = { $_.Microsoft -eq 'Nie' }; Sev = 'Ostrzeżenie' }
    Tasks      = @{ Label = 'zadania';         KeyFn = { param($r) "$($r.Path)" };                  Filter = $null; Sev = 'Ostrzeżenie' }
    # porty dynamiczne RPC (TCP 49152+) zmieniają się po każdym restarcie – porównujemy proces i usługę, nie numer portu
    Listening  = @{ Label = 'porty';           KeyFn = { param($r) if ("$($r.Proto)" -eq 'TCP' -and [int]$r.Port -ge 49152) { "TCP/dynamiczny $($r.Process) [$($r.Service)]" } else { "$($r.Proto)/$($r.Port) $($r.Process)" } }; Filter = $null; Sev = 'Ostrzeżenie' }
    Admins     = @{ Label = 'grupy uprzyw.';   KeyFn = { param($r) "$($r.Group): $($r.Member)" };  Filter = $null; Sev = 'Ostrzeżenie' }
    LocalUsers = @{ Label = 'konta lokalne';   KeyFn = { param($r) "$($r.Name)" };                  Filter = $null; Sev = 'Ostrzeżenie' }
    Shares     = @{ Label = 'udziały';         KeyFn = { param($r) "$($r.Name) ($($r.Path))" };    Filter = $null; Sev = 'Ostrzeżenie' }
    Autostart  = @{ Label = 'autostart';       KeyFn = { param($r) "$($r.Location)\$($r.Name): $($r.Command)" }; Filter = $null; Sev = 'Ostrzeżenie' }
    Software   = @{ Label = 'oprogramowanie';  KeyFn = { param($r) "$($r.Name) $($r.Version)" };   Filter = $null; Sev = 'Info' }
    Persistence = @{ Label = 'trwałość (WMI, AV)'; KeyFn = { param($r) "$($r.Type): $($r.Name)" };   Filter = $null; Sev = 'Ostrzeżenie' }
    Exposure   = @{ Label = 'reguły zapory';   KeyFn = { param($r) "$($r.Rule) [$($r.Ports)]" };    Filter = $null; Sev = 'Ostrzeżenie' }
    # wymiana dysku, modułów RAM, procesora, karty sieciowej, aktualizacja BIOS – tylko wartości stałe (Live: stan i zużycie dysku, temperatura, stan łącza – bez porównania);
    # podsumowania dysków i modułów wynikają z wierszy pojedynczych dysków i modułów – bez nich jedna wymiana to jedna zmiana, nie trzy;
    # dysk z numerem seryjnym bez numeru dysku w kluczu (numer zmienia się po restarcie: kolejność wykrycia kontrolerów i LUN-ów)
    Hardware   = @{ Label = 'sprzęt';          KeyFn = { param($r) if ("$($r.Group)" -eq 'Dyski' -and "$($r.Value)" -match '(^| · )nr ser\. ') { "Dyski: $($r.Value)" } else { "$($r.Group) – $($r.Item): $($r.Value)" } }; Filter = { -not (("$($_.Group)" -eq 'Dyski' -and "$($_.Item)" -eq 'Razem') -or ("$($_.Group)" -eq 'Pamięć' -and "$($_.Item)" -eq 'Moduły')) }; Sev = 'Info' }
}

$script:Headers = @{
    Drive = 'Dysk'; Label = 'Etykieta'; SizeGB = 'Rozmiar [GB]'; FreeGB = 'Wolne [GB]'; FreePct = 'Wolne [%]'
    Adapter = 'Karta'; Description = 'Opis'; Status = 'Status'; MAC = 'MAC'; Speed = 'Prędkość'; IPv4 = 'IPv4'; DHCP = 'DHCP'; Gateway = 'Brama'; DNS = 'DNS'
    Proto = 'Protokół'; Port = 'Port'; Address = 'Adres'; Scope = 'Nasłuch na'; Process = 'Proces'; Service = 'Usługa'; PID = 'PID'
    Direction = 'Kierunek'; Remote = 'Adres zdalny'; RemotePort = 'Port zdalny'; LocalPort = 'Port lokalny'; Network = 'Sieć'; Count = 'Liczba'
    Name = 'Nazwa'; DisplayName = 'Nazwa wyświetlana'; State = 'Stan'; StartMode = 'Uruchamianie'; Account = 'Konto'; Vendor = 'Producent'
    Microsoft = 'Microsoft'; Unquoted = 'Niecytowana ścieżka'; Path = 'Ścieżka'; ExitCode = 'Kod wyjścia'; Trigger = 'Start wyzwalany zdarzeniem'
    RunAs = 'Uruchom jako'; LastRun = 'Ostatnio'; Result = 'Kod'; ResultText = 'Wynik'; Failed = 'Błąd'; NextRun = 'Następne'; Author = 'Autor'; Action = 'Akcja'
    Log = 'Dziennik'; Level = 'Poziom'; Source = 'Źródło'; Id = 'ID'; First = 'Pierwsze'; Last = 'Ostatnie'; Message = 'Komunikat'
    Time = 'Czas'; Type = 'Typ'; Detail = 'Szczegóły'; Event = 'Zdarzenie'; By = 'Wykonał'
    Version = 'Wersja'; Publisher = 'Wydawca'; InstallDate = 'Instalacja'; InstallDays = 'Dni temu'; Arch = 'Arch.'; Location = 'Lokalizacja'
    Group = 'Grupa'; Member = 'Członek'; Enabled = 'Włączone'; LastLogon = 'Ostatnie logowanie'; PasswordLastSet = 'Zmiana hasła'
    PasswordNeverExpires = 'Hasło nie wygasa'; SID = 'SID'; Access = 'Uprawnienia udziału'; EveryoneWrite = 'Zapis dla wszystkich'; Command = 'Polecenie'
    Subject = 'Podmiot'; Issuer = 'Wystawca'; NotAfter = 'Ważny do'; DaysLeft = 'Dni do wygaśnięcia'; PrivateKey = 'Klucz prywatny'; Thumbprint = 'Odcisk'; Store = 'Magazyn'
    Folder = 'Folder'; File = 'Plik'; SizeKB = 'Rozmiar [KB]'; Modified = 'Zmodyfikowano'; Executable = 'Wykonywalny'
    UptimeDays = 'Uptime [dni]'; CPU = 'CPU'; MemGB = 'RAM [GB]'; DynamicMem = 'Pamięć dynamiczna'; Gen = 'Generacja'; Replication = 'Replikacja'
    IntegrationServices = 'Usługi integracji'; DisksGB = 'Dyski [GB]'; VM = 'Maszyna'; Created = 'Utworzono'; AgeDays = 'Wiek [dni]'
    User = 'Użytkownik'; Session = 'Sesja'; Idle = 'Bezczynność'; LogonTime = 'Zalogowano'
    HotFixID = 'KB'; InstalledOn = 'Zainstalowano'; InstalledBy = 'Zainstalował'
    HotFixIds = 'Zainstalowane poprawki (KB)'; Cve = 'CVE'; Impact = 'Skutek'; Cvss = 'CVSS'; Exploited = 'Wykorzystywana'; Month = 'Biuletyn'
    Kb = 'Poprawka (KB)'; FixedBuild = 'Naprawiono w kompilacji'; CveMissing = 'Brakujące poprawki (CVE)'; CveExpl = 'Wykorzystywane CVE'
    Check = 'Sprawdzenie'; Value = 'Wartość'; Severity = 'Poziom'; Category = 'Kategoria'; Section = 'Obszar'; Change = 'Zmiana'; Item = 'Pozycja'; Property = 'Właściwość'; Live = 'Bieżące'
    Server = 'Serwer'; OS = 'System'; RAM = 'RAM [%]'; MinDiskPct = 'Min. wolne na dysku [%]'; Crit = 'Krytyczne'; Warn = 'Ostrzeżenia'; PatchDays = 'Dni od aktualizacji'
    ScanSec = 'Skan [s]'; Scanned = 'Skanowano'
    ComputerName = 'Nazwa komputera'; FQDN = 'FQDN'; Build = 'Kompilacja'; OSInstallDate = 'Instalacja systemu'; LastBoot = 'Ostatni start'
    Model = 'Model'; CPUName = 'Procesor'; Cores = 'Procesory logiczne'; CpuSockets = 'Procesory (gniazda)'; CpuCores = 'Rdzenie fizyczne'; CpuLoad = 'Obciążenie CPU (chwilowe) [%]'; RamGB = 'RAM [GB]'; RamUsedPct = 'Użycie RAM [%]'; RamFreeGB = 'Wolny RAM [GB]'
    Domain = 'Domena'; DomainRole = 'Rola w domenie'; IsDC = 'Kontroler domeny'; PendingReboot = 'Oczekujący restart'; LastHotfix = 'Ostatnia aktualizacja'
    LastHotfixDays = 'Dni od aktualizacji'; WSUS = 'Serwer WSUS'; Roles = 'Zainstalowane role'; IsHyperV = 'Rola Hyper-V (serwer jest hostem)'; TimeZone = 'Strefa czasowa'
    PSVersion = 'Wersja PowerShell'; AV = 'Antywirus'; RoleKeys = 'Role i funkcje (nazwy techniczne)'; AppServices = 'Aplikacje serwerowe (usługa|instancja|stan)'
    LicenseStatus = 'Aktywacja Windows'; LicenseStatusId = 'Aktywacja (kod)'; LicenseChannel = 'Kanał licencji'; LicenseGraceDays = 'Aktywacja: pozostało dni'; KmsHost = 'Serwer KMS'
    Subcategory = 'Podkategoria'; Guid = 'GUID'; Setting = 'Ustawienie'; Required = 'Wymagane'
    MaxSizeMB = 'Rozmiar maks. [MB]'; UsedMB = 'Zajęte [MB]'; Mode = 'Tryb'; Records = 'Liczba zdarzeń'; Full = 'Pełny'; Oldest = 'Najstarsze zdarzenie'; CoveredDays = 'Pokrycie [dni]'
    Code = 'Kod'; Health = 'Stan'; WearPct = 'Zużycie [%]'; TempC = 'Temp. [°C]'; UncorrectedErrors = 'Błędy nieskorygowane'; PowerOnHours = 'Godziny pracy'
    Disk = 'Dysk'; CurrentGB = 'Obecnie [GB]'; MaxGB = 'Maks. [GB]'; GrowthGB = 'Może urosnąć [GB]'; Volume = 'Wolumen'; VolumeFreeGB = 'Wolne na wolumenie [GB]'; Heartbeat = 'Heartbeat'
    Rule = 'Reguła zapory'; Ports = 'Porty'; Protocol = 'Protokół'; Profiles = 'Profile zapory'; RemoteAddress = 'Adresy zdalne'; Program = 'Program'; Public = 'Publiczny, z dowolnego adresu'
    Profile = 'Profil sieci'; DomainRoleId = 'Rola w domenie (kod)'; BuildNumber = 'Numer kompilacji'; CommitLimitGB = 'Limit pamięci wirtualnej [GB]'; CommitUsedPct = 'Użycie pamięci wirtualnej [%]'
    PageFileAuto = 'Plik stronicowania zarządzany automatycznie'; PageFiles = 'Pliki stronicowania'; ResourceExhaustion = 'Wyczerpanie pamięci (zdarzenia 2004)'
    TimeSource = 'Źródło czasu (W32Time)'; NtpServer = 'Serwer NTP'; HvTimeSync = 'Czas z hosta Hyper-V'; CollectedUtc = 'Czas zebrania danych (UTC)'; TimeOffsetSec = 'Różnica czasu vs stacja [s]'
    TimeSyncWarn = 'Ostrzeżenia usługi czasu (zdarzenia)'; TimeSyncNoSync = 'Brak synchronizacji czasu od doby (zdarzenia 36)'; TimeSyncLast = 'Ostatnie ostrzeżenie usługi czasu'; ForestRoot = 'Domena główna lasu'; PrivAccounts = 'Konta uprzywilejowane domeny'
    Down = 'Wyłączenie'; Up = 'Start'; DowntimeMin = 'Przestój [min]'; Initiator = 'Zainicjował'; Reason = 'Przyczyna'; Sec = 'Czas [s]'
    CpuUsage = 'CPU [%]'; MemStartupGB = 'RAM startowy [GB]'; ReplicationMode = 'Tryb replikacji'; Checkpoints = 'Checkpointy'; CheckpointType = 'Typ checkpointów'
    AutoStop = 'Przy wyłączeniu hosta'; IntegrationVersion = 'Wersja usług integracji'; GuestOS = 'System gościa'; GuestFQDN = 'Nazwa gościa (FQDN)'
    GuestIP = 'Adresy IP gościa'; Linux = 'Linux'; Clustered = 'W klastrze'; Switch = 'Przełącznik wirtualny'
    Hypervisor = 'Platforma wirtualizacji'; IsVirtual = 'Maszyna wirtualna'; HvHost = 'Host Hyper-V'; HvVmName = 'Nazwa maszyny na hoście'
    HvLogicalCpus = 'Procesory logiczne hosta'; HvNumaSpanning = 'NUMA spanning'; HvVhdPath = 'Domyślna ścieżka dysków VM'; HvVmTotal = 'Maszyny wirtualne'
    HvVmRunning = 'Maszyny działające'; HvVcpuRunning = 'vCPU działających maszyn'; HvVcpuTotal = 'vCPU wszystkich maszyn'
    HvRamAssignedGB = 'RAM przydzielony maszynom [GB]'; HvRamStartupGB = 'RAM startowy wszystkich maszyn [GB]'; HvCluster = 'Klaster'; HvClusterNodes = 'Węzły klastra'
    DurationSec = 'Czas [s]'; Class = 'Rodzaj'; Kind = 'Typ'; Host = 'Host'; Availability = 'Dostępność'; OnList = 'Na liście'; GuestStatus = 'Stan gościa'
    VCpuRatio = 'vCPU : CPU'; RamPct = 'RAM przydzielony [%]'; Vms = 'Maszyny'; Nodes = 'Węzły'; Hosts = 'Hosty'; DisksGBTotal = 'Dyski VM [GB]'
    LastOk = 'Ostatni udany skan'; Seen = 'Skany'; OkPct = 'Udane [%]'; Note = 'Uwagi'; HwSummary = 'Sprzęt'
    Owner = 'Właściciel'; Parent = 'Checkpoint nadrzędny'; StateSince = 'W tym stanie od'; MemMinGB = 'RAM min. [GB]'; MemMaxGB = 'RAM maks. [GB]'; MemDemandGB = 'RAM zapotrzebowanie [GB]'
    AutoStart = 'Przy starcie hosta'; ChainDepth = 'Głębokość łańcucha dysków'; OnSystemDrive = 'Na dysku systemowym hosta'; HvVmms = 'Usługa zarządzania Hyper-V'
    HvCpuLoad = 'Obciążenie CPU hiperwizora [%]'; HvVmReplicas = 'Repliki (Hyper-V Replica)'; HvClusterNodeCount = 'Liczba węzłów klastra'; HvVmId = 'Identyfikator maszyny'
    Truncated = 'Limit zdarzeń osiągnięty'; GroupSID = 'SID grupy'
    # weryfikacja stanu serwerów (tabela, CSV, raport HTML)
    WinRmMs = 'Odpowiedź WinRM [ms]'; AutoStopped = 'Usługi auto niedziałające'; KeyServices = 'Kluczowe usługi'; Ev1h = 'Zdarzenia 1 h (kryt./błędy/ostrz.)'; Ev24h = 'Zdarzenia 24 h (kryt./błędy/ostrz.)'
    CpuPct = 'CPU [%]'; MemPct = 'RAM [%]'; MinFreePct = 'Min. wolne [%]'; Reboot = 'Restart oczekuje'; Checked = 'Sprawdzono'
    Role = 'Rola'; Product = 'Produkt'; Job = 'Zadanie'; LastResult = 'Ostatni wynik'; LastSuccess = 'Ostatnia udana'; SuccessAgeDays = 'Dni od udanej'
    GrowthGBDay = 'Ubywa [GB/dzień]'; FullInDays = 'Pełny za [dni]'; RunAgeDays = 'Dni od uruchomienia'; Runs = 'Uruchomienia'; Failures = 'Nieudane'; Target = 'Miejsce docelowe'
    # pola ze starszych migawek (wersja z sekcją Ochrona)
    AvActive = 'Antywirus aktywny'; AvThirdParty = 'Antywirus innego producenta'; FirewallManagedBy = 'Zapora zarządzana przez'; PartOfDomain = 'W domenie'
}
#endregion

#region ── Funkcje pomocnicze ───────────────────────────────────────────────────
$script:BrushConv = New-Object System.Windows.Media.BrushConverter
$script:BrushCache = @{}
function Brush([string]$Hex) {
    $b = $script:BrushCache[$Hex]
    if (-not $b) { $b = $script:BrushConv.ConvertFromString($Hex); if ($b.CanFreeze) { $b.Freeze() }; $script:BrushCache[$Hex] = $b }
    $b
}
function Get-Header([string]$Name) { if ($script:Headers.ContainsKey($Name)) { $script:Headers[$Name] } else { $Name } }
function Test-IpAddress([string]$Name) { $Name -match '^\d{1,3}(\.\d{1,3}){3}$' -or $Name.Contains(':') }
function Get-DisplayName([string]$Name) {
    if (-not $Name) { return '' }
    if (Test-IpAddress $Name) { return $Name }   # adres IP: obcięcie do kropki dawało np. "10"
    $Name.Split('.')[0].ToUpper()
}
function Get-SafeName([string]$Name) { $Name -replace '[\\/:*?"<>|]', '_' }
function Get-ShortText([string]$s, [int]$n) { $s = "$s" -replace '\s+', ' '; if ($s.Length -gt $n) { $s.Substring(0, $n) + '…' } else { $s.Trim() } }
function Join-Short($Items, [int]$Max) {
    $a = @($Items | Where-Object { $_ })
    $t = (@($a | Select-Object -First $Max)) -join ', '
    if ($a.Count -gt $Max) { $t += " (+$($a.Count - $Max))" }
    $t
}
function Protect-CsvCell($Value) {
    # Wartości pochodzą z audytowanych serwerów (nazwy plików, akcje zadań) – bez tego Excel wykonałby formułę/DDE z komórki
    # liczby w formacie stacji (12,5 w polskim Excelu, nie data 12 maja); liczby ujemne nie są formułą
    if ($Value -is [double] -or $Value -is [single] -or $Value -is [decimal] -or $Value -is [int] -or $Value -is [long]) { return $Value.ToString([Globalization.CultureInfo]::CurrentCulture) }
    $s = "$Value"
    if ($s -match '^[=+\-@\t\r]') { "'" + $s } else { $s }
}
function Export-RowsToCsv($Rows, [string]$Path) {
    # Eksport z polskimi nagłówkami, w kolejności kolumn, z ochroną przed wstrzyknięciem formuł; separator ';', UTF-8 z BOM (Excel)
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    $skip = 'Flag', 'Key', 'Rows', 'SevColor', 'SevBg', 'Rank', 'ServerKey', 'Section', 'IssueKey', '_Search', 'Ignored'
    $out = foreach ($r in $Rows) {
        $h = [ordered]@{}
        # nagłówek też przez Protect-CsvCell – nazwy kolumn spoza listy nagłówków pochodzą z danych serwera (JSON migawki)
        foreach ($p in $r.PSObject.Properties) { if ($skip -notcontains $p.Name -and $p.Name -notlike '_*') { $h[(Protect-CsvCell (Get-Header $p.Name))] = Protect-CsvCell $p.Value } }   # '_*' – pola wewnętrzne, niewidoczne w tabelach
        [pscustomobject]$h
    }
    @($out) | Export-Csv -LiteralPath $Path -NoTypeInformation -Delimiter ';' -Encoding UTF8
}

function New-Issue($ServerKey, $Severity, $Category, $Message, $Section) {
    $m = $script:SevMeta[$Severity]
    $srv = Get-DisplayName $ServerKey
    [pscustomobject]@{
        Severity = $Severity; Server = $srv; Category = $Category; Message = $Message
        ServerKey = $ServerKey; Section = $Section; Rank = $m.Rank; SevColor = $m.Color; SevBg = $m.Bg; Flag = $m.Flag
        IssueKey = (Get-IssueKey $Category $Section $Message); Ignored = $false
        _Search = ("$srv $Category $Message").ToLowerInvariant()
    }
}
$script:LegacyIssueKeys = @{}   # klucz problemu → ten sam problem w dawnym formacie klucza (reguły wyciszeń zapisane przed zmianą)
function Get-IssueKey([string]$Category, [string]$Section, [string]$Message) {
    # Stały klucz problemu do wyciszania: wartości (wolne %, dni, liczniki, daty, adresy, także ze znakiem minus) zastąpione '#', żeby reguła
    # działała przy kolejnych skanach. Cyfry będące częścią nazwy (SRV01, APP-02, KB5034441, 0x80090322), numery po „ID”, „port”, „kod”
    # i wersje (SSL 3.0, TLS 1.0, Windows Server 2016, .NET 4) zostają – wyciszenie jednej maszyny, zdarzenia, portu albo wersji nie może wyciszać innych.
    $m = ("$Message" -replace '(?<![\p{L}\d_])(?<!\d[.,:])(?<!\p{L}-)(?<!(?:ID|port|portu|kod|KB|SSL|TLS|Server|Windows|NET) )\d+(?:[.,:]\d+)*(?![\p{L}\d_])', '#' -replace '(?<![\p{L}\d#-])-#', '#' -replace '\s+', ' ').Trim()
    $key = "$Category|$Section|$m"
    # dawny format (wersje zamieniane na '#', minus poza '#') – tylko do dopasowania starszych reguł wyciszeń (Test-IssueIgnored)
    $old = "$Category|$Section|" + ("$Message" -replace '(?<![\p{L}\d_])(?<!\p{L}-)(?<!(?:ID|Id|port|portu|kod|KB) )\d+(?:[.,:]\d+)*(?![\p{L}\d_])', '#' -replace '\s+', ' ').Trim()
    if ($old -cne $key) { $l = $script:LegacyIssueKeys[$key]; if (-not $l) { $script:LegacyIssueKeys[$key] = $old } elseif (@($l) -notcontains $old) { $script:LegacyIssueKeys[$key] = @($l) + $old } }
    $key
}
function Get-IssueKeyVariants([string]$IssueKey) { @($IssueKey) + @($script:LegacyIssueKeys[$IssueKey] | Where-Object { $_ }) }
#endregion

#region ── Dziennik operacji i dziennik dostępności ────────────────────────────
# Dziennik operacji: lista w panelu na dole okna (ostatnie 3000 wpisów) + plik Logs\ServerReview_RRRRMMDD.log.
# Dziennik dostępności: Logs\Availability_RRRRMM.csv – każdy wynik skanu każdego serwera (status, czas, przyczyna niedostępności).
$script:LogItems  = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
$script:LogUnread = 0
$script:Headless  = $false
$script:LogFailed = $false
function Write-Log {
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Message,
        [ValidateSet('INFO', 'OK', 'WARN', 'ERROR')][string]$Level = 'INFO',
        [string]$Module = 'Program'
    )
    $now = Get-Date
    if (-not $script:Headless) {
        try {
            $items = $script:LogItems
            if ($items.Count -ge 3000) { for ($i = 0; $i -lt 500; $i++) { $items.RemoveAt(0) } }
            $entry = [pscustomobject]@{ Time = $now.ToString('HH:mm:ss'); Level = $Level; Module = $Module; Message = $Message; _Search = ("$Module $Message").ToLowerInvariant() }
            $items.Add($entry)
            if ($ui -and $ui['logList'] -and $ui.logPanel.Visibility -eq 'Visible') { if (Test-LogAtEnd) { $ui.logList.ScrollIntoView($entry) } }
            elseif ($Level -in 'WARN', 'ERROR') { $script:LogUnread++; Update-LogBadge }
        } catch { }
    } else {
        $color = switch ($Level) { 'OK' { 'Green' } 'WARN' { 'Yellow' } 'ERROR' { 'Red' } default { 'Gray' } }
        Write-Host ('{0:HH:mm:ss} [{1}] [{2}] {3}' -f $now, $Level, $Module, $Message) -ForegroundColor $color
    }
    try {
        if (-not (Test-Path -LiteralPath $Config.LogDir)) { New-Item -ItemType Directory -Path $Config.LogDir -Force | Out-Null }
        $file = Join-Path $Config.LogDir ('ServerReview_{0:yyyyMMdd}.log' -f $now)
        $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] [{2}] {3}' -f $now, $Level, $Module, ($Message -replace '\r?\n', ' | ')
        [IO.File]::AppendAllText($file, $line + [Environment]::NewLine, (New-Object Text.UTF8Encoding $false))
    } catch { $script:LogFailed = $true }
}
$script:LogScroll = $null
function Test-LogAtEnd {
    # Nowy wpis przewija listę tylko wtedy, gdy widać jej koniec – użytkownik przewinięty wyżej czyta (albo zaznacza do skopiowania) starsze wpisy
    $sv = $script:LogScroll
    if (-not $sv) {
        $b = if ([System.Windows.Media.VisualTreeHelper]::GetChildrenCount($ui.logList)) { [System.Windows.Media.VisualTreeHelper]::GetChild($ui.logList, 0) }
        $sv = if ($b -and [System.Windows.Media.VisualTreeHelper]::GetChildrenCount($b)) { [System.Windows.Media.VisualTreeHelper]::GetChild($b, 0) }
        if ($sv -isnot [System.Windows.Controls.ScrollViewer]) { return $true }   # szablon listy jeszcze niezbudowany
        $script:LogScroll = $sv
    }
    $sv.VerticalOffset -ge $sv.ScrollableHeight - 1
}
function Update-LogBadge {
    if (-not $ui -or -not $ui['logBadge']) { return }
    if ($script:LogUnread -gt 0) { $ui.logBadgeText.Text = [string][Math]::Min(99, $script:LogUnread); $ui.logBadge.Visibility = 'Visible' }
    else { $ui.logBadge.Visibility = 'Collapsed' }
}
function Get-LogFile { Join-Path $Config.LogDir ('ServerReview_{0:yyyyMMdd}.log' -f (Get-Date)) }

function ConvertTo-CsvSafe([string]$s) { ("$s" -replace '[\r\n]+', ' ' -replace ';', ',').Trim() }
function Add-AvailabilityRecord {
    # Jeden wiersz na wynik skanu serwera (także udany) – podstawa historii dostępności
    param([string]$Name, [string]$Status, $DurationSec, [int]$Crit = 0, [int]$Warn = 0, [string]$Class = '', [string]$Detail = '')
    $now = Get-Date
    try {
        $dur = if ("$DurationSec" -ne '') { ([double]$DurationSec).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture) } else { '' }
        $line = (@(('{0:yyyy-MM-dd HH:mm:ss}' -f $now), $Name, $Status, $dur, $Crit, $Warn, $Class, (ConvertTo-CsvSafe $Detail)) | ForEach-Object { ConvertTo-CsvSafe "$_" }) -join ';'
        $script:AvailPending.Add($line)
        Write-AvailabilityPending
        $k = $Name.ToLowerInvariant()
        if ($script:AvailLines) { if (-not $script:AvailLines.ContainsKey($k)) { $script:AvailLines[$k] = New-Object System.Collections.Generic.List[string] }; $script:AvailLines[$k].Add($line) }
    } catch { Write-Log "Nie zapisano dziennika dostępności: $($_.Exception.Message)" 'WARN' 'Dziennik' }
    # Statystyka 30 dni (kolumna „Dostępność” w tabeli stanu serwerów)
    if ($script:AvailStats) {
        $k = $Name.ToLowerInvariant()
        $st = $script:AvailStats[$k]
        if (-not $st) { $st = @{ Seen = 0; Ok = 0; LastOk = ''; LastFail = ''; FailSince = '' }; $script:AvailStats[$k] = $st }
        $st.Seen++
        $t = '{0:yyyy-MM-dd HH:mm}' -f $now
        if ($Status -eq 'OK') { $st.Ok++; $st.LastOk = $t; $st.FailSince = '' }
        elseif ($Status -eq 'Brak połączenia') { $st.LastFail = $t; if (-not $st.FailSince) { $st.FailSince = $t } }
    }
    $script:HistoryCache.Remove($Name.ToLowerInvariant())
}
# Wiersze jeszcze niezapisane: plik otwarty w Excelu (albo dopisywany w tej chwili przez skan bez okna) blokuje zapis – dopisujemy je przy następnej okazji
$script:AvailPending = New-Object System.Collections.Generic.List[string]
$script:AvailWarned  = $false
function Write-AvailabilityPending {
    if (-not $script:AvailPending.Count) { return }
    try {
        if (-not (Test-Path -LiteralPath $Config.LogDir)) { New-Item -ItemType Directory -Path $Config.LogDir -Force | Out-Null }
        while ($script:AvailPending.Count) {
            $mon = $script:AvailPending[0].Substring(0, 7)   # każdy wiersz do pliku swojego miesiąca (RRRR-MM)
            $part = [string[]]@($script:AvailPending | Where-Object { $_.StartsWith($mon, [StringComparison]::Ordinal) })
            $file = Join-Path $Config.LogDir ('Availability_{0}.csv' -f $mon.Replace('-', ''))
            $fi = New-Object IO.FileInfo $file
            if (-not $fi.Exists) { [IO.File]::WriteAllText($file, 'Czas;Serwer;Status;CzasSkanu;Krytyczne;Ostrzezenia;Rodzaj;Szczegoly' + [Environment]::NewLine, (New-Object Text.UTF8Encoding $true)) }
            $len0 = if ($fi.Exists) { $fi.Length } else { -1 }
            [IO.File]::AppendAllText($file, ($part -join [Environment]::NewLine) + [Environment]::NewLine, (New-Object Text.UTF8Encoding $false))
            # plik zmieniony tylko przez ten program – bez ponownego wczytywania w Sync-AvailabilityStats
            if ($file -eq $script:AvailSync.File -and $len0 -eq $script:AvailSync.Len) { $fi.Refresh(); $script:AvailSync.Len = $fi.Length }
            for ($i = $script:AvailPending.Count - 1; $i -ge 0; $i--) { if ($script:AvailPending[$i].StartsWith($mon, [StringComparison]::Ordinal)) { $script:AvailPending.RemoveAt($i) } }
        }
        if ($script:AvailWarned) { $script:AvailWarned = $false; Write-Log 'Dopisano zaległe wpisy dziennika dostępności.' 'INFO' 'Dziennik' }
    } catch {
        if ($script:AvailPending.Count -gt 20000) { $script:AvailPending.RemoveRange(0, $script:AvailPending.Count - 20000) }
        # jedno ostrzeżenie na okres blokady, nie po jednym na każdy serwer skanu
        if (-not $script:AvailWarned) { $script:AvailWarned = $true; Write-Log "Nie zapisano dziennika dostępności (plik otwarty w innym programie, np. w Excelu?) – wpisy zostaną dopisane później: $($_.Exception.Message)" 'WARN' 'Dziennik' }
    }
}
function Read-AvailabilityLines([int]$Months) {
    # Wiersze z ostatnich N plików miesięcznych (od najstarszego) i wiersze czekające na zapis
    $files = @()
    for ($i = $Months - 1; $i -ge 0; $i--) {
        $f = Join-Path $Config.LogDir ('Availability_{0:yyyyMM}.csv' -f (Get-Date).AddMonths(-$i))
        if (Test-Path -LiteralPath $f) { $files += $f }
    }
    foreach ($f in $files) {
        try { foreach ($l in [IO.File]::ReadLines($f, [Text.Encoding]::UTF8)) { if ($l -and -not $l.StartsWith('Czas;')) { $l } } } catch { }
    }
    foreach ($l in $script:AvailPending) { $l }
}
$script:HistoryCache = @{}
function Get-AvailabilityHistory([string]$Name) {
    # Historia skanów serwera (3 ostatnie miesiące, od najnowszych) – sekcja „Historia skanów i dostępność”
    $k = $Name.ToLowerInvariant()
    if ($script:HistoryCache.ContainsKey($k)) { return $script:HistoryCache[$k] }
    $rows = New-Object System.Collections.Generic.List[object]
    # wiersze tego serwera z pamięci (Initialize-AvailabilityStats) – bez czytania plików z 3 miesięcy przy każdym kliknięciu serwera
    $src = if ($script:AvailLines) { $script:AvailLines[$k] } else { Read-AvailabilityLines 3 }
    foreach ($l in $src) {
        $c = $l.Split(';')
        if ($c.Count -lt 8 -or -not [string]::Equals($c[1], $Name, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $flag = switch ($c[2]) { 'OK' { '' } 'Brak połączenia' { 'crit' } 'Limit czasu' { 'warn' } default { 'info' } }
        $rows.Add([pscustomobject]@{ Time = $c[0]; Status = $c[2]; DurationSec = $c[3]; Crit = $c[4]; Warn = $c[5]; Class = $c[6]; Detail = $c[7]; Flag = $flag })
    }
    $rows.Reverse()
    # na czerwono/żółto tylko bieżąca seria niepowodzeń – wcześniejsze, po których był udany skan, zostają jako informacja
    $okSeen = $false
    foreach ($r in $rows) { if ($r.Status -eq 'OK') { $okSeen = $true } elseif ($okSeen -and $r.Flag -in 'crit', 'warn') { $r.Flag = 'info' } }
    $res = [object[]]$rows.ToArray()
    $script:HistoryCache[$k] = $res
    $res
}
$script:AvailStats = $null
$script:AvailLines = $null   # wiersze dziennika dostępności z 3 miesięcy według serwera (sekcja Historia)
$script:AvailSync  = @{ Date = $null; File = ''; Len = -1 }
function Initialize-AvailabilityStats {
    # Jedno przejście po dzienniku z 3 miesięcy; potem aktualizowane przy każdym wyniku (Add-AvailabilityRecord)
    $stats = @{}
    $lines = @{}
    $cut = (Get-Date).AddDays(-30).ToString('yyyy-MM-dd HH:mm:ss')
    $cur = Join-Path $Config.LogDir ('Availability_{0:yyyyMM}.csv' -f (Get-Date))
    $len = try { $fi = New-Object IO.FileInfo $cur; if ($fi.Exists) { $fi.Length } else { -1 } } catch { -1 }
    foreach ($l in (Read-AvailabilityLines 3)) {
        $c = $l.Split(';')
        if ($c.Count -lt 8) { continue }
        $k = $c[1].ToLowerInvariant()
        $st = $stats[$k]
        if (-not $st) { $st = @{ Seen = 0; Ok = 0; LastOk = ''; LastFail = ''; FailSince = '' }; $stats[$k] = $st }
        if (-not $lines.ContainsKey($k)) { $lines[$k] = New-Object System.Collections.Generic.List[string] }
        $lines[$k].Add($l)
        # procent dostępności z 30 dni; „bez połączenia od” i „ostatni udany” z całego okresu dziennika (dłuższe awarie)
        if ([string]::CompareOrdinal($c[0], $cut) -ge 0) { $st.Seen++; if ($c[2] -eq 'OK') { $st.Ok++ } }
        $t = $c[0].Substring(0, [Math]::Min(16, $c[0].Length))
        if ($c[2] -eq 'OK') { $st.LastOk = $t; $st.FailSince = '' }
        elseif ($c[2] -eq 'Brak połączenia') { $st.LastFail = $t; if (-not $st.FailSince) { $st.FailSince = $t } }
    }
    $script:AvailStats = $stats
    $script:AvailLines = $lines
    $script:AvailSync = @{ Date = (Get-Date).Date; File = $cur; Len = $len }
    $script:HistoryCache.Clear()
}
function Sync-AvailabilityStats {
    # Długo otwarte okno: okno 30 dni przesuwa się co dobę, a wiersze dopisane przez inny proces (skan bez okna z Harmonogramu zadań)
    # zmieniają długość pliku – wtedy statystyka i historia od nowa z plików. Wywoływane przed wczytaniem wyników i po skanie.
    Write-AvailabilityPending
    if (-not $script:AvailStats) { return }
    $len = try { $fi = New-Object IO.FileInfo $script:AvailSync.File; if ($fi.Exists) { $fi.Length } else { -1 } } catch { -2 }
    if ($script:AvailSync.Date -ne (Get-Date).Date -or $len -ne $script:AvailSync.Len) { Initialize-AvailabilityStats }
}
function Remove-OldLogs {
    $days = [int]$Config.LogRetentionDays
    if ($days -lt 1 -or -not (Test-Path -LiteralPath $Config.LogDir)) { return }
    $cut = (Get-Date).AddDays(-$days)
    $cutMonth = $cut.ToString('yyyyMM')
    foreach ($f in @(Get-ChildItem -LiteralPath $Config.LogDir -File -ErrorAction SilentlyContinue)) {
        try {
            # -ErrorAction Stop: plik zablokowany albo bez uprawnień trafia do catch (domyślnie Remove-Item zgłasza błąd niekończący)
            if ($f.Name -match '^ServerReview_(\d{8})\.log$' -and $Matches[1] -lt $cut.ToString('yyyyMMdd')) { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop }
            elseif ($f.Name -match '^Availability_(\d{6})\.csv$' -and $Matches[1] -lt $cutMonth) { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop }
        } catch { Write-Log "Nie usunięto starego dziennika $($f.Name): $($_.Exception.Message)" 'WARN' 'Dziennik' }
    }
}
#endregion

#region ── Migawki: indeks plików, wczytywanie, porządki ───────────────────────
# Snapshots\RRRRMMDD_GGMMSS\<serwer>.json.gz (albo .json – starsze), <serwer>.offline.json – znacznik nieudanej próby.
# Indeks budowany raz (jedno przejście po folderach) i uzupełniany przy zapisie – bez przeszukiwania dysku dla każdego serwera.
$script:SnapIndex = @{}
function Get-SnapshotKey([string]$Name) { (Get-SafeName $Name).ToLowerInvariant() }
function Test-SnapshotDirName([string]$Name) { $Name -match '^\d{8}_\d{6}(_\d+)?$' }   # folder skanu programu (RRRRMMDD_GGMMSS albo z przyrostkiem _2, _3…)
function Get-SnapshotDirs {
    # Tylko foldery skanów, od najnowszego; własne foldery użytkownika (np. „archiwum”, „_kopia”) nie są migawkami ani nie podlegają porządkom.
    # Klucz sortowania stałej długości (przyrostek dopełniony zerami) – kolejność nie zależy od ustawień regionalnych, _10 jest po _9
    try { @([IO.Directory]::GetDirectories($Config.SnapshotDir) | Where-Object { Test-SnapshotDirName ([IO.Path]::GetFileName($_)) } | Sort-Object -Descending { $n = [IO.Path]::GetFileName($_); $n.Substring(0, 15) + '_' + $(if ($n.Length -gt 15) { $n.Substring(16).PadLeft(6, '0') } else { '000001' }) }) }
    catch { Write-Log "Nie można odczytać folderu migawek $($Config.SnapshotDir): $($_.Exception.Message)" 'WARN' 'Migawki'; @() }
}
function Update-SnapshotIndex {
    $idx = @{}
    if (Test-Path -LiteralPath $Config.SnapshotDir) {
        foreach ($dir in (Get-SnapshotDirs)) {
            $dn = [IO.Path]::GetFileName($dir)
            # folder bez uprawnień albo usunięty w trakcie (porządki skanu bez okna) nie przerywa wczytywania pozostałych
            $files = @(); try { $files = [IO.Directory]::GetFiles($dir) } catch { Write-Log "Pominięto folder migawek $dir`: $($_.Exception.Message)" 'WARN' 'Migawki'; continue }
            foreach ($f in $files) {
                $fn = [IO.Path]::GetFileName($f)
                if ($fn -notmatch '^(.+?)(\.offline)?\.json(\.gz)?$') { continue }
                $k = $Matches[1].ToLowerInvariant()
                if (-not $idx.ContainsKey($k)) { $idx[$k] = New-Object System.Collections.Generic.List[object] }
                $idx[$k].Add(@{ Path = $f; Dir = $dn; Offline = [bool]$Matches[2] })
            }
        }
    }
    $script:SnapIndex = $idx
}
function Add-SnapshotIndexEntry([string]$Name, [string]$Path, [bool]$Offline) {
    $k = Get-SnapshotKey $Name
    if (-not $script:SnapIndex.ContainsKey($k)) { $script:SnapIndex[$k] = New-Object System.Collections.Generic.List[object] }
    $dn = [IO.Path]::GetFileName([IO.Path]::GetDirectoryName($Path))
    $list = $script:SnapIndex[$k]
    for ($i = $list.Count - 1; $i -ge 0; $i--) { if ($list[$i].Dir -eq $dn) { $list.RemoveAt($i) } }
    $list.Insert(0, @{ Path = $Path; Dir = $dn; Offline = $Offline })
}
function Get-SnapshotEntries([string]$Name) {
    $l = $script:SnapIndex[(Get-SnapshotKey $Name)]
    # lista z New-Object jest opakowana w PSObject – @($l) rzuca wtedy „Argument types do not match” (PS 5.1), więc ToArray()
    if ($l) { $l.ToArray() } else { @() }
}
function Get-OlderOnlineSnapshots([string]$Name, [string]$AfterPath, [int]$Max = 8) {
    # Udane migawki starsze niż $AfterPath (od najnowszej) – źródło sekcji pominiętych w poprzednim skanie (Merge-PrevSections)
    $out = New-Object System.Collections.Generic.List[string]
    $seen = -not $AfterPath
    foreach ($e in (Get-SnapshotEntries $Name)) {
        if (-not $seen) { if ($e.Path -eq $AfterPath) { $seen = $true }; continue }
        if (-not $e.Offline) { $out.Add($e.Path); if ($out.Count -ge $Max) { break } }
    }
    [string[]]$out.ToArray()
}
function Get-LastOnlineSnapshot([string]$Name, [string]$ExcludeDir = '') {
    foreach ($e in (Get-SnapshotEntries $Name)) { if (-not $e.Offline -and $e.Dir -ne $ExcludeDir -and (Test-Path -LiteralPath $e.Path)) { return $e.Path } }
    ''
}
function Read-Snapshot([string]$Path) {
    try { ConvertFrom-ServerJson (Read-SnapshotText $Path) $script:ArrayKeys } catch { Write-Log "Nie udało się odczytać migawki $Path`: $($_.Exception.Message)" 'WARN' 'Migawki'; $null }
}
function Remove-OldSnapshots {
    # Limit liczymy dla KAŻDEGO serwera osobno (pojedyncze ponowne skany tworzą własne foldery). Błąd jednego pliku nie przerywa porządków.
    $keep = [int]$Config.SnapshotsToKeep
    $removed = 0
    foreach ($k in @($script:SnapIndex.Keys)) {
        $list = $script:SnapIndex[$k]
        # ostatnia udana migawka zostaje zawsze – długo niedostępny serwer nie traci ostatnich znanych danych (znaczniki niedostępności też się liczą do limitu);
        # najnowsza pozycja też – to wynik właśnie zakończonego skanu (znacznik niedostępności albo nowe dane)
        $lastOn = $null; foreach ($x in $list) { if (-not $x.Offline) { $lastOn = $x; break } }
        $i = $list.Count - 1
        $stuck = 0
        while ($list.Count - $stuck -gt $keep -and $i -ge 0) {
            $e = $list[$i]
            if ($i -eq 0 -or [object]::ReferenceEquals($e, $lastOn)) { $i--; continue }
            # z indeksu tylko po udanym usunięciu – zablokowany plik (antywirus, kopia zapasowa) zostaje w indeksie (ponowna próba przy
            # następnych porządkach), ale nie zajmuje miejsca w limicie – inaczej zamiast niego znikałyby nowsze migawki
            try { if (Test-Path -LiteralPath $e.Path) { Remove-Item -LiteralPath $e.Path -Force -ErrorAction Stop; $removed++ }; $list.RemoveAt($i) }
            catch { Write-Log "Nie usunięto starej migawki $($e.Path): $($_.Exception.Message)" 'WARN' 'Migawki'; $stuck++ }
            $i--
        }
    }
    if (Test-Path -LiteralPath $Config.SnapshotDir) {
        foreach ($dir in (Get-SnapshotDirs)) {
            # tylko stare puste foldery – świeży może należeć do skanu, który jeszcze nic nie zapisał (np. drugiej instancji)
            try { if (([DateTime]::Now - [IO.Directory]::GetCreationTime($dir)).TotalSeconds -gt [int]$Config.ScanTimeoutSec -and -not [IO.Directory]::EnumerateFileSystemEntries($dir).GetEnumerator().MoveNext()) { [IO.Directory]::Delete($dir) } } catch { }
        }
    }
    if ($removed) { Write-Log "Usunięto stare migawki: $removed (limit $keep na serwer)" 'INFO' 'Migawki' }
}
function Test-WritableFolder([string]$Path) {
    try {
        New-Item -ItemType Directory -Force -Path $Path -ErrorAction Stop | Out-Null
        $t = Join-Path $Path ('.sr_write_test_{0}.tmp' -f [guid]::NewGuid().ToString('N'))
        [IO.File]::WriteAllText($t, 'x'); [IO.File]::Delete($t)
        $true
    } catch { $false }
}
function Get-DataFolderWarning {
    # Migawki to mapa ataku na całą domenę (administratorzy, udziały, porty, słabości konfiguracji). Folder danych czytelny dla zwykłych
    # użytkowników (Wszyscy, Użytkownicy, Użytkownicy domeny…) – tylko ostrzeżenie w dzienniku; uprawnień nie zmieniamy (skan z Harmonogramu
    # zadań może działać na innym koncie, zespół może używać wspólnego folderu). Sprawdzany folder programu i każdy folder danych: raporty Full,
    # dzienniki i settings.json (adres webhooka, odbiorcy) leżą obok migawek – ograniczenie samych Snapshots nie wystarcza
    $names = @{ 'S-1-1-0' = 'Wszyscy'; 'S-1-5-11' = 'Użytkownicy uwierzytelnieni'; 'S-1-5-32-545' = 'Użytkownicy'; 'S-1-5-7' = 'Logowanie anonimowe' }
    foreach ($p in @(@($Base, $Config.SnapshotDir, $Config.ReportDir, $Config.LogDir, $Config.CacheDir) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)) {
        try {
            $acl = [IO.Directory]::GetAccessControl($p, [System.Security.AccessControl.AccessControlSections]::Access)
            $who = @(@(foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                $sid = "$($r.IdentityReference.Value)"
                $fr = [int]$r.FileSystemRights   # odczyt danych (1), GENERIC_ALL (0x10000000) albo GENERIC_READ (bit znaku) we wpisach dziedziczonych
                if ("$($r.AccessControlType)" -ne 'Allow' -or -not (($fr -band 0x10000001) -or $fr -lt 0)) { continue }
                if ($names.ContainsKey($sid)) { $names[$sid] } elseif ($sid -match '^S-1-5-21-[\d-]+-513$') { 'Użytkownicy domeny' }
            }) | Select-Object -Unique)
        } catch { continue }   # nieczytelne uprawnienia jednego folderu nie wstrzymują sprawdzenia pozostałych
        if ($who.Count) { return "Folder danych $p mogą czytać: $($who -join ', '). Migawki i raporty zawierają listy administratorów, udziały, otwarte porty i słabości konfiguracji serwerów, a settings.json adres webhooka – ogranicz uprawnienia folderu $Base (z podfolderami) do administratorów (i konta zadania skanu bez okna)." }
    }
    ''
}
#endregion

#region ── Ustawienia użytkownika (okno Ustawienia, plik settings.json) ─────────
# Wartości domyślne są w bloku $Config na górze pliku. settings.json (obok skryptu) nadpisuje tylko pozycje z poniższej listy,
# a dodatkowo przechowuje wyciszone problemy, stan okna (Ui) i skrót PIN-u blokady (Lock).
$script:SettingDefs = @(
    @{ Group = 'Skan'; Key = 'EventDays';              Type = 'int';  Min = 1;   Max = 180;     Label = 'Zakres zdarzeń [dni]' }
    @{ Group = 'Skan'; Key = 'MaxEvents';              Type = 'int';  Min = 100; Max = 100000;  Label = 'Limit pobieranych zdarzeń (osobno dla każdego dziennika i rodzaju)' }
    @{ Group = 'Skan'; Key = 'IncludeWarnings';        Type = 'bool';                           Label = 'Uwzględniaj ostrzeżenia z dzienników System/Application (dużo szumu)' }
    @{ Group = 'Skan'; Key = 'ThrottleLimit';          Type = 'int';  Min = 1;   Max = 100;     Label = 'Ile serwerów skanować równolegle' }
    @{ Group = 'Skan'; Key = 'ServerTimeoutSec';       Type = 'int';  Min = 60;  Max = 7200;    Label = 'Limit czasu jednego serwera [s]' }
    @{ Group = 'Skan'; Key = 'ConnectTimeoutSec';      Type = 'int';  Min = 5;   Max = 300;     Label = 'Limit nawiązania połączenia WinRM [s]' }
    @{ Group = 'Skan'; Key = 'ScanTimeoutSec';         Type = 'int';  Min = 300; Max = 86400;   Label = 'Limit czasu całego skanu [s]' }
    @{ Group = 'Skan'; Key = 'Preflight';              Type = 'bool';                           Label = 'Szybki test portu WinRM 5985 przed skanem (wyłączone serwery są rozpoznawane w kilka sekund)' }
    @{ Group = 'Skan'; Key = 'RetryFailed';            Type = 'bool';                           Label = 'Po skanie ponów raz serwery z błędem, który może być chwilowy (restart, przeciążony WinRM)' }
    @{ Group = 'Progi: system i dyski'; Key = 'DiskWarnPct';       Type = 'int'; Min = 1; Max = 99;     Label = 'Dysk: ostrzeżenie poniżej [% wolnego]' }
    @{ Group = 'Progi: system i dyski'; Key = 'DiskCritPct';       Type = 'int'; Min = 1; Max = 99;     Label = 'Dysk: krytyczne poniżej [% wolnego]' }
    @{ Group = 'Progi: system i dyski'; Key = 'DiskForecastDays';     Type = 'int'; Min = 1; Max = 365; Label = 'Prognoza dysku: ostrzeżenie, gdy spadnie poniżej progu krytycznego w ciągu [dni]' }
    @{ Group = 'Progi: system i dyski'; Key = 'DiskForecastCritDays'; Type = 'int'; Min = 1; Max = 365; Label = 'Prognoza dysku: krytyczne, gdy zapełni się w ciągu [dni]' }
    @{ Group = 'Progi: system i dyski'; Key = 'DiskMinFreeGB';     Type = 'int'; Min = 0; Max = 1000000; Label = 'Dysk: krytyczne tylko, gdy wolnego jest też mniej niż [GB] (duże wolumeny; 0 = bez warunku)' }
    @{ Group = 'Progi: system i dyski'; Key = 'RamWarnPct';        Type = 'int'; Min = 1; Max = 100;    Label = 'RAM: ostrzeżenie od [%]' }
    @{ Group = 'Progi: system i dyski'; Key = 'CommitWarnPct';     Type = 'int'; Min = 1; Max = 100;    Label = 'Pamięć wirtualna (commit): ostrzeżenie od [%]' }
    @{ Group = 'Progi: system i dyski'; Key = 'UptimeWarnDays';    Type = 'int'; Min = 1; Max = 3650;   Label = 'Uptime: ostrzeżenie powyżej [dni]' }
    @{ Group = 'Progi: system i dyski'; Key = 'PatchWarnDays';     Type = 'int'; Min = 1; Max = 3650;   Label = 'Aktualizacje: ostrzeżenie po [dniach]' }
    @{ Group = 'Progi: system i dyski'; Key = 'SupportWarnDays';   Type = 'int'; Min = 1; Max = 3650;   Label = 'Koniec wsparcia systemu: uprzedzaj [dni] wcześniej' }
    @{ Group = 'Progi: system i dyski'; Key = 'TimeSkewWarnSec';   Type = 'int'; Min = 1; Max = 86400;  Label = 'Różnica czasu: ostrzeżenie od [s]' }
    @{ Group = 'Progi: system i dyski'; Key = 'TimeSkewCritSec';   Type = 'int'; Min = 1; Max = 86400;  Label = 'Różnica czasu: krytyczne od [s]' }
    @{ Group = 'Progi: system i dyski'; Key = 'DiskWearWarnPct';   Type = 'int'; Min = 1; Max = 100;    Label = 'Zużycie SSD: ostrzeżenie od [%]' }
    @{ Group = 'Progi: system i dyski'; Key = 'DiskRetryWarn';     Type = 'int'; Min = 1; Max = 100000; Label = 'Ponowienia/resety I/O dysku: ostrzeżenie od [liczba]' }
    @{ Group = 'Progi: system i dyski'; Key = 'BugCheckCritCount'; Type = 'int'; Min = 1; Max = 1000;   Label = 'BSOD: krytyczne od [liczba w okresie]' }
    @{ Group = 'Progi: system i dyski'; Key = 'BackupWarnDays';    Type = 'int'; Min = 1; Max = 365;    Label = 'Kopia zapasowa: ostrzeżenie, gdy ostatnia udana starsza niż [dni]' }
    @{ Group = 'Progi: system i dyski'; Key = 'BackupCritDays';    Type = 'int'; Min = 1; Max = 365;    Label = 'Kopia zapasowa: krytyczne, gdy ostatnia udana starsza niż [dni]' }
    @{ Group = 'Progi: role (SQL, DHCP)'; Key = 'SqlLogBackupHours'; Type = 'int'; Min = 1; Max = 8760; Label = 'SQL: baza w modelu FULL bez kopii dziennika – ostrzeżenie po [godzinach]' }
    @{ Group = 'Progi: role (SQL, DHCP)'; Key = 'DhcpWarnPct';       Type = 'int'; Min = 1; Max = 100;  Label = 'DHCP: zajętość zakresu – ostrzeżenie od [%]' }
    @{ Group = 'Progi: role (SQL, DHCP)'; Key = 'DhcpCritPct';       Type = 'int'; Min = 1; Max = 100;  Label = 'DHCP: zajętość zakresu – krytyczne od [%]' }
    @{ Group = 'Progi: bezpieczeństwo'; Key = 'CertWarnDays';       Type = 'int'; Min = 1; Max = 3650;    Label = 'Certyfikaty: ostrzeżenie na [dni] przed wygaśnięciem' }
    @{ Group = 'Progi: bezpieczeństwo'; Key = 'FailedLogonWarn';    Type = 'int'; Min = 1; Max = 1000000; Label = 'Nieudane logowania: ostrzeżenie od [liczba] prób jednego konta z jednego źródła' }
    @{ Group = 'Progi: bezpieczeństwo'; Key = 'RecentSoftwareDays'; Type = 'int'; Min = 1; Max = 3650;    Label = 'Nowe oprogramowanie: z ostatnich [dni]' }
    @{ Group = 'Podatności (CVE)'; Key = 'CveCheck';        Type = 'bool';                    Label = 'Sprawdzaj brakujące poprawki Windows (CVE) – stacja pobiera dane Microsoft i katalog CISA KEV' }
    @{ Group = 'Podatności (CVE)'; Key = 'CveMonths';       Type = 'int'; Min = 1; Max = 36;  Label = 'Dane CVE z ostatnich [miesięcy]' }
    @{ Group = 'Podatności (CVE)'; Key = 'CveRefreshHours'; Type = 'int'; Min = 1; Max = 720; Label = 'Pobieraj dane CVE ponownie po [godzinach]' }
    @{ Group = 'Podatności (CVE)'; Key = 'CveProxy';        Type = 'string'; Hint = 'np. http://proxy.firma.local:8080'; Label = 'Serwer proxy dla pobierania danych CVE (puste = ustawienia systemowe)' }
    @{ Group = 'Powiadomienia (skan bez okna)'; Key = 'NotifyOnlyNew';    Type = 'bool';   Label = 'Powiadamiaj tylko o nowych problemach (bez powtarzania tych samych po każdym skanie)' }
    @{ Group = 'Powiadomienia (skan bez okna)'; Key = 'NotifyWarnings';   Type = 'bool';   Label = 'Powiadamiaj także o ostrzeżeniach (domyślnie tylko problemy krytyczne)' }
    @{ Group = 'Powiadomienia (skan bez okna)'; Key = 'SmtpServer';       Type = 'string'; Hint = 'np. smtp.firma.local (puste = bez e-maila)'; Label = 'Serwer SMTP' }
    @{ Group = 'Powiadomienia (skan bez okna)'; Key = 'SmtpPort';         Type = 'int'; Min = 1; Max = 65535; Label = 'Port SMTP' }
    @{ Group = 'Powiadomienia (skan bez okna)'; Key = 'SmtpUseSsl';       Type = 'bool';   Label = 'SMTP: szyfrowanie (STARTTLS)' }
    @{ Group = 'Powiadomienia (skan bez okna)'; Key = 'SmtpFrom';         Type = 'string'; Hint = 'np. serverreview@firma.local'; Label = 'Nadawca' }
    @{ Group = 'Powiadomienia (skan bez okna)'; Key = 'SmtpTo';           Type = 'list';   Label = 'Odbiorcy (jeden adres na linię)' }
    @{ Group = 'Powiadomienia (skan bez okna)'; Key = 'SmtpAttachReport'; Type = 'bool';   Label = 'Dołącz raport HTML do wiadomości' }
    @{ Group = 'Powiadomienia (skan bez okna)'; Key = 'WebhookUrl';       Type = 'string'; Hint = 'adres webhooka Slack, Mattermost albo Teams (puste = bez webhooka)'; Label = 'Webhook' }
    @{ Group = 'Powiadomienia (skan bez okna)'; Key = 'WebhookTeams';     Type = 'bool';   Label = 'Webhook Microsoft Teams (Workflows – karta adaptacyjna) zamiast formatu Slack' }
    @{ Group = 'Hyper-V'; Key = 'CheckpointWarnDays'; Type = 'int'; Min = 1;  Max = 3650; Label = 'Checkpoint: ostrzeżenie po [dniach]' }
    @{ Group = 'Hyper-V'; Key = 'HostRamWarnPct';     Type = 'int'; Min = 30; Max = 300;  Label = 'Host: RAM przydzielony działającym maszynom – ostrzeżenie od [% RAM hosta]' }
    @{ Group = 'Hyper-V'; Key = 'VcpuRatioWarn';      Type = 'int'; Min = 1;  Max = 64;   Label = 'Host: vCPU działających maszyn na procesor logiczny – ostrzeżenie powyżej' }
    @{ Group = 'Hyper-V'; Key = 'HvHostMinFreeGB';    Type = 'int'; Min = 1;  Max = 512;  Label = 'Host: ostrzeżenie, gdy wolnej pamięci zostaje mniej niż [GB] (zamiast progu RAM %)' }
    @{ Group = 'Hyper-V'; Key = 'VmOffInfoDays';      Type = 'int'; Min = 1;  Max = 3650; Label = 'Maszyna wyłączona dłużej niż [dni] = prawdopodobnie wycofana (informacja zamiast ostrzeżenia)' }
    @{ Group = 'Weryfikacja stanu'; Key = 'HealthErr1hWarn';   Type = 'int'; Min = 1;   Max = 1000000; Label = 'Błędy (System + Application) w ostatniej godzinie – ostrzeżenie od [liczba]' }
    @{ Group = 'Weryfikacja stanu'; Key = 'HealthErr24hWarn';  Type = 'int'; Min = 1;   Max = 1000000; Label = 'Błędy w ostatnich 24 h – ostrzeżenie od [liczba]' }
    @{ Group = 'Weryfikacja stanu'; Key = 'HealthWarn24hWarn'; Type = 'int'; Min = 1;   Max = 1000000; Label = 'Ostrzeżenia w ostatnich 24 h – ostrzeżenie od [liczba]' }
    @{ Group = 'Weryfikacja stanu'; Key = 'HealthCpuWarnPct';  Type = 'int'; Min = 1;   Max = 100;     Label = 'CPU (średnia z 3 pomiarów) – ostrzeżenie od [%] (RAM, pamięć wirtualna, dyski i czas – progi z grupy „Progi: system i dyski”)' }
    @{ Group = 'Weryfikacja stanu'; Key = 'HealthCertDays';    Type = 'int'; Min = 1;   Max = 365;     Label = 'Certyfikaty komputera – ostrzeżenie na [dni] przed wygaśnięciem' }
    @{ Group = 'Weryfikacja stanu'; Key = 'HealthMaxEvents';   Type = 'int'; Min = 500; Max = 50000;   Label = 'Limit odczytywanych zdarzeń z 24 h (osobno System i Application)' }
    @{ Group = 'Weryfikacja stanu'; Key = 'HealthTimeoutSec';  Type = 'int'; Min = 20;  Max = 600;     Label = 'Limit czasu sprawdzenia jednego serwera [s]' }
    @{ Group = 'Weryfikacja stanu'; Key = 'HealthAutoMinutes'; Type = 'int'; Min = 0;   Max = 1440;    Label = 'Sprawdzaj wszystkie serwery automatycznie co [min] (0 = wyłączone; także pole „Auto co” w widoku)' }
    @{ Group = 'Diagnostyka i Active Directory'; Key = 'DiagTimeoutMs';  Type = 'int';  Min = 200; Max = 15000; Label = 'Diagnoza niedostępności: limit próby DNS/ping/portu [ms]' }
    @{ Group = 'Diagnostyka i Active Directory'; Key = 'DiagPorts';      Type = 'intlist';                      Label = 'Diagnoza niedostępności: sprawdzane porty TCP (jeden na linię)' }
    @{ Group = 'Diagnostyka i Active Directory'; Key = 'AdSearchBase';   Type = 'string';                       Label = '„Pobierz z AD”: jednostka organizacyjna (DN), puste = cała domena' }
    @{ Group = 'Diagnostyka i Active Directory'; Key = 'AdInactiveDays'; Type = 'int';  Min = 14;  Max = 3650;  Label = '„Pobierz z AD”: pomijaj konta nieaktywne dłużej niż [dni] (min. 14 – AD odświeża datę logowania komputera co 9–14 dni)' }
    @{ Group = 'Dane, dziennik i blokada'; Key = 'SnapshotsToKeep';   Type = 'int';  Min = 2; Max = 10000; Label = 'Ile migawek (skanów) każdego serwera przechowywać (min. 2 – poprzedni skan to podstawa sekcji Zmiany)' }
    @{ Group = 'Dane, dziennik i blokada'; Key = 'CompressSnapshots'; Type = 'bool';                       Label = 'Kompresuj migawki (.json.gz – ok. 10x mniej miejsca)' }
    @{ Group = 'Dane, dziennik i blokada'; Key = 'LogRetentionDays';  Type = 'int';  Min = 7; Max = 3650;  Label = 'Przechowuj dziennik operacji i dostępności [dni]' }
    @{ Group = 'Dane, dziennik i blokada'; Key = 'AdminPromptOnStart'; Type = 'bool';                      Label = 'Uruchomiony bez uprawnień administratora – proponuj ponowne uruchomienie jako administrator (potwierdzenie UAC)' }
    @{ Group = 'Dane, dziennik i blokada'; Key = 'LockIdleMinutes';   Type = 'int';  Min = 0; Max = 240;   Label = 'Blokada programu po bezczynności [min] (0 = wyłączona; wymaga PIN-u)' }
    @{ Group = 'Listy'; Key = 'Folders';                Type = 'list';    Label = 'Foldery sprawdzane na serwerach (jeden na linię, zmienne środowiskowe dozwolone)' }
    @{ Group = 'Listy'; Key = 'IgnoredStoppedServices'; Type = 'list';    Label = 'Usługi automatyczne, których zatrzymanie jest OK (jedna na linię, wildcardy *)' }
    @{ Group = 'Listy'; Key = 'ExposedPorts';           Type = 'intlist'; Label = 'Porty wrażliwe dla sekcji Ekspozycja (jeden na linię)' }
    @{ Group = 'Listy'; Key = 'IgnoredWmiConsumers';    Type = 'list';    Label = 'Subskrypcje WMI traktowane jako systemowe (jedna na linię)' }
)
$script:SectionGroups = [ordered]@{
    'System i stabilność'  = @('Hardware', 'Disks', 'DiskHealth', 'Crashes', 'Backup', 'Events', 'Restarts', 'Downtime', 'EventLogs', 'Updates', 'Software')
    'Bezpieczeństwo'       = @('Hardening', 'SecurityEvents', 'AuditPolicy', 'Exposure', 'Persistence', 'Admins', 'LocalUsers', 'Certificates', 'Shares', 'Autostart')
    'Usługi, sieć i pliki' = @('Services', 'Tasks', 'Network', 'Listening', 'Connections', 'Sessions', 'Folders')
    'Role serwera'         = @('DomainController', 'ADSecurity', 'AppRoles', 'HyperV', 'Checkpoints', 'VMStorage', 'Cluster')
}
# Stan okna i blokady – zapisywane razem z ustawieniami, ale nie są „ustawieniami skanu”
$script:UiState = [ordered]@{ WindowWidth = 1540; WindowHeight = 940; WindowMaximized = $false; LogVisible = $false; LogHeight = 200 }
$script:LockCfg = [ordered]@{ Hash = ''; Salt = ''; Length = 0; RequireAtStart = $true }

function ConvertTo-Hashtable($Object) {
    $h = @{}
    if ($null -eq $Object) { return $h }
    if ($Object -is [System.Collections.IDictionary]) { foreach ($k in $Object.Keys) { $h["$k"] = $Object[$k] }; return $h }
    foreach ($p in $Object.PSObject.Properties) { $h[$p.Name] = $p.Value }
    $h
}
function Get-ConfigSnapshot {
    $h = @{}
    foreach ($d in $script:SettingDefs) { $v = $Config[$d.Key]; if ($v -is [array]) { $h[$d.Key] = $v.Clone() } else { $h[$d.Key] = $v } }
    $h.SkipSections = [string[]]@($Config.SkipSections | Where-Object { $_ })
    $h
}
function Set-ConfigFromValues([hashtable]$Values) {
    # nieznane klucze są ignorowane, wartości spoza zakresu lub złego typu – pomijane (zostaje poprzednia wartość)
    foreach ($d in $script:SettingDefs) {
        if (-not $Values.ContainsKey($d.Key)) { continue }
        $v = $Values[$d.Key]
        try {
            if ($d.Type -eq 'bool') { $Config[$d.Key] = [bool]$v }
            elseif ($d.Type -eq 'string') { $Config[$d.Key] = "$v".Trim() }
            elseif ($d.Type -eq 'list') { $Config[$d.Key] = [string[]]@(@($v) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
            elseif ($d.Type -eq 'intlist') { $Config[$d.Key] = [int[]]@(@($v) | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | ForEach-Object { [int]$_ }) }
            else { $n = [int]$v; if ($n -ge $d.Min -and $n -le $d.Max) { $Config[$d.Key] = $n } }
        } catch {}
    }
    if ($Values.ContainsKey('SkipSections')) { $Config.SkipSections = [string[]]@(@($Values.SkipSections) | Where-Object { $script:ArrayKeys -contains $_ }) }
    # Limit jednego serwera musi przekraczać limit połączenia (inaczej limit czasu przerywa samo łączenie)
    if ($Config.ServerTimeoutSec -le $Config.ConnectTimeoutSec) { $Config.ServerTimeoutSec = $Config.ConnectTimeoutSec + 60 }
}
function ConvertTo-IgnoreRules($List) {
    @(foreach ($r in @($List)) {
        if ($null -eq $r) { continue }
        $h = ConvertTo-Hashtable $r
        if (-not "$($h['Key'])") { continue }
        [pscustomobject]@{ Server = $(if ("$($h['Server'])") { "$($h['Server'])" } else { '*' }); Key = "$($h['Key'])"; Text = "$($h['Text'])"; Added = "$($h['Added'])"; By = "$($h['By'])" }
    })
}
function Update-IgnoreSet {
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in @($Config.IgnoredIssues)) { if ($r) { [void]$set.Add("$($r.Server)|$($r.Key)") } }
    $script:IgnoreSet = $set
}
function Test-IssueIgnored([string]$ServerKey, [string]$IssueKey) {
    if ($script:IgnoreSet.Contains("$ServerKey|$IssueKey") -or $script:IgnoreSet.Contains("*|$IssueKey")) { return $true }
    # reguła zapisana dawnym kluczem (wersje SSL/TLS/systemu zamieniane na '#') nadal wycisza ten problem
    foreach ($k in @($script:LegacyIssueKeys[$IssueKey])) { if ($k -and ($script:IgnoreSet.Contains("$ServerKey|$k") -or $script:IgnoreSet.Contains("*|$k"))) { return $true } }
    $false
}
function Import-UserSettings {
    $script:SettingsWarning = $null
    $f = $Config.SettingsFile
    # Brak pliku: przerwany zapis starszej wersji (usunięty plik, została kopia .tmp). Plik nieczytelny (np. ręczna edycja z błędem JSON):
    # kopia .bad_<data> i wczytanie poprzedniej wersji (.bak) – inaczej zamknięcie programu zapisałoby wartości domyślne
    # w miejsce wyciszeń i PIN-u, bez śladu
    $src = $f; $why = ''
    if (-not (Test-Path -LiteralPath $f)) {
        if (-not (Test-Path -LiteralPath "$f.tmp")) { Update-IgnoreSet; return }
        $src = "$f.tmp"; $why = "Brak pliku ustawień $f – wczytano kopię z przerwanego zapisu ($src)."
    }
    try {
        $j = $null
        try { $j = [IO.File]::ReadAllText($src, [Text.Encoding]::UTF8) | ConvertFrom-Json; if ($null -eq $j) { throw 'pusty plik' } }
        catch {
            $bad = "$src.bad_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
            try { Copy-Item -LiteralPath $src -Destination $bad -ErrorAction Stop } catch { $bad = '' }
            $why = "Nie udało się wczytać ustawień z $src`: $($_.Exception.Message)$(if ($bad) { " (zachowano kopię: $bad)" })."
            if (-not (Test-Path -LiteralPath "$f.bak")) { throw $why }
            $j = [IO.File]::ReadAllText("$f.bak", [Text.Encoding]::UTF8) | ConvertFrom-Json
            if ($null -eq $j) { throw $why }
            $why += " Wczytano poprzednią wersję ($f.bak) – sprawdź ustawienia i wyciszenia."
        }
        $script:SettingsWarning = $(if ($why) { $why })
        $h = ConvertTo-Hashtable $j
        Set-ConfigFromValues $h
        if ($h.ContainsKey('IgnoredIssues')) { $Config.IgnoredIssues = @(ConvertTo-IgnoreRules $h.IgnoredIssues) }
        if ($h.ContainsKey('Ui')) {
            $u = ConvertTo-Hashtable $h.Ui
            foreach ($k in @($script:UiState.Keys)) { if ($u.ContainsKey($k) -and $null -ne $u[$k]) { $script:UiState[$k] = $u[$k] } }
            try { $script:UiState.WindowWidth = [Math]::Max(1180, [int]$script:UiState.WindowWidth); $script:UiState.WindowHeight = [Math]::Max(680, [int]$script:UiState.WindowHeight) } catch { $script:UiState.WindowWidth = 1540; $script:UiState.WindowHeight = 940 }
            try { $script:UiState.LogHeight = [Math]::Min(700, [Math]::Max(90, [int]$script:UiState.LogHeight)) } catch { $script:UiState.LogHeight = 200 }
            $script:UiState.WindowMaximized = [bool]$script:UiState.WindowMaximized
            $script:UiState.LogVisible = [bool]$script:UiState.LogVisible
        }
        if ($h.ContainsKey('Lock')) {
            $l = ConvertTo-Hashtable $h.Lock
            $script:LockCfg.Hash = "$($l['Hash'])"; $script:LockCfg.Salt = "$($l['Salt'])"
            try { $script:LockCfg.Length = [int]$l['Length'] } catch { $script:LockCfg.Length = 0 }
            if ($l.ContainsKey('RequireAtStart')) { $script:LockCfg.RequireAtStart = [bool]$l['RequireAtStart'] }
            if ($script:LockCfg.Length -lt 4 -or $script:LockCfg.Length -gt 8 -or -not $script:LockCfg.Salt) { $script:LockCfg.Hash = '' }
        }
    }
    catch { $script:SettingsWarning = $(if ($why) { "$why Użyto wartości domyślnych – wyciszenia problemów i PIN blokady nie działają, dopóki ich nie ustawisz." } else { "Nie udało się wczytać ustawień z $src`: $($_.Exception.Message). Użyto wartości domyślnych." }) }
    Update-IgnoreSet
}
function Save-UserSettings {
    $o = [ordered]@{ Saved = (Get-Date -Format 's'); Version = $script:AppVersion }
    foreach ($d in $script:SettingDefs) { $o[$d.Key] = $Config[$d.Key] }
    $o.SkipSections  = [string[]]@($Config.SkipSections | Where-Object { $_ })
    $o.IgnoredIssues = @($Config.IgnoredIssues)
    $o.Ui            = [pscustomobject]$script:UiState
    $o.Lock          = [pscustomobject]$script:LockCfg
    $json = [pscustomobject]$o | ConvertTo-Json -Depth 4
    $f = $Config.SettingsFile
    $tmp = "$f.tmp"
    [IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding $false))
    # podmiana jednym krokiem (poprzednia wersja zostaje jako .bak) – przerwanie zapisu (wylogowanie, zamknięcie systemu) nie zostawia programu bez ustawień
    if (-not (Test-Path -LiteralPath $f)) { [IO.File]::Move($tmp, $f); return }
    try { [IO.File]::Replace($tmp, $f, "$f.bak") }
    catch { [IO.File]::Copy($f, "$f.bak", $true); [IO.File]::Delete($f); [IO.File]::Move($tmp, $f) }   # system plików bez ReplaceFile (np. niektóre udziały)
}
$script:IgnoreSet = $null
$script:ConfigDefaults = Get-ConfigSnapshot
Import-UserSettings
#endregion

#region ── Analiza wyników ──────────────────────────────────────────────────────
function Invoke-ServerAnalysis {
    param([string]$Name, $D, $Prev)
    $C = $Config
    $list = New-Object System.Collections.Generic.List[object]
    function AddI($sev, $cat, $msg, $sec) { $list.Add((New-Issue $Name $sev $cat $msg $sec)) }
    function SetFlag($row, $f) {
        if (-not $row) { return }
        $rank = @{ crit = 0; warn = 1; info = 2; muted = 3 }
        $cur = "$($row.Flag)"
        if (-not $cur -or $rank[$f] -lt $rank[$cur]) { $row.Flag = $f }
    }

    if ($D.PSObject.Properties['Unsupported'] -and $D.Unsupported) {
        AddI 'Info' 'Łączność' "Nie skanowano: $($D.Unsupported)" 'Issues'
        $D | Add-Member -NotePropertyName _Changes -NotePropertyValue @() -Force
        return , $list.ToArray()
    }
    if ($D.Offline) {
        # Niedostępność: przyczyna z diagnostyki (DNS, ping, porty, AD, błąd WinRM) + stan maszyny wirtualnej na hoście Hyper-V
        $dg    = if ($D.PSObject.Properties['Diag']) { $D.Diag } else { $null }
        $cls   = if ($dg) { "$($dg.Class)" } else { '' }
        $cause = if ($dg -and $dg.Cause) { "$($dg.Cause)" } else { Get-ShortText $D.Error 300 }
        $vm    = Find-VmForServer $Name $D
        $sev   = 'Krytyczny'
        $msg   = "Brak połączenia: $cause."
        if ($cls -eq 'Timeout') { $sev = 'Ostrzeżenie'; $msg = "Skan przerwany – przekroczono limit czasu ($($C.ServerTimeoutSec) s); brak aktualnych danych." }
        elseif ($cls -eq 'Remote') { $sev = 'Ostrzeżenie'; $msg = "$cause." }
        # RunningCritical (utracony dostęp do plików maszyny) jako przyczyna tylko wtedy, gdy gość faktycznie nie odpowiada w sieci
        $vmOff = $vm -and ("$($vm.Row.State)" -notlike 'Running*' -or ("$($vm.Row.State)" -like '*Critical' -and (Test-NetworkDown $D)))
        if ($vmOff) {
            $vst = "$($vm.Row.State)"
            $since = "$($vm.Row.PSObject.Properties['StateSince'].Value)"
            $t = [datetime]::MinValue
            $long = $since -and [datetime]::TryParseExact($since, 'yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$t) -and ((Get-Date) - $t).TotalDays -gt $C.VmOffInfoDays
            $sev = if ($vst -like '*Critical' -or $vst -eq 'Paused') { 'Krytyczny' } elseif ($vst -eq 'Off' -and $long) { 'Info' } else { 'Ostrzeżenie' }
            $msg = "Maszyna wirtualna $($vm.Row.Name) jest $(Get-VmStateText $vst)$(if ($since) { " od $since" }) na hoście $($vm.HostDisplay) (stan z $($vm.ScannedAt)) – dlatego serwer nie odpowiada."
            if ($vst -eq 'Paused') { $msg += ' Wstrzymanie to zwykle brak miejsca na wolumenie z dyskami maszyny.' }
            elseif ($vst -like '*Critical') { $msg += ' Hyper-V nie ma dostępu do plików maszyny (wolumen/CSV niedostępny lub pełny).' }
            elseif ($long) { $msg += " Wyłączona ponad $($C.VmOffInfoDays) dni – prawdopodobnie wycofana; usuń serwer z listy albo go wycisz." }
        } elseif ($vm) {
            $hb = "$($vm.Row.Heartbeat)"
            if ($hb -match '^(LostCommunication|NoContact|Error)') { $msg += " Maszyna działa na hoście $($vm.HostDisplay), ale system gościa nie odpowiada (heartbeat: $hb) – możliwe zawieszenie systemu albo awaria usług integracji." }
            else { $msg += " Maszyna działa na hoście $($vm.HostDisplay)$(if ($hb) { " (heartbeat: $hb)" })." }
            if ("$($vm.Row.State)" -like '*Critical') { $msg += " Stan maszyny $($vm.Row.State) – Hyper-V nie ma dostępu do części jej plików (wolumen/CSV niedostępny lub pełny)." }
        }
        # host Hyper-V, na którym maszyna ostatnio działała, też nie odpowiada – przyczyną jest najpewniej host (jeden problem krytyczny na hoście)
        # tylko gdy gość nie odpowiada w sieci: odmowa dostępu, Kerberos, WinRM czy zapora to odpowiedź gościa (nie jest na martwym hoście), DNS nie zależy od hosta
        $hostDown = $false
        if (-not $vm -and (Test-NetworkDown $D)) {
            $hk = Find-ServerKey (Get-LastHvHost $D)
            if ($hk -and $hk -ne $Name -and (Test-NetworkDown $script:Data[$hk])) {
                $hostDown = $true; $sev = 'Ostrzeżenie'
                $msg += " Host Hyper-V $(Get-DisplayName $hk), na którym ostatnio działała ta maszyna, też nie odpowiada – zacznij od hosta."
            }
        }
        if ($dg -and $dg.Notes) { $msg += " Uwagi: $($dg.Notes)." }
        $av = if ($script:AvailStats) { $script:AvailStats[$Name.ToLowerInvariant()] } else { $null }
        if ($av -and $av.FailSince) { $msg += " Bez połączenia od $($av.FailSince)$(if ($av.LastOk) { ", ostatni udany skan $($av.LastOk)" })." }
        elseif ($D.PSObject.Properties['_Last'] -and $D._Last) { $msg += " Ostatnie dane z $($D._Last.ScannedAt)." }
        AddI $sev 'Łączność' $msg 'Diagnostics'
        if ($dg -and $dg.Remedy -and -not $vmOff -and -not $hostDown) { AddI 'Info' 'Łączność' "Zalecenie: $($dg.Remedy)" 'Diagnostics' }
        $D | Add-Member -NotePropertyName _Changes -NotePropertyValue @() -Force
        return , @($list | Sort-Object Rank)
    }
    $days = if ($D.Days) { $D.Days } else { $C.EventDays }

    # System
    $s = $D.System
    if ($s) {
        if ($s.UptimeDays -gt $C.UptimeWarnDays) { AddI 'Ostrzeżenie' 'System' "Uptime $($s.UptimeDays) dni – serwer dawno nie był restartowany" 'System' }
        if ($s.PendingReboot) { AddI 'Ostrzeżenie' 'System' "Oczekuje na restart ($($s.PendingReboot))" 'System' }
        if ($null -ne $s.LastHotfixDays) {
            if ($s.LastHotfixDays -lt 0) { AddI 'Info' 'Aktualizacje' 'Nie udało się ustalić daty ostatniej aktualizacji' 'Updates' }
            elseif ($s.LastHotfixDays -gt $C.PatchWarnDays) { AddI 'Ostrzeżenie' 'Aktualizacje' "Ostatnia aktualizacja $($s.LastHotfixDays) dni temu ($($s.LastHotfix))" 'Updates' }
        }
        # Host Hyper-V: pamięć przydzielona maszynom to „zajęty” RAM z założenia – liczy się zapas wolnej pamięci, nie procent
        if ($s.IsHyperV -and $s.PSObject.Properties['HvRamAssignedGB'] -and "$($s.HvRamAssignedGB)" -ne '' -and [double]$s.HvRamAssignedGB -gt 0) {
            # wolny RAM wprost z kolektora (procent jest zaokrąglony do 1% – na dużym hoście to kilka GB)
            $freeGB = if ($s.PSObject.Properties['RamFreeGB'] -and "$($s.RamFreeGB)" -ne '') { [math]::Round([double]$s.RamFreeGB, 1) } else { [math]::Round([double]$s.RamGB * (100 - [double]$s.RamUsedPct) / 100, 1) }
            $rootGB = [math]::Round([double]$s.RamGB - $freeGB - [double]$s.HvRamAssignedGB, 1)
            if ($freeGB -lt $C.HvHostMinFreeGB) { AddI 'Ostrzeżenie' 'Hyper-V' "Na hoście zostało $freeGB GB wolnej pamięci (maszyny: $($s.HvRamAssignedGB) GB, system hosta: ok. $rootGB GB z $($s.RamGB) GB) – kolejne maszyny i migracje się nie uruchomią" 'HvHost' }
        }
        elseif ($s.RamUsedPct -ge $C.RamWarnPct) { AddI 'Ostrzeżenie' 'Zasoby' "Wysokie użycie RAM: $($s.RamUsedPct)% z $($s.RamGB) GB" 'System' }
        # Aktywacja Windows: brak aktywacji lub prolongata; KMS odnawia aktywację co 7 dni (180 dni ważności) – mniej niż 150 dni = odnawianie nie działa od miesiąca
        if ($s.PSObject.Properties['LicenseStatusId'] -and "$($s.LicenseStatusId)" -ne '') {
            $lg = if ("$($s.LicenseGraceDays)" -ne '') { [double]$s.LicenseGraceDays } else { $null }
            $lid = [int]$s.LicenseStatusId
            if ($lid -ne 1) {
                $sv = if ($null -ne $lg -and $lg -le 7) { 'Krytyczny' } else { 'Ostrzeżenie' }
                AddI $sv 'System' "Windows nie jest aktywowany: $($s.LicenseStatus)$(if ($null -ne $lg) { ", zostało $([math]::Floor($lg)) dni" }) (kanał $($s.LicenseChannel))" 'System'
            } elseif ("$($s.LicenseChannel)" -eq 'VOLUME_KMSCLIENT' -and $null -ne $lg -and $lg -lt 150) {
                $sv = if ($lg -lt 30) { 'Krytyczny' } else { 'Ostrzeżenie' }
                AddI $sv 'System' "Aktywacja KMS nie odnawia się – wygaśnie za $([math]::Floor($lg)) dni$(if ($s.KmsHost) { " (serwer KMS: $($s.KmsHost))" } else { ' (serwer KMS z DNS: rekord _vlmcs._tcp)' })" 'System'
            }
        }
        if ($s.IsHyperV -and $s.PSObject.Properties['HvVmms'] -and "$($s.HvVmms)" -and "$($s.HvVmms)" -ne 'Running') { AddI 'Ostrzeżenie' 'Hyper-V' "Usługa zarządzania Hyper-V (vmms) nie działa ($($s.HvVmms)) – maszyny działają, ale nie da się nimi zarządzać ani ich migrować" 'HvHost' }
    }
    # Ostatni skan nie powiódł się (limit czasu), ale są wcześniejsze dane – pokazujemy je z ostrzeżeniem
    if ($D.PSObject.Properties['_ScanNote'] -and $D._ScanNote) { AddI 'Ostrzeżenie' 'Skan' "$($D._ScanNote)" 'History' }

    # Dyski
    # Prognoza: regresja liniowa wolnego miejsca z historii migawek (DiskHistory) z ostatnich 30 dni, tylko przy niezmienionym rozmiarze dysku
    $dHist = @{}
    foreach ($p in @($D.PSObject.Properties['DiskHistory'].Value)) { if ($p -and $p.Drive) { $k = "$($p.Drive)".ToLowerInvariant(); if (-not $dHist.ContainsKey($k)) { $dHist[$k] = New-Object System.Collections.Generic.List[object] }; $dHist[$k].Add($p) } }
    $hNow = Get-Date
    foreach ($r in $D.Disks) {
        $msg = "Dysk $($r.Drive) $($r.Label): wolne $($r.FreePct)% ($($r.FreeGB) z $($r.SizeGB) GB)"
        # duży wolumen (ustawienie DiskMinFreeGB): mimo niskiego procentu zostaje dużo miejsca – ostrzeżenie zamiast problemu krytycznego
        $bigOk = [int]$C.DiskMinFreeGB -gt 0 -and [double]$r.FreeGB -ge [int]$C.DiskMinFreeGB
        if ($r.FreePct -lt $C.DiskCritPct -and -not $bigOk) { AddI 'Krytyczny' 'Dyski' $msg 'Disks'; SetFlag $r 'crit' }
        elseif ($r.FreePct -lt $C.DiskWarnPct) { AddI 'Ostrzeżenie' 'Dyski' $msg 'Disks'; SetFlag $r 'warn' }
        $full = ''; $rate = ''
        $pts = @($dHist["$($r.Drive)".ToLowerInvariant()] | Where-Object { $_ })
        $xs = New-Object System.Collections.Generic.List[double]; $ys = New-Object System.Collections.Generic.List[double]
        foreach ($p in $pts) {
            $t = [datetime]::MinValue
            if (-not [datetime]::TryParseExact("$($p.T)", 'yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$t)) { continue }
            $age = ($hNow - $t).TotalDays
            if ($age -gt 30 -or "$($p.FreeGB)" -eq '' -or [math]::Abs([double]$p.SizeGB - [double]$r.SizeGB) -gt [math]::Max(1, [double]$r.SizeGB * 0.02)) { continue }
            $xs.Add(-$age); $ys.Add([double]$p.FreeGB)
        }
        if ($xs.Count -ge 3 -and (($xs | Measure-Object -Maximum -Minimum) | ForEach-Object { $_.Maximum - $_.Minimum }) -ge 2) {
            $mx = ($xs | Measure-Object -Average).Average; $my = ($ys | Measure-Object -Average).Average
            $sxy = 0.0; $sxx = 0.0
            for ($i = 0; $i -lt $xs.Count; $i++) { $sxy += ($xs[$i] - $mx) * ($ys[$i] - $my); $sxx += ($xs[$i] - $mx) * ($xs[$i] - $mx) }
            $b = if ($sxx -gt 0) { $sxy / $sxx } else { 0 }   # GB na dzień (ujemne = ubywa)
            $span = ($xs | Measure-Object -Maximum -Minimum) | ForEach-Object { $_.Maximum - $_.Minimum }
            if ($b -lt 0 -and -$b * $span -ge 1) {
                $free = [double]$r.FreeGB
                $dFull = [math]::Floor($free / -$b)
                $dCrit = [math]::Floor(($free - [double]$r.SizeGB * $C.DiskCritPct / 100) / -$b)
                $full = [int]$dFull; $rate = [math]::Round(-$b, 2)
                $tm = "ubywa ok. $rate GB/dzień (trend z $([math]::Round($span)) dni), wolne $free GB"
                # poniżej progu krytycznego jest już problem krytyczny; duży wolumen (ostrzeżenie) dostaje prognozę, gdy zapełni się w ciągu DiskForecastCritDays
                if ($r.FreePct -lt $C.DiskCritPct -and (-not $bigOk -or $dFull -gt $C.DiskForecastCritDays)) { }
                elseif ($dFull -le $C.DiskForecastCritDays) { AddI 'Krytyczny' 'Dyski' "Dysk $($r.Drive) $($r.Label) zapełni się za ok. $dFull dni – $tm" 'Disks'; SetFlag $r 'crit' }
                elseif ($dCrit -le $C.DiskForecastDays) { AddI 'Ostrzeżenie' 'Dyski' "Dysk $($r.Drive) $($r.Label) spadnie poniżej $($C.DiskCritPct)% wolnego za ok. $([math]::Max(0, $dCrit)) dni, zapełni się za ok. $dFull dni – $tm" 'Disks'; SetFlag $r 'warn' }
            }
        }
        $r | Add-Member -NotePropertyName GrowthGBDay -NotePropertyValue $rate -Force
        $r | Add-Member -NotePropertyName FullInDays -NotePropertyValue $full -Force
    }

    # Usługi
    # Program lub skrypt w folderze, w którym zwykli użytkownicy mogą tworzyć pliki (Temp, Users\Public, PerfLogs) – podłożenie pliku
    # (np. biblioteki DLL obok programu) daje uprawnienia konta usługi/zadania. AppData poza Temp pominięte (aktualizatory na RDS).
    $wrRx = '(?i)(?:^|[\s"''=,;(])(?:[a-z]:\\(?:temp|tmp|perflogs|users\\public|windows\\temp)|%(?:temp|tmp|public)%|[a-z]:\\users\\[^\\"]+\\appdata\\local\\temp|%localappdata%\\temp)\\[^"|<>]*?\.(?:exe|dll|com|scr|cpl|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|msi|jar|py)(?=$|[\s"'',;|)])'
    foreach ($r in $D.Services) {
        if ($r.StartMode -like 'Auto*' -and $r.State -ne 'Running') {
            $ignored = $false
            foreach ($p in $C.IgnoredStoppedServices) { if ($r.Name -like $p) { $ignored = $true; break } }
            # start wyzwalany zdarzeniem (Trigger Start) z kodem 0 albo 1077: usługa sama kończy pracę i wraca przy zdarzeniu – stan normalny
            $ecTxt = "$($r.PSObject.Properties['ExitCode'].Value)"
            if ("$($r.PSObject.Properties['Trigger'].Value)" -eq 'Tak' -and $ecTxt -in '0', '1077') { $ignored = $true }
            $ecNote = switch -regex ($ecTxt) { '^0?$' { '' } '^1067$' { ' – proces usługi zakończył się nieoczekiwanie (kod wyjścia 1067)' } '^1066/' { " – usługa zgłosiła własny błąd (kod wyjścia $ecTxt)" } '^1077$' { ' – nie była uruchamiana od startu systemu (kod wyjścia 1077)' } default { " (kod wyjścia $ecTxt)" } }
            if (-not $ignored) { AddI 'Ostrzeżenie' 'Usługi' "Usługa automatyczna zatrzymana: $($r.DisplayName) ($($r.Name))$ecNote" 'Services'; SetFlag $r 'warn' }
        }
        # w C:\Program Files i C:\Windows zwykły użytkownik domyślnie nie utworzy pliku – takie ścieżki są tylko zaleceniem w Konfiguracji bezpieczeństwa
        if ($r.Unquoted -eq 'Tak' -and "$($r.Path)" -match '^\s*c:\\(Program Files( \(x86\))?|Windows)\\') { SetFlag $r 'info' }
        elseif ($r.Unquoted -eq 'Tak') { AddI 'Ostrzeżenie' 'Bezpieczeństwo' "Niecytowana ścieżka usługi ze spacjami: $($r.Name) – $($r.Path)" 'Services'; SetFlag $r 'warn' }
        if ("$($r.Path)" -match $wrRx) { AddI 'Ostrzeżenie' 'Bezpieczeństwo' "Usługa $($r.Name) (konto $($r.Account)) uruchamia plik z folderu, w którym zwykli użytkownicy mogą tworzyć pliki: $(Get-ShortText $r.Path 150)" 'Services'; SetFlag $r 'warn' }
    }

    # Zadania
    foreach ($r in $D.Tasks) {
        if ($r.Failed -eq 'Tak') { AddI 'Ostrzeżenie' 'Harmonogram' "Zadanie $($r.Path): $($r.ResultText) ($($r.Result)), ostatnio $($r.LastRun)" 'Tasks'; SetFlag $r 'warn' }
        if ("$($r.Action)" -match $wrRx) { AddI 'Ostrzeżenie' 'Bezpieczeństwo' "Zadanie $($r.Path) (konto $($r.RunAs)) uruchamia plik z folderu, w którym zwykli użytkownicy mogą tworzyć pliki: $(Get-ShortText $r.Action 150)" 'Tasks'; SetFlag $r 'warn' }
    }
    # Konta domenowe usług i zadań („konto|usługa X”): lekka lista, która przetrwa New-SlimData (Services i Tasks to HeavyKeys) –
    # Update-VmIndex porównuje ją z kontami uprzywilejowanymi domeny. Kopia lekka nie ma już tych sekcji, więc listy nie nadpisujemy.
    if (-not $D.PSObject.Properties['_Slim']) {
        $ra = @(@($D.Services | Where-Object { $_ } | ForEach-Object { "$($_.Account)|usługa $($_.Name)" }) + @($D.Tasks | Where-Object { $_ } | ForEach-Object { "$($_.RunAs)|zadanie $($_.Path)" }) | Where-Object { $_ -match '^[^|]*[\\@][^|]*\|' -and $_ -notmatch '^(\.|NT AUTHORITY|NT SERVICE|BUILTIN|IIS APPPOOL|NT VIRTUAL MACHINE)\\' } | Sort-Object -Unique)
        $D | Add-Member -NotePropertyName _RunAs -NotePropertyValue ([string[]]$ra) -Force
    }

    # Autostart: Debugger IFEO dla programów dostępnych z ekranu logowania = znany backdoor (SYSTEM bez logowania, także przez RDP);
    # pozostałe wpisy w rzadziej używanych miejscach – jedna informacja; polecenia z folderów zapisywalnych dla użytkowników
    $oddAuto = New-Object System.Collections.Generic.List[string]
    foreach ($r in $D.Autostart) {
        $loc = "$($r.Location)"
        if ($loc -like 'IFEO*' -and "$($r.Name)" -in 'sethc.exe', 'utilman.exe', 'osk.exe', 'narrator.exe', 'magnify.exe', 'displayswitch.exe', 'atbroker.exe') { AddI 'Krytyczny' 'Bezpieczeństwo' "Debugger IFEO dla $($r.Name): $(Get-ShortText $r.Command 120) – uruchamia się zamiast tego programu z ekranu logowania (także RDP), z uprawnieniami SYSTEM i bez logowania" 'Autostart'; SetFlag $r 'crit' }
        elseif ($loc -match '^(IFEO|SilentProcessExit|AppInit_DLLs|Session Manager|LSA)') { $oddAuto.Add("$loc $($r.Name): $(Get-ShortText $r.Command 60)"); SetFlag $r 'info' }
        if ("$($r.Command)" -match $wrRx) { AddI 'Ostrzeżenie' 'Bezpieczeństwo' "Autostart $($r.Name) ($loc) uruchamia plik z folderu, w którym zwykli użytkownicy mogą tworzyć pliki: $(Get-ShortText $r.Command 150)" 'Autostart'; SetFlag $r 'warn' }
    }
    if ($oddAuto.Count) { AddI 'Info' 'Bezpieczeństwo' "Wpisy w rzadziej używanych miejscach autostartu (IFEO, AppInit_DLLs, Session Manager, pakiety LSA) – sprawdź, czy są znane: $(Join-Short $oddAuto 3)" 'Autostart' }

    # Zdarzenia
    # Kernel-Power 41 i EventLog 6008 omawia sekcja Restarty (jeden problem na serwer zamiast kilku)
    foreach ($r in @($D.Events | Where-Object { $_.Level -eq 'Krytyczny' -and -not (("$($_.Source)" -eq 'Microsoft-Windows-Kernel-Power' -and "$($_.Id)" -eq '41') -or ("$($_.Source)" -eq 'EventLog' -and "$($_.Id)" -eq '6008')) } | Select-Object -First 8)) {
        AddI 'Ostrzeżenie' 'Zdarzenia' "Zdarzenie krytyczne $($r.Source) (ID $($r.Id)) ×$($r.Count), ostatnio $($r.Last): $(Get-ShortText $r.Message 140)" 'Events'
        SetFlag $r 'warn'
    }
    $errRows = @($D.Events | Where-Object Level -eq 'Błąd')
    if ($errRows.Count) {
        $total = ($errRows | Measure-Object Count -Sum).Sum
        $top   = $errRows | Sort-Object Count -Descending | Select-Object -First 1
        AddI 'Info' 'Zdarzenia' "$total błędów ($($errRows.Count) rodzajów) w System/Application z $days dni; najczęstszy: $($top.Source) ID $($top.Id) ×$($top.Count)" 'Events'
        foreach ($r in $errRows) { if ($r.Count -ge 20) { SetFlag $r 'info' } }
    }
    # Nieudane instalacje aktualizacji (WindowsUpdateClient 20) – przyczyna braku poprawek wprost. Bez problemu: poprawka zainstalowana
    # później (KB na liście zainstalowanych) i definicje Defendera (wiek sygnatur ocenia Konfiguracja bezpieczeństwa)
    foreach ($r in @($D.Events | Where-Object { "$($_.Source)" -eq 'Microsoft-Windows-WindowsUpdateClient' -and "$($_.Id)" -eq '20' })) {
        $wuMsg = "$($r.Message)"
        $wuKb = [regex]::Match($wuMsg, '(?i)\bKB\d{6,8}\b').Value.ToUpperInvariant()
        $wuCode = [regex]::Match($wuMsg, '0x[0-9A-Fa-f]{8}').Value
        $wuTitle = if ($wuCode) { $wuMsg.Substring($wuMsg.IndexOf($wuCode) + $wuCode.Length) -replace '^[\s:.]+', '' } else { '' }
        if (-not $wuTitle) { $wuTitle = $wuMsg }
        if (($wuKb -and $s -and ",$($s.PSObject.Properties['HotFixIds'].Value)," -like "*,$wuKb,*") -or $wuKb -in 'KB2267602', 'KB2461484', 'KB915597') { SetFlag $r 'info'; continue }
        AddI 'Ostrzeżenie' 'Aktualizacje' "Nieudane instalacje aktualizacji ×$($r.Count) w $days dni, ostatnia $($r.Last)$(if ($wuCode) { " z błędem $wuCode" }): $(Get-ShortText $wuTitle 150)" 'Events'
        SetFlag $r 'warn'
    }

    # Restarty
    # Jedno nieoczekiwane wyłączenie zapisuje 41 i 6008 – zdarzenia w odstępie do 5 minut liczymy jako jeden incydent
    $unexp = @($D.Restarts | Where-Object { [int]$_.Id -in 6008, 41 } | Sort-Object Time)
    if ($unexp.Count) {
        $inc = 0; $lastT = $null
        foreach ($r in $unexp) {
            SetFlag $r 'warn'
            $t = $null; try { $t = [datetime]::ParseExact("$($r.Time)", 'yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) } catch {}
            if (-not $t -or -not $lastT -or ($t - $lastT).TotalMinutes -gt 5) { $inc++ }
            if ($t) { $lastT = $t }
        }
        AddI 'Ostrzeżenie' 'Stabilność' "Nieoczekiwane wyłączenia w $days dni: $inc (ostatnio $($unexp[-1].Time)) – sprawdź sekcję Przestoje" 'Restarts'
    }

    # Bezpieczeństwo
    $sec   = @($D.SecurityEvents)
    $fails = @($sec | Where-Object { $_.Id -in 4625, 4771 })
    if ($fails.Count) {
        # suma ze stałą treścią (bez nazw kont, więc wyciszenie działa w kolejnych skanach); ostrzeżenia osobno dla konta i źródła ponad próg oraz dla źródła próbującego wielu kont
        $ft   = ($fails | Measure-Object Count -Sum).Sum
        $fAcc = @($fails | ForEach-Object { "$($_.Account)" -replace '^.*\\', '' } | Where-Object { $_ } | Sort-Object -Unique)
        # ucięcie wg znacznika z migawki (limit z czasu skanu, nie bieżące ustawienie); starsza migawka bez znacznika – porównanie z bieżącym limitem
        $tm = @(@($D.PSObject.Properties['Truncated'].Value) -like 'Security 4625*')
        $trFrom = if ($tm.Count -and "$($tm[0])" -match '\(od ([^)]+)\)') { "od $($Matches[1])" } else { 'z części okresu' }   # nawias w wyrażeniu regularnym nie może być wewnątrz $( ) w ciągu
        $tr = if ($tm.Count) { " (osiągnięto limit pobieranych zdarzeń – pełne dane dopiero $trFrom, faktycznie może być więcej)" } elseif (-not $D.PSObject.Properties['Truncated'] -and $ft -ge $C.MaxEvents) { " (osiągnięto limit $($C.MaxEvents) pobieranych zdarzeń – faktycznie może być więcej)" } else { '' }
        AddI 'Info' 'Bezpieczeństwo' "$ft nieudanych logowań w $days dni (różnych kont: $($fAcc.Count))$tr" 'SecurityEvents'
        $hot = @($fails | Where-Object { [int]$_.Count -ge $C.FailedLogonWarn } | Sort-Object { [int]$_.Count } -Descending)
        foreach ($r in @($hot | Select-Object -First 5)) { AddI 'Ostrzeżenie' 'Bezpieczeństwo' "Nieudane logowania konta $($r.Account)$(if ($r.Source) { " z $($r.Source)" })$(if ("$($r.Id)" -eq '4771') { ' (Kerberos)' }): ×$($r.Count) w $days dni – stare hasło w usłudze, zadaniu albo na telefonie, albo próba odgadnięcia hasła" 'SecurityEvents' }
        if ($hot.Count -gt 5) { AddI 'Ostrzeżenie' 'Bezpieczeństwo' "Kolejne konta z co najmniej $($C.FailedLogonWarn) nieudanymi logowaniami z jednego źródła: $($hot.Count - 5) – zobacz sekcję Zdarzenia bezpieczeństwa" 'SecurityEvents' }
        foreach ($r in $hot) { SetFlag $r 'warn' }
        # password spray: z jednego źródła po kilka prób na wiele różnych kont – próg na konto tego nie wyłapie
        foreach ($sg in @($fails | Group-Object { @("$($_.Source)".Trim() -split '\s+')[0] } | Where-Object { $_.Name -and $_.Name -notmatch '^(127\.|::1$)' })) {
            $sa = @($sg.Group | ForEach-Object { "$($_.Account)" -replace '^.*\\', '' } | Where-Object { $_ } | Sort-Object -Unique)
            if ($sa.Count -lt 10) { continue }
            AddI 'Ostrzeżenie' 'Bezpieczeństwo' "Możliwy atak na hasła (password spray) z $($sg.Name): nieudane logowania na różne konta (kont: $($sa.Count), prób: $(($sg.Group | Measure-Object Count -Sum).Sum)) w $days dni – jeśli to serwer pośredniczący w logowaniu (Exchange, ADFS, RDS, VPN), mogą to być pomyłki użytkowników" 'SecurityEvents'
            foreach ($r in $sg.Group) { SetFlag $r 'warn' }
        }
        foreach ($r in $fails) { if ([int]$r.Count -ge 5) { SetFlag $r 'info' } }
    }
    # Nieudane logowania z adresów publicznych = usługa logowania dostępna z internetu
    # (tylko IPv4 – globalne adresy IPv6 bywają wewnętrzne; 100.64.0.0/10 to CGNAT, nie internet)
    $privRx   = '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.|0\.0\.0\.0|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)'
    $pubFails = @($fails | Where-Object { $ip = @((("$($_.Source)" -replace '^::ffff:', '').Trim()) -split '\s+')[0]; $ip -match '^(\d{1,3}\.){3}\d{1,3}$' -and $ip -notmatch $privRx })
    if ($pubFails.Count) {
        $pn  = ($pubFails | Measure-Object Count -Sum).Sum
        $ips = @($pubFails | ForEach-Object { @((("$($_.Source)" -replace '^::ffff:', '').Trim()) -split '\s+')[0] } | Sort-Object -Unique)
        AddI 'Krytyczny' 'Bezpieczeństwo' "Nieudane logowania z adresów publicznych: $pn prób z $($ips.Count) adresów (np. $(Join-Short $ips 3)) – logowanie (RDP/SMB) jest prawdopodobnie dostępne z internetu" 'SecurityEvents'
        foreach ($r in $pubFails) { SetFlag $r 'crit' }
    }
    # Wyczyszczenie dziennika – zawsze i bez limitu: żadna liczba zmian kont i grup nie może go ukryć
    foreach ($r in @($sec | Where-Object { $_.Id -in 1102, 104 })) { AddI 'Krytyczny' 'Bezpieczeństwo' "$($r.Event) – wykonał: $($r.By), $($r.Time) $($r.Detail)" 'SecurityEvents'; SetFlag $r 'crit' }
    # Utworzenie/usunięcie konta i zmiany w grupach uprzywilejowanych (po SID; migawki sprzed _GroupSid – każda grupa): do 10 osobno, reszta zbiorczo.
    # Zmiany członkostwa w zwykłych grupach – jedna informacja (każda osobno zasypywała listę, a różne treści nie dawały się wyciszyć jedną regułą)
    $privGrpRx = '-(512|518|519|520|526|527)$|^S-1-5-32-(544|548|549|550|551|555|578|580)$'
    $chgHot = New-Object System.Collections.Generic.List[object]; $chgPlain = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($sec | Where-Object { $_.Id -in 4720, 4726, 4728, 4732, 4756 })) {
        $gsid = "$($r.PSObject.Properties['_GroupSid'].Value)"
        if (($r.Id -in 4720, 4726) -or -not $gsid -or $gsid -match $privGrpRx -or "$($r.Detail)" -match 'grupa: DnsAdmins$') { $chgHot.Add($r) } else { $chgPlain.Add($r) }
    }
    foreach ($r in @($chgHot | Select-Object -First 10)) { AddI 'Ostrzeżenie' 'Bezpieczeństwo' "$($r.Event): $($r.Account) $($r.Detail) (wykonał: $($r.By), $($r.Time))" 'SecurityEvents' }
    if ($chgHot.Count -gt 10) { AddI 'Ostrzeżenie' 'Bezpieczeństwo' "Kolejne zmiany kont i grup uprzywilejowanych w $days dni: $($chgHot.Count - 10) – pełna lista w sekcji Zdarzenia bezpieczeństwa" 'SecurityEvents' }
    foreach ($r in $chgHot) { SetFlag $r 'warn' }
    if ($chgPlain.Count) { AddI 'Info' 'Bezpieczeństwo' "Zmiany członkostwa w zwykłych grupach w $days dni: $($chgPlain.Count) – lista w sekcji Zdarzenia bezpieczeństwa" 'SecurityEvents'; foreach ($r in $chgPlain) { SetFlag $r 'info' } }
    $inst = @($sec | Where-Object { $_.Id -in 4697, 7045 })
    if ($inst.Count) { AddI 'Info' 'Bezpieczeństwo' ("Zainstalowane usługi w $days dni: " + (Join-Short ($inst | ForEach-Object { $_.Detail }) 3)) 'SecurityEvents' }
    foreach ($r in @($sec | Where-Object { $_.Id -in 4697, 7045, 4698, 4740, 4722, 4724 })) { SetFlag $r 'info' }

    # Oprogramowanie
    $recent = @($D.Software | Where-Object { $null -ne $_.InstallDays -and $_.InstallDays -le $C.RecentSoftwareDays })
    if ($recent.Count) {
        AddI 'Info' 'Oprogramowanie' ("Zainstalowane lub zaktualizowane w ostatnich $($C.RecentSoftwareDays) dniach: " + (Join-Short ($recent | ForEach-Object { "$($_.Name) $($_.Version)" }) 4)) 'Software'
        foreach ($r in $recent) { SetFlag $r 'info' }
    }

    # Grupy, konta
    # Grupy obejmujące (prawie) wszystkich – rozpoznawane po SID, więc niezależnie od języka nazw
    $wideSid = @{ 'S-1-1-0' = 'Wszyscy'; 'S-1-5-7' = 'logowanie anonimowe'; 'S-1-5-11' = 'Użytkownicy uwierzytelnieni'; 'S-1-5-32-545' = 'Użytkownicy'; 'S-1-5-4' = 'Interaktywni'; 'S-1-5-2' = 'Sieć' }
    $wideRid = @{ '513' = 'Użytkownicy domeny'; '514' = 'Goście domeny'; '515' = 'Komputery domeny' }
    foreach ($r in $D.Admins) {
        $ms = "$($r.PSObject.Properties['SID'].Value)"; $gs = "$($r.PSObject.Properties['GroupSID'].Value)"
        $wide = if ($wideSid.ContainsKey($ms)) { $wideSid[$ms] } elseif ($ms -match '^S-1-5-21-[\d-]+-(51[345])$') { $wideRid[$Matches[1]] } else { '' }
        if ($wide -and $gs -eq 'S-1-5-32-544') { AddI 'Krytyczny' 'Uprawnienia' "W grupie $($r.Group) jest $($r.Member) ($wide) – administratorem serwera jest praktycznie każdy" 'Admins'; SetFlag $r 'crit' }
        elseif ($wide -and $gs -eq 'S-1-5-32-580') { AddI 'Ostrzeżenie' 'Uprawnienia' "W grupie $($r.Group) jest $($r.Member) ($wide) – zdalne zarządzanie (WinRM) dla wszystkich" 'Admins'; SetFlag $r 'warn' }
        elseif ($wide) { SetFlag $r 'info' }   # Użytkownicy pulpitu zdalnego – typowe na serwerach sesji RDS
        elseif ($r.Member -match '^S-1-5-') { AddI 'Info' 'Uprawnienia' "Osierocony SID w grupie $($r.Group): $($r.Member)" 'Admins'; SetFlag $r 'info' }
    }
    foreach ($r in $D.LocalUsers) {
        if ($r.Enabled -eq 'Tak' -and "$($r.SID)" -like '*-501') { AddI 'Ostrzeżenie' 'Konta' "Włączone konto Gość ($($r.Name))" 'LocalUsers'; SetFlag $r 'warn' }
        elseif ($r.Enabled -eq 'Tak' -and "$($r.SID)" -like 'S-1-5-21-*-500') {
            # wbudowany administrator z hasłem sprzed roku – zwykle to samo hasło z obrazu systemu na wielu serwerach (bez LAPS)
            $pt = [datetime]::MinValue
            if ([datetime]::TryParseExact("$($r.PasswordLastSet)", 'yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$pt) -and ((Get-Date) - $pt).TotalDays -gt 365) {
                AddI 'Ostrzeżenie' 'Konta' "Wbudowane konto administratora ($($r.Name)) jest włączone, a jego hasło nie było zmieniane od $([int]((Get-Date) - $pt).TotalDays) dni – to samo hasło na wielu serwerach ułatwia ruch boczny (LAPS)" 'LocalUsers'; SetFlag $r 'warn'
            }
        }
        elseif ($r.Enabled -eq 'Tak' -and $r.PasswordNeverExpires -eq 'Tak') { SetFlag $r 'info' }
    }
    $pne = @($D.LocalUsers | Where-Object { $_.Enabled -eq 'Tak' -and $_.PasswordNeverExpires -eq 'Tak' })
    if ($pne.Count) { AddI 'Info' 'Konta' ("Włączone konta lokalne z hasłem bez wygasania: " + (Join-Short ($pne | ForEach-Object { $_.Name }) 5)) 'LocalUsers' }

    # Udziały, certyfikaty, foldery
    # Zapis dla grup obejmujących wszystkich (Wszyscy, Użytkownicy uwierzytelnieni, Użytkownicy, Użytkownicy domeny…): na poziomie udziału
    # i w NTFS folderu głównego. Sam udział z „Wszyscy: pełna kontrola” przy zamkniętym NTFS to typowa, poprawna konfiguracja.
    $shCreate = New-Object System.Collections.Generic.List[string]
    foreach ($r in $D.Shares) {
        $ew = "$($r.EveryoneWrite)"; $ewWho = $ew -replace '^[^:]*:\s*', ''
        if ($ew -like 'udział i NTFS: *') { AddI 'Ostrzeżenie' 'Udziały' "Udział $($r.Name) ($($r.Path)): zapis dla wszystkich na poziomie udziału i NTFS ($ewWho) – każdy użytkownik może zmieniać, usuwać i szyfrować pliki" 'Shares'; SetFlag $r 'warn' }
        elseif ($ew -like 'udział i NTFS (tworzenie plików)*') { $shCreate.Add("$($r.Name) ($ewWho)"); SetFlag $r 'info' }
        elseif ($ew -like 'tylko udział*') { SetFlag $r 'info' }
        elseif ($ew -eq 'Tak') { AddI 'Info' 'Udziały' "Udział $($r.Name) ($($r.Path)): Wszyscy mają zapis na poziomie udziału – sprawdź NTFS" 'Shares'; SetFlag $r 'info' }   # migawki sprzed sprawdzania NTFS
        elseif ($ew) { AddI 'Info' 'Udziały' "Udział $($r.Name) ($($r.Path)): zapis dla wszystkich na poziomie udziału ($ewWho), nie udało się odczytać uprawnień NTFS – sprawdź NTFS" 'Shares'; SetFlag $r 'info' }
    }
    if ($shCreate.Count) { AddI 'Info' 'Udziały' "Udziały, w których każdy użytkownik może tworzyć nowe pliki i foldery (bez zmiany cudzych plików): $(Join-Short $shCreate 4)" 'Shares' }
    # Po ręcznym odnowieniu stary certyfikat zostaje w magazynie obok nowego – najdłuższa ważność wg podmiotu i wystawcy
    # (bez pustych podmiotów i zastępczych „SAN: …” z kolektora: np. certyfikaty DC z samym SAN z różnych szablonów nie są swoimi następcami)
    $certBest = @{}
    foreach ($r in @($D.Certificates)) { if ($r -and $r.PrivateKey -eq 'Tak' -and "$($r.Subject)" -and "$($r.Subject)" -notlike 'SAN: *') { $ck = "$($r.Subject)|$($r.Issuer)".ToLowerInvariant(); if (-not $certBest.ContainsKey($ck) -or [int]$r.DaysLeft -gt $certBest[$ck]) { $certBest[$ck] = [int]$r.DaysLeft } } }
    $certExp = New-Object System.Collections.Generic.List[object]
    foreach ($r in $D.Certificates) {
        if ($r.PrivateKey -ne 'Tak') { continue }
        $ck = "$($r.Subject)|$($r.Issuer)".ToLowerInvariant()
        $newer = if ("$($r.Subject)" -and "$($r.Subject)" -notlike 'SAN: *' -and $certBest.ContainsKey($ck) -and $certBest[$ck] -gt $C.CertWarnDays -and [int]$r.DaysLeft -lt $certBest[$ck]) { $certBest[$ck] } else { $null }
        # odcisk w treści: wyciszenie ostrzeżenia o starym egzemplarzu nie wycisza za rok jego następcy o tym samym podmiocie
        $tp = "$($r.Thumbprint)"; $tp = if ($tp) { " (odcisk $($tp.Substring(0, [math]::Min(8, $tp.Length))))" } else { '' }
        if ($r.DaysLeft -lt 0) { if ($null -ne $newer) { SetFlag $r 'muted' } else { $certExp.Add($r); SetFlag $r 'info' } }   # wygasły, ale jest ważny następca – bez problemu
        elseif ($r.DaysLeft -le $C.CertWarnDays -and $null -ne $newer) { AddI 'Info' 'Certyfikaty' "Certyfikat wygasa za $($r.DaysLeft) dni: $(Get-ShortText $r.Subject 80)$tp – jest już nowszy certyfikat z tym samym podmiotem i wystawcą (ważny jeszcze $newer dni); sprawdź, czy usługi (IIS, RDP, ADFS) używają nowego, i usuń stary" 'Certificates'; SetFlag $r 'info' }
        elseif ($r.DaysLeft -le $C.CertWarnDays) { AddI 'Ostrzeżenie' 'Certyfikaty' "Certyfikat wygasa za $($r.DaysLeft) dni: $(Get-ShortText $r.Subject 80)$tp" 'Certificates'; SetFlag $r 'warn' }
    }
    if ($certExp.Count) { AddI 'Info' 'Certyfikaty' ("Wygasłe certyfikaty z kluczem prywatnym ($($certExp.Count)): " + (Join-Short ($certExp | Sort-Object { [int]$_.DaysLeft } -Descending | ForEach-Object { "$(if ("$($_.Subject)") { Get-ShortText $_.Subject 60 } else { "odcisk $($_.Thumbprint)" }) ($($_.NotAfter))" }) 3) + ' – usuń nieużywane') 'Certificates' }
    foreach ($r in $D.Folders) {
        if ($r.File -like '`[podsumowanie`]*' -and $r.Executable) { AddI 'Info' 'Foldery' "W $($r.Folder) jest $($r.Executable) plików wykonywalnych/skryptów" 'Folders' }
        elseif ($r.Executable -eq 'Tak') { SetFlag $r 'info' }
    }

    # Hyper-V
    # Maszyny: stany wymagające uwagi, konfiguracja. Repliki (Hyper-V Replica) są z założenia wyłączone – pomijane.
    # Linux nie jest skanowany – bez ostrzeżeń o heartbeat i usługach integracji (zostają stan, replikacja, checkpointy, dyski).
    $vmOffDays = [int]$C.VmOffInfoDays
    $offRows = New-Object System.Collections.Generic.List[object]
    foreach ($r in $D.HyperV) {
        if (-not $r) { continue }
        $st  = "$($r.State)"
        $lin = "$($r.PSObject.Properties['Linux'].Value)" -eq 'Tak'
        $rep = "$($r.PSObject.Properties['ReplicationMode'].Value)" -match 'Replica'
        $since = "$($r.PSObject.Properties['StateSince'].Value)"
        $sinceTxt = if ($since) { " od $since" } else { '' }
        if ($rep) { SetFlag $r 'muted'; if ($r.Replication -in 'Critical', 'Warning') { AddI 'Ostrzeżenie' 'Hyper-V' "Replika VM $($r.Name): stan replikacji $($r.Replication)" 'HyperV'; SetFlag $r 'warn' }; continue }
        if ($lin) { SetFlag $r 'muted' }
        if ($st -like '*Critical') { AddI 'Krytyczny' 'Hyper-V' "Maszyna $($r.Name): stan $st$sinceTxt – Hyper-V nie ma dostępu do jej plików (wolumen/CSV niedostępny lub pełny)" 'HyperV'; SetFlag $r 'crit' }
        elseif ($st -eq 'Paused') { AddI 'Krytyczny' 'Hyper-V' "Maszyna $($r.Name) wstrzymana$sinceTxt – najczęściej brak miejsca na wolumenie z jej dyskami" 'HyperV'; SetFlag $r 'crit' }
        elseif ($st -eq 'Saved') { AddI 'Ostrzeżenie' 'Hyper-V' "Maszyna $($r.Name) w stanie zapisanym (Saved)$sinceTxt" 'HyperV'; SetFlag $r 'warn' }
        elseif ($st -eq 'Off') { $offRows.Add($r); if (-not $lin) { SetFlag $r 'info' } }
        if (-not $lin -and $st -like 'Running*' -and [double]$r.UptimeDays -gt 0.01 -and "$($r.Heartbeat)" -match '^(LostCommunication|NoContact|Error)') {
            AddI 'Ostrzeżenie' 'Hyper-V' "Maszyna $($r.Name) działa, ale nie odpowiada na heartbeat ($($r.Heartbeat)) – system gościa może być zawieszony" 'HyperV'; SetFlag $r 'warn'
        }
        if ($r.Replication -in 'Critical', 'Warning') { AddI 'Ostrzeżenie' 'Hyper-V' "Replikacja VM $($r.Name): $($r.Replication)" 'HyperV'; SetFlag $r 'warn' }
        if ($st -like 'Running*' -and "$($r.PSObject.Properties['Switch'].Value)" -match 'odłączona') { AddI 'Ostrzeżenie' 'Hyper-V' "Maszyna $($r.Name) ma kartę sieciową niepodłączoną do przełącznika wirtualnego" 'HyperV'; SetFlag $r 'warn' }
        if ($st -like 'Running*' -and "$($r.PSObject.Properties['AutoStart'].Value)" -eq 'Nothing' -and "$($r.PSObject.Properties['Clustered'].Value)" -ne 'Tak') { AddI 'Ostrzeżenie' 'Hyper-V' "Maszyna $($r.Name) nie wystartuje sama po restarcie hosta (akcja przy starcie: Nothing)" 'HyperV'; SetFlag $r 'warn' }
        if ("$($r.PSObject.Properties['AutoStop'].Value)" -eq 'TurnOff' -and -not $lin) { AddI 'Ostrzeżenie' 'Hyper-V' "Maszyna $($r.Name): przy wyłączeniu hosta zostanie odcięta od zasilania (akcja przy wyłączeniu: TurnOff)" 'HyperV'; SetFlag $r 'warn' }
        $mx = "$($r.PSObject.Properties['MemMaxGB'].Value)"; $dm = "$($r.PSObject.Properties['MemDemandGB'].Value)"
        if ($st -like 'Running*' -and $mx -and $dm -and [double]$dm -gt [double]$mx) { AddI 'Ostrzeżenie' 'Hyper-V' "Maszyna $($r.Name): pamięć dynamiczna na maksimum (zapotrzebowanie $dm GB > maks. $mx GB)" 'HyperV'; SetFlag $r 'warn' }
        $cd = "$($r.PSObject.Properties['ChainDepth'].Value)"
        if ($cd -and [int]$cd -gt 3) { AddI 'Ostrzeżenie' 'Hyper-V' "Maszyna $($r.Name): łańcuch dysków różnicowych ma $cd poziomów (checkpointy) – spada wydajność, scalanie potrwa długo" 'HyperV'; SetFlag $r 'warn' }
        $ver = $null
        if ([version]::TryParse("$($r.Version)", [ref]$ver) -and $ver -lt [version]'8.0') { AddI 'Info' 'Hyper-V' "Maszyna $($r.Name): wersja konfiguracji $($r.Version) – Windows Server 2022/2025 jej nie uruchomi (Update-VMVersion przed migracją)" 'HyperV'; SetFlag $r 'info' }
        if (-not $lin -and $st -like 'Running*' -and "$($r.IntegrationServices)" -match 'Update|Aktualiz|wymag') { SetFlag $r 'info' }
    }
    if ($offRows.Count) {
        $old = @($offRows | Where-Object { $sv = "$($_.PSObject.Properties['StateSince'].Value)"; $t = [datetime]::MinValue; $sv -and [datetime]::TryParseExact($sv, 'yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$t) -and ((Get-Date) - $t).TotalDays -gt $vmOffDays })
        AddI 'Info' 'Hyper-V' ("Wyłączone maszyny ($($offRows.Count)): " + (Join-Short ($offRows | ForEach-Object { $_.Name }) 5) + $(if ($old.Count) { "; wyłączone ponad $vmOffDays dni (do wycofania?): $(Join-Short ($old | ForEach-Object { $_.Name }) 4)" })) 'HyperV'
    }
    foreach ($r in @($D.VMStorage | Where-Object { "$($_.PSObject.Properties['OnSystemDrive'].Value)" -eq 'Tak' })) {
        AddI 'Ostrzeżenie' 'Hyper-V' "Dysk maszyny $($r.VM) leży na dysku systemowym hosta ($($r.Disk)) – rosnący dysk może zapełnić dysk systemowy" 'VMStorage'; SetFlag $r 'warn'
    }
    foreach ($r in $D.Checkpoints) {
        $ct = "$($r.Type)"
        if ($ct -like '*Replica') { SetFlag $r 'muted'; continue }   # punkty odzyskiwania repliki rotują same
        if ($ct -eq 'Recovery' -and [double]$r.AgeDays -ge 1) { AddI 'Ostrzeżenie' 'Hyper-V' "Checkpoint typu Recovery na $($r.VM) ma $($r.AgeDays) dni – pozostałość po kopii zapasowej, sprawdź backup" 'Checkpoints'; SetFlag $r 'warn'; continue }
        if ([double]$r.AgeDays -gt $C.CheckpointWarnDays) { AddI 'Ostrzeżenie' 'Hyper-V' "Checkpoint '$($r.Name)' na $($r.VM) ma $([math]::Floor([double]$r.AgeDays)) dni" 'Checkpoints'; SetFlag $r 'warn' }
    }

    # Konfiguracja bezpieczeństwa
    # 'Zalecenie' = warto poprawić, ale bez pilności: jedna zbiorcza informacja na serwer zamiast wielu ostrzeżeń na całej flocie
    $recs = New-Object System.Collections.Generic.List[string]
    foreach ($r in $D.Hardening) {
        switch ($r.Status) {
            'Krytyczne' { AddI 'Krytyczny' 'Konfiguracja' "$($r.Check): $($r.Value)" 'Hardening'; SetFlag $r 'crit' }
            'Uwaga'     { AddI 'Ostrzeżenie' 'Konfiguracja' "$($r.Check): $($r.Value)" 'Hardening'; SetFlag $r 'warn' }
            'Zalecenie' { $recs.Add("$($r.Check)"); SetFlag $r 'info' }
            'Info'      { SetFlag $r 'info' }
        }
    }
    if ($recs.Count) { AddI 'Info' 'Zalecenia' ("Do utwardzenia ($($recs.Count)): " + (Join-Short $recs 4)) 'Hardening' }

    # Active Directory: wiersze oznaczamy na każdym kontrolerze, a problemy zgłaszamy raz na domenę (Update-VmIndex)
    foreach ($r in @($D.PSObject.Properties['ADSecurity'].Value)) {
        if (-not $r) { continue }
        switch ("$($r.Status)") { 'Krytyczne' { SetFlag $r 'crit' } 'Uwaga' { SetFlag $r 'warn' } 'Zalecenie' { SetFlag $r 'info' } 'Info' { SetFlag $r 'info' } }
    }

    # Role aplikacyjne: sprawdzenia ze statusem z kolektora; zakresy DHCP i bazy SQL oceniane wg progów z Ustawień (jeden problem na instancję)
    $sqlNoBak = @{}; $sqlNoLog = @{}
    foreach ($r in $D.AppRoles) {
        $kind = "$($r.PSObject.Properties['_Kind'].Value)"
        if ($kind -eq 'DhcpScope') {
            if ("$($r._Pct)" -eq '') { continue }
            $pct = [double]$r._Pct
            if ($pct -ge $C.DhcpCritPct) { AddI 'Krytyczny' 'DHCP' "$($r.Check): $($r.Value) – nowe urządzenia nie dostaną adresu" 'AppRoles'; SetFlag $r 'crit' }
            elseif ($pct -ge $C.DhcpWarnPct) { AddI 'Ostrzeżenie' 'DHCP' "$($r.Check): $($r.Value)" 'AppRoles'; SetFlag $r 'warn' }
        } elseif ($kind -eq 'SqlDb') {
            $inst = ("$($r.Check)" -split ' – baza ', 2)[0]; $db = ("$($r.Check)" -split ' – baza ', 2)[-1]
            $dst = "$($r._DbState)"
            if ($dst -in 'SUSPECT', 'RECOVERY_PENDING', 'EMERGENCY') { AddI 'Krytyczny' 'SQL Server' "$($r.Check): stan $dst – baza niedostępna" 'AppRoles'; SetFlag $r 'crit'; continue }
            if ($dst -ne 'ONLINE') { SetFlag $r 'info'; continue }   # OFFLINE, RESTORING (log shipping, AG) – zwykle celowo
            if ($db -in 'model') { continue }
            if ("$($r._BackupDays)" -eq '' -or [double]$r._BackupDays -gt $C.BackupCritDays) { if (-not $sqlNoBak.ContainsKey($inst)) { $sqlNoBak[$inst] = New-Object System.Collections.Generic.List[string] }; $sqlNoBak[$inst].Add($db); SetFlag $r 'warn' }
            elseif ("$($r._Recovery)" -ne 'SIMPLE' -and ("$($r._LogHours)" -eq '' -or [double]$r._LogHours -gt $C.SqlLogBackupHours)) { if (-not $sqlNoLog.ContainsKey($inst)) { $sqlNoLog[$inst] = New-Object System.Collections.Generic.List[string] }; $sqlNoLog[$inst].Add($db); SetFlag $r 'warn' }
        } else {
            $cat = if ("$($r.Role)") { "$($r.Role)" } else { 'Role' }
            switch ($r.Status) {
                'Krytyczne' { AddI 'Krytyczny' $cat "$($r.Check): $($r.Value)" 'AppRoles'; SetFlag $r 'crit' }
                'Uwaga'     { AddI 'Ostrzeżenie' $cat "$($r.Check): $($r.Value)" 'AppRoles'; SetFlag $r 'warn' }
                'Info'      { SetFlag $r 'info' }
            }
        }
    }
    foreach ($k in $sqlNoBak.Keys) { AddI 'Ostrzeżenie' 'SQL Server' "$k – bazy bez kopii danych od ponad $($C.BackupCritDays) dni ($($sqlNoBak[$k].Count)): $(Join-Short $sqlNoBak[$k] 8)" 'AppRoles' }
    foreach ($k in $sqlNoLog.Keys) { AddI 'Ostrzeżenie' 'SQL Server' "$k – bazy w modelu FULL bez kopii dziennika od ponad $($C.SqlLogBackupHours) h, dziennik transakcji rośnie ($($sqlNoLog[$k].Count)): $(Join-Short $sqlNoLog[$k] 8)" 'AppRoles' }

    # Kontroler domeny (ten sam układ co konfiguracja bezpieczeństwa)
    foreach ($r in $D.DomainController) {
        switch ($r.Status) {
            'Krytyczne' { AddI 'Krytyczny' 'Kontroler domeny' "$($r.Check): $($r.Value)" 'DomainController'; SetFlag $r 'crit' }
            'Uwaga'     { AddI 'Ostrzeżenie' 'Kontroler domeny' "$($r.Check): $($r.Value)" 'DomainController'; SetFlag $r 'warn' }
            'Info'      { SetFlag $r 'info' }
        }
    }

    # Czas, pamięć wirtualna, koniec wsparcia
    if ($s) {
        $ti = Get-TimeOffsetIssue $Name $s
        if ($ti) { $list.Add($ti) }
        if ($s.IsDC -eq $true) {
            $isPdc = ("$($s.DomainRoleId)" -eq '5')
            # PDC domeny podrzędnej poprawnie bierze czas z domeny nadrzędnej (NT5DS) – zewnętrznego NTP potrzebuje tylko PDC domeny głównej lasu
            # (starsze migawki bez ForestRoot: jak dotąd); NoSync jest błędem na każdym PDC
            $rootPdc = $isPdc -and "$($s.PSObject.Properties['ForestRoot'].Value)" -ne 'False'
            if (($rootPdc -and "$($s.TimeSource)" -in 'NT5DS', 'NoSync', '') -or ($isPdc -and "$($s.TimeSource)" -eq 'NoSync')) { AddI 'Ostrzeżenie' 'Czas' "Kontroler PDC nie ma zewnętrznego źródła czasu (W32Time Type: $(if ($s.TimeSource) { $s.TimeSource } else { 'brak' })) – z jego zegarem synchronizuje się cała domena" 'System' }
            if ($s.HvTimeSync -eq $true) { AddI $(if ($isPdc) { 'Ostrzeżenie' } else { 'Info' }) 'Czas' 'Kontroler domeny w maszynie Hyper-V bierze czas z hosta (VMICTimeProvider) – dla DC zalecane jest wyłączenie tego dostawcy' 'System' }
        }
        # Usługa czasu nie może się zsynchronizować (zdarzenia Time-Service): na PDC z jego zegarem rozjeżdża się cała domena, a porównanie ze stacją
        # tego nie pokaże. Pojedyncze ostrzeżenia po restarcie (DNS albo DC jeszcze niedostępne) są typowe – zgłaszamy od 3 albo przy zdarzeniu 36
        $tsn = [int]"$($s.PSObject.Properties['TimeSyncWarn'].Value)"; $ts36 = [int]"$($s.PSObject.Properties['TimeSyncNoSync'].Value)"
        if ($tsn -ge 3 -or $ts36 -gt 0) { AddI $(if ("$($s.DomainRoleId)" -eq '5') { 'Ostrzeżenie' } else { 'Info' }) 'Czas' "Usługa czasu nie może się zsynchronizować ze źródłem: $tsn ostrzeżeń w $days dni$(if ($ts36) { ", w tym $($ts36)× brak synchronizacji od ponad doby" }) (ostatnio $($s.TimeSyncLast))$(if ("$($s.DomainRoleId)" -eq '5') { ' – PDC chodzi na własnym zegarze, a z nim cała domena; różnice czasu względem stacji tego nie pokażą' })" 'System' }
        if ("$($s.CommitUsedPct)" -ne '' -and [int]$s.CommitUsedPct -ge $C.CommitWarnPct) { AddI 'Ostrzeżenie' 'Zasoby' "Wysokie użycie pamięci wirtualnej (commit): $($s.CommitUsedPct)% z $($s.CommitLimitGB) GB – aplikacjom może zabraknąć pamięci" 'System' }
        if ("$($s.ResourceExhaustion)" -ne '' -and [int]$s.ResourceExhaustion -gt 0) { AddI 'Ostrzeżenie' 'Zasoby' "Windows zgłosił wyczerpanie pamięci wirtualnej $($s.ResourceExhaustion)× w $days dni (zdarzenie 2004)" 'System' }
        $bn = "$($s.BuildNumber)"
        if (-not $bn -and $s.Build) { $bn = "$(@("$($s.Build)" -split '\.')[2])" }
        if ($bn -and $C.OsSupportEnd -and $C.OsSupportEnd.ContainsKey($bn)) {
            $endTxt = "$($C.OsSupportEnd[$bn])"
            $endDt = [datetime]::MinValue
            if ([datetime]::TryParseExact($endTxt, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$endDt)) {
                $left = [int]($endDt - (Get-Date)).TotalDays
                if ($left -lt 0) { AddI 'Krytyczny' 'System' "$($s.OS): koniec wsparcia $endTxt – system nie dostaje poprawek bezpieczeństwa $(if ([int]$bn -lt 9200) { '(płatne ESU dla 2008/2008 R2 też już się skończyło)' } else { '(chyba że ma wykupione ESU)' })" 'System' }
                elseif ($left -le $C.SupportWarnDays) { AddI 'Info' 'System' "$($s.OS): koniec wsparcia $endTxt (za $left dni)" 'System' }
            }
        }
    }

    # Dzienniki zdarzeń: czy obejmują okres analizy
    foreach ($r in $D.EventLogs) {
        if ($r.Full -eq 'Tak') { AddI 'Ostrzeżenie' 'Dzienniki' "Dziennik $($r.Log) jest pełny (tryb $($r.Mode)) – nowe zdarzenia nie są zapisywane" 'EventLogs'; SetFlag $r 'warn'; continue }
        if ("$($r.CoveredDays)" -ne '' -and $r.Mode -eq 'Circular' -and [double]$r.CoveredDays -lt $days) {
            $sv = if ($r.Log -eq 'Security') { 'Ostrzeżenie' } else { 'Info' }
            AddI $sv 'Dzienniki' "Dziennik $($r.Log) obejmuje tylko $($r.CoveredDays) dni ($($r.MaxSizeMB) MB) – analiza z $days dni jest niepełna, zwiększ rozmiar dziennika" 'EventLogs'
            SetFlag $r $(if ($sv -eq 'Ostrzeżenie') { 'warn' } else { 'info' })
        }
    }

    # Polityka audytu: czy zbierane są zdarzenia, na których opiera się sekcja Zdarzenia bezpieczeństwa
    $req = @{}
    foreach ($a in @($C.AuditRequired)) { if ($a -and $a.Guid) { $req["$($a.Guid)".Trim('{}').ToUpper()] = $a } }
    $needTxt = @{ 1 = 'sukces'; 2 = 'niepowodzenie'; 3 = 'sukces i niepowodzenie' }
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($r in $D.AuditPolicy) {
        $a = $req["$($r.Guid)".Trim('{}').ToUpper()]
        $need = ''
        if ($a -and (-not $a.DcOnly -or ($s -and $s.IsDC -eq $true))) {
            $need = "$($needTxt[[int]$a.Need]) – $($a.Why)"
            if (([int]$r.Value -band [int]$a.Need) -ne [int]$a.Need) { $missing.Add("$($r.Subcategory): brak '$($needTxt[[int]$a.Need])' ($($a.Why))"); SetFlag $r 'warn' }
        }
        $r | Add-Member -NotePropertyName Required -NotePropertyValue $need -Force
    }
    if ($missing.Count) { AddI 'Ostrzeżenie' 'Audyt' ("Niepełna polityka audytu – część zdarzeń bezpieczeństwa nie jest rejestrowana: " + (Join-Short $missing 4)) 'AuditPolicy' }

    # Awarie systemu
    $bsod = @($D.Crashes | Where-Object { "$($_.Type)" -like 'BSOD*' })
    if ($bsod.Count) {
        $sv = if ($bsod.Count -ge $C.BugCheckCritCount) { 'Krytyczny' } else { 'Ostrzeżenie' }
        AddI $sv 'Stabilność' "Awarie systemu (BSOD) w $days dni: $($bsod.Count); ostatnia $($bsod[0].Time), kod $($bsod[0].Code)" 'Crashes'
        foreach ($r in $bsod) { SetFlag $r $(if ($sv -eq 'Krytyczny') { 'crit' } else { 'warn' }) }
    }
    $newDumps = @($D.Crashes | Where-Object { "$($_.Type)" -notlike 'BSOD*' -and "$($_.AgeDays)" -ne '' -and [double]$_.AgeDays -le $days })
    if ($newDumps.Count -and -not $bsod.Count) { AddI 'Ostrzeżenie' 'Stabilność' "Nowe pliki zrzutu pamięci z ostatnich $days dni: $(Join-Short ($newDumps | ForEach-Object { "$($_.Type) $($_.Time)" }) 3)" 'Crashes' }
    foreach ($r in $newDumps) { SetFlag $r 'warn' }

    # Kopie zapasowe (Windows Server Backup, Veeam): wiek ostatniej udanej kopii i wynik ostatniego uruchomienia
    foreach ($r in $D.Backup) {
        $job = "$($r.Product)$(if ("$($r.Job)" -notin '', 'harmonogram') { " – $($r.Job)" })"
        $ok  = if ("$($r.SuccessAgeDays)" -ne '') { [double]$r.SuccessAgeDays } else { $null }
        $run = if ("$($r.RunAgeDays)" -ne '') { [double]$r.RunAgeDays } else { $null }
        $okTxt = if ($null -ne $ok) { "ostatnia udana $($r.LastSuccess) ($([math]::Floor($ok)) dni temu)" } else { 'brak udanej kopii w dostępnej historii' }
        if ("$($r.Job)" -eq 'kopia jednorazowa') {
            AddI 'Info' 'Kopie zapasowe' "$($r.Product) bez harmonogramu – kopie tylko ręczne; $okTxt" 'Backup'; SetFlag $r 'info'
        } elseif ($r.Product -eq 'Veeam Backup & Replication' -and $null -ne $run -and $run -ge $C.BackupCritDays) {
            AddI 'Info' 'Kopie zapasowe' "Zadanie $job nie było uruchamiane od $([math]::Floor($run)) dni (wyłączone lub usunięte?); $okTxt" 'Backup'; SetFlag $r 'info'
        } elseif ($null -eq $ok -or $ok -ge $C.BackupCritDays) {
            AddI 'Krytyczny' 'Kopie zapasowe' "$job`: $okTxt; ostatnie uruchomienie $($r.LastRun): $($r.LastResult)" 'Backup'; SetFlag $r 'crit'
        } elseif ($ok -ge $C.BackupWarnDays) {
            AddI 'Ostrzeżenie' 'Kopie zapasowe' "$job`: $okTxt; ostatnie uruchomienie $($r.LastRun): $($r.LastResult)" 'Backup'; SetFlag $r 'warn'
        } elseif ($r.LastResult -eq 'Błąd') {
            AddI 'Ostrzeżenie' 'Kopie zapasowe' "$job`: ostatnie uruchomienie $($r.LastRun) zakończone błędem; $okTxt" 'Backup'; SetFlag $r 'warn'
        } elseif ($r.LastResult -eq 'Ostrzeżenie') { SetFlag $r 'info' }
    }

    # Zdrowie dysków
    foreach ($r in $D.DiskHealth) {
        if ("$($r.Id)" -eq '') {
            if ($r.Health -eq 'Awaria') { AddI 'Krytyczny' 'Dyski' "$($r.Source) w stanie awarii: $($r.Name) – $($r.Detail)" 'DiskHealth'; SetFlag $r 'crit' }
            elseif ($r.Health -eq 'Ostrzeżenie') { AddI 'Ostrzeżenie' 'Dyski' "$($r.Source) zgłasza problem: $($r.Name) – $($r.Detail)" 'DiskHealth'; SetFlag $r 'warn' }
            if ("$($r.WearPct)" -ne '' -and [int]$r.WearPct -ge $C.DiskWearWarnPct) { AddI 'Ostrzeżenie' 'Dyski' "Zużycie dysku $($r.Name): $($r.WearPct)%" 'DiskHealth'; SetFlag $r 'warn' }
            if ("$($r.UncorrectedErrors)" -ne '' -and [int64]$r.UncorrectedErrors -gt 0) { AddI 'Ostrzeżenie' 'Dyski' "Nieskorygowane błędy odczytu/zapisu na $($r.Name): $($r.UncorrectedErrors)" 'DiskHealth'; SetFlag $r 'warn' }
        } elseif ([int]$r.Id -in 7, 51, 55, 98) {
            AddI 'Ostrzeżenie' 'Dyski' "$($r.Source) ID $($r.Id) ×$($r.Count), ostatnio $($r.Last): $(Get-ShortText $r.Detail 140)" 'DiskHealth'; SetFlag $r 'warn'
        } elseif ([int]$r.Count -ge $C.DiskRetryWarn) {
            AddI 'Ostrzeżenie' 'Dyski' "Ponowienia lub resety operacji dyskowych: $($r.Source) ID $($r.Id) ×$($r.Count) w $days dni" 'DiskHealth'; SetFlag $r 'warn'
        } else { SetFlag $r 'info' }
    }

    # Hyper-V: zapas miejsca dla dysków dynamicznych
    $clustered = $s -and $s.PSObject.Properties['HvCluster'] -and $s.HvCluster
    foreach ($g in @($D.VMStorage | Where-Object { $_.Volume -and "$($_.VolumeFreeGB)" -ne '' -and -not ($clustered -and "$($_.Volume)" -match '^[A-Za-z]:\\ClusterStorage\\') } | Group-Object Volume)) {
        $growth = [math]::Round([double](@($g.Group) | Measure-Object GrowthGB -Sum).Sum, 1)
        $free   = [double]@($g.Group)[0].VolumeFreeGB
        if ($growth -gt $free) {
            AddI 'Ostrzeżenie' 'Hyper-V' "Dyski dynamiczne VM na $($g.Name) mogą urosnąć o $growth GB, a wolne jest $free GB – zapełnienie wolumenu wstrzyma maszyny" 'VMStorage'
            foreach ($r in $g.Group) { if ([double]$r.GrowthGB -gt 0) { SetFlag $r 'warn' } }
        }
    }

    # Podatności (CVE): brakujące poprawki Windows wg danych Microsoft pobranych przez stację (sekcja wyliczana „Cve”)
    $cveSum = Get-CveSummary $D
    $D | Add-Member -NotePropertyName _CveSum -NotePropertyValue $cveSum -Force
    foreach ($ci in @(Get-CveIssues $Name $cveSum)) { $list.Add($ci) }

    # Hyper-V: pojemność hosta (wiersze sekcji „Hyper-V: host i pojemność” budowane z danych System)
    $hvRows = @(Get-HvHostRows $D)
    $D | Add-Member -NotePropertyName _HvHost -NotePropertyValue $hvRows -Force
    foreach ($r in $hvRows) {
        if ($r.Status -eq 'Uwaga') { AddI 'Ostrzeżenie' 'Hyper-V' "$($r.Check): $($r.Value)" 'HvHost'; SetFlag $r 'warn' }
        elseif ($r.Status -eq 'Info') { SetFlag $r 'info' }
    }

    # Klaster: tylko kolorowanie wierszy – problemy klastra zgłaszane raz na klaster (Update-VmIndex), nie z każdego węzła
    foreach ($r in @($D.PSObject.Properties['Cluster'].Value)) {
        if (-not $r) { continue }
        switch ("$($r.Type)") {
            'Węzeł'   { if ("$($r.State)" -ne 'Up') { SetFlag $r $(if ("$($r.State)" -eq 'Down') { 'crit' } else { 'warn' }) } }
            'CSV'     { if ("$($r.State)" -ne 'Online') { SetFlag $r 'crit' } elseif ("$($r.Detail)" -match 'konserwacji') { SetFlag $r 'info' } }
            'Rola VM' { SetFlag $r $(if ("$($r.State)" -eq 'Failed') { 'crit' } elseif ("$($r.State)" -eq 'PartialOnline') { 'warn' } else { 'info' }) }
            'Kworum'  { if ("$($r.State)" -ne 'Online') { SetFlag $r 'warn' } }
        }
    }

    # Przestoje (okna wyłączenie → start)
    $dt = @($D.Downtime)
    if ($dt.Count) {
        $known = @($dt | Where-Object { "$($_.DowntimeMin)" -ne '' })
        $tot = [math]::Round([double](@($known | ForEach-Object { [double]$_.DowntimeMin }) | Measure-Object -Sum).Sum)
        $bad = @($dt | Where-Object { "$($_.Type)" -match 'Nieoczekiwane|Awaria' })
        AddI 'Info' 'Dostępność' "Przestoje w $days dni: $($dt.Count) (łącznie ok. $tot min$(if ($bad.Count) { ", w tym nieoczekiwane: $($bad.Count)" }))$(if ($dt[0].Initiator) { "; ostatni zainicjował: $($dt[0].Initiator)" })" 'Downtime'
        foreach ($r in $bad) { SetFlag $r 'warn' }
        foreach ($r in @($dt | Where-Object { "$($_.DowntimeMin)" -ne '' -and [double]$_.DowntimeMin -ge 60 })) { SetFlag $r 'info' }
    }

    # Czas skanu: blisko limitu jednego serwera
    if ($D.DurationSec -and [double]$D.DurationSec -ge 0.7 * $C.ServerTimeoutSec) {
        $slow = Join-Short (@($D.Timings) | Select-Object -First 3 | ForEach-Object { "$($_.Section) $($_.Sec) s" }) 3
        AddI 'Info' 'Skan' "Zbieranie danych trwało $($D.DurationSec) s (limit $($C.ServerTimeoutSec) s); najdłużej: $slow" 'Timings'
    }

    # Ekspozycja: reguły wpuszczające porty wrażliwe z dowolnego adresu mają znaczenie, gdy karta jest w profilu Publicznym
    $expo    = @($D.Exposure | Where-Object { $_.Public -eq 'Tak' })
    $pubNics = @($D.Network | Where-Object { $_.Profile -eq 'Public' })
    if ($expo.Count -and $pubNics.Count) {
        AddI 'Ostrzeżenie' 'Sieć' ("Karta w profilu sieci Publicznym ($(Join-Short ($pubNics | ForEach-Object { $_.Adapter }) 3)), a zapora wpuszcza porty wrażliwe z dowolnego adresu: " + (Join-Short ($expo | ForEach-Object { "$($_.Ports) ($($_.Rule))" }) 4)) 'Exposure'
        foreach ($r in $expo) { SetFlag $r 'warn' }
    } else { foreach ($r in $expo) { SetFlag $r 'info' } }
    # Konfiguracja działających kart sieciowych. Karty USB do kontrolera zarządzania (iDRAC, XCC: Remote NDIS) i karta klastra mają
    # z założenia adresy 169.254.x.x – pomijane. 168.63.129.16 to wewnętrzny DNS Azure.
    $nicUp = @($D.Network | Where-Object { $_ -and "$($_.Status)" -eq 'Up' -and "$($_.Description)" -notmatch 'Remote NDIS|USB|Failover Cluster' })
    $inDom = $s -and "$($s.DomainRoleId)" -in '1', '3', '4', '5'
    foreach ($r in $nicUp) {
        if ("$($r.IPv4)" -match '(^|,\s*)169\.254\.') { AddI 'Ostrzeżenie' 'Sieć' "Karta $($r.Adapter) ma adres APIPA (169.254.x.x) – serwer DHCP nie odpowiada albo adres IP jest w konflikcie z innym urządzeniem" 'Network'; SetFlag $r 'warn' }
        $pubDns = @("$($r.DNS)" -split ',\s*' | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notmatch $privRx -and $_ -ne '168.63.129.16' })
        if ($inDom -and $pubDns.Count) { AddI 'Ostrzeżenie' 'Sieć' "Karta $($r.Adapter): publiczny serwer DNS ($($pubDns -join ', ')) na serwerze w domenie – nie zna stref domeny; gdy klient DNS przełączy się na niego, serwer przestanie znajdować kontrolery domeny (logowanie, GPO, Kerberos)" 'Network'; SetFlag $r 'warn' }
        elseif ($r.Gateway -and -not "$($r.DNS)".Trim()) { AddI 'Info' 'Sieć' "Karta $($r.Adapter) ma bramę domyślną, ale nie ma serwerów DNS" 'Network'; SetFlag $r 'info' }
        # maszyny wirtualne pomijane (starsza emulowana karta Hyper-V zgłasza 100 Mb/s); karta bez bramy to zwykle sieć zarządzania – informacja
        if ($s -and $s.IsVirtual -eq $false -and "$($r.Speed)" -match '^(10|100) Mbps$') {
            $sv = if ($r.Gateway) { 'Ostrzeżenie' } else { 'Info' }
            AddI $sv 'Sieć' "Karta $($r.Adapter) pracuje z prędkością $($r.Speed) – sprawdź kabel, port przełącznika i autonegocjację" 'Network'; SetFlag $r $(if ($r.Gateway) { 'warn' } else { 'info' })
        }
    }
    $gwNics = @($nicUp | Where-Object { $_.Gateway })
    if ($gwNics.Count -gt 1) { AddI 'Info' 'Sieć' "Brama domyślna ustawiona na $($gwNics.Count) kartach ($(Join-Short ($gwNics | ForEach-Object { $_.Adapter }) 3)) – odpowiedzi mogą wychodzić inną kartą niż przyszło zapytanie (routing asymetryczny); bramę zwykle ustawia się na jednej karcie" 'Network'; foreach ($r in $gwNics) { SetFlag $r 'info' } }

    # Mechanizmy trwałości
    $ign = @($C.IgnoredWmiConsumers)
    foreach ($r in @($D.Persistence | Where-Object { "$($_.Type)" -like 'WMI – konsument*' -and $ign -notcontains $_.Name })) {
        $sv = if ("$($r.Type)" -match 'CommandLine|ActiveScript') { 'Ostrzeżenie' } else { 'Info' }
        AddI $sv 'Bezpieczeństwo' "Subskrypcja WMI (możliwy mechanizm trwałości): $($r.Name) – $($r.Type) $(Get-ShortText $r.Detail 120)" 'Persistence'
        SetFlag $r $(if ($sv -eq 'Ostrzeżenie') { 'warn' } else { 'info' })
    }
    foreach ($r in @($D.Persistence | Where-Object { "$($_.Type)" -like 'WMI*' -and "$($_.Type)" -notlike 'WMI – konsument*' })) {
        if (@(("$($r.Name)" -split ' -> ') | Where-Object { $ign -notcontains $_ }).Count) { SetFlag $r 'info' }
    }
    $exc = @($D.Persistence | Where-Object { "$($_.Type)" -like 'Defender*' })
    # zbyt szerokie wykluczenia – typowe dla atakującego albo „szybkiej naprawy” wydajności, która wyłącza ochronę całego obszaru
    $wide = @(foreach ($r in $exc) { $w = Get-RiskyExclusion $r; if ($w) { SetFlag $r 'warn'; [pscustomobject]@{ R = $r; Why = $w } } })
    foreach ($x in $wide) { AddI 'Ostrzeżenie' 'Bezpieczeństwo' "Zbyt szerokie wykluczenie Defendera: $($x.R.Name) ($($x.Why)) – pliki z tego obszaru nie są skanowane" 'Persistence' }
    $rest = @($exc | Where-Object { "$($_.Flag)" -ne 'warn' })
    if ($rest.Count) { AddI 'Info' 'Bezpieczeństwo' ("Wykluczenia Defendera ($($rest.Count)): " + (Join-Short ($rest | ForEach-Object { $_.Name }) 4)) 'Persistence'; foreach ($r in $rest) { SetFlag $r 'info' } }

    # Sesje, połączenia, błędy zbierania
    # Rozłączona sesja nie ma nazwy sesji (kolumna SESSIONNAME w quser jest pusta) – niezależne od języka systemu
    $disc = @($D.Sessions | Where-Object { (-not "$($_.Session)" -and "$($_.Id)") -or $_.State -match '^(Disc|Roz)' })
    if ($disc.Count) { AddI 'Info' 'Sesje' ("Rozłączone sesje: " + (Join-Short ($disc | ForEach-Object { "$($_.User) ($($_.Idle))" }) 5)) 'Sessions'; foreach ($r in $disc) { SetFlag $r 'info' } }
    $pub = @($D.Connections | Where-Object { $_.Direction -eq 'Przychodzące' -and $_.Network -eq 'Publiczna' })
    if ($pub.Count) {
        AddI 'Info' 'Sieć' ("Połączenia przychodzące z adresów publicznych: " + (Join-Short ($pub | ForEach-Object { "$($_.Remote) na port $($_.LocalPort) ($($_.Process))" }) 4)) 'Connections'
        foreach ($r in $pub) { SetFlag $r 'warn' }
    }
    foreach ($e in @($D.Errors | Where-Object { $_ })) { AddI 'Ostrzeżenie' 'Zbieranie danych' "Nie udało się zebrać: $e" 'System' }   # sesja działa, padło jedno sprawdzenie

    # Porównanie z poprzednim skanem
    $changes = New-Object System.Collections.Generic.List[object]
    # migawka z innej wersji kolektora (np. sprzed aktualizacji programu) ma inny format wierszy – porównanie dałoby fałszywe „Nowe/Usunięte”
    $verD = "$($D.PSObject.Properties['CollectorVersion'].Value)"; $verP = if ($Prev) { "$($Prev.PSObject.Properties['CollectorVersion'].Value)" } else { '' }
    if ($Prev -and -not $Prev.Offline -and $verD -ne $verP) {
        $changes.Add([pscustomobject]@{ Section = '(wszystkie)'; Change = 'Pominięto'; Item = 'Poprzedni skan wykonała inna wersja programu – zmiany będą pokazywane od następnego skanu'; Flag = '' })
    }
    elseif ($Prev -and -not $Prev.Offline) {
        foreach ($k in $script:DiffDefs.Keys) {
            $def = $script:DiffDefs[$k]
            # nie porównuj sekcji pominiętej w którymś ze skanów ani sekcji, której nie było w starszej migawce
            if (@($D.Skipped) -contains $k -or @($Prev.Skipped) -contains $k) { continue }
            # sekcja, której zbieranie się nie udało (pusta tablica), dawałaby fałszywe „Nowe”/„Usunięte”
            if (@($D.PSObject.Properties['Failed'].Value) -contains $k -or @($Prev.PSObject.Properties['Failed'].Value) -contains $k) { continue }
            if (@($Prev._Present) -notcontains $k -or @($D._Present) -notcontains $k) { continue }
            $curRows = @($D.$k); $oldRows = @($Prev.$k)
            # sekcja pominięta w poprzednim skanie – porównanie z ostatnim skanem, w którym była zebrana (Merge-PrevSections)
            $pf = if ($Prev.PSObject.Properties['_PrevFrom'] -and $Prev._PrevFrom -and $Prev._PrevFrom[$k]) { "$($Prev._PrevFrom[$k])" } else { '' }
            $chgSince = if ($pf) { "od skanu z $pf" } else { 'od poprzedniego skanu' }
            if ($def.Filter) { $curRows = @($curRows | Where-Object $def.Filter); $oldRows = @($oldRows | Where-Object $def.Filter) }
            $oldSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($r in $oldRows) { [void]$oldSet.Add((& $def.KeyFn $r)) }
            $curSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $new = New-Object System.Collections.Generic.List[string]
            $fl = if ($def.Sev -eq 'Info') { 'info' } else { 'warn' }
            foreach ($r in $curRows) {
                $key = & $def.KeyFn $r
                [void]$curSet.Add($key)
                if (-not $oldSet.Contains($key)) { $new.Add($key); SetFlag $r $fl }
            }
            $removed = @($oldSet | Where-Object { -not $curSet.Contains($_) })
            $secLabel = if ($pf) { "$($def.Label) (względem skanu z $pf)" } else { $def.Label }
            foreach ($x in $new)     { $changes.Add([pscustomobject]@{ Section = $secLabel; Change = 'Nowe'; Item = $x; Flag = $fl }) }
            foreach ($x in $removed) { $changes.Add([pscustomobject]@{ Section = $secLabel; Change = 'Usunięte'; Item = $x; Flag = '' }) }
            if ($new.Count -gt 0 -and $new.Count -le 5) { foreach ($x in $new) { AddI $def.Sev 'Zmiany' "Nowe $chgSince ($($def.Label)): $x" 'Changes' } }
            elseif ($new.Count -gt 5) { AddI $def.Sev 'Zmiany' "$($new.Count) nowych pozycji $chgSince ($($def.Label)), np.: $(Join-Short $new 3)" 'Changes' }
            if ($removed.Count) { AddI 'Info' 'Zmiany' "Usunięte $chgSince ($($def.Label)): $(Join-Short $removed 3)" 'Changes' }
        }
    }
    # PS 5.1: @(List[object]) rzuca "Argument types do not match" – stąd ToArray()
    $D | Add-Member -NotePropertyName _Changes -NotePropertyValue ([object[]]$changes.ToArray()) -Force

    return , @($list | Sort-Object Rank)
}
function Get-RiskyExclusion($Row) {
    # Wykluczenie Defendera obejmujące cały dysk, katalogi systemowe/tymczasowe, interpretery skryptów albo rozszerzenia plików wykonywalnych
    # zmienne środowiskowe (Defender je rozwija) zamieniane na ścieżki: %SystemDrive% = cały dysk systemowy, %SystemRoot%\System32 = katalog systemowy
    $raw = "$($Row.Name)".Trim().ToLowerInvariant()
    $n = ($raw -replace '(\\\*(\.\*)?)+$', '').TrimEnd('\') -replace '^%systemdrive%', 'c:' -replace '^%(systemroot|windir)%', 'c:\windows' -replace '^%programfiles\(x86\)%', 'c:\program files (x86)' -replace '^%programfiles%', 'c:\program files' -replace '^%(programdata|allusersprofile)%', 'c:\programdata' -replace '^%public%', 'c:\users\public'   # c:\* = cały dysk, c:\windows\temp\* = katalog
    $t = "$($Row.Type)"
    # wykluczenie procesu z maską folderu (C:\Windows\System32\*) obejmuje pliki otwierane przez każdy proces z tego folderu
    if ($t -like '*ścieżka*' -or ($t -like '*proces*' -and $raw -match '\\\*$')) {
        if ($n -match '^[a-z]:$') { return 'cały dysk' }
        if ($n -match '^(%?[a-z]+%?|[a-z]:)\\(windows|windows\\temp|windows\\system32|windows\\syswow64|users|users\\public|programdata|temp|perflogs|program files( \(x86\))?)$' -or $n -match '^%(temp|tmp|windir|systemroot|programdata|userprofile)%$') { return 'katalog systemowy albo tymczasowy' }
        if ($n -match '\\appdata\\(local|roaming)(\\temp)?$' -or $n -match '^%(appdata|localappdata)%(\\temp)?$') { return 'profil użytkownika' }
    }
    if ($t -like '*proces*' -and $n -match '(^|\\)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|wmic|msiexec|certutil|bitsadmin)\.exe$') { return 'interpreter albo narzędzie systemowe' }
    if ($t -like '*rozszerzenie*' -and $n.TrimStart('.') -in 'exe', 'dll', 'ps1', 'bat', 'cmd', 'vbs', 'js', 'hta', 'scr', 'msi') { return 'rozszerzenie plików wykonywalnych' }
    ''
}

function Get-DiagClassText([string]$Class) {
    switch ($Class) {
        'Dns' { 'DNS' } 'Offline' { 'Nie odpowiada' } 'WinRM' { 'WinRM nie działa' } 'Firewall' { 'Zapora' } 'Auth' { 'Uprawnienia' }
        'Kerberos' { 'Kerberos' } 'TrustedHosts' { 'TrustedHosts' } 'Limit' { 'Limit WinRM' } 'Remote' { 'Błąd zbierania danych' }
        'Timeout' { 'Limit czasu' } 'Network' { 'Sieć' } 'OK' { 'Osiągalny' } default { 'Inny' }
    }
}
function Get-VmStateText([string]$State) {
    switch ($State) {
        'Off'      { 'wyłączona' }
        'Saved'    { 'w stanie zapisanym (Saved)' }
        'Paused'   { 'wstrzymana (Paused)' }
        'Starting' { 'w trakcie uruchamiania' }
        'Stopping' { 'w trakcie zatrzymywania' }
        'Saving'   { 'w trakcie zapisywania stanu' }
        'Running'  { 'uruchomiona' }
        default    { "w stanie $State" }
    }
}

function Get-HvHostRows($D) {
    # Wiersze sekcji „Hyper-V: host i pojemność” (Check / Value / Status) z liczb zebranych na hoście; progi z ustawień
    $s = $D.System
    if (-not $s -or -not $s.IsHyperV -or -not $s.PSObject.Properties['HvVmTotal']) { return @() }
    $rows = New-Object System.Collections.Generic.List[object]
    $add = { param($c, $v, $st) $rows.Add([pscustomobject]@{ Check = $c; Value = "$v"; Status = $st; Flag = '' }) }
    & $add 'Maszyny wirtualne' "$($s.HvVmRunning) działa z $($s.HvVmTotal)" 'Info'
    $lp = [int]$s.HvLogicalCpus; $vr = [int]$s.HvVcpuRunning
    if ($lp -gt 0) {
        $ratio = [math]::Round($vr / $lp, 2)
        & $add 'vCPU działających maszyn / procesory logiczne hosta' "$vr / $lp (≈ $ratio : 1)" $(if ($ratio -gt $Config.VcpuRatioWarn) { 'Uwaga' } else { 'OK' })
    }
    & $add 'vCPU wszystkich maszyn' "$($s.HvVcpuTotal)" 'Info'
    $ram = [double]$s.RamGB
    if ($ram -gt 0) {
        $as = [double]$s.HvRamAssignedGB; $pct = [math]::Round($as / $ram * 100)
        & $add 'RAM przydzielony działającym maszynom' "$as GB z $ram GB ($pct%)" $(if ($pct -ge $Config.HostRamWarnPct) { 'Uwaga' } else { 'OK' })
        $su = [double]$s.HvRamStartupGB; $pct2 = [math]::Round($su / $ram * 100)
        & $add 'RAM startowy wszystkich maszyn' "$su GB ($pct2% RAM hosta)$(if ($pct2 -gt 100) { ' – wszystkie maszyny nie uruchomią się jednocześnie (np. po przejęciu maszyn z innego węzła)' })" $(if ($pct2 -gt 100) { 'Info' } else { 'OK' })
    }
    if ($s.PSObject.Properties['HvNumaSpanning']) { & $add 'NUMA spanning' $(if ($s.HvNumaSpanning) { 'włączone' } else { 'wyłączone' }) 'Info' }
    if ($s.PSObject.Properties['HvCluster'] -and $s.HvCluster) { & $add 'Klaster' "$($s.HvCluster): $($s.HvClusterNodes)" $(if ("$($s.HvClusterNodes)" -match '\((Down|Paused|Unknown)\)') { 'Info' } else { 'OK' }) }
    if ($s.PSObject.Properties['HvVhdPath'] -and $s.HvVhdPath) { & $add 'Domyślna ścieżka dysków VM' "$($s.HvVhdPath)" 'Info' }
    [object[]]$rows.ToArray()
}

$script:StationOffset = 0.0   # mediana różnicy czasu serwerów – gdy to zegar STACJI odbiega od domeny, korygujemy wszystkie serwery
function Get-TimeOffsetIssue([string]$Name, $s) {
    if (-not $s -or -not $s.PSObject.Properties['TimeOffsetSec'] -or "$($s.TimeOffsetSec)" -eq '') { return $null }
    $off = [double]$s.TimeOffsetSec - $script:StationOffset
    $ao  = [math]::Abs($off)
    $msg = "Różnica czasu względem stacji skanującej: $([math]::Round($off, 1)) s (Kerberos domyślnie toleruje 300 s)"
    if ($script:StationOffset) { $msg += " – po uwzględnieniu przesunięcia zegara stacji o $([math]::Round($script:StationOffset, 1)) s" }
    if ($ao -ge $Config.TimeSkewCritSec) { New-Issue $Name 'Krytyczny' 'Czas' $msg 'System' }
    elseif ($ao -ge $Config.TimeSkewWarnSec) { New-Issue $Name 'Ostrzeżenie' 'Czas' $msg 'System' }
    else { $null }
}
function Update-StationClock {
    # Gdy co najmniej 5 serwerów ma różnicę czasu w tę samą stronę (mediana ≥ próg ostrzeżenia), błędny jest zegar stacji:
    # jeden problem ogólny zamiast ostrzeżenia na każdym serwerze
    $offs = @(foreach ($d in $script:Data.Values) { if ($d -and -not $d.Offline -and $d.System -and $d.System.PSObject.Properties['TimeOffsetSec'] -and "$($d.System.TimeOffsetSec)" -ne '') { [double]$d.System.TimeOffsetSec } })
    $new = 0.0
    if ($offs.Count -ge 5) {
        $sorted = @($offs | Sort-Object)
        $med = $sorted[[int][math]::Floor($sorted.Count / 2)]
        $same = @($offs | Where-Object { [math]::Sign($_) -eq [math]::Sign($med) -and [math]::Abs($_) -ge $Config.TimeSkewWarnSec }).Count
        if ([math]::Abs($med) -ge $Config.TimeSkewWarnSec -and $same -ge 0.8 * $offs.Count) { $new = [math]::Round($med, 1) }
    }
    if ($new -eq $script:StationOffset) { return }
    $script:StationOffset = $new
    $script:HealthGen++   # weryfikacja stanu: różnice czasu z nową korektą (Get-HealthState)
    if ($new) { Write-Log "Zegar stacji różni się od większości serwerów o $(-$new) s – różnice czasu serwerów liczone względem mediany" 'WARN' 'Analiza' }
    foreach ($k in @($script:Data.Keys)) {
        $d = $script:Data[$k]
        if (-not $d -or $d.Offline -or -not $d.PSObject.Properties['_AllIssues']) { continue }
        $all = @($d._AllIssues | Where-Object { -not ($_.Category -eq 'Czas' -and "$($_.IssueKey)".StartsWith('Czas|System|Różnica czasu względem stacji')) })
        $ti = Get-TimeOffsetIssue $k $d.System
        if ($ti) { $all = @(@($ti) + $all | Sort-Object Rank) }
        $d | Add-Member -NotePropertyName _AllIssues -NotePropertyValue $all -Force
        Split-ServerIssues $k $d
        Update-ServerItem $k
    }
    $script:FullCache.Clear()   # szczegóły serwera przeliczą się z nową korektą zegara
}
function Get-StationClockIssue {
    if (-not $script:StationOffset) { return $null }
    $i = New-Issue '(stacja)' 'Ostrzeżenie' 'Czas' "Zegar stacji, z której uruchomiono program, różni się od większości serwerów o $(-$script:StationOffset) s – sprawdź synchronizację czasu stacji (w32tm /resync). Różnice czasu serwerów są liczone względem mediany." 'System'
    $i.Server = 'Stacja'
    $i
}

$script:StationNetIssue = $null
function Update-StationNetwork($St) {
    # Żaden serwer nie odpowiedział, a przyczyny to sieć/DNS: najpewniej problem stacji (VPN, DNS, karta sieciowa), nie awaria serwerów
    $script:StationNetIssue = $null
    if (-not $St -or $St.Ok -gt 0 -or $St.Offline -lt 5 -or @($St.Targets).Count -lt 0.5 * @($script:Servers).Count) { return }   # nie przy skanie kilku wybranych serwerów
    $net = @(foreach ($t in @($St.Targets)) { $d = $script:Data[$t]; if ($d -and $d.Offline -and "$($d.PSObject.Properties['Diag'].Value.Class)" -in 'Offline', 'Dns', 'Network', '') { $t } }).Count
    if ($net -lt 0.8 * $St.Offline) { return }
    $msg = "Żaden z $($St.Offline) skanowanych serwerów nie odpowiedział (sieć/DNS) – sprawdź najpierw połączenie sieciowe stacji (VPN, DNS, karta sieciowa, zapora stacji), zanim zaczniesz szukać awarii serwerów"
    $i = New-Issue '(stacja)' 'Krytyczny' 'Łączność' $msg 'Diagnostics'
    $i.Server = 'Stacja'
    $script:StationNetIssue = $i
    Write-Log $msg 'ERROR' 'Skan'
}
# ── Podatności (CVE): brakujące poprawki Windows na podstawie danych pobranych przez stację (Start-CveUpdate, Sync-CveData) ──
$script:CveDb = $null          # wynik Sync-CveData: Products (indeksy wg systemu), Expl, Kev, Notes, Done
$script:CveIssue = $null       # problem stacji: dane CVE nie zostały pobrane (albo tylko częściowo)
$script:CveRecheck = $false    # flota zmieniła się w trakcie pobierania – po zakończeniu sprawdzić brakujące systemy
$script:CveRestart = $false    # ustawienia CVE zapisane w trakcie pobierania – po zakończeniu pobrać ponownie z nowymi
$script:CveLastFail = [datetime]::MinValue
# Nazwa systemu w danych Microsoft wg numeru kompilacji (tylko Windows Server; Server Core ma te same poprawki)
$script:CveProducts = @{ '9200' = 'Windows Server 2012'; '9600' = 'Windows Server 2012 R2'; '14393' = 'Windows Server 2016'; '17763' = 'Windows Server 2019'; '20348' = 'Windows Server 2022'; '26100' = 'Windows Server 2025' }
$script:CveSevText = @{ Critical = 'Krytyczna'; Important = 'Ważna'; Moderate = 'Umiarkowana'; Low = 'Niska' }
$script:CveImpactText = @{
    'Remote Code Execution' = 'zdalne wykonanie kodu'; 'Elevation of Privilege' = 'podniesienie uprawnień'; 'Information Disclosure' = 'ujawnienie informacji'
    'Denial of Service' = 'odmowa usługi'; 'Security Feature Bypass' = 'obejście zabezpieczeń'; 'Spoofing' = 'podszywanie się'; 'Tampering' = 'nieuprawniona zmiana danych'
}
function Get-CveProduct($S) {
    if (-not $S -or "$($S.OS)" -notmatch 'Server') { return '' }
    $bn = "$($S.PSObject.Properties['BuildNumber'].Value)"
    if (-not $bn -and $S.Build) { $bn = "$(@("$($S.Build)" -split '\.')[2])" }
    "$($script:CveProducts[$bn])"
}
function Get-CveCacheFile([string]$Product) { Join-Path $Config.CacheDir ('cve_' + ($Product -replace '[^A-Za-z0-9]+', '_') + '.json.gz') }

function Get-CveSummary($D) {
    <#
        Brakujące poprawki Windows na serwerze: kompilacja serwera (System.Build z numerem poprawki UBR) porównana z kompilacją,
        w której Microsoft naprawił każdą CVE (serwer z hotpatchem – z kompilacją aktualizacji Hotpatch). Bez numeru poprawki
        (2012/2012 R2) – według zainstalowanych KB: najnowsza zainstalowana aktualizacja wyznacza numer poprawki serwera.
        $null = funkcja wyłączona albo to nie Windows Server.
    #>
    if (-not $Config.CveCheck -or -not $D -or -not $D.PSObject.Properties['System'] -or -not $D.System) { return $null }
    $s = $D.System
    $prod = Get-CveProduct $s
    if (-not $prod) { return $null }
    $sum = [pscustomobject]@{ Product = $prod; State = 'NoData'; Method = ''; Missing = 0; Crit = 0; Expl = 0; ExplIds = [string[]]@(); Months = 0; Oldest = ''; From = ''; Groups = [object[]]@() }
    $idx = if ($script:CveDb) { $script:CveDb.Products[$prod] } else { $null }
    if (-not $idx) { return $sum }
    $sum.From = $idx.From
    $p = @("$($s.Build)" -split '\.')
    $base = if ($p.Count -ge 4) { "$($p[0]).$($p[1]).$($p[2])" } else { '' }
    if ($base -and "$($p[3])" -match '^\d+$' -and $idx.Bases.ContainsKey($base)) {
        $rev = [int]$p[3]
        $sum.Method = 'Build'
        # numer poprawki z aktualizacji Hotpatch: CVE z miesięcy hotpatch naprawia niższa kompilacja niż zwykła aktualizacja zbiorcza
        $set = if ($idx.HotRevs.ContainsKey("$base.$rev") -and $idx.HotBases.ContainsKey($base)) { $sum.Method = 'Hotpatch'; $idx.HotBases[$base] } else { $idx.Bases[$base] }
        $groups = @($set | Where-Object { $_.Rev -gt $rev })
    } else {
        $kbs = @("$($s.PSObject.Properties['HotFixIds'].Value)" -split ',' | Where-Object { $_ } | ForEach-Object { $_ -replace '^KB', '' })
        if (-not $kbs.Count) { $sum.State = 'Unknown'; return $sum }
        # aktualizacje miesięczne są kumulatywne: najnowsza zainstalowana wyznacza numer poprawki serwera
        $kr = -1
        foreach ($k in $kbs) { if ($idx.KbRev.ContainsKey($k) -and $idx.KbRev[$k] -gt $kr) { $kr = $idx.KbRev[$k] } }
        $b3 = if ($p.Count -ge 3) { "$($p[0]).$($p[1]).$($p[2])" } else { '' }
        if ($kr -ge 0 -and $idx.Bases.ContainsKey($b3)) {
            $sum.Method = 'KB'
            $groups = @($idx.Bases[$b3] | Where-Object { $_.Rev -gt $kr })
        } else {
            $pm = ''
            foreach ($k in $kbs) { $m = $idx.KbMonth[$k]; if ($m -and $m -gt $pm) { $pm = $m } }
            $sum.Method = if ($pm) { 'KB' } else { 'KB-older' }
            $groups = @($idx.Months | Where-Object { $_.Month -gt $pm })
        }
    }
    $ex = New-Object 'System.Collections.Generic.HashSet[string]'
    $ms = @{}
    foreach ($g in $groups) {
        $sum.Missing += $g.Rows.Count; $sum.Crit += $g.Crit
        foreach ($c in $g.Expl) { [void]$ex.Add($c) }
        foreach ($m in $g.Months) { $ms[$m] = 1 }
    }
    $sum.State = 'Ok'; $sum.Expl = $ex.Count; $sum.ExplIds = [string[]]@($ex | Sort-Object -Descending); $sum.Months = $ms.Count
    $sum.Oldest = "$(@(@($ms.Keys) | Sort-Object) | Select-Object -First 1)"
    $sum.Groups = [object[]]$groups
    $sum
}

function Get-CveIssues([string]$Name, $Sum) {
    # Problemy CVE serwera – zbiorcze (sekcja 'Cve'), żeby przy setkach brakujących poprawek lista problemów pozostała czytelna
    $out = New-Object System.Collections.Generic.List[object]
    if ($Sum -and $Sum.State -eq 'Unknown') {
        $out.Add((New-Issue $Name 'Info' 'Podatności' 'Nie można ustalić poziomu poprawek Windows: system nie podaje numeru poprawki (UBR), a migawka nie ma listy KB – ocena po następnym skanie' 'Cve'))
    }
    elseif ($Sum -and $Sum.State -eq 'Ok' -and $Sum.Missing) {
        $tot = "brakuje łącznie $($Sum.Missing) poprawek CVE z biuletynów od $($Sum.Oldest)"
        if ($Sum.Method -eq 'KB-older') { $tot += " (żadna zainstalowana poprawka nie pochodzi z okresu danych – serwer może być aktualizowany jeszcze dawniej)" }
        if ($Sum.Expl) {
            $i = New-Issue $Name 'Krytyczny' 'Podatności' "Brak poprawek dla aktywnie wykorzystywanych podatności Windows ($($Sum.Expl)): $(Join-Short $Sum.ExplIds 5); $tot – zainstaluj najnowszą aktualizację zbiorczą" 'Cve'
            # klucz wyciszenia z pełnego zestawu CVE: wyciszenie znanych nie ukryje nowej wykorzystywanej podatności
            $i.IssueKey = 'Podatności|Cve|wykorzystywane|' + (@($Sum.ExplIds) -join ',')
            $out.Add($i)
        }
        if ($Sum.Crit) { $out.Add((New-Issue $Name 'Ostrzeżenie' 'Podatności' "Brak poprawek dla krytycznych podatności Windows: $($Sum.Crit); $tot" 'Cve')) }
        if (-not $Sum.Expl -and -not $Sum.Crit) { $out.Add((New-Issue $Name 'Info' 'Podatności' "Brakujące poprawki Windows: $tot" 'Cve')) }
    }
    $out.ToArray()
}

function Get-CveRows($D) {
    # Wiersze sekcji „Brakujące poprawki Windows (CVE)”: najpierw wykorzystywane, potem według CVSS; liczone przy wyświetleniu
    $sum = if ($D.PSObject.Properties['_CveSum']) { $D._CveSum } else { $null }
    if (-not $sum -or $sum.State -ne 'Ok' -or -not $sum.Missing -or -not $script:CveDb) { return }
    if ($sum.PSObject.Properties['_Rows']) { return $sum._Rows }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($g in $sum.Groups) {
        foreach ($r in $g.Rows) {
            $kev = $script:CveDb.Kev[$r.Cve]
            $ex = if ($kev) { "CISA KEV, od $($kev.Added)$(if ($kev.Ransom -eq 'Known') { ', ransomware' })" } elseif ($script:CveDb.Expl.ContainsKey($r.Cve)) { 'Microsoft' } else { '' }
            $sev = $script:CveSevText["$($r.Sev)"]; if (-not $sev) { $sev = "$($r.Sev)" }
            $imp = $script:CveImpactText["$($r.Impact)"]; if (-not $imp) { $imp = "$($r.Impact)" }
            $rows.Add([pscustomobject]@{
                Severity = $sev; Cve = "$($r.Cve)"; Impact = $imp; Cvss = [double]$r.Score; Exploited = $ex; Month = "$($r.Month)"
                Kb = $(if ($r.Kb) { 'KB' + ("$($r.Kb)" -replace ',', ', KB') } else { '' }); FixedBuild = "$($r.Fix)"
                Flag = $(if ($ex) { 'crit' } elseif ($r.Sev -eq 'Critical') { 'warn' } else { '' })
            })
        }
    }
    $arr = [object[]]@($rows.ToArray() | Sort-Object @{ Expression = { if ($_.Exploited) { 0 } else { 1 } } }, @{ Expression = 'Cvss'; Descending = $true }, Cve)
    if (-not $D.PSObject.Properties['_Slim']) { $sum | Add-Member -NotePropertyName _Rows -NotePropertyValue $arr -Force }   # lekkie kopie: bez bufora
    $arr
}

function Update-CveAnalysis {
    # Nowe dane CVE: przeliczenie w pamięci (System jest w lekkich kopiach), bez ponownego czytania migawek z dysku
    foreach ($k in @($script:Data.Keys)) {
        $d = $script:Data[$k]
        if (-not $d -or $d.Offline -or ($d.PSObject.Properties['Unsupported'] -and $d.Unsupported) -or -not $d.PSObject.Properties['_AllIssues']) { continue }
        $cs = Get-CveSummary $d
        $d | Add-Member -NotePropertyName _CveSum -NotePropertyValue $cs -Force
        $all = @(@($d._AllIssues | Where-Object { $_ -and $_.Section -ne 'Cve' }) + @(Get-CveIssues $k $cs) | Sort-Object Rank)
        $d | Add-Member -NotePropertyName _AllIssues -NotePropertyValue $all -Force
        Split-ServerIssues $k $d
        Update-ServerItem $k
    }
    $script:FullCache.Clear()
    if (-not $script:Headless) { Request-UiRefresh -All }
}

function Get-CveWantedProducts {
    # Systemy do pobrania: Windows Server z wczytanych danych floty (także ostatnie znane dane serwerów bez połączenia) i z pamięci podręcznej
    $set = @{}
    foreach ($d in @($script:Data.Values)) { if ($d) { $p = Get-CveProduct (Get-DataSystem $d); if ($p) { $set[$p] = 1 } } }
    foreach ($p in @($script:CveProducts.Values)) { if (-not $set.ContainsKey($p) -and (Test-Path -LiteralPath (Get-CveCacheFile $p))) { $set[$p] = 1 } }
    [string[]]@($set.Keys | Sort-Object)
}

function Set-CveIssue([string]$Text, [string]$Severity = 'Info') {
    $script:CveIssue = $null
    if ($Text) { $i = New-Issue '(stacja)' $Severity 'Podatności' $Text 'Cve'; $i.Server = 'Stacja'; $script:CveIssue = $i }
}

function Start-CveUpdate([switch]$Force, [switch]$Auto, [switch]$Restart) {
    <#
        Pobranie/odświeżenie danych CVE w tle (pula Aux – przy starcie Local jest zajęta wczytywaniem migawek, a Remote – skanem).
        -Auto: tylko gdy brakuje danych dla systemu z floty albo są starsze niż CveRefreshHours; po nieudanej próbie (brak danych systemu
        albo źródło nieodświeżone) kolejna najwcześniej po 30 min.
    #>
    if (-not $Config.CveCheck) { return }
    if (Get-Operation 'Cve') {
        if ($Restart) { $script:CveRestart = $true; Show-Toast 'Dane CVE są właśnie pobierane – po zakończeniu zostaną pobrane ponownie z nowymi ustawieniami.' 'info' 6 }
        elseif ($Auto) { $script:CveRecheck = $true } else { Show-Toast 'Dane CVE są już pobierane.' 'info' }
        return
    }
    $want = @(Get-CveWantedProducts)
    if (-not $want.Count) { if (-not $Auto) { Show-Toast 'Brak danych serwerów Windows Server – najpierw wykonaj skan.' 'info' }; return }
    if ($Auto -and -not $Force) {
        $db = $script:CveDb
        $stale = (-not $db) -or [bool]@($want | Where-Object { -not $db.Products.ContainsKey($_) }).Count
        if (-not $stale) {
            $h = ([DateTime]::UtcNow - $db.Done).TotalHours
            # źródło, którego nie udało się odświeżyć (notatki), ponawiamy najwcześniej po 30 min od poprzedniej próby – nie po każdym skanie
            $stale = (([double]$db.AgeH + $h) -ge $Config.CveRefreshHours) -and (-not @($db.Notes).Count -or $h -ge 0.5)
        }
        if (-not $stale -or ((Get-Date) - $script:CveLastFail).TotalMinutes -lt 30) { return }
    }
    $prods = [object[]]@($want | ForEach-Object { @{ Name = $_; Path = (Get-CveCacheFile $_) } })
    $items = @(@{ Target = 'Dane CVE'; Opt = @{ Dir = $Config.CacheDir; Products = $prods; Months = [int]$Config.CveMonths; RefreshHours = [int]$Config.CveRefreshHours; Proxy = "$($Config.CveProxy)"; Force = [bool]$Force } })
    Write-Log "Dane CVE: $($want -join ', ')$(if ($Force) { ' – pobieranie wymuszone' })" 'INFO' 'CVE'
    [void](Start-Operation -Kind 'Cve' -Name 'Dane CVE' -Items $items -Pool 'Aux' -TimeoutSec 1800 -State @{ Manual = -not $Auto; Want = [string[]]$want } `
        -OnResult { param($op, $r) Receive-CveResult $op $r } -OnComplete { param($op) Complete-CveUpdate $op })
}

function Receive-CveResult($Op, $R) {
    if (-not $R.Ok -or -not $R.Data) {
        $script:CveLastFail = Get-Date
        $msg = if ($R.ErrorId -eq 'SrTimeout') { 'przekroczono limit czasu pobierania' } elseif ($R.ErrorId -eq 'SrCancelled') { 'przerwano' } else { "$($R.Error)" }
        Write-Log "Dane CVE: nie pobrano – $msg" $(if ($R.ErrorId -eq 'SrCancelled') { 'WARN' } else { 'ERROR' }) 'CVE'
        if (-not $script:CveDb) { Set-CveIssue "Nie pobrano danych CVE (Microsoft MSRC): $msg – sprawdź dostęp stacji do internetu (api.msrc.microsoft.com) i ustawienia proxy" }
        $Op.State.Failed = $msg
        return
    }
    $db = $R.Data
    foreach ($n in $db.Notes) { Write-Log "Dane CVE: $n" 'WARN' 'CVE' }
    # przerwa w automatycznych próbach tylko, gdy brakuje danych któregoś systemu (brak KEV albo dane z pamięci podręcznej nie blokują)
    if (@($Op.State.Want | Where-Object { -not $db.Products.ContainsKey($_) }).Count) { $script:CveLastFail = Get-Date }
    $script:CveDb = $db
    if (-not $db.Products.Count) { Set-CveIssue "Nie pobrano danych CVE (Microsoft MSRC): $(Join-Short $db.Notes 2) – sprawdź dostęp stacji do internetu (api.msrc.microsoft.com) i ustawienia proxy" }
    elseif ($db.Notes.Count) { Set-CveIssue "Dane CVE odświeżone częściowo: $(Join-Short $db.Notes 2)" 'Info' }
    else { Set-CveIssue '' }
    $n = 0; foreach ($ix in $db.Products.Values) { $n += [int]$ix.Count }
    Write-Log ("Dane CVE: {0} ({1} wpisów), wykorzystywane: Microsoft {2}, CISA KEV {3}{4} – {5} s" -f (($db.Products.Keys | Sort-Object) -join ', '), $n, $db.Expl.Count, $db.Kev.Count, $(if ($db.Changed) { ', pobrano nowe dane' } else { ', z pamięci podręcznej' }), $R.DurationSec) 'OK' 'CVE'
    Update-CveAnalysis
}

function Complete-CveUpdate($Op) {
    if ($Op.State.Manual) {
        if ($Op.State.Failed) { Show-Toast "Nie pobrano danych CVE: $($Op.State.Failed)$(if ($script:CveDb) { ' – używane są poprzednie dane' })" 'warn' 8 }
        elseif ($script:CveIssue) { Show-Toast $script:CveIssue.Message 'warn' 8 }
        elseif ($script:CveDb) { Show-Toast 'Dane CVE są aktualne – wyniki przeliczone.' 'ok' }
    }
    if ($script:CveRestart) { $script:CveRestart = $false; $script:CveRecheck = $false; if ($Config.CveCheck) { Start-CveUpdate -Force } }
    elseif ($script:CveRecheck) { $script:CveRecheck = $false; Start-CveUpdate -Auto }
}

function Split-ServerIssues([string]$Name, $D) {
    # Problemy aktywne i wyciszone (reguły z Ustawień / menu problemu) + liczniki do listy serwerów i kafelków
    $act = New-Object System.Collections.Generic.List[object]
    $ign = New-Object System.Collections.Generic.List[object]
    $c = 0; $w = 0
    foreach ($i in @($D._AllIssues)) {
        if (-not $i) { continue }
        if (Test-IssueIgnored $Name $i.IssueKey) { $i.Ignored = $true; $ign.Add($i) }
        else {
            $i.Ignored = $false; $act.Add($i)
            if ($i.Rank -eq 0) { $c++ } elseif ($i.Rank -eq 1) { $w++ }
        }
    }
    $D | Add-Member -NotePropertyName _Issues -NotePropertyValue ([object[]]$act.ToArray()) -Force
    $D | Add-Member -NotePropertyName _Ignored -NotePropertyValue ([object[]]$ign.ToArray()) -Force
    $D | Add-Member -NotePropertyName _Crit -NotePropertyValue $c -Force
    $D | Add-Member -NotePropertyName _Warn -NotePropertyValue $w -Force
}

# ── Indeks maszyn wirtualnych ze wszystkich hostów (powiązanie gość ↔ maszyna, widok Hyper-V, wolumeny CSV klastra) ──
$script:VmIndex = $null
$script:ClusterIssues = @()
function Update-VmIndex {
    $byName = @{}; $byGuest = @{}; $byId = @{}
    $all = New-Object System.Collections.Generic.List[object]
    $vols = @{}
    foreach ($it in @($script:Servers)) {
        $d = $script:Data[$it.Name]
        if (-not $d -or $d.Offline -or -not $d.System -or -not $d.System.IsHyperV) { continue }
        $cl = if ($d.System.PSObject.Properties['HvCluster']) { "$($d.System.HvCluster)" } else { '' }
        foreach ($r in @($d.HyperV)) {
            if (-not $r) { continue }
            $e = @{ Host = $it.Name; HostDisplay = $it.Display; Row = $r; ScannedAt = $d.ScannedAt; Cluster = $cl }
            $all.Add($e)
            $vid = "$($r.PSObject.Properties['Id'].Value)"
            if ($vid) { if (-not $byId.ContainsKey($vid)) { $byId[$vid] = New-Object System.Collections.Generic.List[object] }; $byId[$vid].Add($e) }
            $k1 = "$($r.Name)".ToUpperInvariant()
            if (-not $byName.ContainsKey($k1)) { $byName[$k1] = New-Object System.Collections.Generic.List[object] }
            $byName[$k1].Add($e)
            $g = "$($r.PSObject.Properties['GuestFQDN'].Value)"
            if ($g) {
                $k2 = Get-DisplayName $g
                if (-not $byGuest.ContainsKey($k2)) { $byGuest[$k2] = New-Object System.Collections.Generic.List[object] }
                $byGuest[$k2].Add($e)
            }
        }
        # Wolumeny dysków VM: CSV klastra i udziały SMB są wspólne dla wielu hostów – sumujemy możliwy przyrost dysków ze wszystkich hostów
        foreach ($r in @($d.VMStorage)) {
            if (-not $r -or -not $r.Volume -or "$($r.VolumeFreeGB)" -eq '') { continue }
            $vol = "$($r.Volume)"
            $shared = ($cl -and $vol -match '^[A-Za-z]:\\ClusterStorage\\') -or $vol.StartsWith('\\')
            if (-not $shared) { continue }
            $key = $(if ($vol.StartsWith('\\')) { $vol } else { "$cl|$vol" }).ToLowerInvariant()
            $v = $vols[$key]
            if (-not $v) { $v = @{ Volume = $vol; Cluster = $cl; Hosts = (New-Object 'System.Collections.Generic.HashSet[string]'); Disks = 0; Growth = 0.0; Free = [double]$r.VolumeFreeGB; Owner = $it.Name }; $vols[$key] = $v }
            [void]$v.Hosts.Add($it.Display); $v.Disks++; $v.Growth += [double]$r.GrowthGB
            $v.Free = [math]::Min($v.Free, [double]$r.VolumeFreeGB)
        }
    }
    # listy → tablice (PS 5.1: @(List[object]) w wyrażeniach rzuca „Argument types do not match”)
    foreach ($h in $byName, $byGuest, $byId) { foreach ($k in @($h.Keys)) { $h[$k] = [object[]]$h[$k].ToArray() } }
    $script:VmIndex = @{ ByName = $byName; ByGuest = $byGuest; ById = $byId; All = [object[]]$all.ToArray() }
    $cross = New-Object System.Collections.Generic.List[object]
    $addX = {
        param($key, $sev, $msg, $sec, $srvText, $cat, [string[]]$altKeys)
        $i = New-Issue $key $sev $(if ($cat) { $cat } elseif ($sec -eq 'Cluster') { 'Klaster' } else { 'Hyper-V' }) $msg $sec
        if ($cat -eq 'System' -and $sec -eq 'System') { $i.IssueKey = Get-IssueKey 'Hyper-V' $sec $msg }   # duplikat nazwy: klucz wyciszenia sprzed zmiany kategorii
        if ($srvText) { $i.Server = $srvText; $i._Search = ("$srvText $($i.Category) $msg").ToLowerInvariant() }
        $ign = Test-IssueIgnored $key $i.IssueKey
        foreach ($ak in @($altKeys)) { if (-not $ign -and $ak -and $ak -ne $key) { $ign = Test-IssueIgnored $ak $i.IssueKey } }   # np. inne kontrolery tej samej domeny
        if (-not $ign) { $cross.Add($i) }
    }
    # Klastry: ocena raz na klaster, z danych węzła reprezentującego (pierwszy alfabetycznie z udanym skanem)
    $clusters = @{}
    foreach ($it in @($script:Servers)) {
        $d = $script:Data[$it.Name]
        if (-not $d -or $d.Offline -or -not $d.PSObject.Properties['System'] -or -not $d.System -or -not $d.System.PSObject.Properties['HvCluster'] -or -not $d.System.HvCluster) { continue }
        $cn = "$($d.System.HvCluster)"
        if (-not $clusters.ContainsKey($cn)) { $clusters[$cn] = New-Object System.Collections.Generic.List[object] }
        $clusters[$cn].Add(@{ Key = $it.Name; D = $d })
    }
    foreach ($cn in @($clusters.Keys | Sort-Object)) {
        $nodes = @($clusters[$cn] | Sort-Object { $_.Key })
        # węzeł reprezentujący: pierwszy alfabetycznie ze świeżymi danymi klastra (bez danych sprzed limitu czasu i bez błędu sekcji)
        $good = @($nodes | Where-Object { -not ($_.D.PSObject.Properties['_ScanNote'] -and $_.D._ScanNote) -and @($_.D.PSObject.Properties['Failed'].Value) -notcontains 'Cluster' })
        $rep = if ($good.Count) { $good[0] } else { $nodes[0] }
        $rows = @($rep.D.PSObject.Properties['Cluster'].Value | Where-Object { $_ })
        # wyciszenia: reguła zapisana pod dowolnym węzłem klastra (reprezentant zmienia się, gdy węzeł ma limit czasu albo jest niedostępny)
        $nk = [string[]]@(@($nodes | ForEach-Object { $_.Key }) + @($rows | Where-Object { "$($_.Type)" -eq 'Węzeł' } | ForEach-Object { Find-ServerKey "$($_.Name)" }) | Where-Object { $_ })
        foreach ($r in $rows) {
            switch ("$($r.Type)") {
                'Węzeł'   { if ("$($r.State)" -ne 'Up') { & $addX $rep.Key $(if ("$($r.State)" -eq 'Down') { 'Krytyczny' } else { 'Ostrzeżenie' }) "Węzeł $($r.Name) klastra $cn w stanie $($r.State)" 'Cluster' $cn '' $nk } }
                'CSV'     { if ("$($r.State)" -ne 'Online') { & $addX $rep.Key 'Krytyczny' "Wolumen CSV $($r.Name) klastra $cn w stanie $($r.State) – maszyny na nim mogą być wstrzymane" 'Cluster' $cn '' $nk } }
                'Rola VM' { if ("$($r.State)" -eq 'Failed') { & $addX $rep.Key 'Krytyczny' "Rola maszyny $($r.Name) w klastrze $cn w stanie Failed (właściciel: $($r.Owner))" 'Cluster' $cn '' $nk } elseif ("$($r.State)" -eq 'PartialOnline') { & $addX $rep.Key 'Ostrzeżenie' "Rola maszyny $($r.Name) w klastrze $cn częściowo online" 'Cluster' $cn '' $nk } }
                'Kworum'  { if ("$($r.State)" -ne 'Online') { & $addX $rep.Key 'Ostrzeżenie' "Zasób kworum $($r.Name) klastra $cn w stanie $($r.State)" 'Cluster' $cn '' $nk } }
            }
        }
        # N+1: czy pozostałe węzły pomieszczą maszyny po awarii największego węzła (tylko gdy przeskanowano wszystkie węzły)
        $want = [int]$rep.D.System.PSObject.Properties['HvClusterNodeCount'].Value
        if ($nodes.Count -ge 2 -and $want -and $nodes.Count -ge $want) {
            $used = 0.0; $ramAll = 0.0; $ramMax = 0.0
            foreach ($n in $nodes) { $used += [double]$n.D.System.HvRamAssignedGB; $ram = [double]$n.D.System.RamGB; $ramAll += $ram; if ($ram -gt $ramMax) { $ramMax = $ram } }
            $avail = $ramAll - $ramMax - ($nodes.Count - 1) * [double]$Config.HvHostMinFreeGB
            if ($used -gt $avail) { & $addX $rep.Key 'Ostrzeżenie' "Klaster $cn nie przetrwa awarii największego węzła: maszyny używają $([math]::Round($used)) GB RAM, a po awarii zostanie ok. $([math]::Round($avail)) GB (z zapasem $($Config.HvHostMinFreeGB) GB na węzeł)" 'Cluster' $cn '' $nk }
        }
    }
    # Wszystkie kontrolery domeny na jednym hoście = awaria hosta wyłącza logowanie w całej domenie (osobno dla każdej domeny lasu)
    $dcByDom = @{}
    foreach ($it in @($script:Servers)) {
        $d = $script:Data[$it.Name]
        if (-not $d -or $d.Offline -or -not $d.PSObject.Properties['System'] -or -not $d.System -or -not $d.System.IsDC) { continue }
        $dk = "$($d.System.Domain)".ToLowerInvariant()
        if (-not $dcByDom.ContainsKey($dk)) { $dcByDom[$dk] = @{ Dcs = (New-Object System.Collections.Generic.List[string]); Hosts = @{} } }
        $x = $dcByDom[$dk]; $x.Dcs.Add($it.Name)
        $h = if ($d.System.PSObject.Properties['HvHost'] -and $d.System.HvHost) { Get-DisplayName "$($d.System.HvHost)" } else { "(fizyczny) $($it.Display)" }
        if (-not $x.Hosts.ContainsKey($h)) { $x.Hosts[$h] = New-Object System.Collections.Generic.List[string] }
        $x.Hosts[$h].Add($it.Display)
    }
    foreach ($dk in @($dcByDom.Keys | Sort-Object)) {
        $x = $dcByDom[$dk]
        if ($x.Dcs.Count -lt 2 -or $x.Hosts.Count -ne 1) { continue }
        $h = @($x.Hosts.Keys)[0]
        # nazwa domeny w treści tylko przy kilku domenach – przy jednej treść (i klucz wyciszenia) jak dotąd
        & $addX (@($script:Servers | Where-Object { $x.Hosts[$h] -contains $_.Display })[0].Name) 'Ostrzeżenie' "Wszystkie skanowane kontrolery domeny$(if ($dcByDom.Count -gt 1) { " $dk" }) ($($x.Hosts[$h] -join ', ')) działają na jednym hoście $h – jego awaria wyłączy logowanie w domenie" 'System' '' $null ([string[]]$x.Dcs.ToArray())
    }
    # Active Directory: ocena raz na domenę – z PDC (rola 5), a gdy go nie skanowano albo sekcja się nie udała, z pierwszego alfabetycznie DC
    $doms = @{}
    foreach ($it in @($script:Servers)) {
        $d = $script:Data[$it.Name]
        if (-not $d -or $d.Offline -or -not $d.PSObject.Properties['System'] -or -not $d.System -or -not $d.System.IsDC -or -not $d.PSObject.Properties['ADSecurity']) { continue }
        if (@($d.PSObject.Properties['Failed'].Value) -contains 'ADSecurity' -or @($d.Skipped) -contains 'ADSecurity' -or -not @($d.ADSecurity | Where-Object { $_ }).Count) { continue }
        $dn = "$($d.System.Domain)".ToLowerInvariant()
        if (-not $doms.ContainsKey($dn)) { $doms[$dn] = New-Object System.Collections.Generic.List[object] }
        $doms[$dn].Add(@{ Key = $it.Name; D = $d; Pdc = ([int]$d.System.PSObject.Properties['DomainRoleId'].Value -eq 5); Stale = [bool]($d.PSObject.Properties['_ScanNote'] -and $d._ScanNote) })
    }
    # Konta domenowe usług i zadań serwerów (lista _RunAs z analizy): klucz „domena\konto” (NetBIOS albo DNS z UPN) → serwer → co używa konta.
    # Bez kontrolerów domeny – hasło zapisane na DC nie daje niczego ponad dostęp do samego DC.
    $runAs = @{}
    if ($doms.Count) {
        foreach ($it in @($script:Servers)) {
            $d = $script:Data[$it.Name]
            if (-not $d -or $d.Offline -or -not $d.PSObject.Properties['_RunAs'] -or ($d.PSObject.Properties['System'] -and $d.System -and $d.System.IsDC)) { continue }
            foreach ($ent in @($d._RunAs)) {
                $acc, $what = "$ent" -split '\|', 2
                $ak = if ($acc -match '^([^\\@]+)\\([^\\@]+)$') { "$($Matches[1])\$($Matches[2])" } elseif ($acc -match '^([^\\@]+)@([^\\@]+)$') { "$($Matches[2])\$($Matches[1])" } else { '' }
                if (-not $ak) { continue }
                $ak = $ak.ToLowerInvariant()
                if (-not $runAs.ContainsKey($ak)) { $runAs[$ak] = New-Object System.Collections.Specialized.OrderedDictionary }
                if (-not $runAs[$ak].Contains($it.Display)) { $runAs[$ak][$it.Display] = "$what" }
            }
        }
    }
    foreach ($dn in @($doms.Keys | Sort-Object)) {
        $rep = @($doms[$dn] | Sort-Object { $_.Stale }, { -not $_.Pdc }, { $_.Key })[0]
        $dcKeys = [string[]]@($doms[$dn] | ForEach-Object { $_.Key })
        $recs = New-Object System.Collections.Generic.List[string]
        foreach ($r in @($rep.D.ADSecurity | Where-Object { $_ })) {
            switch ("$($r.Status)") {
                'Krytyczne' { & $addX $rep.Key 'Krytyczny' "$($r.Check): $($r.Value)" 'ADSecurity' "domena $dn" 'Active Directory' $dcKeys }
                'Uwaga'     { & $addX $rep.Key 'Ostrzeżenie' "$($r.Check): $($r.Value)" 'ADSecurity' "domena $dn" 'Active Directory' $dcKeys }
                'Zalecenie' { $recs.Add("$($r.Check)") }
            }
        }
        if ($recs.Count) { & $addX $rep.Key 'Info' ("Do utwardzenia w domenie ($($recs.Count)): " + (Join-Short $recs 4)) 'ADSecurity' "domena $dn" 'Active Directory' $dcKeys }
        # Konto uprzywilejowane domeny jako konto usługi lub zadania: hasło leży w LSA Secrets serwera (albo token w pamięci) – administrator serwera przejmie domenę
        $pal = @("$($rep.D.System.PSObject.Properties['PrivAccounts'].Value)" -split ',' | Where-Object { $_ })
        if ($pal.Count -and $runAs.Count) {
            $hit = New-Object System.Collections.Specialized.OrderedDictionary
            foreach ($pa in $pal) {
                foreach ($ak in @("$pa".ToLowerInvariant(), "$dn\$($pa -replace '^.*\\', '')".ToLowerInvariant())) {
                    if (-not $runAs.ContainsKey($ak)) { continue }
                    if (-not $hit.Contains($pa)) { $hit[$pa] = New-Object System.Collections.Specialized.OrderedDictionary }
                    foreach ($hk in @($runAs[$ak].Keys)) { if (-not $hit[$pa].Contains($hk)) { $hit[$pa][$hk] = $runAs[$ak][$hk] } }
                }
            }
            foreach ($pa in @($hit.Keys)) {
                $srvs = @(foreach ($hk in @($hit[$pa].Keys)) { if ($hit[$pa][$hk]) { "$hk ($($hit[$pa][$hk]))" } else { $hk } })
                & $addX $rep.Key 'Krytyczny' "Konto uprzywilejowane domeny $pa jest kontem usług lub zadań na serwerach ($($srvs.Count)): $(Join-Short $srvs 6) – hasło konta jest zapisane na tych serwerach (LSA Secrets) albo jego token działa w ich pamięci, więc administrator każdego z nich przejmie domenę; użyj gMSA albo konta bez uprawnień administracyjnych domeny" 'ADSecurity' "domena $dn" 'Active Directory' $dcKeys
            }
        }
    }
    # Ta sama maszyna pod dwiema nazwami (alias DNS, nazwa klastra, adres IP) – skanowana podwójnie
    $byComp = @{}
    foreach ($it in @($script:Servers)) {
        $d = $script:Data[$it.Name]
        if (-not $d -or $d.Offline -or -not $d.PSObject.Properties['System'] -or -not $d.System -or -not $d.System.ComputerName) { continue }
        $cnm = "$($d.System.ComputerName)|$($d.System.Domain)".ToUpperInvariant()   # z domeną: DC01 w dwóch domenach lasu to dwa różne serwery
        if ($byComp.ContainsKey($cnm)) { & $addX $it.Name 'Info' "Nazwa $($it.Name) wskazuje na ten sam serwer co $($byComp[$cnm]) (alias, nazwa klastra albo adres IP) – usuń duplikat z listy" 'System' '' 'System' }
        else { $byComp[$cnm] = $it.Name }
    }
    # Awarie zbiorcze: wiele niedostępnych serwerów z jednego hosta Hyper-V albo z jednej podsieci to zwykle jedna przyczyna
    # tylko serwery, które faktycznie nie odpowiadają w sieci (błąd uprawnień, Kerberos czy zatrzymany WinRM to nie awaria sieci)
    $down = @(foreach ($it in @($script:Servers)) { if (Test-NetworkDown $script:Data[$it.Name] -AllowFirewall) { $it } })
    if ($down.Count -ge 2) {
        $byHost = @{}
        foreach ($it in $down) {
            $d = $script:Data[$it.Name]
            $hk = Find-ServerKey (Get-LastHvHost $d)
            # zablokowany WinRM (Firewall) = gość odpowiada, więc nie jest na niedostępnym hoście
            if (-not $hk -or $hk -eq $it.Name -or -not (Test-NetworkDown $d) -or -not (Test-NetworkDown $script:Data[$hk]) -or (Find-VmForServer $it.Name $d)) { continue }
            if (-not $byHost.ContainsKey($hk)) { $byHost[$hk] = New-Object System.Collections.Generic.List[string] }
            $byHost[$hk].Add($it.Display)
        }
        foreach ($hk in @($byHost.Keys)) {
            $g = $byHost[$hk]
            if ($g.Count -ge 2) { & $addX $hk 'Krytyczny' "Host Hyper-V $(Get-DisplayName $hk) nie odpowiada, a razem z nim maszyny z listy, które ostatnio na nim działały ($($g.Count)): $(Join-Short $g 8) – zacznij od hosta (konsola iLO/iDRAC, zasilanie, sieć)" 'Diagnostics' '' 'Łączność' }
        }
        # podsieć /24: co najmniej 3 niedostępne i ≥ 80% znanych serwerów tej podsieci
        $netAll = @{}; $netDown = @{}; $noAddr = 0
        foreach ($it in @($script:Servers)) {
            $d = $script:Data[$it.Name]
            if (-not $d -or ($d.PSObject.Properties['Unsupported'] -and $d.Unsupported)) { continue }
            $sns = @(Get-ServerSubnets $d)
            if (-not $d.Offline -and -not $sns.Count) { $noAddr++ }   # np. pominięta sekcja Adresacja – nie wiadomo, w której podsieci działają (liczone do każdej)
            foreach ($sn in $sns) { if (-not $netAll.ContainsKey($sn)) { $netAll[$sn] = 0 }; $netAll[$sn]++ }
        }
        foreach ($it in $down) {
            foreach ($sn in @(Get-ServerSubnets $script:Data[$it.Name])) {
                if (-not $netDown.ContainsKey($sn)) { $netDown[$sn] = New-Object System.Collections.Generic.List[object] }
                $netDown[$sn].Add($it)
            }
        }
        foreach ($sn in @($netDown.Keys | Sort-Object)) {
            # działające serwery bez znanego adresu mogą należeć do tej podsieci – doliczone do mianownika (ostrożnie, bez wyłączania całego sprawdzenia)
            $g = $netDown[$sn]; $tot = [int]$netAll[$sn]
            if ($g.Count -lt 3 -or $tot -lt 1 -or $g.Count / ($tot + $noAddr) -lt 0.8) { continue }
            $fw = @($g | Where-Object { "$($script:Data[$_.Name].Diag.Class)" -eq 'Firewall' }).Count
            $names = Join-Short ($g | ForEach-Object { $_.Display }) 8
            $txt = if ($fw -ge $g.Count / 2) { "W podsieci $sn serwery odpowiadają, ale WinRM (TCP 5985) jest blokowany na $($g.Count) z $tot ($names) – prawdopodobnie zapora sieciowa / ACL między stacją a podsiecią albo reguła zapory z GPO" }
                   else { "Nie odpowiada $($g.Count) z $tot serwerów w podsieci $sn ($names) – prawdopodobnie awaria sieci, routingu, VPN albo zapory między stacją a tą podsiecią; zacznij od łączności z podsiecią" }
            & $addX $g[0].Name 'Krytyczny' $txt 'Diagnostics' "podsieć $sn" 'Sieć'
        }
    }
    foreach ($v in $vols.Values) {
        if ($v.Growth -gt $v.Free) {
            $where = if ($v.Cluster) { "w klastrze $($v.Cluster)" } else { 'na udziale' }
            $i = New-Issue $v.Owner 'Ostrzeżenie' 'Hyper-V' ("Dyski dynamiczne maszyn z $(if ($v.Hosts.Count -eq 1) { 'hosta' } else { 'hostów' }) $((@($v.Hosts) | Sort-Object) -join ', ') na wolumenie $($v.Volume) $where mogą urosnąć łącznie o $([math]::Round($v.Growth, 1)) GB, a wolne jest $([math]::Round($v.Free, 1)) GB – zapełnienie wstrzyma maszyny") 'VMStorage'
            if ($v.Cluster) { $i.Server = $v.Cluster }
            if (-not (Test-IssueIgnored $v.Owner $i.IssueKey)) { $cross.Add($i) }
        }
    }
    $script:ClusterIssues = [object[]]$cross.ToArray()
}
function Find-VmForServer([string]$Name, $D) {
    # Maszyna wirtualna odpowiadająca serwerowi z listy: najpierw dane gościa (host i nazwa VM z usług integracji),
    # potem nazwa gościa z KVP hosta albo nazwa VM równa nazwie serwera. Działająca kopia ma pierwszeństwo (replika jest wyłączona).
    $ix = $script:VmIndex
    if (-not $ix -or -not $Name) { return $null }
    $sys = $null
    if ($D -and $D.PSObject.Properties['System'] -and $D.System) { $sys = $D.System }
    elseif ($D -and $D.PSObject.Properties['_Last'] -and $D._Last -and $D._Last.System) { $sys = $D._Last.System }
    $cands = @()
    if ($sys -and $sys.PSObject.Properties['HvVmId'] -and $sys.HvVmId -and $ix.ById.ContainsKey("$($sys.HvVmId)")) { $cands = @($ix.ById["$($sys.HvVmId)"]) }
    if (-not $cands.Count -and $sys -and $sys.PSObject.Properties['HvVmName'] -and $sys.HvVmName) {
        $cands = @($ix.ByName["$($sys.HvVmName)".ToUpperInvariant()] | Where-Object { $_ })
        if ($cands.Count -gt 1 -and $sys.HvHost) { $hs = Get-DisplayName "$($sys.HvHost)"; $p = @($cands | Where-Object { $_.HostDisplay -eq $hs }); if ($p.Count) { $cands = $p } }
    }
    # serwer fizyczny albo na innej platformie (VMware, KVM…) nie jest gościem Hyper-V – zgodność nazwy z maszyną (np. pozostałość po migracji) jest przypadkowa
    if (-not $cands.Count -and $sys -and -not "$($sys.PSObject.Properties['HvVmId'].Value)" -and $sys.PSObject.Properties['Hypervisor'] -and "$($sys.Hypervisor)" -ne 'Hyper-V') { return $null }
    if (-not $cands.Count) {
        $short = Get-DisplayName $Name
        $cands = @(@($ix.ByGuest[$short]) + @($ix.ByName[$short.ToUpperInvariant()]) | Where-Object { $_ })
    }
    # repliki (Hyper-V Replica) mają ten sam identyfikator i nazwę co maszyna główna – nie reprezentują gościa
    $nonRep = @($cands | Where-Object { "$($_.Row.PSObject.Properties['ReplicationMode'].Value)" -notmatch 'Replica' })
    if ($nonRep.Count) { $cands = $nonRep }
    else { $cands = @($cands | Where-Object { "$($_.Row.State)" -like 'Running*' }) }   # sama replika liczy się tylko po przełączeniu (gdy działa)
    if (-not $cands.Count) { return $null }
    $run = @($cands | Where-Object { "$($_.Row.State)" -like 'Running*' })
    if ($run.Count) { return $run[0] }
    @($cands | Sort-Object { "$($_.ScannedAt)" } -Descending)[0]
}
function Test-NetworkDown($D, [switch]$AllowFirewall) {
    # Serwer niedostępny z przyczyn sieciowych (nie odpowiada, błąd sieci, nieznana przyczyna; z -AllowFirewall także zablokowany 5985)
    if (-not $D -or -not $D.Offline) { return $false }
    $cls = "$($D.PSObject.Properties['Diag'].Value.Class)"
    $ok = @('', 'Offline', 'Network', 'Unknown')
    if ($AllowFirewall) { $ok += 'Firewall' }
    $ok -contains $cls
}
function Get-LastHvHost($D) {
    # Host Hyper-V z danych gościa (usługi integracji) – z bieżącego skanu albo z ostatnich udanych danych serwera niedostępnego
    if (-not $D) { return '' }
    $sys = $null
    if ($D.PSObject.Properties['System'] -and $D.System) { $sys = $D.System }
    elseif ($D.PSObject.Properties['_Last'] -and $D._Last -and $D._Last.System) { $sys = $D._Last.System }
    if ($sys -and $sys.PSObject.Properties['HvHost'] -and $sys.HvHost) { "$($sys.HvHost)" } else { '' }
}
function Find-ServerKey([string]$HostName) {
    # Pozycja listy serwerów dla nazwy (FQDN albo krótkiej)
    if (-not $HostName) { return $null }
    $dn = Get-DisplayName $HostName
    foreach ($it in @($script:Servers)) { if ($it.Name -eq $HostName -or $it.Display -eq $dn) { return $it.Name } }
    $null
}
function Get-ServerSubnets($D) {
    # Podsieci /24 serwera: niedostępny – adres z diagnostyki (DNS) albo z ostatnich danych; dostępny – adresy wszystkich kart
    $ips = @()
    if ($D.Offline) {
        if ($D.PSObject.Properties['Diag'] -and $D.Diag -and $D.Diag.PSObject.Properties['Ip'] -and $D.Diag.Ip) { $ips = @("$($D.Diag.Ip)") }
        elseif ($D.PSObject.Properties['_Last'] -and $D._Last -and $D._Last.IPv4) { $ips = @("$($D._Last.IPv4)") }
    } elseif ($D.PSObject.Properties['Network']) {
        $ips = @(foreach ($n in @($D.Network)) { if ($n -and $n.IPv4) { foreach ($a in ("$($n.IPv4)" -split ',')) { ($a.Trim() -split '/')[0] } } })
    }
    @(foreach ($ip in $ips) { if ($ip -match '^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$') { "$($Matches[1]).0/24" } }) | Select-Object -Unique
}
function Test-LinuxGuest([string]$Name) {
    $vm = Find-VmForServer $Name $script:Data[$Name]
    $vm -and "$($vm.Row.PSObject.Properties['Linux'].Value)" -eq 'Tak'
}
#endregion

#region ── Motyw i XAML okien ──────────────────────────────────────────────────────
# Motyw (ciemny, spójny z AD-ManagerDiamond / Domain Ops). New-UiElement wstrzykuje go do zasobów każdego okna.
$script:ThemeXaml = @'
<ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" xmlns:sys="clr-namespace:System;assembly=mscorlib">
  <SolidColorBrush x:Key="Muted" Color="#8791A5"/>
  <!-- podpowiedzi i opisy: kontrast ok. 4,6–5:1 na tłach okna i kart (wcześniej #5E6779, ok. 3:1) -->
  <SolidColorBrush x:Key="Faint" Color="#7B8496"/>
  <!-- minimalna długość suwaka paska przewijania: Track bierze połowę tej wartości (domyślnie ok. 8 px) -->
  <sys:Double x:Key="{x:Static SystemParameters.VerticalScrollBarButtonHeightKey}">44</sys:Double>
  <sys:Double x:Key="{x:Static SystemParameters.HorizontalScrollBarButtonWidthKey}">44</sys:Double>
  <!-- obwódka fokusu klawiatury (FocusVisualStyle – tylko przy nawigacji klawiaturą, bez zmiany rozmiaru kontrolki) -->
  <Style x:Key="FocusRing">
    <Setter Property="Control.Template">
      <Setter.Value>
        <ControlTemplate>
          <Border CornerRadius="7" BorderThickness="1" BorderBrush="#4C7DF0" Margin="-1" SnapsToDevicePixels="True"/>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="FocusRingPill">
    <Setter Property="Control.Template">
      <Setter.Value>
        <ControlTemplate>
          <Border CornerRadius="11" BorderThickness="1" BorderBrush="#4C7DF0" Margin="-1" SnapsToDevicePixels="True"/>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>

  <Style x:Key="Card" TargetType="Border">
    <Setter Property="Background" Value="#161B22"/>
    <Setter Property="BorderBrush" Value="#242B36"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="CornerRadius" Value="10"/>
    <Setter Property="Padding" Value="16,14"/>
  </Style>
  <Style x:Key="Tile" TargetType="Border" BasedOn="{StaticResource Card}">
    <Setter Property="Cursor" Value="Hand"/>
    <Style.Triggers>
      <Trigger Property="IsMouseOver" Value="True"><Setter Property="BorderBrush" Value="#2F4478"/></Trigger>
    </Style.Triggers>
  </Style>
  <!-- podpis kafelka: w wąskim oknie wielokropek zamiast ucięcia w pół słowa -->
  <Style x:Key="TileLabel" TargetType="TextBlock">
    <Setter Property="Foreground" Value="{StaticResource Muted}"/>
    <Setter Property="TextTrimming" Value="CharacterEllipsis"/>
  </Style>
  <!-- kafelek bez własnej podpowiedzi: pełny podpis w podpowiedzi -->
  <Style x:Key="TileLabelTip" TargetType="TextBlock" BasedOn="{StaticResource TileLabel}">
    <Setter Property="ToolTip" Value="{Binding Text, RelativeSource={RelativeSource Self}}"/>
  </Style>
  <Style x:Key="SegmentHost" TargetType="Border">
    <Setter Property="Background" Value="#161B22"/>
    <Setter Property="BorderBrush" Value="#242B36"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="CornerRadius" Value="8"/>
    <Setter Property="Padding" Value="3"/>
  </Style>
  <Style x:Key="Glyph" TargetType="TextBlock">
    <Setter Property="FontFamily" Value="Segoe Fluent Icons, Segoe MDL2 Assets"/>
    <Setter Property="FontSize" Value="14"/>
    <Setter Property="VerticalAlignment" Value="Center"/>
  </Style>

  <Style x:Key="ScrollThumb" TargetType="Thumb">
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="Thumb">
          <Border x:Name="t" CornerRadius="4" Background="#39414F"/>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="t" Property="Background" Value="#4A5465"/></Trigger>
            <Trigger Property="IsDragging" Value="True"><Setter TargetName="t" Property="Background" Value="#566176"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <!-- pusty tor nad i pod suwakiem: kliknięcie przewija o stronę -->
  <Style x:Key="ScrollPage" TargetType="RepeatButton">
    <Setter Property="Focusable" Value="False"/>
    <Setter Property="IsTabStop" Value="False"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="RepeatButton"><Border Background="Transparent"/></ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style TargetType="ScrollBar">
    <Setter Property="Width" Value="10"/>
    <Setter Property="MinWidth" Value="10"/>
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ScrollBar">
          <Grid Background="Transparent">
            <Track x:Name="PART_Track" IsDirectionReversed="True">
              <Track.DecreaseRepeatButton><RepeatButton Style="{StaticResource ScrollPage}" Command="{x:Static ScrollBar.PageUpCommand}"/></Track.DecreaseRepeatButton>
              <Track.IncreaseRepeatButton><RepeatButton Style="{StaticResource ScrollPage}" Command="{x:Static ScrollBar.PageDownCommand}"/></Track.IncreaseRepeatButton>
              <Track.Thumb><Thumb Style="{StaticResource ScrollThumb}" Margin="2"/></Track.Thumb>
            </Track>
          </Grid>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
    <Style.Triggers>
      <Trigger Property="Orientation" Value="Horizontal">
        <Setter Property="Width" Value="Auto"/>
        <Setter Property="MinWidth" Value="0"/>
        <Setter Property="Height" Value="10"/>
        <Setter Property="MinHeight" Value="10"/>
        <Setter Property="Template">
          <Setter.Value>
            <ControlTemplate TargetType="ScrollBar">
              <Grid Background="Transparent">
                <Track x:Name="PART_Track" IsDirectionReversed="False">
                  <Track.DecreaseRepeatButton><RepeatButton Style="{StaticResource ScrollPage}" Command="{x:Static ScrollBar.PageLeftCommand}"/></Track.DecreaseRepeatButton>
                  <Track.IncreaseRepeatButton><RepeatButton Style="{StaticResource ScrollPage}" Command="{x:Static ScrollBar.PageRightCommand}"/></Track.IncreaseRepeatButton>
                  <Track.Thumb><Thumb Style="{StaticResource ScrollThumb}" Margin="2"/></Track.Thumb>
                </Track>
              </Grid>
            </ControlTemplate>
          </Setter.Value>
        </Setter>
      </Trigger>
    </Style.Triggers>
  </Style>

  <Style TargetType="Button">
    <Setter Property="Background" Value="#1B212A"/>
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="BorderBrush" Value="#2A323F"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="Padding" Value="14,7"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="Button">
          <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                  BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="7" Padding="{TemplateBinding Padding}">
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="#4C7DF0"/></Trigger>
            <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="#4C7DF0"/></Trigger>
            <Trigger Property="IsPressed" Value="True"><Setter TargetName="b" Property="Opacity" Value="0.8"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.4"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="PrimaryButton" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
    <Setter Property="Background" Value="#3E6FE0"/>
    <Setter Property="BorderBrush" Value="#3E6FE0"/>
    <Setter Property="Foreground" Value="White"/>
    <Setter Property="FontWeight" Value="SemiBold"/>
    <Setter Property="Padding" Value="18,7"/>
    <Style.Triggers>
      <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#5582EC"/></Trigger>
    </Style.Triggers>
  </Style>
  <Style x:Key="DangerButton" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
    <Setter Property="Foreground" Value="#FF8A95"/>
    <Setter Property="BorderBrush" Value="#4A2A32"/>
    <Setter Property="Background" Value="#21181C"/>
    <Style.Triggers>
      <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#3A1F26"/></Trigger>
    </Style.Triggers>
  </Style>
  <Style x:Key="DangerPrimaryButton" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
    <Setter Property="Background" Value="#D9475A"/>
    <Setter Property="BorderBrush" Value="#D9475A"/>
    <Setter Property="Foreground" Value="White"/>
    <Setter Property="FontWeight" Value="SemiBold"/>
    <Style.Triggers>
      <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#E85C6E"/></Trigger>
    </Style.Triggers>
  </Style>
  <Style x:Key="GhostButton" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="BorderBrush" Value="Transparent"/>
    <Setter Property="Foreground" Value="#AEB6C4"/>
    <Setter Property="Padding" Value="8,4"/>
    <Style.Triggers>
      <Trigger Property="IsMouseOver" Value="True">
        <Setter Property="Background" Value="#1E252F"/>
        <Setter Property="Foreground" Value="#E4E8EF"/>
      </Trigger>
    </Style.Triggers>
  </Style>

  <Style TargetType="TextBox">
    <Setter Property="Background" Value="#1B212A"/>
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="BorderBrush" Value="#2A323F"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="Padding" Value="8,6"/>
    <Setter Property="CaretBrush" Value="#E4E8EF"/>
    <Setter Property="SelectionBrush" Value="#3E6FE0"/>
    <Setter Property="VerticalContentAlignment" Value="Center"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="TextBox">
          <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                  BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="7">
            <Grid Margin="{TemplateBinding Padding}">
              <ScrollViewer x:Name="PART_ContentHost" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
              <TextBlock x:Name="wm" Text="{TemplateBinding Tag}" Foreground="#6E778A" Margin="2,0,0,0"
                         VerticalAlignment="{TemplateBinding VerticalContentAlignment}" IsHitTestVisible="False" Visibility="Collapsed"/>
            </Grid>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="Text" Value=""><Setter TargetName="wm" Property="Visibility" Value="Visible"/></Trigger>
            <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="#4C7DF0"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.45"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="MultiText" TargetType="TextBox" BasedOn="{StaticResource {x:Type TextBox}}">
    <Setter Property="AcceptsReturn" Value="True"/>
    <Setter Property="TextWrapping" Value="NoWrap"/>
    <Setter Property="VerticalScrollBarVisibility" Value="Auto"/>
    <Setter Property="HorizontalScrollBarVisibility" Value="Auto"/>
    <Setter Property="VerticalContentAlignment" Value="Top"/>
    <Setter Property="FontFamily" Value="Consolas, Segoe UI"/>
    <Setter Property="FontSize" Value="12"/>
  </Style>
  <Style TargetType="PasswordBox">
    <Setter Property="Background" Value="#1B212A"/>
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="BorderBrush" Value="#2A323F"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="Padding" Value="8,6"/>
    <Setter Property="CaretBrush" Value="#E4E8EF"/>
    <Setter Property="SelectionBrush" Value="#3E6FE0"/>
    <Setter Property="VerticalContentAlignment" Value="Center"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="PasswordBox">
          <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                  BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="7" Padding="{TemplateBinding Padding}">
            <ScrollViewer x:Name="PART_ContentHost" VerticalAlignment="Center"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="#4C7DF0"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>

  <Style TargetType="RadioButton">
    <Setter Property="Foreground" Value="#8791A5"/>
    <Setter Property="Padding" Value="14,5"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="RadioButton">
          <Border x:Name="b" Background="Transparent" CornerRadius="6" Padding="{TemplateBinding Padding}">
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter Property="Foreground" Value="#E4E8EF"/></Trigger>
            <Trigger Property="IsChecked" Value="True">
              <Setter TargetName="b" Property="Background" Value="#28303D"/>
              <Setter Property="Foreground" Value="#E4E8EF"/>
            </Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="FilterChip" TargetType="RadioButton">
    <Setter Property="Foreground" Value="#8791A5"/>
    <Setter Property="FontSize" Value="11.5"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="Margin" Value="0,0,5,5"/>
    <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRingPill}"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="RadioButton">
          <Border x:Name="b" Background="#161B22" BorderBrush="#242B36" BorderThickness="1" CornerRadius="10" Padding="9,2">
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter Property="Foreground" Value="#E4E8EF"/></Trigger>
            <Trigger Property="IsChecked" Value="True">
              <Setter TargetName="b" Property="Background" Value="#1A2640"/>
              <Setter TargetName="b" Property="BorderBrush" Value="#2F4478"/>
              <Setter Property="Foreground" Value="#E4E8EF"/>
            </Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style TargetType="CheckBox">
    <Setter Property="Foreground" Value="#D5DAE3"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="VerticalAlignment" Value="Center"/>
    <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="CheckBox">
          <Grid Background="Transparent">
            <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
            <Border x:Name="box" Width="16" Height="16" CornerRadius="4" BorderThickness="1" BorderBrush="#3A4352" Background="#1B212A" VerticalAlignment="Top" Margin="0,1,0,0">
              <Path x:Name="mark" Data="M 3 7.2 L 5.8 10 L 11 4.2" Stroke="White" StrokeThickness="2" Visibility="Collapsed"
                    StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round"/>
            </Border>
            <ContentPresenter x:Name="cp" Grid.Column="1" Margin="9,0,0,0" VerticalAlignment="Center">
              <ContentPresenter.Resources><Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/></Style></ContentPresenter.Resources>
            </ContentPresenter>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="Content" Value="{x:Null}"><Setter TargetName="cp" Property="Margin" Value="0"/></Trigger>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="box" Property="BorderBrush" Value="#4C7DF0"/></Trigger>
            <Trigger Property="IsChecked" Value="True">
              <Setter TargetName="box" Property="Background" Value="#3E6FE0"/>
              <Setter TargetName="box" Property="BorderBrush" Value="#3E6FE0"/>
              <Setter TargetName="mark" Property="Visibility" Value="Visible"/>
            </Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>

  <Style x:Key="ItemCard" TargetType="ListBoxItem">
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="Padding" Value="10,8"/>
    <Setter Property="Margin" Value="0,1"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
    <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ListBoxItem">
          <Border x:Name="b" Background="Transparent" BorderBrush="Transparent" BorderThickness="1" CornerRadius="7" Padding="{TemplateBinding Padding}">
            <ContentPresenter/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Background" Value="#1A2029"/></Trigger>
            <Trigger Property="IsSelected" Value="True">
              <Setter TargetName="b" Property="Background" Value="#1A2640"/>
              <Setter TargetName="b" Property="BorderBrush" Value="#2F4478"/>
            </Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="NavItem" TargetType="ListBoxItem" BasedOn="{StaticResource ItemCard}">
    <Setter Property="Padding" Value="10,6"/>
  </Style>
  <Style TargetType="ListBox">
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="BorderThickness" Value="0"/>
    <Setter Property="ItemContainerStyle" Value="{StaticResource ItemCard}"/>
    <Setter Property="ScrollViewer.HorizontalScrollBarVisibility" Value="Disabled"/>
    <Setter Property="VirtualizingPanel.IsVirtualizing" Value="True"/>
    <Setter Property="VirtualizingPanel.VirtualizationMode" Value="Recycling"/>
  </Style>

  <Style TargetType="ProgressBar">
    <Setter Property="Background" Value="#262D39"/>
    <Setter Property="Foreground" Value="#4C7DF0"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ProgressBar">
          <Grid>
            <Border x:Name="PART_Track" CornerRadius="3" Background="{TemplateBinding Background}"/>
            <Border x:Name="PART_Indicator" CornerRadius="3" Background="{TemplateBinding Foreground}" HorizontalAlignment="Left"/>
          </Grid>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>

  <!-- Nagłówek kolumny tabeli: własny szablon, bo przy ustawionym tle i ramce domyślny (DataGridHeaderBorder) nie rysuje strzałki sortowania -->
  <Style x:Key="GridHeaderGripper" TargetType="Thumb">
    <Setter Property="Width" Value="8"/>
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="Cursor" Value="SizeWE"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="Thumb"><Border Background="{TemplateBinding Background}"/></ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="GridHeader" TargetType="DataGridColumnHeader">
    <Setter Property="Background" Value="#1B212A"/>
    <Setter Property="Foreground" Value="#8791A5"/>
    <Setter Property="FontWeight" Value="SemiBold"/>
    <Setter Property="FontSize" Value="12"/>
    <Setter Property="Padding" Value="10,8"/>
    <Setter Property="BorderBrush" Value="#252C38"/>
    <Setter Property="BorderThickness" Value="0,0,1,1"/>
    <Setter Property="VerticalContentAlignment" Value="Center"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="DataGridColumnHeader">
          <Grid>
            <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" Padding="{TemplateBinding Padding}">
              <DockPanel>
                <Path x:Name="arrow" DockPanel.Dock="Right" Width="8" Height="5" Margin="6,0,0,0" Stretch="Fill" Fill="#8CB0FF" VerticalAlignment="Center" Visibility="Collapsed" Data="M0,5 L4,0 L8,5 Z"/>
                <ContentPresenter HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="{TemplateBinding VerticalContentAlignment}" RecognizesAccessKey="True" SnapsToDevicePixels="{TemplateBinding SnapsToDevicePixels}"/>
              </DockPanel>
            </Border>
            <Thumb x:Name="PART_LeftHeaderGripper" HorizontalAlignment="Left" Style="{StaticResource GridHeaderGripper}"/>
            <Thumb x:Name="PART_RightHeaderGripper" HorizontalAlignment="Right" Style="{StaticResource GridHeaderGripper}"/>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="SortDirection" Value="Ascending"><Setter TargetName="arrow" Property="Visibility" Value="Visible"/></Trigger>
            <Trigger Property="SortDirection" Value="Descending">
              <Setter TargetName="arrow" Property="Visibility" Value="Visible"/>
              <Setter TargetName="arrow" Property="Data" Value="M0,0 L8,0 L4,5 Z"/>
            </Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <!-- tabele z sortowaniem (Invoke-GridSort); bez sortowania (np. Wyciszone problemy) – sam GridHeader -->
  <Style x:Key="SortGridHeader" TargetType="DataGridColumnHeader" BasedOn="{StaticResource GridHeader}">
    <Setter Property="ToolTip" Value="Kliknij, aby sortować: rosnąco → malejąco → bez sortowania. Shift+klik dodaje kolejną kolumnę."/>
    <Style.Triggers>
      <Trigger Property="IsMouseOver" Value="True"><Setter Property="Foreground" Value="#C9D0DC"/></Trigger>
    </Style.Triggers>
  </Style>
  <Style x:Key="DarkGrid" TargetType="DataGrid">
    <Style.Resources>
      <SolidColorBrush x:Key="{x:Static SystemColors.ControlBrushKey}" Color="#161B22"/>
    </Style.Resources>
    <Setter Property="Background" Value="#161B22"/>
    <Setter Property="Foreground" Value="#D5DAE3"/>
    <Setter Property="RowBackground" Value="#161B22"/>
    <Setter Property="AlternatingRowBackground" Value="#181E26"/>
    <Setter Property="BorderThickness" Value="0"/>
    <Setter Property="GridLinesVisibility" Value="Horizontal"/>
    <Setter Property="HorizontalGridLinesBrush" Value="#1F2530"/>
    <Setter Property="HeadersVisibility" Value="Column"/>
    <Setter Property="IsReadOnly" Value="True"/>
    <Setter Property="CanUserAddRows" Value="False"/>
    <Setter Property="CanUserResizeRows" Value="False"/>
    <Setter Property="SelectionMode" Value="Extended"/>
    <Setter Property="ClipboardCopyMode" Value="IncludeHeader"/>
    <Setter Property="MinRowHeight" Value="28"/>
    <Setter Property="FontSize" Value="12.5"/>
    <Setter Property="EnableRowVirtualization" Value="True"/>
    <Setter Property="EnableColumnVirtualization" Value="True"/>
    <Setter Property="VirtualizingPanel.VirtualizationMode" Value="Recycling"/>
    <Setter Property="ColumnHeaderStyle" Value="{StaticResource SortGridHeader}"/>
    <Setter Property="CellStyle">
      <Setter.Value>
        <Style TargetType="DataGridCell">
          <Setter Property="BorderThickness" Value="0"/>
          <Setter Property="Background" Value="Transparent"/>
          <Setter Property="Template">
            <Setter.Value>
              <ControlTemplate TargetType="DataGridCell">
                <Border Background="{TemplateBinding Background}" Padding="10,4">
                  <ContentPresenter VerticalAlignment="Center"/>
                </Border>
              </ControlTemplate>
            </Setter.Value>
          </Setter>
          <Style.Triggers>
            <Trigger Property="IsSelected" Value="True">
              <Setter Property="Background" Value="#233354"/>
              <Setter Property="Foreground" Value="White"/>
            </Trigger>
          </Style.Triggers>
        </Style>
      </Setter.Value>
    </Setter>
    <Setter Property="RowStyle">
      <Setter.Value>
        <Style TargetType="DataGridRow">
          <Style.Triggers>
            <DataTrigger Binding="{Binding Flag}" Value="crit"><Setter Property="Foreground" Value="#FF7A86"/></DataTrigger>
            <DataTrigger Binding="{Binding Flag}" Value="warn"><Setter Property="Foreground" Value="#FFC46B"/></DataTrigger>
            <DataTrigger Binding="{Binding Flag}" Value="info"><Setter Property="Foreground" Value="#8CC0FF"/></DataTrigger>
            <DataTrigger Binding="{Binding Flag}" Value="muted"><Setter Property="Foreground" Value="#6B7385"/></DataTrigger>
            <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#1D2430"/></Trigger>
          </Style.Triggers>
        </Style>
      </Setter.Value>
    </Setter>
  </Style>

  <Style TargetType="ContextMenu">
    <Setter Property="Background" Value="#1B212A"/>
    <Setter Property="BorderBrush" Value="#2F3846"/>
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ContextMenu">
          <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="8" Padding="4">
            <StackPanel IsItemsHost="True" KeyboardNavigation.DirectionalNavigation="Cycle"/>
          </Border>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style TargetType="MenuItem">
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="MenuItem">
          <Border x:Name="b" Background="Transparent" CornerRadius="6" Padding="8,6" MinWidth="210">
            <Grid>
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="26"/>
                <ColumnDefinition Width="*"/>
              </Grid.ColumnDefinitions>
              <ContentPresenter ContentSource="Icon" VerticalAlignment="Center" TextElement.Foreground="#8791A5"/>
              <ContentPresenter Grid.Column="1" ContentSource="Header" VerticalAlignment="Center"/>
            </Grid>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsHighlighted" Value="True"><Setter TargetName="b" Property="Background" Value="#24304A"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.4"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="MenuSeparator" TargetType="Separator">
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="Separator">
          <Border Height="1" Background="#2A323F" Margin="6,4"/>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style TargetType="ToolTip">
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ToolTip">
          <Border Background="#232A35" BorderBrush="#2F3846" BorderThickness="1" CornerRadius="6" Padding="9,6" MaxWidth="520">
            <ContentPresenter>
              <ContentPresenter.Resources>
                <Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/></Style>
              </ContentPresenter.Resources>
            </ContentPresenter>
          </Border>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style TargetType="GridSplitter">
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="Focusable" Value="False"/>
    <Style.Triggers>
      <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#2F4478"/></Trigger>
    </Style.Triggers>
  </Style>
</ResourceDictionary>
'@

$script:MainXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Przegląd serwerów" Width="1540" Height="940" MinWidth="1180" MinHeight="680"
        WindowStartupLocation="CenterScreen" Background="#0F1318" Foreground="#E4E8EF"
        FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True" TextOptions.TextFormattingMode="Display">
  <Grid x:Name="rootGrid">
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*" MinHeight="300"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition x:Name="logRow" Height="0"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <!-- Pasek górny -->
    <Border Grid.Row="0" Background="#12171D" BorderBrush="#1E242E" BorderThickness="0,0,0,1" Padding="16,10">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <!-- Wąskie okno (1366 px albo 1920 px przy 150 %): skraca się tytuł i podtytuł (wielokropek), przełącznik widoków i przyciski z prawej zostają.
             Grid z HorizontalAlignment=Left: kolumna * dostaje szerokość tytułu, więc przełącznik stoi tuż za nim jak dotąd. -->
        <Grid HorizontalAlignment="Left">
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width="*"/>
            <ColumnDefinition Width="Auto"/>
          </Grid.ColumnDefinitions>
          <DockPanel VerticalAlignment="Center">
            <Border DockPanel.Dock="Left" Width="36" Height="36" CornerRadius="10">
              <Border.Background>
                <LinearGradientBrush StartPoint="0,0" EndPoint="1,1">
                  <GradientStop Color="#4C7DF0" Offset="0"/>
                  <GradientStop Color="#2FB38A" Offset="1"/>
                </LinearGradientBrush>
              </Border.Background>
              <TextBlock Style="{StaticResource Glyph}" Text="&#xE9D9;" FontSize="17" Foreground="White" HorizontalAlignment="Center"/>
            </Border>
            <StackPanel Margin="11,0,0,0" VerticalAlignment="Center">
              <DockPanel>
                <TextBlock DockPanel.Dock="Left" Text="Przegląd serwerów" FontSize="15" FontWeight="SemiBold" Foreground="White" TextTrimming="CharacterEllipsis"/>
                <TextBlock x:Name="txtVersion" Foreground="{StaticResource Faint}" FontSize="11" Margin="7,3,0,0" TextTrimming="CharacterEllipsis"/>
              </DockPanel>
              <TextBlock x:Name="txtSubtitle" Foreground="#7B8496" FontSize="11.5" TextTrimming="CharacterEllipsis" ToolTip="{Binding Text, RelativeSource={RelativeSource Self}}"/>
            </StackPanel>
          </DockPanel>
          <Border Grid.Column="1" Style="{StaticResource SegmentHost}" Margin="28,0,0,0" VerticalAlignment="Center">
            <StackPanel Orientation="Horizontal">
              <RadioButton x:Name="rbOverview" GroupName="view" IsChecked="True" ToolTip="Wszystkie serwery (Ctrl+1)">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE80F;" FontSize="13" Margin="0,0,8,0"/><TextBlock x:Name="rbOverviewText" Text="Wszystkie serwery"/></StackPanel>
              </RadioButton>
              <RadioButton x:Name="rbVms" GroupName="view" ToolTip="Hosty i maszyny wirtualne Hyper-V ze wszystkich hostów (Ctrl+2)">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE8FD;" FontSize="13" Margin="0,0,8,0"/><TextBlock x:Name="rbVmsText" Text="Hyper-V"/></StackPanel>
              </RadioButton>
              <RadioButton x:Name="rbServer" GroupName="view" ToolTip="Szczegóły wybranego serwera (Ctrl+3)">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE9D9;" FontSize="13" Margin="0,0,8,0"/><TextBlock x:Name="rbServerText" Text="Szczegóły serwera"/></StackPanel>
              </RadioButton>
              <RadioButton x:Name="rbHealth" GroupName="view" ToolTip="Weryfikacja stanu serwerów: czy usługi, zdarzenia, obciążenie i role są w porządku – szybkie sprawdzenie bez pełnego skanu (Ctrl+4)">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE95E;" FontSize="13" Margin="0,0,8,0"/><TextBlock x:Name="rbHealthText" Text="Weryfikacja stanu"/></StackPanel>
              </RadioButton>
            </StackPanel>
          </Border>
        </Grid>
        <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center" Margin="16,0,0,0">
          <TextBlock Text="Zdarzenia z" Foreground="{StaticResource Muted}" VerticalAlignment="Center" Margin="0,0,7,0"/>
          <TextBox x:Name="txtDays" Width="44" TextAlignment="Center" Padding="4,5" ToolTip="Zakres zdarzeń tylko dla bieżącego skanu (1–180 dni); domyślny – w Ustawieniach"/>
          <TextBlock Text="dni" Foreground="{StaticResource Muted}" VerticalAlignment="Center" Margin="7,0,10,0"/>
          <Button x:Name="btnCred" Style="{StaticResource GhostButton}" ToolTip="Konto używane do połączeń z serwerami (kliknij, aby zmienić)" Padding="8,3">
            <StackPanel Orientation="Horizontal">
              <Border Width="26" Height="26" CornerRadius="13" Background="#1F2B47" Margin="0,0,8,0">
                <TextBlock Style="{StaticResource Glyph}" Text="&#xE77B;" FontSize="12" Foreground="#8CB0FF" HorizontalAlignment="Center"/>
              </Border>
              <StackPanel VerticalAlignment="Center">
                <TextBlock x:Name="txtCredUser" Foreground="#E4E8EF" FontSize="12.5" MaxWidth="170" TextTrimming="CharacterEllipsis"/>
                <TextBlock x:Name="txtCredMode" Foreground="#7B8496" FontSize="11"/>
              </StackPanel>
            </StackPanel>
          </Button>
          <Button x:Name="btnReport" Style="{StaticResource GhostButton}" Margin="4,0,0,0" Padding="10,7" ToolTip="Raport HTML (podsumowanie albo pełny), raport infrastruktury Hyper-V (role i zasoby) i inwentaryzacja sprzętu (CSV)">
            <StackPanel Orientation="Horizontal">
              <TextBlock Style="{StaticResource Glyph}" Text="&#xE8A5;" FontSize="14" Margin="0,0,8,0"/>
              <TextBlock Text="Raport" VerticalAlignment="Center"/>
              <TextBlock Style="{StaticResource Glyph}" Text="&#xE70D;" FontSize="9" Margin="7,1,0,0" Foreground="#7B8496"/>
            </StackPanel>
          </Button>
          <Button x:Name="btnSettings" Style="{StaticResource GhostButton}" Margin="2,0,0,0" Padding="10,7">
            <StackPanel Orientation="Horizontal">
              <TextBlock Style="{StaticResource Glyph}" Text="&#xE713;" FontSize="15"/>
              <TextBlock x:Name="txtSkipCount" FontSize="11.5" Margin="5,0,0,0" Foreground="#FFC46B" VerticalAlignment="Center" Visibility="Collapsed"/>
            </StackPanel>
          </Button>
          <Button x:Name="btnLock" Style="{StaticResource GhostButton}" Margin="2,0,0,0" Padding="10,7" ToolTip="Zablokuj program – odblokowanie PIN-em (Ctrl+Shift+L)">
            <TextBlock Style="{StaticResource Glyph}" Text="&#xE72E;" FontSize="15"/>
          </Button>
          <Button x:Name="btnScan" Style="{StaticResource PrimaryButton}" Margin="10,0,0,0" ToolTip="Skanuj wszystkie serwery z listy (F5)">
            <StackPanel Orientation="Horizontal">
              <TextBlock x:Name="btnScanIcon" Style="{StaticResource Glyph}" Text="&#xE768;" FontSize="12" Margin="0,0,8,0" Foreground="White"/>
              <TextBlock x:Name="btnScanText" Text="Skanuj wszystkie"/>
            </StackPanel>
          </Button>
        </StackPanel>
      </Grid>
    </Border>

    <Grid Grid.Row="1">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="285"/>
        <ColumnDefinition Width="*"/>
      </Grid.ColumnDefinitions>

      <!-- Lista serwerów -->
      <Border Background="#12171D" BorderBrush="#1E242E" BorderThickness="0,0,1,0" Padding="12,12">
        <DockPanel>
          <DockPanel DockPanel.Dock="Top" Margin="4,0,0,8">
            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
              <Button x:Name="btnAD" Style="{StaticResource GhostButton}" Padding="7,3" ToolTip="Pobierz z AD aktywne serwery Windows (zakres OU – w Ustawieniach)">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE710;" FontSize="11" Margin="0,0,5,0"/><TextBlock Text="AD" FontSize="12"/></StackPanel>
              </Button>
              <Button x:Name="btnFile" Style="{StaticResource GhostButton}" Padding="7,3" ToolTip="Wczytaj listę z pliku TXT/CSV">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE8E5;" FontSize="11" Margin="0,0,5,0"/><TextBlock Text="Plik" FontSize="12"/></StackPanel>
              </Button>
            </StackPanel>
            <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
              <TextBlock Text="Serwery" FontSize="14" FontWeight="SemiBold"/>
              <TextBlock x:Name="txtServerCount" Foreground="{StaticResource Muted}" FontSize="12" Margin="8,0,0,0" VerticalAlignment="Bottom" Padding="0,0,0,1"/>
            </StackPanel>
          </DockPanel>
          <TextBox x:Name="txtServerFilter" DockPanel.Dock="Top" Tag="Szukaj serwera (nazwa, system, host)" Margin="0,0,0,8"/>
          <WrapPanel DockPanel.Dock="Top" Margin="0,0,0,4">
            <RadioButton x:Name="sfAll" GroupName="sf" Style="{StaticResource FilterChip}" IsChecked="True" Content="Wszystkie"/>
            <RadioButton x:Name="sfProblems" GroupName="sf" Style="{StaticResource FilterChip}" Content="Z problemami"/>
            <RadioButton x:Name="sfOffline" GroupName="sf" Style="{StaticResource FilterChip}" Content="Bez połączenia"/>
            <RadioButton x:Name="sfHosts" GroupName="sf" Style="{StaticResource FilterChip}" Content="Hosty Hyper-V"/>
            <RadioButton x:Name="sfVms" GroupName="sf" Style="{StaticResource FilterChip}" Content="Maszyny wirtualne"/>
            <RadioButton x:Name="sfNew" GroupName="sf" Style="{StaticResource FilterChip}" Content="Nieskanowane"/>
          </WrapPanel>
          <StackPanel DockPanel.Dock="Bottom" Margin="0,8,0,0">
            <DockPanel>
              <Button x:Name="btnAdd" DockPanel.Dock="Right" Content="Dodaj" Margin="6,0,0,0" Padding="12,6"/>
              <TextBox x:Name="txtAdd" Tag="SRV01, SRV02…"/>
            </DockPanel>
            <TextBlock Text="Ctrl/Shift+klik zaznacza kilka serwerów, prawy klik – menu (skan, diagnoza, RDP, konsole), Delete usuwa" Foreground="{StaticResource Faint}" FontSize="11" Margin="3,6,0,0" TextWrapping="Wrap"/>
          </StackPanel>
          <ListBox x:Name="lstServers" SelectionMode="Extended">
            <ListBox.ItemTemplate>
              <DataTemplate>
                <Grid>
                  <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                  </Grid.ColumnDefinitions>
                  <!-- serwer bez połączenia: pierścień zamiast kropki (kształt, nie tylko kolor) -->
                  <Ellipse x:Name="dot" Width="9" Height="9" Fill="{Binding Color}" Stroke="{Binding Color}" StrokeThickness="2" VerticalAlignment="Center" Margin="0,0,10,0"/>
                  <StackPanel Grid.Column="1">
                    <!-- Grid zamiast poziomego StackPanel: nazwa skraca się wielokropkiem, a plakietka HV/VM zostaje tuż za nią -->
                    <Grid HorizontalAlignment="Left">
                      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                      <TextBlock Text="{Binding Display}" FontWeight="SemiBold" TextTrimming="CharacterEllipsis" ToolTip="{Binding Name}"/>
                      <Border Grid.Column="1" Background="#1E2A44" CornerRadius="5" Padding="5,0" Margin="6,1,0,0" Visibility="{Binding KindVis}" VerticalAlignment="Center">
                        <TextBlock Text="{Binding Kind}" Foreground="#8CB0FF" FontSize="10" FontWeight="SemiBold"/>
                      </Border>
                    </Grid>
                    <TextBlock Text="{Binding Sub}" Foreground="#8791A5" FontSize="11" TextTrimming="CharacterEllipsis" ToolTip="{Binding Sub}"/>
                  </StackPanel>
                  <StackPanel Grid.Column="2" Orientation="Horizontal" VerticalAlignment="Center">
                    <Border Background="#2EFF5C6C" CornerRadius="8" Padding="6,1,7,1" Margin="4,0,0,0" Visibility="{Binding CritVis}" ToolTip="Problemy krytyczne">
                      <StackPanel Orientation="Horizontal">
                        <TextBlock Style="{StaticResource Glyph}" Text="&#xEA39;" FontSize="9" Foreground="#FF7A86" Margin="0,0,3,0"/>
                        <TextBlock Text="{Binding Crit}" Foreground="#FF7A86" FontSize="11" FontWeight="Bold"/>
                      </StackPanel>
                    </Border>
                    <Border Background="#2EFFB547" CornerRadius="8" Padding="6,1,7,1" Margin="4,0,0,0" Visibility="{Binding WarnVis}" ToolTip="Ostrzeżenia">
                      <StackPanel Orientation="Horizontal">
                        <TextBlock Style="{StaticResource Glyph}" Text="&#xE7BA;" FontSize="9" Foreground="#FFC46B" Margin="0,0,3,0"/>
                        <TextBlock Text="{Binding Warn}" Foreground="#FFC46B" FontSize="11" FontWeight="Bold"/>
                      </StackPanel>
                    </Border>
                  </StackPanel>
                </Grid>
                <DataTemplate.Triggers>
                  <DataTrigger Binding="{Binding Status}" Value="offline">
                    <Setter TargetName="dot" Property="Fill" Value="Transparent"/>
                    <Setter TargetName="dot" Property="ToolTip" Value="Bez połączenia"/>
                  </DataTrigger>
                </DataTemplate.Triggers>
              </DataTemplate>
            </ListBox.ItemTemplate>
          </ListBox>
        </DockPanel>
      </Border>

      <Grid Grid.Column="1">
        <Grid Margin="20,16,20,12">

          <!-- Widok: wszystkie serwery -->
          <Grid x:Name="viewOverview">
            <Grid.RowDefinitions>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="3*"/>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="2*"/>
            </Grid.RowDefinitions>
            <UniformGrid Grid.Row="0" Columns="6" Margin="0,0,0,16">
              <Border x:Name="tileTotal" Style="{StaticResource Tile}" Margin="0,0,10,0" ToolTip="Pokaż wszystkie serwery">
                <StackPanel><TextBlock Text="Serwery na liście" Style="{StaticResource TileLabel}"/><TextBlock x:Name="tTotal" Text="0" FontSize="28" FontWeight="SemiBold" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border x:Name="tileOnline" Style="{StaticResource Tile}" Margin="0,0,10,0" ToolTip="Serwery, z których zebrano dane">
                <StackPanel><TextBlock Text="Odpowiada" Style="{StaticResource TileLabel}"/><TextBlock x:Name="tOnline" Text="0" FontSize="28" FontWeight="SemiBold" Foreground="#4FD1A1" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border x:Name="tileOffline" Style="{StaticResource Tile}" Margin="0,0,10,0" ToolTip="Pokaż serwery bez połączenia (z diagnozą przyczyny)">
                <StackPanel><TextBlock Text="Bez połączenia" Style="{StaticResource TileLabel}"/><TextBlock x:Name="tOffline" Text="0" FontSize="28" FontWeight="SemiBold" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border x:Name="tileCrit" Style="{StaticResource Tile}" Margin="0,0,10,0" ToolTip="Pokaż problemy krytyczne">
                <StackPanel><TextBlock Text="Problemy krytyczne" Style="{StaticResource TileLabel}"/><TextBlock x:Name="tCrit" Text="0" FontSize="28" FontWeight="SemiBold" Foreground="#FF7A86" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border x:Name="tileWarn" Style="{StaticResource Tile}" Margin="0,0,10,0" ToolTip="Pokaż ostrzeżenia">
                <StackPanel><TextBlock Text="Ostrzeżenia" Style="{StaticResource TileLabel}"/><TextBlock x:Name="tWarn" Text="0" FontSize="28" FontWeight="SemiBold" Foreground="#FFC46B" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border x:Name="tileHv" Style="{StaticResource Tile}" ToolTip="Hosty Hyper-V i maszyny wirtualne (działające / wszystkie)">
                <StackPanel><TextBlock Text="Hyper-V: hosty / VM" Style="{StaticResource TileLabel}"/><TextBlock x:Name="tHv" Text="0" FontSize="28" FontWeight="SemiBold" Foreground="#8CB0FF" Margin="0,2,0,0"/></StackPanel>
              </Border>
            </UniformGrid>

            <!-- Grid zamiast DockPanel: w wąskim oknie skraca się tytuł z podpowiedzią i pole filtru (do 100 px), a przyciski zostają widoczne -->
            <Grid Grid.Row="1" Margin="0,0,0,10">
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
                <ColumnDefinition Width="*" MinWidth="100" MaxWidth="230"/>
                <ColumnDefinition Width="Auto"/>
              </Grid.ColumnDefinitions>
              <DockPanel VerticalAlignment="Center" Margin="0,0,12,0">
                <TextBlock x:Name="txtIssuesTitle" DockPanel.Dock="Left" Text="Wykryte problemy" FontSize="15" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                <TextBlock x:Name="txtIssuesCount" DockPanel.Dock="Left" Foreground="{StaticResource Muted}" FontSize="12" Margin="10,0,0,0" VerticalAlignment="Bottom" Padding="0,0,0,1" TextTrimming="CharacterEllipsis"/>
                <TextBlock Text="dwuklik otwiera serwer, prawy klik – wycisz" Foreground="{StaticResource Faint}" FontSize="11.5" Margin="12,0,0,0" VerticalAlignment="Bottom" Padding="0,0,0,1" TextTrimming="CharacterEllipsis" ToolTip="{Binding Text, RelativeSource={RelativeSource Self}}"/>
              </DockPanel>
              <StackPanel Grid.Column="1" Orientation="Horizontal">
                <CheckBox x:Name="chkGroup" Content="Grupuj" Margin="0,0,12,0" ToolTip="Jeden wiersz na rodzaj problemu z liczbą i listą serwerów (dwuklik pokazuje pojedyncze problemy)"/>
                <CheckBox x:Name="chkIgnored" Content="Wyciszone" Margin="0,0,12,0" ToolTip="Pokaż problemy wyciszone (prawy klik na problemie – wycisz / przywróć)"/>
                <Border Style="{StaticResource SegmentHost}" Margin="0,0,10,0">
                  <StackPanel Orientation="Horizontal">
                    <RadioButton x:Name="rbSevAll" GroupName="sev" Content="Wszystkie" IsChecked="True" Padding="10,4"/>
                    <RadioButton x:Name="rbSevCrit" GroupName="sev" Content="Krytyczne" Padding="10,4"/>
                    <RadioButton x:Name="rbSevWarn" GroupName="sev" Content="Ostrzeżenia" Padding="10,4"/>
                    <RadioButton x:Name="rbSevInfo" GroupName="sev" Content="Info" Padding="10,4"/>
                  </StackPanel>
                </Border>
              </StackPanel>
              <TextBox x:Name="txtIssueFilter" Grid.Column="2" Tag="Filtruj problemy (Ctrl+F)"/>
              <Button x:Name="btnIssuesCsv" Grid.Column="3" Style="{StaticResource GhostButton}" Margin="6,0,0,0" Padding="9,5" ToolTip="Eksport widocznych problemów do CSV">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE896;" FontSize="12" Margin="0,0,6,0"/><TextBlock Text="CSV"/></StackPanel>
              </Button>
            </Grid>

            <Border Grid.Row="2" Style="{StaticResource Card}" Padding="1">
              <DockPanel>
                <Border DockPanel.Dock="Bottom" BorderBrush="#242B36" BorderThickness="0,1,0,0" Background="#131820">
                  <TextBox x:Name="dIssueDetail" IsReadOnly="True" TextWrapping="Wrap" Height="64" BorderThickness="0" Background="Transparent"
                           VerticalScrollBarVisibility="Auto" VerticalContentAlignment="Top" FontFamily="Consolas, Segoe UI" FontSize="12"
                           Tag="Zaznacz wiersz, żeby zobaczyć pełną treść (można ją stąd skopiować)"/>
                </Border>
                <DataGrid x:Name="gridIssues" Style="{StaticResource DarkGrid}" AutoGenerateColumns="False">
                  <DataGrid.Columns>
                    <DataGridTemplateColumn Header="Poziom" Width="118" SortMemberPath="Rank" ClipboardContentBinding="{Binding Severity}">
                      <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate>
                          <Border Background="{Binding SevBg}" CornerRadius="9" Padding="9,2" HorizontalAlignment="Left">
                            <TextBlock Text="{Binding Severity}" Foreground="{Binding SevColor}" FontSize="11.5" FontWeight="SemiBold"/>
                          </Border>
                        </DataTemplate>
                      </DataGridTemplateColumn.CellTemplate>
                    </DataGridTemplateColumn>
                    <DataGridTextColumn Header="Serwer" Binding="{Binding Server}" Width="140" SortMemberPath="Server"/>
                    <DataGridTextColumn Header="Kategoria" Binding="{Binding Category}" Width="140" SortMemberPath="Category"/>
                    <DataGridTextColumn Header="Opis" Binding="{Binding Message}" Width="*" SortMemberPath="Message">
                      <DataGridTextColumn.ElementStyle>
                        <Style TargetType="TextBlock">
                          <Setter Property="TextTrimming" Value="CharacterEllipsis"/>
                          <Setter Property="ToolTip" Value="{Binding Message}"/>
                        </Style>
                      </DataGridTextColumn.ElementStyle>
                    </DataGridTextColumn>
                  </DataGrid.Columns>
                </DataGrid>
              </DockPanel>
            </Border>

            <DockPanel Grid.Row="3" Margin="0,16,0,10">
              <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
                <Button x:Name="btnServersCsv" Style="{StaticResource GhostButton}" Padding="9,5" ToolTip="Eksport tabeli stanu serwerów do CSV">
                  <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE896;" FontSize="12" Margin="0,0,6,0"/><TextBlock Text="CSV"/></StackPanel>
                </Button>
              </StackPanel>
              <DockPanel VerticalAlignment="Center">
                <TextBlock DockPanel.Dock="Left" Text="Stan serwerów" FontSize="15" FontWeight="SemiBold"/>
                <TextBlock Text="dostępność z dziennika – ostatnie 30 dni" Foreground="{StaticResource Faint}" FontSize="11.5" Margin="12,0,0,0" VerticalAlignment="Bottom" Padding="0,0,0,1" TextTrimming="CharacterEllipsis"/>
              </DockPanel>
            </DockPanel>
            <Border Grid.Row="4" Style="{StaticResource Card}" Padding="1">
              <DataGrid x:Name="gridServers" Style="{StaticResource DarkGrid}"/>
            </Border>
          </Grid>

          <!-- Widok: Hyper-V (wszystkie hosty i maszyny) -->
          <Grid x:Name="viewVms" Visibility="Collapsed">
            <Grid.RowDefinitions>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="2*"/>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="3*"/>
            </Grid.RowDefinitions>
            <UniformGrid Grid.Row="0" Columns="6" Margin="0,0,0,16">
              <Border Style="{StaticResource Card}" Margin="0,0,10,0">
                <StackPanel><TextBlock Text="Hosty Hyper-V" Style="{StaticResource TileLabelTip}"/><TextBlock x:Name="vHosts" Text="0" FontSize="26" FontWeight="SemiBold" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Margin="0,0,10,0">
                <StackPanel><TextBlock Text="VM działające / wszystkie" Style="{StaticResource TileLabelTip}"/><TextBlock x:Name="vVms" Text="0" FontSize="26" FontWeight="SemiBold" Foreground="#4FD1A1" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Margin="0,0,10,0">
                <StackPanel><TextBlock Text="vCPU działających maszyn" Style="{StaticResource TileLabelTip}"/><TextBlock x:Name="vCpu" Text="0" FontSize="26" FontWeight="SemiBold" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Margin="0,0,10,0">
                <StackPanel><TextBlock Text="RAM przydzielony [GB]" Style="{StaticResource TileLabelTip}"/><TextBlock x:Name="vRam" Text="0" FontSize="26" FontWeight="SemiBold" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Margin="0,0,10,0">
                <StackPanel><TextBlock Text="Stare checkpointy" Style="{StaticResource TileLabelTip}"/><TextBlock x:Name="vCheckpoints" Text="0" FontSize="26" FontWeight="SemiBold" Foreground="#FFC46B" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border Style="{StaticResource Card}">
                <StackPanel><TextBlock Text="Linux (nie skanujemy)" Style="{StaticResource TileLabelTip}"/><TextBlock x:Name="vLinux" Text="0" FontSize="26" FontWeight="SemiBold" Foreground="#8791A5" Margin="0,2,0,0"/></StackPanel>
              </Border>
            </UniformGrid>
            <DockPanel Grid.Row="1" Margin="0,0,0,10">
              <DockPanel VerticalAlignment="Center">
                <TextBlock DockPanel.Dock="Left" Text="Hosty i pojemność" FontSize="15" FontWeight="SemiBold"/>
                <TextBlock Text="z ostatniego skanu każdego hosta; dwuklik otwiera host" Foreground="{StaticResource Faint}" FontSize="11.5" Margin="12,0,0,0" VerticalAlignment="Bottom" Padding="0,0,0,1" TextTrimming="CharacterEllipsis" ToolTip="{Binding Text, RelativeSource={RelativeSource Self}}"/>
              </DockPanel>
            </DockPanel>
            <Border Grid.Row="2" Style="{StaticResource Card}" Padding="1">
              <DataGrid x:Name="gridHosts" Style="{StaticResource DarkGrid}"/>
            </Border>
            <!-- jak nagłówek „Wykryte problemy”: w wąskim oknie skraca się tytuł i pole filtru, „Dodaj do listy” i CSV zostają widoczne -->
            <Grid Grid.Row="3" Margin="0,16,0,10">
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
                <ColumnDefinition Width="*" MinWidth="80" MaxWidth="220"/>
                <ColumnDefinition Width="Auto"/>
              </Grid.ColumnDefinitions>
              <DockPanel VerticalAlignment="Center" Margin="0,0,12,0">
                <TextBlock DockPanel.Dock="Left" Text="Maszyny wirtualne" FontSize="15" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                <TextBlock x:Name="txtVmCount" Foreground="{StaticResource Muted}" FontSize="12" Margin="10,0,0,0" VerticalAlignment="Bottom" Padding="0,0,0,1" TextTrimming="CharacterEllipsis"/>
              </DockPanel>
              <Border Grid.Column="1" Style="{StaticResource SegmentHost}" Margin="0,0,10,0">
                <StackPanel Orientation="Horizontal">
                  <RadioButton x:Name="vfAll" GroupName="vf" Content="Wszystkie" IsChecked="True" Padding="10,4"/>
                  <RadioButton x:Name="vfRunning" GroupName="vf" Content="Działające" Padding="10,4"/>
                  <RadioButton x:Name="vfOff" GroupName="vf" Content="Wyłączone" Padding="10,4"/>
                  <RadioButton x:Name="vfProblems" GroupName="vf" Content="Do sprawdzenia" Padding="10,4"/>
                  <RadioButton x:Name="vfNotListed" GroupName="vf" Content="Spoza listy" Padding="10,4"/>
                </StackPanel>
              </Border>
              <TextBox x:Name="txtVmFilter" Grid.Column="2" Tag="Filtruj maszyny"/>
              <StackPanel Grid.Column="3" Orientation="Horizontal">
                <Button x:Name="btnVmAdd" Style="{StaticResource GhostButton}" Margin="6,0,0,0" Padding="9,5" ToolTip="Dodaj do listy serwerów maszyny Windows spoza listy (zaznaczone albo wszystkie widoczne); Linux jest pomijany">
                  <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE710;" FontSize="12" Margin="0,0,6,0"/><TextBlock Text="Dodaj do listy"/></StackPanel>
                </Button>
                <Button x:Name="btnVmCsv" Style="{StaticResource GhostButton}" Margin="2,0,0,0" Padding="9,5" ToolTip="Eksport widocznych maszyn do CSV">
                  <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE896;" FontSize="12" Margin="0,0,6,0"/><TextBlock Text="CSV"/></StackPanel>
                </Button>
              </StackPanel>
            </Grid>
            <Border Grid.Row="4" Style="{StaticResource Card}" Padding="1">
              <DataGrid x:Name="gridVms" Style="{StaticResource DarkGrid}"/>
            </Border>
          </Grid>

          <!-- Widok: szczegóły serwera -->
          <Grid x:Name="viewServer" Visibility="Collapsed">
            <Grid.RowDefinitions>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="*"/>
            </Grid.RowDefinitions>
            <Border Style="{StaticResource Card}" Padding="20,16">
              <Grid>
                <Grid.ColumnDefinitions>
                  <ColumnDefinition Width="*"/>
                  <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                <StackPanel>
                  <TextBlock x:Name="dName" Text="Wybierz serwer z listy po lewej" FontSize="24" FontWeight="SemiBold"/>
                  <TextBlock x:Name="dOS" Foreground="{StaticResource Muted}" Margin="0,2,0,0" TextTrimming="CharacterEllipsis"/>
                  <WrapPanel x:Name="dChips" Margin="0,12,0,0"/>
                </StackPanel>
                <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Top" Margin="20,0,0,0">
                  <StackPanel Width="110" Margin="0,0,16,0">
                    <TextBlock Text="CPU" Foreground="{StaticResource Muted}" FontSize="11.5"/>
                    <TextBlock x:Name="dCpu" Text="–" FontSize="22" FontWeight="SemiBold"/>
                    <ProgressBar x:Name="pCpu" Height="5" Margin="0,6,0,0" Maximum="100"/>
                  </StackPanel>
                  <StackPanel Width="110" Margin="0,0,16,0">
                    <TextBlock Text="RAM" Foreground="{StaticResource Muted}" FontSize="11.5"/>
                    <TextBlock x:Name="dRam" Text="–" FontSize="22" FontWeight="SemiBold"/>
                    <ProgressBar x:Name="pRam" Height="5" Margin="0,6,0,0" Maximum="100"/>
                  </StackPanel>
                  <Border Background="#22FF5C6C" CornerRadius="8" Padding="14,8" Margin="0,0,8,0">
                    <StackPanel>
                      <TextBlock Text="Krytyczne" Foreground="#FF7A86" FontSize="11.5"/>
                      <TextBlock x:Name="dCrit" Text="0" FontSize="22" FontWeight="SemiBold" Foreground="#FF7A86"/>
                    </StackPanel>
                  </Border>
                  <Border Background="#22FFB547" CornerRadius="8" Padding="14,8">
                    <StackPanel>
                      <TextBlock Text="Ostrzeżenia" Foreground="#FFC46B" FontSize="11.5"/>
                      <TextBlock x:Name="dWarn" Text="0" FontSize="22" FontWeight="SemiBold" Foreground="#FFC46B"/>
                    </StackPanel>
                  </Border>
                  <StackPanel Margin="16,0,0,0" VerticalAlignment="Center">
                    <Button x:Name="btnRescan" ToolTip="Skanuj ponownie ten serwer">
                      <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE72C;" FontSize="12" Margin="0,0,7,0"/><TextBlock Text="Skanuj ponownie"/></StackPanel>
                    </Button>
                    <Button x:Name="btnDiag" Style="{StaticResource GhostButton}" Margin="0,6,0,0" ToolTip="Sprawdź połączenie: DNS, ping, porty WinRM/RPC/SMB/RDP, konto w AD">
                      <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE9D9;" FontSize="12" Margin="0,0,7,0"/><TextBlock Text="Diagnozuj połączenie"/></StackPanel>
                    </Button>
                  </StackPanel>
                </StackPanel>
              </Grid>
            </Border>

            <Grid Grid.Row="1" Margin="0,14,0,0">
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="255"/>
                <ColumnDefinition Width="*"/>
              </Grid.ColumnDefinitions>
              <Border Style="{StaticResource Card}" Padding="6" Margin="0,0,14,0">
                <ListBox x:Name="lstSections" ItemContainerStyle="{StaticResource NavItem}">
                  <ListBox.ItemTemplate>
                    <DataTemplate>
                      <DockPanel>
                        <Border DockPanel.Dock="Right" Background="{Binding BadgeBg}" CornerRadius="8" Padding="7,1" MinWidth="26">
                          <TextBlock Text="{Binding Count}" Foreground="{Binding BadgeFg}" FontSize="11" FontWeight="SemiBold" HorizontalAlignment="Center"/>
                        </Border>
                        <TextBlock Text="{Binding Header}" TextTrimming="CharacterEllipsis" VerticalAlignment="Center" Margin="0,0,8,0"/>
                      </DockPanel>
                    </DataTemplate>
                  </ListBox.ItemTemplate>
                </ListBox>
              </Border>
              <DockPanel Grid.Column="1">
                <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
                  <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
                    <TextBox x:Name="txtGridFilter" Width="260" Tag="Filtruj wiersze (Ctrl+F)"/>
                    <Button x:Name="btnCsv" Style="{StaticResource GhostButton}" Margin="6,0,0,0" Padding="9,5" ToolTip="Eksport widocznych wierszy do CSV">
                      <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE896;" FontSize="12" Margin="0,0,6,0"/><TextBlock Text="CSV"/></StackPanel>
                    </Button>
                  </StackPanel>
                  <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                    <TextBlock x:Name="dSectionTitle" FontSize="16" FontWeight="SemiBold"/>
                    <TextBlock x:Name="dSectionCount" Foreground="{StaticResource Muted}" Margin="10,0,0,0" VerticalAlignment="Bottom" Padding="0,0,0,2"/>
                  </StackPanel>
                </DockPanel>
                <Border Style="{StaticResource Card}" Padding="1">
                  <DockPanel>
                    <Border DockPanel.Dock="Bottom" BorderBrush="#242B36" BorderThickness="0,1,0,0" Background="#131820">
                      <TextBox x:Name="dRowDetail" IsReadOnly="True" TextWrapping="Wrap" Height="120" BorderThickness="0" Background="Transparent"
                               VerticalScrollBarVisibility="Auto" VerticalContentAlignment="Top" FontFamily="Consolas, Segoe UI" FontSize="12"
                               Tag="Zaznacz wiersz, żeby zobaczyć pełną treść (można ją stąd skopiować)"/>
                    </Border>
                    <Grid>
                      <DataGrid x:Name="gridDetail" Style="{StaticResource DarkGrid}"/>
                      <TextBlock x:Name="dEmpty" Text="Brak pozycji w tej sekcji" Foreground="{StaticResource Muted}"
                                 HorizontalAlignment="Center" VerticalAlignment="Center" Visibility="Collapsed"/>
                    </Grid>
                  </DockPanel>
                </Border>
              </DockPanel>
            </Grid>
          </Grid>

          <!-- Widok: weryfikacja stanu serwerów (lekkie sprawdzenie bieżącego stanu przez WinRM, bez pełnego skanu i bez migawek) -->
          <Grid x:Name="viewHealth" Visibility="Collapsed">
            <Grid.RowDefinitions>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="3*"/>
              <RowDefinition Height="2*"/>
            </Grid.RowDefinitions>
            <DockPanel Grid.Row="0" Margin="0,0,0,14">
              <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center" Margin="12,0,0,0">
                <Button x:Name="btnHealthSel" Style="{StaticResource GhostButton}" Padding="10,7" ToolTip="Sprawdź serwery zaznaczone w tabeli poniżej (albo na liście serwerów po lewej)">
                  <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE762;" FontSize="12" Margin="0,0,7,0"/><TextBlock Text="Sprawdź zaznaczone"/></StackPanel>
                </Button>
                <Button x:Name="btnHealthAll" Style="{StaticResource PrimaryButton}" Margin="8,0,0,0" ToolTip="Sprawdź stan wszystkich serwerów z listy – kilka sekund na serwer, równolegle, nie przerywa trwającego skanu">
                  <StackPanel Orientation="Horizontal">
                    <TextBlock x:Name="btnHealthAllIcon" Style="{StaticResource Glyph}" Text="&#xE95E;" FontSize="12" Margin="0,0,8,0" Foreground="White"/>
                    <TextBlock x:Name="btnHealthAllText" Text="Sprawdź wszystkie"/>
                  </StackPanel>
                </Button>
              </StackPanel>
              <StackPanel VerticalAlignment="Center">
                <TextBlock Text="Weryfikacja stanu serwerów" FontSize="16" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                <TextBlock x:Name="txtHealthLast" Foreground="{StaticResource Faint}" FontSize="11.5" Margin="0,2,0,0" TextTrimming="CharacterEllipsis" ToolTip="{Binding Text, RelativeSource={RelativeSource Self}}"/>
              </StackPanel>
            </DockPanel>
            <UniformGrid Grid.Row="1" Columns="5" Margin="0,0,0,14">
              <Border Style="{StaticResource Card}" Margin="0,0,10,0" Padding="14,10">
                <StackPanel><TextBlock Text="Sprawdzone" Style="{StaticResource TileLabelTip}"/><TextBlock x:Name="hChecked" Text="0" FontSize="24" FontWeight="SemiBold" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Margin="0,0,10,0" Padding="14,10">
                <StackPanel><TextBlock Text="OK" Style="{StaticResource TileLabelTip}"/><TextBlock x:Name="hOk" Text="0" FontSize="24" FontWeight="SemiBold" Foreground="#4FD1A1" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Margin="0,0,10,0" Padding="14,10">
                <StackPanel><TextBlock Text="Ostrzeżenie" Style="{StaticResource TileLabelTip}"/><TextBlock x:Name="hWarn" Text="0" FontSize="24" FontWeight="SemiBold" Foreground="#FFC46B" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Margin="0,0,10,0" Padding="14,10">
                <StackPanel><TextBlock Text="Krytyczny" Style="{StaticResource TileLabelTip}"/><TextBlock x:Name="hCrit" Text="0" FontSize="24" FontWeight="SemiBold" Margin="0,2,0,0"/></StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Padding="14,10">
                <StackPanel><TextBlock Text="Nie sprawdzono" Style="{StaticResource TileLabelTip}"/><TextBlock x:Name="hNone" Text="0" FontSize="24" FontWeight="SemiBold" Foreground="#8791A5" Margin="0,2,0,0"/></StackPanel>
              </Border>
            </UniformGrid>
            <!-- jak nagłówki pozostałych tabel: w wąskim oknie skraca się tytuł z podpowiedzią i pole filtru, przyciski zostają widoczne -->
            <Grid Grid.Row="2" Margin="0,0,0,10">
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
                <ColumnDefinition Width="*" MinWidth="80" MaxWidth="220"/>
                <ColumnDefinition Width="Auto"/>
              </Grid.ColumnDefinitions>
              <DockPanel VerticalAlignment="Center" Margin="0,0,12,0">
                <TextBlock DockPanel.Dock="Left" Text="Serwery" FontSize="15" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                <TextBlock x:Name="txtHealthCount" DockPanel.Dock="Left" Foreground="{StaticResource Muted}" FontSize="12" Margin="10,0,0,0" VerticalAlignment="Bottom" Padding="0,0,0,1" TextTrimming="CharacterEllipsis"/>
                <TextBlock Text="zdarzenia: krytyczne / błędy / ostrzeżenia z System i Application; dwuklik otwiera serwer" Foreground="{StaticResource Faint}" FontSize="11.5" Margin="12,0,0,0" VerticalAlignment="Bottom" Padding="0,0,0,1" TextTrimming="CharacterEllipsis" ToolTip="{Binding Text, RelativeSource={RelativeSource Self}}"/>
              </DockPanel>
              <StackPanel Grid.Column="1" Orientation="Horizontal">
                <Border Style="{StaticResource SegmentHost}" Margin="0,0,10,0">
                  <StackPanel Orientation="Horizontal">
                    <RadioButton x:Name="hfAll" GroupName="hf" Content="Wszystkie" IsChecked="True" Padding="10,4"/>
                    <RadioButton x:Name="hfProblems" GroupName="hf" Content="Tylko problemy" Padding="10,4"/>
                  </StackPanel>
                </Border>
                <CheckBox x:Name="chkHealthAuto" Content="Auto co" VerticalAlignment="Center" ToolTip="Sprawdzaj wszystkie serwery automatycznie co podaną liczbę minut (od końca poprzedniego sprawdzenia; pomijane, gdy sprawdzenie już trwa)"/>
                <TextBox x:Name="txtHealthAutoMin" Width="42" TextAlignment="Center" Padding="4,4" Margin="6,0,6,0" ToolTip="Co ile minut (1–1440)"/>
                <TextBlock Text="min" Foreground="{StaticResource Muted}" VerticalAlignment="Center" Margin="0,0,10,0"/>
              </StackPanel>
              <TextBox x:Name="txtHealthFilter" Grid.Column="2" Tag="Filtruj serwery (Ctrl+F)"/>
              <StackPanel Grid.Column="3" Orientation="Horizontal">
                <Button x:Name="btnHealthCsv" Style="{StaticResource GhostButton}" Margin="6,0,0,0" Padding="9,5" ToolTip="Eksport widocznych wierszy do CSV">
                  <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE896;" FontSize="12" Margin="0,0,6,0"/><TextBlock Text="CSV"/></StackPanel>
                </Button>
                <Button x:Name="btnHealthHtml" Style="{StaticResource GhostButton}" Margin="2,0,0,0" Padding="9,5" ToolTip="Raport HTML widocznych serwerów: tabela stanu, ustalenia i szczegóły">
                  <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Glyph}" Text="&#xE8A5;" FontSize="12" Margin="0,0,6,0"/><TextBlock Text="HTML"/></StackPanel>
                </Button>
              </StackPanel>
            </Grid>
            <Border Grid.Row="3" Style="{StaticResource Card}" Padding="1">
              <DataGrid x:Name="gridHealth" Style="{StaticResource DarkGrid}" AutoGenerateColumns="False">
                <DataGrid.Columns>
                  <DataGridTemplateColumn Header="Status" Width="136" SortMemberPath="Status" ClipboardContentBinding="{Binding Status}">
                    <DataGridTemplateColumn.CellTemplate>
                      <DataTemplate>
                        <Border Background="{Binding _SevBg}" CornerRadius="9" Padding="8,2" HorizontalAlignment="Left">
                          <StackPanel Orientation="Horizontal">
                            <TextBlock Style="{StaticResource Glyph}" Text="{Binding _Icon}" FontSize="10" Foreground="{Binding _SevColor}" Margin="0,0,5,0"/>
                            <TextBlock Text="{Binding Status}" Foreground="{Binding _SevColor}" FontSize="11.5" FontWeight="SemiBold"/>
                          </StackPanel>
                        </Border>
                      </DataTemplate>
                    </DataGridTemplateColumn.CellTemplate>
                  </DataGridTemplateColumn>
                  <DataGridTextColumn Header="Serwer" Binding="{Binding Server}" Width="120" SortMemberPath="Server"/>
                  <DataGridTextColumn Header="WinRM [ms]" Binding="{Binding WinRmMs}" Width="88" SortMemberPath="WinRmMs"/>
                  <DataGridTextColumn Header="Uptime [dni]" Binding="{Binding UptimeDays}" Width="90" SortMemberPath="UptimeDays"/>
                  <DataGridTextColumn Header="Usługi auto" Binding="{Binding AutoStopped}" Width="86" SortMemberPath="AutoStopped"/>
                  <DataGridTextColumn Header="Kluczowe usługi" Binding="{Binding KeyServices}" Width="170" SortMemberPath="KeyServices">
                    <DataGridTextColumn.ElementStyle>
                      <Style TargetType="TextBlock"><Setter Property="TextTrimming" Value="CharacterEllipsis"/><Setter Property="ToolTip" Value="{Binding KeyServices}"/></Style>
                    </DataGridTextColumn.ElementStyle>
                  </DataGridTextColumn>
                  <DataGridTextColumn Header="Zdarzenia 1 h" Binding="{Binding Ev1h}" Width="98" SortMemberPath="Ev1h"/>
                  <DataGridTextColumn Header="Zdarzenia 24 h" Binding="{Binding Ev24h}" Width="106" SortMemberPath="Ev24h"/>
                  <DataGridTextColumn Header="CPU [%]" Binding="{Binding CpuPct}" Width="68" SortMemberPath="CpuPct"/>
                  <DataGridTextColumn Header="RAM [%]" Binding="{Binding MemPct}" Width="70" SortMemberPath="MemPct"/>
                  <DataGridTextColumn Header="Min. wolne [%]" Binding="{Binding MinFreePct}" Width="104" SortMemberPath="MinFreePct"/>
                  <DataGridTextColumn Header="Restart" Binding="{Binding Reboot}" Width="66" SortMemberPath="Reboot"/>
                  <DataGridTextColumn Header="Uwagi" Binding="{Binding Note}" Width="320" SortMemberPath="Note">
                    <DataGridTextColumn.ElementStyle>
                      <Style TargetType="TextBlock"><Setter Property="TextTrimming" Value="CharacterEllipsis"/><Setter Property="ToolTip" Value="{Binding Note}"/></Style>
                    </DataGridTextColumn.ElementStyle>
                  </DataGridTextColumn>
                  <DataGridTextColumn Header="Sprawdzono" Binding="{Binding Checked}" Width="136" SortMemberPath="Checked"/>
                </DataGrid.Columns>
              </DataGrid>
            </Border>
            <Grid Grid.Row="4" Margin="0,12,0,0">
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="*"/>
              </Grid.ColumnDefinitions>
              <Border Style="{StaticResource Card}" Padding="1" Margin="0,0,12,0">
                <DockPanel>
                  <TextBlock x:Name="txtHealthFindTitle" DockPanel.Dock="Top" Text="Ustalenia" FontWeight="SemiBold" Margin="12,8,12,6" TextTrimming="CharacterEllipsis"/>
                  <Grid>
                    <DataGrid x:Name="gridHealthFindings" Style="{StaticResource DarkGrid}" AutoGenerateColumns="False">
                      <DataGrid.Columns>
                        <DataGridTemplateColumn Header="Poziom" Width="112" SortMemberPath="Rank" ClipboardContentBinding="{Binding Severity}">
                          <DataGridTemplateColumn.CellTemplate>
                            <DataTemplate>
                              <Border Background="{Binding SevBg}" CornerRadius="9" Padding="9,2" HorizontalAlignment="Left">
                                <TextBlock Text="{Binding Severity}" Foreground="{Binding SevColor}" FontSize="11.5" FontWeight="SemiBold"/>
                              </Border>
                            </DataTemplate>
                          </DataGridTemplateColumn.CellTemplate>
                        </DataGridTemplateColumn>
                        <DataGridTextColumn Header="Obszar" Binding="{Binding Category}" Width="110" SortMemberPath="Category"/>
                        <DataGridTextColumn Header="Opis" Binding="{Binding Message}" Width="*" SortMemberPath="Message">
                          <DataGridTextColumn.ElementStyle>
                            <Style TargetType="TextBlock"><Setter Property="TextTrimming" Value="CharacterEllipsis"/><Setter Property="ToolTip" Value="{Binding Message}"/></Style>
                          </DataGridTextColumn.ElementStyle>
                        </DataGridTextColumn>
                      </DataGrid.Columns>
                    </DataGrid>
                    <TextBlock x:Name="dHealthEmpty" Text="Zaznacz serwer w tabeli powyżej" Foreground="{StaticResource Muted}" HorizontalAlignment="Center" VerticalAlignment="Center" IsHitTestVisible="False"/>
                  </Grid>
                </DockPanel>
              </Border>
              <Border Grid.Column="1" Style="{StaticResource Card}" Padding="1">
                <TextBox x:Name="dHealthDetail" IsReadOnly="True" TextWrapping="Wrap" BorderThickness="0" Background="Transparent"
                         VerticalScrollBarVisibility="Auto" VerticalContentAlignment="Top" FontFamily="Consolas, Segoe UI" FontSize="12"
                         Tag="Szczegóły zaznaczonego serwera: usługi, zdarzenia, procesy, dyski, role (można je stąd skopiować)"/>
              </Border>
            </Grid>
          </Grid>
        </Grid>
        <StackPanel x:Name="toastHost" HorizontalAlignment="Right" VerticalAlignment="Bottom" Margin="0,0,26,22"/>
      </Grid>
    </Grid>

    <!-- Dziennik operacji -->
    <GridSplitter x:Name="logSplitter" Grid.Row="2" Height="5" HorizontalAlignment="Stretch" ResizeDirection="Rows"
                  ResizeBehavior="PreviousAndNext" Visibility="Collapsed"/>
    <Border x:Name="logPanel" Grid.Row="3" Background="#12171D" BorderBrush="#1E242E" BorderThickness="0,1,0,0" Visibility="Collapsed">
      <Grid>
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <Grid Margin="18,6,10,2">
          <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
            <TextBlock Text="DZIENNIK OPERACJI" Foreground="{StaticResource Faint}" FontSize="11" FontWeight="SemiBold" VerticalAlignment="Center"/>
            <Border Style="{StaticResource SegmentHost}" Padding="2" Margin="14,0,0,0">
              <StackPanel Orientation="Horizontal">
                <RadioButton x:Name="lfAll" GroupName="lf" Content="Wszystko" IsChecked="True" Padding="8,1" FontSize="11.5"/>
                <RadioButton x:Name="lfWarn" GroupName="lf" Content="Ostrzeżenia i błędy" Padding="8,1" FontSize="11.5"/>
                <RadioButton x:Name="lfErr" GroupName="lf" Content="Błędy" Padding="8,1" FontSize="11.5"/>
              </StackPanel>
            </Border>
            <TextBox x:Name="txtLogFilter" Width="200" Margin="8,0,0,0" Padding="6,2" FontSize="12" Tag="Szukaj w dzienniku"/>
          </StackPanel>
          <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
            <Button x:Name="btnLogCopy" Style="{StaticResource GhostButton}" ToolTip="Kopiuj zaznaczone wpisy (albo wszystkie widoczne)" MinHeight="26" Padding="8,2"/>
            <Button x:Name="btnLogFile" Style="{StaticResource GhostButton}" ToolTip="Otwórz plik dziennika" MinHeight="26" Padding="8,2"/>
            <Button x:Name="btnLogFolder" Style="{StaticResource GhostButton}" ToolTip="Otwórz folder dzienników (także dziennik dostępności CSV)" MinHeight="26" Padding="8,2"/>
            <Button x:Name="btnLogClear" Style="{StaticResource GhostButton}" ToolTip="Wyczyść okno dziennika (plik zostaje)" MinHeight="26" Padding="8,2"/>
            <Button x:Name="btnLogHide" Style="{StaticResource GhostButton}" ToolTip="Ukryj dziennik (Ctrl+L)" MinHeight="26" Padding="8,2"/>
          </StackPanel>
        </Grid>
        <ListBox x:Name="logList" Grid.Row="1" Margin="8,0,8,6" SelectionMode="Extended" FontSize="12.5">
          <ListBox.ItemContainerStyle>
            <Style TargetType="ListBoxItem" BasedOn="{StaticResource ItemCard}">
              <Setter Property="Padding" Value="8,2"/>
              <Setter Property="Margin" Value="0"/>
              <Setter Property="Cursor" Value="Arrow"/>
            </Style>
          </ListBox.ItemContainerStyle>
          <ListBox.ItemTemplate>
            <DataTemplate>
              <Grid>
                <Grid.ColumnDefinitions>
                  <ColumnDefinition Width="62"/>
                  <ColumnDefinition Width="70"/>
                  <!-- stała szerokość kolumny modułu: treść wpisów zaczyna się w każdym wierszu w tym samym miejscu -->
                  <ColumnDefinition Width="88"/>
                  <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>
                <TextBlock Text="{Binding Time}" Foreground="{StaticResource Faint}" FontFamily="Consolas" VerticalAlignment="Center"/>
                <Border x:Name="pill" Grid.Column="1" CornerRadius="8" Padding="7,0" HorizontalAlignment="Left" Background="#1E252F" VerticalAlignment="Center">
                  <TextBlock x:Name="lvl" Text="{Binding Level}" FontSize="10.5" FontWeight="SemiBold" Foreground="#AEB6C4"/>
                </Border>
                <TextBlock Grid.Column="2" Text="{Binding Module}" Foreground="#8CB0FF" Margin="0,0,12,0" TextTrimming="CharacterEllipsis" VerticalAlignment="Center" ToolTip="{Binding Module}"/>
                <TextBlock Grid.Column="3" Text="{Binding Message}" TextWrapping="Wrap" VerticalAlignment="Center"/>
              </Grid>
              <DataTemplate.Triggers>
                <DataTrigger Binding="{Binding Level}" Value="OK">
                  <Setter TargetName="pill" Property="Background" Value="#15291F"/>
                  <Setter TargetName="lvl" Property="Foreground" Value="#5EE3AE"/>
                </DataTrigger>
                <DataTrigger Binding="{Binding Level}" Value="WARN">
                  <Setter TargetName="pill" Property="Background" Value="#2E2616"/>
                  <Setter TargetName="lvl" Property="Foreground" Value="#FFC46B"/>
                </DataTrigger>
                <DataTrigger Binding="{Binding Level}" Value="ERROR">
                  <Setter TargetName="pill" Property="Background" Value="#2E1A1E"/>
                  <Setter TargetName="lvl" Property="Foreground" Value="#FF7A86"/>
                </DataTrigger>
              </DataTemplate.Triggers>
            </DataTemplate>
          </ListBox.ItemTemplate>
        </ListBox>
      </Grid>
    </Border>

    <!-- Pasek stanu -->
    <Border Grid.Row="4" Background="#12171D" BorderBrush="#1E242E" BorderThickness="0,1,0,0" Padding="16,4,10,4">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="Auto"/>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
          <ColumnDefinition Width="Auto"/>
          <ColumnDefinition Width="Auto"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <Ellipse x:Name="statusDot" Width="8" Height="8" Fill="#5EE3AE" VerticalAlignment="Center"/>
        <TextBlock x:Name="txtStatus" Grid.Column="1" Text="Gotowe" Margin="10,0,0,0" Foreground="#AEB6C4" FontSize="12" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
        <ProgressBar x:Name="prg" Grid.Column="2" Width="200" Height="6" Margin="12,0" Maximum="100" VerticalAlignment="Center" Visibility="Collapsed"/>
        <Button x:Name="btnCancelOps" Grid.Column="3" Style="{StaticResource DangerButton}" Padding="10,2" MinHeight="26" Visibility="Collapsed" ToolTip="Przerwij trwające operacje (skan, wczytywanie, diagnoza, weryfikacja stanu)"/>
        <TextBlock x:Name="txtLastScan" Grid.Column="4" Foreground="#7B8496" FontSize="12" VerticalAlignment="Center" Margin="12,0,4,0"/>
        <Button x:Name="btnLogToggle" Grid.Column="5" Style="{StaticResource GhostButton}" MinHeight="26" Padding="8,2" Margin="8,0,0,0" ToolTip="Dziennik operacji (Ctrl+L)">
          <StackPanel Orientation="Horizontal">
            <TextBlock Style="{StaticResource Glyph}" Text="&#xE81C;" FontSize="12" Margin="0,0,7,0"/>
            <TextBlock Text="Dziennik" FontSize="12" VerticalAlignment="Center"/>
            <Border x:Name="logBadge" Background="#D9475A" CornerRadius="8" Padding="6,0" Margin="7,0,0,0" Visibility="Collapsed" VerticalAlignment="Center">
              <TextBlock x:Name="logBadgeText" Foreground="White" FontSize="10.5" FontWeight="SemiBold"/>
            </Border>
          </StackPanel>
        </Button>
      </Grid>
    </Border>
  </Grid>
</Window>
'@

# Okno dialogowe (komunikat, pytanie, formularz): treść wstawiana w miejsce <!--BODY-->
$script:DialogXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Width="480" SizeToContent="Height" ResizeMode="NoResize" WindowStartupLocation="CenterOwner"
        ShowInTaskbar="False" Background="#12171D" Foreground="#E4E8EF" FontFamily="Segoe UI" FontSize="13"
        UseLayoutRounding="True" SnapsToDevicePixels="True" TextOptions.TextFormattingMode="Display">
  <Grid Background="#12171D">
  <Grid Margin="22,20,22,18">
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>
    <Grid Margin="0,0,0,16">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="Auto"/>
        <ColumnDefinition Width="*"/>
      </Grid.ColumnDefinitions>
      <Border x:Name="dlgIconTile" Width="38" Height="38" CornerRadius="10" Background="#1A2640" Margin="0,0,14,0" VerticalAlignment="Top">
        <TextBlock x:Name="dlgIcon" Style="{StaticResource Glyph}" FontSize="17" Foreground="#8CB0FF" HorizontalAlignment="Center"/>
      </Border>
      <StackPanel Grid.Column="1" VerticalAlignment="Center">
        <TextBlock x:Name="dlgTitle" FontSize="16" FontWeight="SemiBold" Foreground="White" TextWrapping="Wrap"/>
        <TextBlock x:Name="dlgSubtitle" Foreground="#8791A5" TextWrapping="Wrap" Margin="0,3,0,0"/>
      </StackPanel>
    </Grid>
    <Grid x:Name="dlgBody" Grid.Row="1">
<!--BODY-->
    </Grid>
    <Grid Grid.Row="2" Margin="0,18,0,0">
      <StackPanel x:Name="dlgExtra" Orientation="Horizontal" HorizontalAlignment="Left"/>
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="btnCancel" Content="Anuluj" MinWidth="96" IsCancel="True"/>
        <Button x:Name="btnOk" Content="OK" MinWidth="96" Margin="8,0,0,0" Style="{StaticResource PrimaryButton}" IsDefault="True"/>
      </StackPanel>
    </Grid>
  </Grid>
  </Grid>
</Window>
'@

# Ekran PIN (start programu i blokada w trakcie pracy) – jak w AD-ManagerDiamond
$script:UnlockXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Width="340" SizeToContent="Height" ResizeMode="NoResize" WindowStartupLocation="CenterScreen"
        Background="#12171D" Foreground="#E4E8EF" FontFamily="Segoe UI" FontSize="13"
        UseLayoutRounding="True" SnapsToDevicePixels="True" TextOptions.TextFormattingMode="Display">
  <Grid Background="#12171D">
    <StackPanel Margin="28,26,28,22">
      <Border Width="52" Height="52" CornerRadius="14" Background="#1A2640" HorizontalAlignment="Center">
        <TextBlock x:Name="lockIcon" Style="{StaticResource Glyph}" FontSize="22" Foreground="#8CB0FF" HorizontalAlignment="Center"/>
      </Border>
      <TextBlock x:Name="lockTitle" Text="Przegląd serwerów" FontSize="18" FontWeight="SemiBold" Foreground="White" HorizontalAlignment="Center" Margin="0,14,0,0"/>
      <TextBlock x:Name="lockHint" Text="Wpisz PIN, aby odblokować program" Foreground="#8791A5" HorizontalAlignment="Center" TextAlignment="Center" TextWrapping="Wrap" Margin="0,4,0,0"/>
      <StackPanel x:Name="lockDots" Orientation="Horizontal" HorizontalAlignment="Center" Margin="0,22,0,0"/>
      <TextBlock x:Name="lockMsg" Foreground="#FF7A86" HorizontalAlignment="Center" TextAlignment="Center" TextWrapping="Wrap" MinHeight="18" Margin="0,12,0,0"/>
      <UniformGrid x:Name="lockPad" Columns="3" Margin="0,12,0,0"/>
      <Button x:Name="lockClose" Content="Zamknij" Style="{StaticResource GhostButton}" HorizontalAlignment="Center" MinWidth="110" Margin="0,14,0,0" Focusable="False"/>
      <Button x:Name="lockExit" Style="{StaticResource GhostButton}" HorizontalAlignment="Center" MinWidth="170" Margin="0,14,0,0" Focusable="False" Visibility="Collapsed"
              ToolTip="Zamyka program bez odblokowania – trwający skan zostanie przerwany"/>
      <TextBlock x:Name="lockExitMsg" Foreground="#E5B567" FontSize="12" HorizontalAlignment="Center" TextAlignment="Center" TextWrapping="Wrap" Margin="0,8,0,0" Visibility="Collapsed"/>
    </StackPanel>
  </Grid>
</Window>
'@

$script:SettingsXamlText = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Ustawienia" Width="1080" Height="800" MinWidth="860" MinHeight="560"
        WindowStartupLocation="CenterOwner" ShowInTaskbar="False" Background="#0F1318" Foreground="#E4E8EF"
        FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True" TextOptions.TextFormattingMode="Display">
  <Grid Margin="20,16,20,16">
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>
    <StackPanel Margin="0,0,0,14">
      <TextBlock Text="Ustawienia" FontSize="18" FontWeight="SemiBold"/>
      <TextBlock x:Name="sSubtitle" Foreground="#8791A5" FontSize="11.5" TextWrapping="Wrap" Margin="0,2,0,0"/>
    </StackPanel>
    <Grid Grid.Row="1">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="4*"/>
        <ColumnDefinition Width="16"/>
        <ColumnDefinition Width="6*"/>
      </Grid.ColumnDefinitions>
      <Grid>
        <Grid.RowDefinitions>
          <RowDefinition Height="*"/>
          <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <Border Style="{StaticResource Card}">
          <DockPanel>
            <DockPanel DockPanel.Dock="Top" Margin="0,0,0,6">
              <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Top">
                <Button x:Name="sAll" Content="Wszystko" Padding="10,4"/>
                <Button x:Name="sNone" Content="Nic" Padding="10,4" Margin="6,0,0,0"/>
              </StackPanel>
              <StackPanel>
                <TextBlock Text="Zakres skanu" FontSize="15" FontWeight="SemiBold"/>
                <TextBlock Text="Odznaczone sekcje nie są zbierane ani porównywane" Foreground="{StaticResource Faint}" FontSize="11.5" TextWrapping="Wrap"/>
              </StackPanel>
            </DockPanel>
            <ScrollViewer VerticalScrollBarVisibility="Auto"><StackPanel x:Name="sSections" Margin="0,0,8,0"/></ScrollViewer>
          </DockPanel>
        </Border>
        <Border Grid.Row="1" Style="{StaticResource Card}" Margin="0,14,0,0">
          <StackPanel>
            <TextBlock Text="Blokada programu" FontSize="15" FontWeight="SemiBold"/>
            <TextBlock x:Name="sPinState" Foreground="#8791A5" FontSize="12" TextWrapping="Wrap" Margin="0,2,0,10"/>
            <CheckBox x:Name="sPinAtStart" Content="Wymagaj PIN-u przy uruchomieniu programu" Margin="0,0,0,10"/>
            <StackPanel Orientation="Horizontal">
              <Button x:Name="sPinSet" Content="Ustaw PIN…"/>
              <Button x:Name="sPinClear" Content="Usuń PIN" Style="{StaticResource DangerButton}" Margin="8,0,0,0"/>
            </StackPanel>
          </StackPanel>
        </Border>
      </Grid>
      <Border Grid.Column="2" Style="{StaticResource Card}">
        <DockPanel>
          <StackPanel DockPanel.Dock="Top" Margin="0,0,0,6">
            <TextBlock Text="Parametry i progi" FontSize="15" FontWeight="SemiBold"/>
            <TextBlock Text="Pole „Zdarzenia z … dni” w głównym oknie zmienia zakres tylko dla bieżącego skanu" Foreground="{StaticResource Faint}" FontSize="11.5" TextWrapping="Wrap"/>
          </StackPanel>
          <ScrollViewer VerticalScrollBarVisibility="Auto"><StackPanel x:Name="sParams" Margin="0,0,10,0"/></ScrollViewer>
        </DockPanel>
      </Border>
    </Grid>
    <DockPanel Grid.Row="2" Margin="0,14,0,0">
      <StackPanel DockPanel.Dock="Left" Orientation="Horizontal">
        <Button x:Name="sDefaults" Content="Przywróć domyślne"/>
        <Button x:Name="sIgnored" Content="Wyciszone problemy…" Margin="8,0,0,0"/>
        <Button x:Name="sFolder" Content="Folder danych" Style="{StaticResource GhostButton}" Margin="8,0,0,0"/>
        <Button x:Name="sCve" Content="Odśwież dane CVE" Style="{StaticResource GhostButton}" Margin="8,0,0,0" ToolTip="Pobierz teraz dane Microsoft i CISA KEV i przelicz brakujące poprawki"/>
      </StackPanel>
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="sCancel" Content="Anuluj" IsCancel="True"/>
        <Button x:Name="sSave" Content="Zapisz" Style="{StaticResource PrimaryButton}" Margin="8,0,0,0"/>
      </StackPanel>
    </DockPanel>
  </Grid>
</Window>
'@
#endregion

#region ── Interfejs: ładowanie XAML, ikony, okna dialogowe, powiadomienia ───────
# Kod natywny (jedna kompilacja przy starcie): ciemny pasek tytułu okien i szybkie sortowanie dużych tabel.
# Gdy kompilacja nie jest możliwa (np. zablokowany csc.exe), program działa dalej – z jasnym paskiem i wolniejszym sortowaniem.
$script:NativeOk = $false
function Initialize-Native {
    if ('ServerReviewNative.Sorter' -as [type]) { $script:NativeOk = $true; return }
    try {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Globalization;
using System.Runtime.InteropServices;
namespace ServerReviewNative {
    public static class Dwm {
        [DllImport("dwmapi.dll")]
        public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
    }
    public static class Sorter {
        // Kolejność wierszy wg kluczy z Get-SortKeys: E (puste na końcu), C (liczba/tekst), N (wartość), T (tekst); remisy – kolejność oryginalna
        public static int[] Order(int[][] e, int[][] c, double[][] n, string[][] t, bool[] desc) {
            int rows = e.Length > 0 ? e[0].Length : 0;
            int[] idx = new int[rows];
            for (int i = 0; i < rows; i++) idx[i] = i;
            CompareInfo ci = CultureInfo.CurrentCulture.CompareInfo;
            Array.Sort(idx, delegate(int a, int b) {
                for (int k = 0; k < e.Length; k++) {
                    int r = e[k][a].CompareTo(e[k][b]);
                    if (r != 0) return r;
                    int s = desc[k] ? -1 : 1;
                    r = c[k][a].CompareTo(c[k][b]); if (r != 0) return s * r;
                    r = n[k][a].CompareTo(n[k][b]); if (r != 0) return s * r;
                    r = ci.Compare(t[k][a] ?? "", t[k][b] ?? "", CompareOptions.IgnoreCase); if (r != 0) return s * r;
                }
                return a.CompareTo(b);
            });
            return idx;
        }
    }
}
'@
        $script:NativeOk = $true
    } catch { $script:NativeOk = $false; $script:NativeError = $_.Exception.Message }
}

function Set-DarkTitleBar($Window) {
    # Ciemny pasek tytułu (Windows 10 20H1+ / 11); bez obsługi – okno zostaje z jasnym paskiem
    if (-not $script:NativeOk) { return }
    try {
        $hwnd = (New-Object System.Windows.Interop.WindowInteropHelper $Window).Handle
        if ($hwnd -eq [IntPtr]::Zero) { return }
        $on = 1
        if ([ServerReviewNative.Dwm]::DwmSetWindowAttribute($hwnd, 20, [ref]$on, 4) -ne 0) { [void][ServerReviewNative.Dwm]::DwmSetWindowAttribute($hwnd, 19, [ref]$on, 4) }
        $caption = 0x001D1712   # #12171D jako COLORREF (0x00BBGGRR) – Windows 11
        [void][ServerReviewNative.Dwm]::DwmSetWindowAttribute($hwnd, 35, [ref]$caption, 4)
    } catch { }
}

function New-UiElement([string]$Xaml) {
    # Ładuje XAML z wstrzykniętym motywem: zasoby muszą istnieć w chwili parsowania (StaticResource),
    # dlatego słownik motywu trafia na początek <Root.Resources> korzenia dokumentu.
    if (-not $script:ThemeDoc) { $script:ThemeDoc = New-Object System.Xml.XmlDocument; $script:ThemeDoc.LoadXml($script:ThemeXaml) }
    $doc = New-Object System.Xml.XmlDocument
    $doc.LoadXml($Xaml)
    $root = $doc.DocumentElement
    $resName = $root.LocalName + '.Resources'
    $existing = $null
    foreach ($child in @($root.ChildNodes)) { if ($child.LocalName -eq $resName) { $existing = $child } }
    $dictionary = $doc.ImportNode($script:ThemeDoc.DocumentElement, $true)
    if ($existing) {
        foreach ($child in @($existing.ChildNodes)) { [void]$dictionary.AppendChild($child) }
        [void]$root.RemoveChild($existing)
    }
    $resources = $doc.CreateElement($resName, $root.NamespaceURI)
    [void]$resources.AppendChild($dictionary)
    [void]$root.PrependChild($resources)
    [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $doc))
}
function Get-NamedElements($Root, [string]$Xaml) {
    # Słownik kontrolek z atrybutem x:Name (nazwy wprost z tekstu XAML)
    $h = @{}
    foreach ($m in [regex]::Matches($Xaml, 'x:Name="([^"]+)"')) { $n = $m.Groups[1].Value; if (-not $h.ContainsKey($n)) { $el = $Root.FindName($n); if ($el) { $h[$n] = $el } } }
    $h
}
function Get-Glyph([string]$Code) { if ($Code) { [string][char][Convert]::ToInt32($Code, 16) } else { '' } }
# Ikony to font Segoe Fluent Icons / Segoe MDL2 Assets (Windows 10 / Server 2016 i nowsze). Bez niego (np. stacja 2012 R2 z WMF 5.1)
# ikony są puste: przyciski z samą ikoną (dziennik) dostają krótki opis, a w dzienniku pojawia się jedno ostrzeżenie.
$script:IconFontOk = $null
$script:GlyphText = @{ E8C8 = 'Kopiuj'; E8E5 = 'Plik'; E838 = 'Folder'; E894 = 'Wyczyść'; E70D = 'Ukryj' }
function Test-IconFont {
    if ($null -eq $script:IconFontOk) {
        $found = $true
        try { $found = (Test-Path -LiteralPath "$env:windir\Fonts\segmdl2.ttf") -or (Test-Path -LiteralPath "$env:windir\Fonts\SegoeIcons.ttf") -or (@([System.Windows.Media.Fonts]::SystemFontFamilies | Where-Object { $_.Source -in 'Segoe MDL2 Assets', 'Segoe Fluent Icons' }).Count -gt 0) } catch { $found = $true }
        $script:IconFontOk = [bool]$found
        if (-not $found) { Write-Log 'Brak fontu ikon Segoe MDL2 Assets / Segoe Fluent Icons (Windows 10 / Server 2016 i nowsze) – ikony w oknach będą puste, przyciski dziennika mają opis tekstowy.' 'WARN' 'Program' }
    }
    $script:IconFontOk
}
function New-GlyphBlock([string]$Code, [double]$Size = 13, [string]$Color = '') {
    $t = New-Object System.Windows.Controls.TextBlock
    $t.Text = Get-Glyph $Code
    $t.FontFamily = New-Object System.Windows.Media.FontFamily 'Segoe Fluent Icons, Segoe MDL2 Assets'
    $t.FontSize = $Size
    $t.VerticalAlignment = 'Center'
    if ($Color) { $t.Foreground = Brush $Color }
    $t
}
function New-IconContent([string]$Text, [string]$Icon, [double]$IconSize = 13) {
    if (-not $Icon) { return $Text }
    if (-not $Text -and $script:GlyphText[$Icon] -and -not (Test-IconFont)) { return $script:GlyphText[$Icon] }
    $sp = New-Object System.Windows.Controls.StackPanel
    $sp.Orientation = 'Horizontal'
    $g = New-GlyphBlock -Code $Icon -Size $IconSize
    if ($Text) { $g.Margin = '0,0,8,0' }
    [void]$sp.Children.Add($g)
    if ($Text) { $t = New-Object System.Windows.Controls.TextBlock; $t.Text = $Text; $t.VerticalAlignment = 'Center'; [void]$sp.Children.Add($t) }
    $sp
}
function New-MenuItem([string]$Text, [string]$Icon = '', [scriptblock]$Action, [switch]$Danger, [bool]$Enabled = $true) {
    $mi = New-Object System.Windows.Controls.MenuItem
    $mi.Header = $Text
    if ($Icon) { $mi.Icon = New-GlyphBlock -Code $Icon -Size 13 -Color $(if ($Danger) { '#FF8A95' } else { '#8791A5' }) }
    if ($Danger) { $mi.Foreground = Brush '#FF8A95' }
    $mi.IsEnabled = $Enabled
    if ($Action) { $mi.Tag = $Action; $mi.Add_Click({ param($s, $e) Invoke-UiAction 'Menu' $s.Tag }) }
    $mi
}
function New-MenuSeparator {
    $sep = New-Object System.Windows.Controls.Separator
    try { $sep.Style = $window.FindResource('MenuSeparator') } catch { }
    $sep
}

function Invoke-UiAction([string]$Module, [scriptblock]$Action) {
    # Każda akcja z interfejsu: błąd trafia do dziennika i powiadomienia zamiast do niewidocznej konsoli
    try { $null = & $Action }
    catch {
        Write-Log "Błąd: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]" 'ERROR' $Module
        Show-Toast "Błąd: $(Get-ShortText $_.Exception.Message 160)" 'crit' 6
    }
}

# Opóźnione filtrowanie (pola „Filtruj …”): przeliczenie po ~220 ms od ostatniego znaku, nie po każdym
$script:FilterPending = @{}
$script:FilterTimer = New-Object System.Windows.Threading.DispatcherTimer
$script:FilterTimer.Interval = [TimeSpan]::FromMilliseconds(220)
$script:FilterTimer.Add_Tick({
    $script:FilterTimer.Stop()
    foreach ($k in @($script:FilterPending.Keys)) { $a = $script:FilterPending[$k]; $script:FilterPending.Remove($k); Invoke-UiAction 'Filtr' $a }
})
function Request-Filter([string]$Key, [scriptblock]$Action) { $script:FilterPending[$Key] = $Action; $script:FilterTimer.Stop(); $script:FilterTimer.Start() }

$script:DialogTones = @{
    info = @{ Back = '#1A2640'; Fore = '#8CB0FF'; Icon = 'E946' }
    ok   = @{ Back = '#15291F'; Fore = '#5EE3AE'; Icon = 'E930' }
    warn = @{ Back = '#2E2616'; Fore = '#FFC46B'; Icon = 'E7BA' }
    crit = @{ Back = '#2E1A1E'; Fore = '#FF7A86'; Icon = 'EA39' }
}
$script:DialogEvents = @{
    Ok     = {
        param($s, $e)
        $w = [System.Windows.Window]::GetWindow($s)
        if (-not $w) { return }
        if ($w.Tag.Validate) {
            $ok = $false
            try { $ok = [bool](& $w.Tag.Validate $w) } catch { $ok = $false; Show-Toast "Błąd: $($_.Exception.Message)" 'crit' }
            if (-not $ok) { return }
        }
        Close-Dialog -Window $w -Ok $true
    }
    Cancel = { param($s, $e) $w = [System.Windows.Window]::GetWindow($s); if ($w) { Close-Dialog -Window $w -Ok $false } }
}
function New-Dialog {
    param(
        [Parameter(Mandatory)][string]$Title, [string]$Subtitle = '', [string]$Body = '<Grid/>',
        [ValidateSet('info', 'ok', 'warn', 'crit')][string]$Tone = 'info', [string]$Icon = '', [double]$Width = 480,
        [string]$OkText = 'OK', [string]$CancelText = 'Anuluj', [switch]$NoCancel, [switch]$Danger, [scriptblock]$Validate
    )
    $w = New-UiElement ($script:DialogXaml.Replace('<!--BODY-->', $Body))
    $w.Title = $Title
    $w.Width = $Width
    $toneDef = $script:DialogTones[$Tone]
    $w.FindName('dlgIconTile').Background = Brush $toneDef.Back
    $ib = $w.FindName('dlgIcon'); $ib.Foreground = Brush $toneDef.Fore; $ib.Text = Get-Glyph $(if ($Icon) { $Icon } else { $toneDef.Icon })
    $w.FindName('dlgTitle').Text = $Title
    $sub = $w.FindName('dlgSubtitle'); if ($Subtitle) { $sub.Text = $Subtitle } else { $sub.Visibility = 'Collapsed' }
    $ok = $w.FindName('btnOk'); $ok.Content = $OkText
    if ($Danger) { $ok.Style = $w.FindResource('DangerPrimaryButton') }
    $cancel = $w.FindName('btnCancel'); $cancel.Content = $CancelText
    if ($NoCancel) { $cancel.Visibility = 'Collapsed'; $ok.IsCancel = $true }
    $ok.Add_Click($script:DialogEvents.Ok)
    $cancel.Add_Click($script:DialogEvents.Cancel)
    $w.Tag = @{ Result = $false; Modal = $false; Validate = $Validate }
    $w
}
function Invoke-Dialog([System.Windows.Window]$Window) {
    # Okno modalne nad oknem głównym; w czasie blokady programu czeka na odblokowanie (np. wynik skanu w tle)
    if (-not ($Window.Tag -is [hashtable])) { $Window.Tag = @{} }
    if ($script:UnlockState.Locked -and -not $Window.Tag['LockScreen']) { Wait-Unlocked }
    if ($script:UnlockState.Emergency -and -not $Window.Tag['LockScreen']) { $Window.Tag['Result'] = $false; return $false }
    if (-not $Window.Tag['LockScreen']) { Register-IdleActivity -Window $Window }
    $Window.Tag['Result'] = $false
    # $window i $Window to w PowerShell ta sama zmienna (parametr) – okno główne bierzemy z zakresu skryptu
    $main = $script:window
    if ($main -and $main.IsVisible -and -not [object]::ReferenceEquals($main, $Window)) { $Window.Owner = $main }
    else { $Window.WindowStartupLocation = 'CenterScreen' }
    $Window.Add_SourceInitialized({ param($s, $e) Set-DarkTitleBar $s })
    $Window.Tag['Modal'] = $true
    [void]$Window.ShowDialog()
    [bool]$Window.Tag['Result']
}
function Close-Dialog($Window, [bool]$Ok) {
    $Window.Tag['Result'] = $Ok
    if ($Window.Tag['Modal']) { try { $Window.DialogResult = $Ok } catch { try { $Window.Close() } catch { } } }
    else { try { $Window.Close() } catch { } }
}
function Show-Message([string]$Text, [string]$Title = 'Przegląd serwerów', [ValidateSet('info', 'ok', 'warn', 'crit')][string]$Tone = 'info') {
    if ($script:Headless -or -not $window) { Write-Log "$Title`: $Text" $(if ($Tone -eq 'crit') { 'ERROR' } elseif ($Tone -eq 'warn') { 'WARN' } else { 'INFO' }); return }
    # pole tylko do odczytu zamiast TextBlock: treść (np. błąd AD) da się zaznaczyć i skopiować (Ctrl+A, Ctrl+C)
    $body = '<TextBox x:Name="msgText" IsReadOnly="True" TextWrapping="Wrap" MaxHeight="420" VerticalScrollBarVisibility="Auto" BorderThickness="0" Background="Transparent" Padding="0" VerticalContentAlignment="Top" Foreground="#C9D0DC" TextBlock.LineHeight="19"/>'
    $w = New-Dialog -Title $Title -Body $body -Tone $Tone -NoCancel -Width 520
    $w.FindName('msgText').Text = $Text
    [void](Invoke-Dialog $w)
}
function Confirm-Action([string]$Text, [string]$Title = 'Potwierdzenie', [string]$ConfirmText = 'Tak', [string]$CancelText = 'Anuluj', [switch]$Danger, [string]$Tone = 'warn') {
    if ($script:Headless) { return $false }
    $body = '<ScrollViewer MaxHeight="420" VerticalScrollBarVisibility="Auto"><TextBlock x:Name="msgText" TextWrapping="Wrap" Foreground="#C9D0DC" LineHeight="19"/></ScrollViewer>'
    $w = New-Dialog -Title $Title -Body $body -Tone $Tone -OkText $ConfirmText -CancelText $CancelText -Danger:$Danger -Width 520
    $w.FindName('msgText').Text = $Text
    Invoke-Dialog $w
}
function Show-Msg([string]$Text, [string]$Icon = 'Information', [string]$Buttons = 'OK') {
    # Zgodność ze starszym kodem: MessageBox → okna w motywie programu
    $tone = switch ($Icon) { 'Error' { 'crit' } 'Warning' { 'warn' } default { 'info' } }
    if ($Buttons -eq 'YesNo') { if (Confirm-Action -Text $Text -Title 'Przegląd serwerów' -Tone $tone) { 'Yes' } else { 'No' } }
    else { Show-Message -Text $Text -Tone $tone; 'OK' }
}

function Show-Toast {
    # Krótkie powiadomienie w prawym dolnym rogu okna (znika samo)
    param([Parameter(Mandatory)][string]$Text, [ValidateSet('info', 'ok', 'warn', 'crit')][string]$Tone = 'info', [int]$Seconds = 4)
    if ($script:Headless -or -not $ui -or -not $ui['toastHost']) { return }
    try {
        $toneDef = $script:DialogTones[$Tone]
        $b = New-Object System.Windows.Controls.Border
        $b.Background = Brush '#1E2530'; $b.BorderBrush = Brush '#2F3846'; $b.BorderThickness = 1
        $b.CornerRadius = New-Object System.Windows.CornerRadius 9
        $b.Padding = '14,10'; $b.Margin = '0,8,0,0'; $b.MaxWidth = 440; $b.HorizontalAlignment = 'Right'
        $fx = New-Object System.Windows.Media.Effects.DropShadowEffect; $fx.BlurRadius = 18; $fx.ShadowDepth = 3; $fx.Opacity = 0.45; $fx.Color = [System.Windows.Media.Colors]::Black
        $b.Effect = $fx
        $sp = New-Object System.Windows.Controls.StackPanel; $sp.Orientation = 'Horizontal'
        $ic = New-GlyphBlock -Code $toneDef.Icon -Size 15 -Color $toneDef.Fore; $ic.Margin = '0,0,10,0'
        $tx = New-Object System.Windows.Controls.TextBlock; $tx.Text = $Text; $tx.TextWrapping = 'Wrap'; $tx.MaxWidth = 380; $tx.Foreground = Brush '#E4E8EF'; $tx.VerticalAlignment = 'Center'
        [void]$sp.Children.Add($ic); [void]$sp.Children.Add($tx); $b.Child = $sp
        $hostPanel = $ui.toastHost
        while ($hostPanel.Children.Count -ge 4) { $hostPanel.Children.RemoveAt(0) }
        [void]$hostPanel.Children.Add($b)
        $timer = New-Object System.Windows.Threading.DispatcherTimer
        $timer.Interval = [TimeSpan]::FromSeconds([Math]::Max(2, $Seconds))
        $timer.Tag = $b
        $timer.Add_Tick({ param($s, $e) $s.Stop(); $t = $s.Tag; if ($ui.toastHost.Children.Contains($t)) { $ui.toastHost.Children.Remove($t) } })
        $timer.Start()
    } catch { }
}
#endregion

#region ── Blokada programu (PIN) ───────────────────────────────────────────────
# Wzorowane na AD-ManagerDiamond: ekran PIN przy starcie (opcjonalnie), blokada przyciskiem z kłódką, Ctrl+Shift+L
# albo po bezczynności. Zabezpieczenie przed osobą postronną przy odblokowanej stacji, nie przed administratorem komputera
# (skrypt i settings.json to zwykłe pliki). PIN (4–8 cyfr) ustawia się w oknie Ustawienia; w settings.json jest tylko
# sól i skrót PBKDF2. Bez ustawionego PIN-u blokada jest wyłączona. Skan w tle trwa także w czasie blokady.
$script:UnlockMaxAttempts = 5
$script:UnlockCooldownSec = 30
$script:UnlockExitConfirmSec = 10
# Locked – program zablokowany; Emergency – zamknięcie awaryjne z ekranu blokady; Hidden – okna, których zawartość ukryto
$script:UnlockState = @{ Locked = $false; Emergency = $false; Hidden = @() }
# Blokada po bezczynności: Last – ostatnia aktywność w oknach programu (UTC), Pos – ostatnia pozycja kursora
$script:IdleLock = @{ Timer = $null; Last = [datetime]::UtcNow; Pos = $null }

function Test-PinConfigured { [bool]$script:LockCfg.Hash -and [int]$script:LockCfg.Length -ge 4 }
function Get-PinHash([string]$Pin, [string]$Salt) {
    $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($Pin, [Convert]::FromBase64String($Salt), 20000)
    try { [Convert]::ToBase64String($kdf.GetBytes(32)) } finally { $kdf.Dispose() }
}
function Test-UnlockPin([string]$Pin) {
    if (-not $Pin -or -not (Test-PinConfigured)) { return $false }
    try { (Get-PinHash $Pin $script:LockCfg.Salt) -ceq $script:LockCfg.Hash } catch { $false }
}
function Set-LockPin([string]$Pin) {
    # Pusty PIN = wyłączenie blokady
    if (-not $Pin) { $script:LockCfg.Hash = ''; $script:LockCfg.Salt = ''; $script:LockCfg.Length = 0; return }
    $salt = New-Object byte[] 16
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    try { $rng.GetBytes($salt) } finally { $rng.Dispose() }
    $script:LockCfg.Salt = [Convert]::ToBase64String($salt)
    $script:LockCfg.Hash = Get-PinHash $Pin $script:LockCfg.Salt
    $script:LockCfg.Length = $Pin.Length
}

$script:UnlockEvents = @{
    Key     = { param($s, $e) Add-UnlockKey -Window ([System.Windows.Window]::GetWindow($s)) -Key ([string]$s.Tag) }
    KeyDown = {
        param($s, $e)
        # Cyfry z górnego rzędu (bez Shift) i z klawiatury numerycznej; Backspace kasuje cyfrę, Esc i Delete wszystkie
        $k = [string]$e.Key
        $key = ''
        if ($k -match '^NumPad(\d)$') { $key = $Matches[1] }
        elseif ($k -match '^D(\d)$' -and -not ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Shift)) { $key = $Matches[1] }
        elseif ($k -eq 'Back') { $key = 'Back' }
        elseif ($k -eq 'Escape' -or $k -eq 'Delete') { $key = 'Clear' }
        if (-not $key) { return }
        $e.Handled = $true
        Add-UnlockKey -Window $s -Key $key
    }
    Close   = { param($s, $e) Close-Dialog -Window ([System.Windows.Window]::GetWindow($s)) -Ok $false }
    Exit    = { param($s, $e) Request-UnlockExit -Window ([System.Windows.Window]::GetWindow($s)) }
    # Okno blokady zamyka poprawny PIN albo potwierdzone zamknięcie awaryjne; krzyżyk i Alt+F4 działają jak „Zakończ awaryjnie”
    Closing = {
        param($s, $e)
        if ($s.Tag.Mode -ne 'Lock' -or $s.Tag.Result -or $script:UnlockState.Emergency) { return }
        if ([datetime]::UtcNow -lt $s.Tag.ExitArmed) {
            if ($s.Tag.ExitTimer) { $s.Tag.ExitTimer.Stop() }
            $script:UnlockState.Emergency = $true
            return
        }
        $e.Cancel = $true
        Request-UnlockExit -Window $s
    }
    # Aktywność w oknach programu (klawisz, kliknięcie, kółko myszy) odsuwa blokadę po bezczynności
    Activity = { param($s, $e) $script:IdleLock.Last = [datetime]::UtcNow }
}

function New-UnlockWindow {
    # -Mode: Start (przy uruchomieniu), Lock (blokada w trakcie pracy), Verify (potwierdzenie PIN-em, np. przed zmianą PIN-u)
    param([ValidateSet('Start', 'Lock', 'Verify')][string]$Mode = 'Start', [string]$Hint = '')
    $w = New-UiElement $script:UnlockXaml
    $w.Title = switch ($Mode) { 'Lock' { 'Przegląd serwerów – zablokowany' } 'Verify' { 'Przegląd serwerów – potwierdź PIN' } default { 'Przegląd serwerów – odblokowanie' } }
    if ($Hint) { $w.FindName('lockHint').Text = $Hint }
    elseif ($Mode -eq 'Lock') { $w.FindName('lockHint').Text = 'Program zablokowany – wpisz PIN' }
    if ($Mode -eq 'Lock') {
        # Krzyżyk nie zamyka okna blokady, więc bez PIN-u program można zamknąć tylko tym przyciskiem (z potwierdzeniem)
        $w.FindName('lockClose').Visibility = 'Collapsed'
        $exit = $w.FindName('lockExit')
        $exit.Visibility = 'Visible'
        $exit.Content = New-IconContent -Text 'Zakończ awaryjnie' -Icon 'E7E8' -IconSize 12
        $exit.Add_Click($script:UnlockEvents.Exit)
    } elseif ($Mode -eq 'Verify') { $w.FindName('lockClose').Content = 'Anuluj' }
    $w.FindName('lockIcon').Text = Get-Glyph 'E72E'
    $dots = $w.FindName('lockDots')
    for ($i = 0; $i -lt [int]$script:LockCfg.Length; $i++) {
        $d = New-Object System.Windows.Shapes.Ellipse
        $d.Width = 14; $d.Height = 14; $d.StrokeThickness = 2
        $d.Margin = New-Object System.Windows.Thickness(7, 0, 7, 0)
        [void]$dots.Children.Add($d)
    }
    $pad = $w.FindName('lockPad')
    foreach ($key in '1', '2', '3', '4', '5', '6', '7', '8', '9', 'Clear', '0', 'Back') {
        $b = New-Object System.Windows.Controls.Button
        $b.Tag = $key; $b.Height = 46; $b.Margin = New-Object System.Windows.Thickness(4)
        $b.Focusable = $false   # spacja ani Enter nie „klikają” ponownie ostatnio użytego przycisku
        if ($key -match '^\d$') { $b.Content = $key; $b.FontSize = 18 }
        else {
            $b.Content = New-GlyphBlock -Code $(if ($key -eq 'Back') { 'E750' } else { 'E894' }) -Size 15
            $b.ToolTip = $(if ($key -eq 'Back') { 'Usuń ostatnią cyfrę (Backspace)' } else { 'Wyczyść (Esc)' })
        }
        $b.Add_Click($script:UnlockEvents.Key)
        [void]$pad.Children.Add($b)
    }
    $w.FindName('lockClose').Add_Click($script:UnlockEvents.Close)
    $w.Add_PreviewKeyDown($script:UnlockEvents.KeyDown)
    $w.Add_Closing($script:UnlockEvents.Closing)
    $w.Tag = @{ Result = $false; Modal = $false; Pin = ''; Attempts = 0; Failed = 0; Error = $false; Locked = $false; Mode = $Mode; LockScreen = ($Mode -eq 'Lock'); CooldownEnd = [datetime]::MinValue; ExitArmed = [datetime]::MinValue; ExitTimer = $null }
    Update-UnlockView -Window $w
    $w
}
function Update-UnlockView($Window) {
    $st = $Window.Tag
    $i = 0
    foreach ($d in $Window.FindName('lockDots').Children) {
        $filled = $i -lt $st.Pin.Length
        $color = if ($st.Error) { '#FF7A86' } elseif ($filled) { '#8CB0FF' } else { '#3A4556' }
        $d.Stroke = Brush $color
        $d.Fill = $(if ($filled) { Brush $color } else { [System.Windows.Media.Brushes]::Transparent })
        $i++
    }
}
function Add-UnlockKey($Window, [string]$Key) {
    # Cyfra, 'Back' albo 'Clear'; po wpisaniu pełnego PIN-u od razu sprawdzenie
    $st = $Window.Tag
    if ($st.Locked) { return }
    if ($st.Error) { $st.Error = $false }
    $len = [int]$script:LockCfg.Length
    switch -Regex ($Key) {
        '^\d$'    { if ($st.Pin.Length -lt $len) { $st.Pin += $Key } }
        '^Back$'  { if ($st.Pin.Length) { $st.Pin = $st.Pin.Substring(0, $st.Pin.Length - 1) } }
        '^Clear$' { $st.Pin = '' }
    }
    $msg = $Window.FindName('lockMsg')
    if ($st.Pin.Length -lt $len) { Update-UnlockView -Window $Window; return }
    if (Test-UnlockPin $st.Pin) {
        $st.Pin = ''
        if ($st.Mode -eq 'Lock') { Restore-AfterLock }   # odblokowanie od razu – wstrzymane okna mogą się pokazać
        Close-Dialog -Window $Window -Ok $true
        return
    }
    $st.Attempts++; $st.Failed++
    $st.Pin = ''; $st.Error = $true
    $left = $script:UnlockMaxAttempts - $st.Attempts
    Update-UnlockView -Window $Window
    if ($left -le 0 -and $st.Mode -eq 'Lock') {
        # Blokada w trakcie pracy: przerwa zamiast zamknięcia programu (skan w tle trwa dalej)
        $st.Locked = $true
        $st.CooldownEnd = (Get-Date).AddSeconds($script:UnlockCooldownSec)
        $Window.FindName('lockPad').IsEnabled = $false
        [void](Update-UnlockCooldown -Window $Window)
        $t = New-Object System.Windows.Threading.DispatcherTimer
        $t.Interval = [TimeSpan]::FromMilliseconds(250); $t.Tag = $Window
        $t.Add_Tick({ param($s, $e) if (-not (Update-UnlockCooldown -Window $s.Tag)) { $s.Stop() } })
        $t.Start()
        return
    }
    if ($left -le 0) {
        $msg.Text = $(if ($st.Mode -eq 'Start') { 'Zbyt wiele błędnych prób – program zostanie zamknięty.' } else { 'Zbyt wiele błędnych prób.' })
        $st.Locked = $true
        $Window.FindName('lockPad').IsEnabled = $false
        $t = New-Object System.Windows.Threading.DispatcherTimer
        $t.Interval = [TimeSpan]::FromMilliseconds(1500); $t.Tag = $Window
        $t.Add_Tick({ param($s, $e) $s.Stop(); Close-Dialog -Window $s.Tag -Ok $false })
        $t.Start()
        return
    }
    $msg.Text = 'Nieprawidłowy PIN. Pozostało prób: {0}' -f $left
}
function Update-UnlockCooldown($Window) {
    # Odliczanie przerwy po wyczerpaniu prób; $false, gdy przerwa minęła (klawiatura znów aktywna)
    $st = $Window.Tag
    $left = ($st.CooldownEnd - (Get-Date)).TotalSeconds
    $msg = $Window.FindName('lockMsg')
    if ($left -gt 0) { $msg.Text = 'Zbyt wiele błędnych prób. Spróbuj ponownie za {0} s.' -f [int][Math]::Ceiling($left); return $true }
    $st.Locked = $false; $st.Attempts = 0; $st.Error = $false; $msg.Text = ''
    $Window.FindName('lockPad').IsEnabled = $true
    Update-UnlockView -Window $Window
    $false
}
function Request-UnlockExit($Window) {
    # Zamknięcie awaryjne z ekranu blokady: pierwsze kliknięcie uzbraja przycisk, drugie w ciągu kilku sekund zamyka program bez PIN-u
    $st = $Window.Tag
    $exit = $Window.FindName('lockExit'); $note = $Window.FindName('lockExitMsg')
    if ([datetime]::UtcNow -lt $st.ExitArmed) {
        if ($st.ExitTimer) { $st.ExitTimer.Stop() }
        $script:UnlockState.Emergency = $true
        Close-Dialog -Window $Window -Ok $false
        return
    }
    $st.ExitArmed = [datetime]::UtcNow.AddSeconds($script:UnlockExitConfirmSec)
    $exit.Content = New-IconContent -Text 'Potwierdź zamknięcie' -Icon 'E7BA' -IconSize 12
    $note.Text = 'Program zostanie zamknięty bez odblokowania, a trwający skan przerwany. Kliknij ponownie (przycisk albo krzyżyk okna), aby potwierdzić.'
    $note.Visibility = 'Visible'
    if (-not $st.ExitTimer) {
        $t = New-Object System.Windows.Threading.DispatcherTimer
        $t.Interval = [TimeSpan]::FromSeconds($script:UnlockExitConfirmSec); $t.Tag = $Window
        $t.Add_Tick({ param($s, $e) $s.Stop(); Reset-UnlockExit -Window $s.Tag })
        $st.ExitTimer = $t
    }
    $st.ExitTimer.Stop(); $st.ExitTimer.Start()
}
function Reset-UnlockExit($Window) {
    $Window.Tag.ExitArmed = [datetime]::MinValue
    $Window.FindName('lockExit').Content = New-IconContent -Text 'Zakończ awaryjnie' -Icon 'E7E8' -IconSize 12
    $note = $Window.FindName('lockExitMsg'); $note.Text = ''; $note.Visibility = 'Collapsed'
}
function Unlock-AtStart {
    # $true: można uruchomić program (PIN poprawny, blokada wyłączona albo PIN nie jest wymagany przy starcie)
    if (-not (Test-PinConfigured) -or -not $script:LockCfg.RequireAtStart) { return $true }
    $ok = Invoke-Dialog (New-UnlockWindow -Mode 'Start')
    if (-not $ok) { Write-Log 'Uruchomienie przerwane – nie podano poprawnego PIN-u.' 'WARN' 'Blokada' }
    $ok
}
function Confirm-Pin([string]$Hint) {
    if (-not (Test-PinConfigured)) { return $true }
    Invoke-Dialog (New-UnlockWindow -Mode 'Verify' -Hint $Hint)
}
# Funkcje blokady używają okna głównego z zakresu skryptu: $window i $Window to w PowerShell ta sama nazwa, a parametr $Window
# funkcji wywołującej (Invoke-Dialog, Add-UnlockKey) zasłaniałby okno główne w funkcjach wołanych z ich wnętrza
function Restore-AfterLock {
    # Koniec blokady: zawartość okna głównego i otwartych okien z powrotem (wywołanie wielokrotne bez skutków)
    $script:UnlockState.Locked = $false
    $script:IdleLock.Last = [datetime]::UtcNow
    if ($script:window -and $script:window.Content) { $script:window.Content.Visibility = 'Visible' }
    foreach ($c in @($script:UnlockState.Hidden)) { try { $c.Visibility = 'Visible' } catch { } }
    $script:UnlockState.Hidden = @()
}
function Lock-Program {
    <#
        Blokada w trakcie pracy: zawartość okna głównego (i okien już otwartych, np. ustawień) ukryta, nad nimi okno PIN.
        Okna głównego nie da się ukryć – jest pokazane przez ShowDialog, a ukrycie okna modalnego kończy ShowDialog (i program).
        Skan w tle trwa; okna, które chcą się pokazać w tym czasie, czekają na odblokowanie (Invoke-Dialog).
    #>
    param([int]$IdleMinutes = 0)
    if (-not (Test-PinConfigured) -or $script:UnlockState.Locked -or $script:UnlockState.Emergency -or -not $script:window) { return }
    $script:UnlockState.Locked = $true
    Write-Log $(if ($IdleMinutes) { "Program zablokowany po $IdleMinutes min bez aktywności." } else { 'Program zablokowany.' }) 'INFO' 'Blokada'
    if ($script:window.Content) { $script:window.Content.Visibility = 'Hidden' }
    $script:UnlockState.Hidden = @(foreach ($ow in @($script:window.OwnedWindows)) {
        $c = $ow.Content
        if ($c -is [System.Windows.UIElement] -and $c.Visibility -eq 'Visible') { $c.Visibility = 'Hidden'; $c }
    })
    $w = New-UnlockWindow -Mode 'Lock'
    try { [void](Invoke-Dialog $w) }
    finally {
        if ($w.Tag.ExitTimer) { $w.Tag.ExitTimer.Stop() }
        if (-not $script:UnlockState.Emergency) { Restore-AfterLock }
    }
    if ($script:UnlockState.Emergency) { Close-ProgramEmergency; return }
    $n = [int]$w.Tag.Failed
    Write-Log ('Program odblokowany{0}.' -f $(if ($n) { " (nieudane próby: $n)" } else { '' })) $(if ($n) { 'WARN' } else { 'INFO' }) 'Blokada'
}
function Close-ProgramEmergency {
    # Zamknięcie awaryjne z ekranu blokady: okna zamykane bez pytań, skan przerywany przy zamykaniu okna głównego
    $busy = @($script:Ops).Count
    Write-Log ('Zamknięcie awaryjne z ekranu blokady (bez PIN-u){0}.' -f $(if ($busy) { ' – przerwano skan' } else { '' })) 'WARN' 'Blokada'
    if (-not $script:window) { return }
    foreach ($ow in @($script:window.OwnedWindows)) { try { $ow.Close() } catch { } }
    try { $script:window.Close() } catch { }
}
function Wait-Unlocked {
    # Okno otwierane w czasie blokady czeka na odblokowanie; okno programu dalej reaguje (zagnieżdżona pętla komunikatów)
    if (-not $script:UnlockState.Locked) { return }
    $frame = New-Object System.Windows.Threading.DispatcherFrame
    $t = New-Object System.Windows.Threading.DispatcherTimer
    $t.Interval = [TimeSpan]::FromMilliseconds(200); $t.Tag = $frame
    $t.Add_Tick({ param($s, $e) if (-not $script:UnlockState.Locked -or $script:UnlockState.Emergency) { $s.Stop(); $s.Tag.Continue = $false } })
    $t.Start()
    [System.Windows.Threading.Dispatcher]::PushFrame($frame)
}
function Register-IdleActivity([System.Windows.Window]$Window) {
    foreach ($ev in [System.Windows.UIElement]::PreviewKeyDownEvent, [System.Windows.UIElement]::PreviewMouseDownEvent, [System.Windows.UIElement]::PreviewMouseWheelEvent) {
        $Window.AddHandler($ev, ($script:UnlockEvents.Activity -as $ev.HandlerType), $true)
    }
}
function Test-ProgramActive {
    # Czy któreś okno programu jest aktywne – ruch myszy w innym programie się nie liczy
    if (-not $script:window) { return $false }
    if ($script:window.IsActive) { return $true }
    foreach ($ow in @($script:window.OwnedWindows)) { if ($ow.IsActive) { return $true } }
    $false
}
function Test-IdleLock {
    # Takt licznika bezczynności (co 15 s); ruch kursora nad aktywnym oknem programu też jest aktywnością
    $st = $script:IdleLock
    $now = [datetime]::UtcNow
    $limit = 0; try { $limit = [int]$Config.LockIdleMinutes } catch { }
    if (-not (Test-PinConfigured) -or $limit -le 0 -or $script:UnlockState.Locked -or -not $script:window -or -not $script:window.IsVisible) { $st.Last = $now; return }
    $pos = $null; try { $pos = [System.Windows.Forms.Control]::MousePosition } catch { }
    if ($null -ne $pos -and $null -ne $st.Pos -and $pos -ne $st.Pos -and (Test-ProgramActive)) { $st.Last = $now }
    $st.Pos = $pos
    if (($now - $st.Last).TotalMinutes -ge $limit) { Lock-Program -IdleMinutes $limit }
}
function Start-IdleLock {
    $st = $script:IdleLock
    $st.Last = [datetime]::UtcNow
    if (-not $st.Timer) {
        $t = New-Object System.Windows.Threading.DispatcherTimer
        $t.Interval = [TimeSpan]::FromSeconds(15)
        $t.Add_Tick({ try { Test-IdleLock } catch { Write-Log "Błąd blokady po bezczynności: $($_.Exception.Message)" 'ERROR' 'Blokada' } })
        $st.Timer = $t
    }
    $st.Timer.Start()
}
function Show-SetPinDialog {
    # Nowy PIN (4–8 cyfr) wpisany dwa razy; zwraca PIN albo $null po anulowaniu
    $body = @'
<StackPanel>
  <TextBlock Text="Nowy PIN (4–8 cyfr)" Foreground="#8791A5" FontSize="12" Margin="0,0,0,5"/>
  <PasswordBox x:Name="pin1" MaxLength="8"/>
  <TextBlock Text="Powtórz PIN" Foreground="#8791A5" FontSize="12" Margin="0,12,0,5"/>
  <PasswordBox x:Name="pin2" MaxLength="8"/>
  <TextBlock x:Name="pinMsg" Foreground="#FF7A86" FontSize="12" TextWrapping="Wrap" Margin="0,10,0,0"/>
</StackPanel>
'@
    $validate = {
        param($w)
        $a = $w.FindName('pin1').Password; $b = $w.FindName('pin2').Password
        $m = $w.FindName('pinMsg')
        if ($a -notmatch '^\d{4,8}$') { $m.Text = 'PIN musi mieć od 4 do 8 cyfr.'; return $false }
        if ($a -ne $b) { $m.Text = 'Wpisane PIN-y różnią się.'; return $false }
        $true
    }
    $w = New-Dialog -Title 'PIN blokady programu' -Subtitle 'Odblokowuje program po blokadzie (przycisk z kłódką, Ctrl+Shift+L, bezczynność) i – opcjonalnie – przy uruchomieniu.' -Body $body -Icon 'E72E' -OkText 'Ustaw PIN' -Validate $validate -Width 440
    $w.Add_ContentRendered({ param($s, $e) [void]$s.FindName('pin1').Focus() })
    if (Invoke-Dialog $w) { $w.FindName('pin1').Password } else { $null }
}
#endregion

#region ── Stan programu i lista serwerów ────────────────────────────────────────
$script:Servers        = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
$script:ServerIndex    = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
$script:Data           = @{}
$script:AllIssues      = @()
$script:Cred           = $null
$script:CurrentServer  = $null
$script:CurrentSection = 'Issues'
$script:PendingSection = $null
$script:Refreshing     = $false
$script:FreshScan      = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)   # serwery z wynikiem z bieżącej sesji (wczytywanie z dysku ich nie nadpisze)
$script:FullCache      = New-Object System.Collections.Specialized.OrderedDictionary   # pełne dane ostatnio oglądanych serwerów (LRU)
$script:FullCacheSize  = 6
# Sekcje o dużej liczbie wierszy: po analizie trzymane w pamięci tylko wiersze oznaczone (_Flagged); pełne dane wczytywane
# z migawki przy otwarciu serwera. Przy kilkuset serwerach to setki MB mniej w procesie programu.
$script:HeavyKeys = @('Software', 'Connections', 'Folders', 'SecurityEvents', 'Events', 'Listening', 'Services', 'Tasks', 'AuditPolicy', 'Updates', 'Exposure', 'Autostart', 'Persistence')

function Get-ServerItem([string]$Name) {
    $it = $null
    if ($Name -and $script:ServerIndex.TryGetValue($Name, [ref]$it)) { return $it }
    $null
}
function New-ServerItem([string]$Name, [string]$OS) {
    $disp = Get-DisplayName $Name
    [pscustomobject]@{
        Name = $Name; Display = $disp
        Sub = $(if ($OS) { $OS -replace '^(Microsoft )?Windows Server ', 'Windows Server ' } else { 'jeszcze nie skanowano' })
        Color = '#4A5263'; Crit = 0; Warn = 0; CritVis = 'Collapsed'; WarnVis = 'Collapsed'
        Kind = ''; KindVis = 'Collapsed'; Status = 'none'; HvHost = ''
        _Search = ("$Name $OS").ToLowerInvariant()
    }
}
function Add-ServerEntry([string]$Name, [string]$OS) {
    # Zwraca $true, gdy dodano. Duplikaty po nazwie krótkiej (SRV01 = srv01.firma.local) są pomijane.
    $Name = "$Name".Trim().Trim('"', "'")   # CSV z Export-Csv ma wartości w cudzysłowach
    if (-not $Name) { return $false }   # nagłówki plików pomija Import-ServerFile – host o nazwie SERVER albo HOSTNAME da się dodać
    if (Get-ServerItem $Name) { return $false }
    # tylko nazwa hosta / FQDN / adres IPv4 lub IPv6: nazwa trafia do mstsc, \\nazwa\C$ i konsoli PowerShell, a nazwę VM i FQDN z KVP ustawia gość
    if ($Name.Length -gt 253 -or ($Name -notmatch '^[\p{L}\p{Nd}_][\p{L}\p{Nd}_.-]*\z' -and $Name -notmatch '^(?=.*:)[0-9A-Fa-f:.]+(%[0-9A-Za-z]+)?\z')) { Write-Log "Pominięto nieprawidłową nazwę serwera: $(Get-ShortText $Name 80)" 'WARN' 'Lista'; return $false }
    $disp = Get-DisplayName $Name
    foreach ($it in $script:Servers) { if ($it.Display -eq $disp -and -not (Test-IpAddress $Name)) { return $false } }
    $item = New-ServerItem $Name $OS
    $script:Servers.Add($item)
    $script:ServerIndex[$Name] = $item
    # serwer z migawkami na dysku (usunięty z listy i dodany ponownie): wyniki wczytuje Save-ServerList (Start-SnapshotLoad -Added)
    if ($script:SnapIndex.ContainsKey((Get-SnapshotKey $Name))) { $script:ReloadNames[$Name] = $true }
    $true
}
$script:ReloadNames = @{}
function Remove-ServerEntries([object[]]$Items) {
    foreach ($it in @($Items)) {
        if (-not $it) { continue }
        [void]$script:Servers.Remove($it)
        [void]$script:ServerIndex.Remove($it.Name)
        $script:Data.Remove($it.Name)
        $script:FullCache.Remove($it.Name)
        [void]$script:FreshScan.Remove($it.Name)   # po ponownym dodaniu wyniki z dysku nie są „starsze od skanu z tej sesji”
        $script:ReloadNames.Remove($it.Name)
        if ($script:CurrentServer -eq $it.Name) { $script:CurrentServer = $null }
    }
}
function Save-ServerList {
    # Plik spoza .txt (np. CSV z inwentaryzacji podany w -ServerListFile) nie jest nadpisywany – lista trafia do servers_<nazwa>.txt
    # (nie do servers.txt: to główna lista programu, nadpisanie zastąpiłoby ją listą z CSV)
    $target = $Config.ServerListFile
    if ([IO.Path]::GetExtension($target) -ne '.txt') {
        $target = Join-Path $Base ('servers_{0}.txt' -f (Get-SafeName ([IO.Path]::GetFileNameWithoutExtension($Config.ServerListFile))))
        if (-not $script:ListRedirected) { Write-Log "Lista serwerów z $($Config.ServerListFile) nie jest nadpisywana – zmiany zapisuję w $target" 'WARN' 'Lista'; $script:ListRedirected = $true }
        $Config.ServerListFile = $target
    }
    try { Set-Content -LiteralPath $target -Value @($script:Servers | ForEach-Object { $_.Name }) -Encoding UTF8 -ErrorAction Stop }
    catch { Write-Log "Nie zapisano listy serwerów ($target): $($_.Exception.Message)" 'ERROR' 'Lista'; Show-Toast 'Nie zapisano listy serwerów – szczegóły w dzienniku' 'crit' }
    if ($ui) { $ui.txtServerCount.Text = "$($script:Servers.Count)" }
    if ($script:ReloadNames.Count -and -not $script:Headless) { Start-SnapshotLoad -Added }
}
function Import-ServerFile([string]$Path) {
    # Plik tekstowy: pierwsza wartość z każdej linii. CSV z nagłówkiem (np. Get-ADComputer | Export-Csv, eksport z Excela): wartość
    # z kolumny z nazwą hosta (DNSHostName, a gdy pusta – Name itd.), nie z pierwszej kolumny (DistinguishedName)
    $n = 0
    $lines = @(Get-Content -LiteralPath $Path -ErrorAction Stop | ForEach-Object { "$_".Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })   # '#' – komentarz i linia #TYPE z Export-Csv
    if (-not $lines.Count) { return 0 }
    $hdr = 'DNSHostName', 'FQDN', 'ComputerName', 'HostName', 'Host', 'Name', 'Nazwa', 'Serwer', 'Server'
    $sep = @(';', ',', "`t" | Where-Object { $lines[0].Contains($_) }) | Select-Object -First 1
    if ($sep) {
        $cols = @($lines[0].Split($sep) | ForEach-Object { $_.Trim().Trim('"') })
        $use = @($hdr | Where-Object { $cols -contains $_ })
        $rows = $null
        if ($use.Count) { try { $rows = @($lines | ConvertFrom-Csv -Delimiter $sep) } catch { $rows = $null } }   # np. powtórzona nazwa kolumny
        if ($null -ne $rows) {
            foreach ($r in $rows) {
                $v = ''; foreach ($c in $use) { $v = "$($r.$c)".Trim(); if ($v) { break } }
                if ($v -and (Add-ServerEntry $v)) { $n++ }
            }
            return $n
        }
    }
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $v = (($lines[$i] -split '[,;\s]+')[0]).Trim('"', "'")
        if ($i -eq 0 -and ($hdr -contains $v -or $v -eq 'DistinguishedName')) { continue }   # nagłówek pliku z jedną kolumną albo nieczytelny CSV
        if (Add-ServerEntry $v) { $n++ }
    }
    $n
}
function Get-ServersFromAD {
    # Aktywne konta komputerów z systemem Windows Server (Linux dołączony do domeny przez realmd/SSSD też ma „Server” w nazwie
    # systemu – dlatego filtr na „Windows*”), bez nazw wirtualnych klastra (CNO/VCO), logujące się w ostatnich N dniach
    $s = New-Object System.DirectoryServices.DirectorySearcher
    if ($Config.AdSearchBase) { $s.SearchRoot = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$($Config.AdSearchBase)") }
    $s.Filter = '(&(objectCategory=computer)(|(operatingSystem=Windows Server*)(operatingSystem=Hyper-V Server*)(operatingSystem=Azure Stack HCI*)(operatingSystem=Windows Storage Server*))(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(servicePrincipalName=MSClusterVirtualServer/*)))'
    $s.PageSize = 1000
    [void]$s.PropertiesToLoad.AddRange([string[]]@('dnshostname', 'name', 'operatingsystem', 'lastlogontimestamp'))
    $cut = (Get-Date).AddDays(-[int]$Config.AdInactiveDays)
    $res = $s.FindAll()
    try {
        foreach ($r in $res) {
            $llt = if ($r.Properties['lastlogontimestamp'].Count) { [datetime]::FromFileTime([int64]$r.Properties['lastlogontimestamp'][0]) } else { [datetime]::MinValue }
            if ($llt -lt $cut) { continue }
            $n = if ($r.Properties['dnshostname'].Count) { $r.Properties['dnshostname'][0] } else { $r.Properties['name'][0] }
            [pscustomobject]@{ Name = "$n"; OS = "$($r.Properties['operatingsystem'][0])" }
        }
    } finally { $res.Dispose(); $s.Dispose() }
}

function Get-DataSystem($D) {
    # System z bieżących danych albo – dla serwera bez połączenia – z ostatniej udanej migawki
    if (-not $D) { return $null }
    if ($D.PSObject.Properties['System'] -and $D.System) { return $D.System }
    if ($D.PSObject.Properties['_Last'] -and $D._Last -and $D._Last.System) { return $D._Last.System }
    $null
}
function Get-DataHardware($D) {
    # Wiersze sekcji Sprzęt i konfiguracja z bieżących danych albo – dla serwera bez połączenia – z ostatniej udanej migawki
    if (-not $D) { return @() }
    if (-not $D.Offline -and $D.PSObject.Properties['Hardware']) { return @(foreach ($r in $D.Hardware) { if ($r) { $r } }) }
    if ($D.PSObject.Properties['_Last'] -and $D._Last -and $D._Last.PSObject.Properties['Hardware']) { return @(foreach ($r in $D._Last.Hardware) { if ($r) { $r } }) }
    @()
}
function Get-HwValue($Rows, [string]$Group, [string]$Item) { foreach ($r in $Rows) { if ("$($r.Group)" -eq $Group -and "$($r.Item)" -eq $Item) { return "$($r.Value)" } }; '' }
function Update-ServerItem([string]$Name) {
    $it = Get-ServerItem $Name
    $d  = $script:Data[$Name]
    if (-not $it -or -not $d) { return }
    $c = [int]$d._Crit; $w = [int]$d._Warn
    $it.Crit = $c; $it.Warn = $w
    $it.CritVis = if ($c) { 'Visible' } else { 'Collapsed' }
    $it.WarnVis = if ($w) { 'Visible' } else { 'Collapsed' }
    $s = Get-DataSystem $d
    $it.Kind = ''; $it.HvHost = ''
    if ($s) {
        if ($s.IsHyperV) { $it.Kind = 'HV' }
        elseif ($s.PSObject.Properties['IsVirtual'] -and $s.IsVirtual) { $it.Kind = 'VM' }
        if ($s.PSObject.Properties['HvHost'] -and $s.HvHost) { $it.HvHost = Get-DisplayName "$($s.HvHost)" }
    }
    $it.KindVis = if ($it.Kind) { 'Visible' } else { 'Collapsed' }
    $os = if ($s) { "$($s.OS)" -replace '^Microsoft Windows Server ', 'WS ' -replace ' (Standard|Datacenter|Essentials|Evaluation).*$', '' } else { '' }
    if ($d.PSObject.Properties['Unsupported'] -and $d.Unsupported) {
        $it.Status = 'skipped'; $it.Color = '#5E6779'; $it.Sub = "$($d.Unsupported)"
    } elseif ($d.Offline) {
        # kolor wg najpoważniejszego problemu: maszyna wyłączona od dawna (info) albo gość niedostępnego hosta (ostrzeżenie) to nie czerwień
        $it.Status = 'offline'; $it.Color = if ($c) { '#FF5C6C' } elseif ($w) { '#FFB547' } else { '#8791A5' }
        $cls = if ($d.PSObject.Properties['Diag'] -and $d.Diag) { "$($d.Diag.Class)" } else { '' }
        $why = switch ($cls) { 'Dns' { 'brak w DNS' } 'Offline' { 'nie odpowiada' } 'WinRM' { 'WinRM nie działa' } 'Firewall' { 'zapora blokuje WinRM' } 'Auth' { 'odmowa dostępu' } 'Kerberos' { 'błąd Kerberos' } 'TrustedHosts' { 'wymaga TrustedHosts' } 'Timeout' { 'limit czasu' } 'Remote' { 'błąd zbierania danych' } default { 'brak połączenia' } }
        $vm = Find-VmForServer $Name $d
        if ($vm -and "$($vm.Row.State)" -ne 'Running') { $why = "VM $(Get-VmStateText "$($vm.Row.State)") na $($vm.HostDisplay)" }
        elseif (-not $vm -and (Test-NetworkDown $d)) {
            $hk = Find-ServerKey (Get-LastHvHost $d)
            if ($hk -and $hk -ne $Name -and (Test-NetworkDown $script:Data[$hk])) { $why = "host $(Get-DisplayName $hk) nie odpowiada" }
        }
        $it.Sub = $why + $(if ($os) { " · $os" })
    } else {
        $it.Status = 'ok'
        $it.Color = if ($c) { '#FF5C6C' } elseif ($w) { '#FFB547' } else { '#34D399' }
        $sub = "$os, uptime $([math]::Round([double]$d.System.UptimeDays)) dni"
        if ($it.HvHost) { $sub += " · na $($it.HvHost)" }
        elseif ($d.System.IsHyperV -and $d.System.PSObject.Properties['HvVmTotal']) { $sub += " · VM: $($d.System.HvVmRunning)/$($d.System.HvVmTotal)" }
        $it.Sub = $sub
    }
    $it._Search = ("$($it.Name) $($it.Sub) $os $($it.HvHost)").ToLowerInvariant()
}
function Refresh-ServerList {
    if (-not $ui) { return }
    $script:Refreshing = $true
    try { $ui.lstServers.Items.Refresh() } finally { $script:Refreshing = $false }
    Update-ServerCount
}
function Update-ServerCount {
    # nagłówek listy: przy aktywnym filtrze (chip albo wyszukiwanie) „widoczne z wszystkich”, jak w tabelach problemów i maszyn
    $view = [System.Windows.Data.CollectionViewSource]::GetDefaultView($script:Servers)
    $ui.txtServerCount.Text = if ($view -and $view.Filter) { "$(@($view).Count) z $($script:Servers.Count)" } else { "$($script:Servers.Count)" }
}
function Update-ServerFilter {
    $view = [System.Windows.Data.CollectionViewSource]::GetDefaultView($script:Servers)
    if (-not $view) { return }
    $t = $ui.txtServerFilter.Text.Trim().ToLowerInvariant()
    $mode = if ($ui.sfProblems.IsChecked) { 'problems' } elseif ($ui.sfOffline.IsChecked) { 'offline' } elseif ($ui.sfHosts.IsChecked) { 'hosts' } elseif ($ui.sfVms.IsChecked) { 'vms' } elseif ($ui.sfNew.IsChecked) { 'new' } else { '' }
    if (-not $t -and -not $mode) { $view.Filter = $null; Update-ServerCount; return }
    $view.Filter = [Predicate[object]]({
        param($o)
        switch ($mode) {
            'problems' { if (-not ($o.Crit -or $o.Warn)) { return $false } }
            'offline'  { if ($o.Status -ne 'offline') { return $false } }
            'hosts'    { if ($o.Kind -ne 'HV') { return $false } }
            'vms'      { if ($o.Kind -ne 'VM') { return $false } }
            'new'      { if ($o.Status -ne 'none') { return $false } }
        }
        if ($t) { return "$($o._Search)".Contains($t) }
        $true
    }.GetNewClosure())
    Update-ServerCount
}

function New-SlimData($D) {
    # Kopia danych serwera bez dużych sekcji (zostają wiersze oznaczone – raport i podsumowania); pełne dane: Get-ServerFull
    $h = [ordered]@{}
    $fl = @{}
    foreach ($p in $D.PSObject.Properties) {
        if ($script:HeavyKeys -contains $p.Name) {
            # pętla foreach zamiast Where-Object – kilkukrotnie szybciej na wątku okna (setki serwerów przy wczytywaniu wyników)
            $rows = @(foreach ($r in $p.Value) { if ($r) { $f = "$($r.Flag)"; if ($f -and $f -ne 'muted') { $r } } })
            if ($rows.Count) { $fl[$p.Name] = $rows }
            $h[$p.Name] = @()
        } else { $h[$p.Name] = $p.Value }
    }
    $h['_Slim'] = $true
    $h['_Flagged'] = $fl
    [pscustomobject]$h
}
function Set-FullCache([string]$Name, $D) {
    if ($script:FullCache.Contains($Name)) { $script:FullCache.Remove($Name) }
    $script:FullCache.Add($Name, $D)
    while ($script:FullCache.Count -gt $script:FullCacheSize) { $script:FullCache.RemoveAt(0) }
}
function Register-ServerData([string]$Name, $D, $Prev) {
    # Analiza (problemy, flagi wierszy, zmiany), podział na aktywne/wyciszone, lżejsza kopia w pamięci, odświeżenie pozycji listy
    $all = Invoke-ServerAnalysis -Name $Name -D $D -Prev $Prev
    $D | Add-Member -NotePropertyName _AllIssues -NotePropertyValue @($all) -Force
    Split-ServerIssues $Name $D
    $full = -not $D.Offline -and -not ($D.PSObject.Properties['Unsupported'] -and $D.Unsupported) -and -not $D.PSObject.Properties['_Slim']
    if ($full -and $D.PSObject.Properties['_File'] -and $D._File) {
        if ($Name -eq $script:CurrentServer) { Set-FullCache $Name $D } else { $script:FullCache.Remove($Name) }
        $script:Data[$Name] = New-SlimData $D
    } else {
        $script:Data[$Name] = $D
        $script:FullCache.Remove($Name)
    }
    Update-ServerItem $Name
}
function Get-ServerFull([string]$Name, [switch]$NoCache) {
    # Pełne dane serwera do widoku szczegółów i pełnego raportu: z pamięci podręcznej albo z migawki na dysku (z ponowną analizą).
    # -NoCache (pełny raport): bez zmiany pamięci podręcznej – raport kilkuset serwerów nie wypycha z niej serwerów oglądanych w oknie
    $d = $script:Data[$Name]
    if (-not $d -or -not $d.PSObject.Properties['_Slim']) { return $d }
    if ($script:FullCache.Contains($Name)) {
        $c = $script:FullCache[$Name]
        if ($c -and "$($c._File)" -eq "$($d._File)") { if (-not $NoCache) { Set-FullCache $Name $c }; return $c }
    }
    $full = $null
    if ($d._File -and (Test-Path -LiteralPath $d._File)) { $full = Read-Snapshot $d._File }
    if (-not $full) { return $d }
    $prev = $null
    if ($d.PSObject.Properties['_PrevFile'] -and $d._PrevFile -and (Test-Path -LiteralPath $d._PrevFile)) {
        $prev = Read-Snapshot $d._PrevFile
        if ($prev) { try { $prev = Merge-PrevSections $full $prev (Get-OlderOnlineSnapshots $Name $d._PrevFile) ([string[]]@($script:DiffDefs.Keys)) ([string[]]$script:ArrayKeys) } catch { } }
    }
    foreach ($k in 'ScannedAt', '_File', '_PrevFile', '_ScanNote', '_ManualDiag') { if ($d.PSObject.Properties[$k]) { $full | Add-Member -NotePropertyName $k -NotePropertyValue $d.$k -Force } }
    $all = Invoke-ServerAnalysis -Name $Name -D $full -Prev $prev
    $full | Add-Member -NotePropertyName _AllIssues -NotePropertyValue @($all) -Force
    Split-ServerIssues $Name $full
    if (-not $NoCache) { Set-FullCache $Name $full }
    $full
}
#endregion

#region ── Sortowanie tabel ────────────────────────────────────────────────────
# Kolumny generowane z obiektów PowerShell mają typ object, więc DataGrid wyłącza im sortowanie (CanUserSort = false),
# a domyślne porównanie i tak rzuca wyjątek przy typach mieszanych z JSON (np. Int32 12 i Decimal 12.5 w jednej kolumnie).
# Dlatego sortujemy sami: klik w nagłówek – rosnąco → malejąco → kolejność oryginalna, Shift+klik – kolejna kolumna.
# Sortowanie jest pamiętane osobno dla każdej tabeli i sekcji, więc przetrwa odświeżenie w trakcie skanu i zmianę serwera.
$script:GridSort = @{}   # klucz tabeli (np. 'detail:Disks') -> lista @{ Path = właściwość; Desc = $true/$false }
# kolumny z poziomem ważności sortujemy wg wagi, a nie alfabetycznie (rosnąco = najpierw najpoważniejsze)
# Status w „Stan serwerów” i w historii skanów: bez połączenia jak krytyczny, OK przed pominiętymi i nieskanowanymi
$script:SeverityOrder = @{ 'Krytyczny' = 0; 'Krytyczne' = 0; 'Krytyczna' = 0; 'Błąd' = 1; 'Ostrzeżenie' = 2; 'Uwaga' = 2; 'Ważna' = 2; 'Zalecenie' = 3; 'Info' = 3; 'Umiarkowana' = 3; 'OK' = 4; 'Niska' = 4; 'Brak połączenia' = 0; 'Limit czasu' = 1; 'Błąd zbierania danych' = 1; 'Pominięty' = 5; 'Nie skanowano' = 5; 'Nie sprawdzono' = 5 }

function Get-SortKeys($Rows, [string]$Path) {
    # Klucze sortowania całej kolumny (jedno wywołanie na kolumnę – wywołanie funkcji na każdą komórkę było za wolne):
    # E = 1 dla pustych (zawsze na końcu), C = 0 liczba / 1 tekst, N = wartość liczbowa,
    # T = tekst z liczbami dopełnionymi zerami do 20 cyfr, żeby porównywały się jak liczby (10.0.2 < 10.0.10, 10.0.0.5 < 10.0.0.12)
    $cnt = $Rows.Count
    $k = @{ E = New-Object 'int[]' $cnt; C = New-Object 'int[]' $cnt; N = New-Object 'double[]' $cnt; T = New-Object 'string[]' $cnt }
    $bySeverity = $Path -in 'Severity', 'Level', 'Status'
    $inv = [Globalization.CultureInfo]::InvariantCulture
    for ($i = 0; $i -lt $cnt; $i++) {
        $v = $Rows[$i].$Path
        $k.T[$i] = ''
        if ($null -eq $v) { $k.E[$i] = 1; continue }
        if ($bySeverity -and $script:SeverityOrder.ContainsKey("$v")) { $k.N[$i] = $script:SeverityOrder["$v"]; continue }
        if ($v -is [datetime]) { $k.N[$i] = $v.Ticks; continue }
        $tc = [int][Type]::GetTypeCode($v.GetType())
        if ($tc -ge 5 -and $tc -le 15) { $k.N[$i] = [double]$v; continue }   # typy liczbowe: SByte … Decimal
        $s = "$v".Trim()
        if (-not $s) { $k.E[$i] = 1; continue }
        # tylko liczby całkowite: „7.10” to wersja (porządek naturalny w kluczu tekstowym), nie liczba 7,1
        if ($s -match '^-?\d{1,15}$') { $k.N[$i] = [double]::Parse($s, $inv); continue }
        $k.C[$i] = 1
        $k.T[$i] = ($s -replace '\d+', '0000000000000000000$&') -replace '(?<!\d)0*(?=\d{20}(?!\d))', ''
    }
    $k
}
function Get-SortedRows($Rows, $Sort) {
    # zawsze zwraca NOWĄ tablicę – Update-GridOrder przestawia potem jej elementy w miejscu
    $Rows = [object[]]@($Rows)
    $Sort = @($Sort | Where-Object { $_ -and $_.Path })
    if ($Rows.Count -lt 2 -or -not $Sort.Count) { return , ([object[]]$Rows.Clone()) }
    $keys  = @(foreach ($s in $Sort) { Get-SortKeys $Rows $s.Path })
    if ($script:NativeOk) {
        # Sortowanie w kodzie natywnym (kilkadziesiąt razy szybciej przy tysiącach wierszy); te same klucze i reguły
        $n = $Sort.Count
        $E = New-Object 'int[][]' $n; $Cc = New-Object 'int[][]' $n; $Nums = New-Object 'double[][]' $n; $T = New-Object 'string[][]' $n; $desc = New-Object 'bool[]' $n
        for ($j = 0; $j -lt $n; $j++) { $E[$j] = $keys[$j].E; $Cc[$j] = $keys[$j].C; $Nums[$j] = $keys[$j].N; $T[$j] = $keys[$j].T; $desc[$j] = [bool]$Sort[$j].Desc }
        $idx = [ServerReviewNative.Sorter]::Order($E, $Cc, $Nums, $T, $desc)
        $out = New-Object 'object[]' $Rows.Count
        for ($i = 0; $i -lt $idx.Length; $i++) { $out[$i] = $Rows[$idx[$i]] }
        return , $out
    }
    $keyed = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $Rows.Count; $i++) {
        $h = [ordered]@{ Row = $Rows[$i]; I = $i }
        for ($j = 0; $j -lt $keys.Count; $j++) {
            $k = $keys[$j]
            $h["E$j"] = $k.E[$i]; $h["C$j"] = $k.C[$i]; $h["N$j"] = $k.N[$i]; $h["T$j"] = $k.T[$i]
        }
        $keyed.Add([pscustomobject]$h)
    }
    $props = New-Object System.Collections.Generic.List[object]
    for ($j = 0; $j -lt $Sort.Count; $j++) {
        $desc = [bool]$Sort[$j].Desc
        $props.Add(@{ Expression = "E$j"; Descending = $false })   # puste na końcu niezależnie od kierunku
        foreach ($k in "C$j", "N$j", "T$j") { $props.Add(@{ Expression = $k; Descending = $desc }) }
    }
    $props.Add(@{ Expression = 'I'; Descending = $false })          # Sort-Object nie jest stabilny – remisy w kolejności oryginalnej
    return , @($keyed | Sort-Object -Property $props.ToArray() | ForEach-Object { $_.Row })
}
function Get-GridSort($Grid) {
    $st = $Grid.Tag
    if ($st -is [hashtable]) { @($script:GridSort[$st.Key] | Where-Object { $_ }) } else { @() }
}
function Get-SortDirection($Sort, [string]$Path) {
    $s = @($Sort | Where-Object { $_.Path -eq $Path })[0]
    if (-not $Path -or -not $s) { $null }
    elseif ($s.Desc) { [System.ComponentModel.ListSortDirection]::Descending }
    else { [System.ComponentModel.ListSortDirection]::Ascending }
}
function Update-GridSortGlyphs($Grid) {
    $sort = @(Get-GridSort $Grid)
    foreach ($c in @($Grid.Columns)) { $c.SortDirection = Get-SortDirection $sort $c.SortMemberPath }
}
$script:GridWidths = @{}          # klucz tabeli -> @{ właściwość = szerokość kolumny ustawiona ręcznie [px] } (kolumny są generowane od nowa)
$script:KeepSelection = $false    # true w trakcie odtwarzania zaznaczenia – SelectionChanged nie czyści wtedy panelu szczegółów
function Save-GridWidths($Grid) {
    # szerokości zmienione przez użytkownika zapamiętujemy przed przebudową kolumn – $onAutoColumn nadaje je nowym kolumnom tej tabeli
    $st = $Grid.Tag
    if (-not ($st -is [hashtable]) -or -not $st.Key) { return }
    $w = $script:GridWidths[$st.Key]
    if (-not $w) { $w = @{}; $script:GridWidths[$st.Key] = $w }
    foreach ($c in @($Grid.Columns)) {
        $p = "$($c.SortMemberPath)"
        if (-not $p) { continue }
        if ($c.Width.UnitType -eq [System.Windows.Controls.DataGridLengthUnitType]::Pixel) { $w[$p] = $c.Width.Value } else { $w.Remove($p) }
    }
}
function Get-RowIdPaths($Row) {
    # właściwości identyfikujące wiersz (problem, maszyna wirtualna, serwer albo host) – do odtworzenia zaznaczenia po odświeżeniu
    if ($null -eq $Row) { $null }
    elseif ($Row.PSObject.Properties['IssueKey']) { 'ServerKey', 'IssueKey' }
    elseif ($Row.PSObject.Properties['_HostKey']) { '_HostKey', 'VM' }
    elseif ($Row.PSObject.Properties['Key']) { 'Key', 'Key' }
    else { $null }
}
function Set-GridRows($Grid, [string]$SortKey, $Rows, [switch]$Keep, [switch]$NewColumns, [scriptblock]$Filter) {
    # $Rows = kolejność oryginalna; do tabeli trafia jej kopia ułożona wg zapamiętanego sortowania
    $orig  = [object[]]@($Rows)
    $items = Get-SortedRows $orig @($script:GridSort[$SortKey] | Where-Object { $_ })
    # -Keep: odświeżenie tej samej tabeli (w trakcie skanu co ~1,5 s) – wiersze to nowe obiekty, więc zaznaczenie i przewinięcie odtwarzamy po kluczu wiersza
    $sel = $null; $all = $false; $sv = $null; $vo = 0; $ho = 0
    if ($Keep -and $Grid.Tag -is [hashtable] -and $Grid.Tag.Key -eq $SortKey) {
        $old = @($Grid.SelectedItems)
        $ip = Get-RowIdPaths $old[0]
        if ($old.Count -and $ip) {
            $all = $old.Count -gt 1 -and $old.Count -ge $Grid.Items.Count   # zaznaczone wszystkie widoczne (Ctrl+A)
            $sel = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($r in $old) { [void]$sel.Add("$($r.($ip[0]))|$($r.($ip[1]))") }
        }
        try { if ($Grid.Template) { $sv = $Grid.Template.FindName('DG_ScrollViewer', $Grid) } } catch { $sv = $null }
        if ($sv) { $vo = $sv.VerticalOffset; $ho = $sv.HorizontalOffset }
    }
    # -NewColumns: kolumny generowane od nowa (zestaw właściwości może się zmienić); szerokości ustawione ręcznie wracają w $onAutoColumn
    if ($NewColumns) { Save-GridWidths $Grid; $Grid.Columns.Clear() }
    $Grid.Tag = @{ Key = $SortKey; Rows = $orig; Items = $items }   # przed ItemsSource – korzysta z niego AutoGeneratingColumn
    $script:KeepSelection = [bool]$sel
    try {
        $Grid.ItemsSource = $items
        if ($Filter) { & $Filter }   # filtr przed odtworzeniem zaznaczenia – zaznaczamy tylko wiersze widoczne
        if ($all) { $Grid.SelectAll() }
        elseif ($sel) {
            $n = 0
            foreach ($r in @($Grid.Items)) { if ($sel.Contains("$($r.($ip[0]))|$($r.($ip[1]))")) { [void]$Grid.SelectedItems.Add($r); $n++; if ($n -ge 1000) { break } } }
        }
    } finally { $script:KeepSelection = $false }
    if ($sv -and ($vo -or $ho)) { $sv.ScrollToVerticalOffset($vo); $sv.ScrollToHorizontalOffset($ho) }
    Update-GridSortGlyphs $Grid   # zmiana ItemsSource czyści strzałki kolumn zdefiniowanych w XAML
}
function Update-GridOrder($Grid) {
    $st = $Grid.Tag
    if (-not ($st -is [hashtable]) -or $null -eq $st.Items) { return }
    $sorted = Get-SortedRows $st.Rows @(Get-GridSort $Grid)
    # przestawiamy elementy w tej samej tablicy: tabela zachowuje kolumny (i ich szerokości), filtr oraz zaznaczenie
    [Array]::Copy($sorted, $st.Items, $st.Items.Length)
    $view = [System.Windows.Data.CollectionViewSource]::GetDefaultView($st.Items)
    if ($view) { $view.Refresh() }
    Update-GridSortGlyphs $Grid
}
function Invoke-GridSort($Grid, $Column) {
    $st   = $Grid.Tag
    $path = "$($Column.SortMemberPath)"
    if (-not ($st -is [hashtable]) -or -not $path) { return }
    $cur  = @(Get-GridSort $Grid)
    $old  = @($cur | Where-Object { $_.Path -eq $path })[0]
    # kolejne kliknięcia: rosnąco → malejąco → bez sortowania (kolejność z kolektora / domyślna)
    $step = if (-not $old) { @{ Path = $path; Desc = $false } } elseif (-not $old.Desc) { @{ Path = $path; Desc = $true } } else { $null }
    if ([System.Windows.Input.Keyboard]::Modifiers.HasFlag([System.Windows.Input.ModifierKeys]::Shift)) {
        # Shift+klik: zmienia tylko tę kolumnę, pozostałe kolumny sortowania zostają
        $new = @(foreach ($s in $cur) { if ($s.Path -ne $path) { $s } elseif ($step) { $step } })
        if (-not $old -and $step) { $new += $step }
    } else {
        $new = @(if ($step) { $step })
    }
    $script:GridSort[$st.Key] = $new
    Update-GridOrder $Grid
}
function Get-ClickedRowItem($e) {
    # element wiersza, w który kliknięto; dwuklik w nagłówek (np. szybka zmiana kierunku sortowania) lub pasek przewijania nie otwiera serwera
    $o = $e.OriginalSource
    while ($o) {
        if ($o -is [System.Windows.Controls.DataGridRow]) { return $o.Item }
        if ($o -is [System.Windows.Controls.Primitives.DataGridColumnHeader] -or $o -is [System.Windows.Controls.Primitives.ScrollBar] -or $o -is [System.Windows.Controls.DataGrid]) { return $null }
        $o = if ($o -is [System.Windows.Media.Visual]) { [System.Windows.Media.VisualTreeHelper]::GetParent($o) } else { [System.Windows.LogicalTreeHelper]::GetParent($o) }
    }
    $null
}
#endregion

#region ── Widok ogólny ─────────────────────────────────────────────────────────
function Get-AvailabilityText([string]$Name) {
    if (-not $script:AvailStats) { return '' }
    $st = $script:AvailStats[$Name.ToLowerInvariant()]
    if (-not $st -or -not $st.Seen) { return '' }
    # procent na początku – kolumna „Dostępność” sortuje się wg niego (tekst porównywany jest wg pierwszej liczby)
    '{2}% ({0}/{1})' -f $st.Ok, $st.Seen, [math]::Round(100.0 * $st.Ok / $st.Seen)
}
function Get-OverviewData([bool]$ShowIgnored = $false) {
    # Problemy i wiersze tabeli „Stan serwerów” – wspólne dla widoku, raportu HTML i trybu bez okna
    $showIgnored = $ShowIgnored
    $all = New-Object System.Collections.Generic.List[object]
    $sum = New-Object System.Collections.Generic.List[object]
    $online = 0; $offline = 0; $crit = 0; $warn = 0; $ign = 0
    foreach ($it in $script:Servers) {
        $d = $script:Data[$it.Name]
        $st = if ($script:AvailStats) { $script:AvailStats[$it.Name.ToLowerInvariant()] } else { $null }
        # CpuUsage = obciążenie CPU w % (nagłówek „CPU [%]” jak „RAM [%]”; „CPU” to w tabeli maszyn liczba vCPU)
        $base = [ordered]@{ Key = $it.Name; Server = $it.Display; Status = ''; Kind = $it.Kind; OS = ''; HvHost = $it.HvHost; UptimeDays = $null; CpuUsage = $null; RAM = $null; MinDiskPct = $null; PatchDays = $null; CveMissing = $null; CveExpl = $null
                            Crit = [int]$d._Crit; Warn = [int]$d._Warn; Availability = (Get-AvailabilityText $it.Name); LastOk = $(if ($st) { $st.LastOk } else { '' }); ScanSec = $null; Scanned = $d.ScannedAt; Flag = '' }
        # serwer bez danych (nowy, bez migawek albo skan przerwany) też ma wiersz – tabela i raport obejmują całą listę
        if (-not $d) { $base.Status = 'Nie skanowano'; $base.Flag = 'muted'; $sum.Add([pscustomobject]$base); continue }
        foreach ($i in @($(if ($showIgnored) { $d._Ignored } else { $d._Issues }))) { if ($i) { $all.Add($i) } }
        $crit += [int]$d._Crit; $warn += [int]$d._Warn; $ign += @($d._Ignored).Count
        if ($d.PSObject.Properties['Unsupported'] -and $d.Unsupported) {
            $base.Status = 'Pominięty'; $base.Flag = 'muted'; $base.OS = "$($d.Unsupported)"
        } elseif ($d.Offline) {
            $offline++
            $s = Get-DataSystem $d
            $base.Status = 'Brak połączenia'; $base.Flag = $(if ($d._Crit) { 'crit' } else { 'warn' })
            $base.OS = $(if ($d.PSObject.Properties['Diag'] -and $d.Diag) { "$($d.Diag.Cause)" } else { Get-ShortText $d.Error 120 })
            if ($s -and -not $base.HvHost -and $s.PSObject.Properties['HvHost'] -and $s.HvHost) { $base.HvHost = Get-DisplayName "$($s.HvHost)" }
        } else {
            $online++
            $s = $d.System
            $base.Status = 'OK'; $base.OS = "$($s.OS)" -replace '^Microsoft ', ''
            $base.UptimeDays = $s.UptimeDays; $base.CpuUsage = $s.CpuLoad; $base.RAM = $s.RamUsedPct
            $base.MinDiskPct = (@($d.Disks) | Where-Object { $_ } | Measure-Object FreePct -Minimum).Minimum
            $base.PatchDays = $(if ($s.LastHotfixDays -ge 0) { $s.LastHotfixDays } else { $null })
            $cs = $d.PSObject.Properties['_CveSum'].Value
            if ($cs -and $cs.State -eq 'Ok') { $base.CveMissing = [int]$cs.Missing; $base.CveExpl = [int]$cs.Expl }
            $base.ScanSec = $d.DurationSec
            $base.Flag = $(if ($d._Crit) { 'crit' } elseif ($d._Warn) { 'warn' } else { '' })
        }
        $sum.Add([pscustomobject]$base)
    }
    if (-not $showIgnored) {
        foreach ($i in @($script:ClusterIssues)) { if ($i) { $all.Add($i); if ($i.Rank -eq 0) { $crit++ } elseif ($i.Rank -eq 1) { $warn++ } } }
        $sc = Get-StationClockIssue
        if ($sc -and -not (Test-IssueIgnored '(stacja)' $sc.IssueKey)) { $all.Add($sc); $warn++ }
        $sn = $script:StationNetIssue
        if ($sn -and -not (Test-IssueIgnored '(stacja)' $sn.IssueKey)) { $all.Add($sn); $crit++ }
        $ci = $script:CveIssue
        if ($Config.CveCheck -and $ci -and -not (Test-IssueIgnored '(stacja)' $ci.IssueKey)) { $all.Add($ci); if ($ci.Rank -eq 0) { $crit++ } elseif ($ci.Rank -eq 1) { $warn++ } }
    }
    $hosts = 0; $vmRun = 0; $vmAll = 0
    foreach ($d in $script:Data.Values) { if ($d -and -not $d.Offline -and $d.PSObject.Properties['System'] -and $d.System -and $d.System.IsHyperV) { $hosts++; $vmRun += [int]$d.System.HvVmRunning; $vmAll += [int]$d.System.HvVmTotal } }
    @{
        Issues  = (Get-SortedRows ([object[]]$all.ToArray()) @(@{ Path = 'Rank'; Desc = $false }, @{ Path = 'Server'; Desc = $false }))
        Servers = (Get-SortedRows ([object[]]$sum.ToArray()) @(@{ Path = 'Crit'; Desc = $true }, @{ Path = 'Warn'; Desc = $true }, @{ Path = 'Server'; Desc = $false }))
        Online = $online; Offline = $offline; Crit = $crit; Warn = $warn; Ignored = $ign; Hosts = $hosts; VmRun = $vmRun; VmAll = $vmAll
    }
}
$script:Headers['ServerList'] = 'Serwery'   # zgrupowane problemy: lista serwerów (panel szczegółów, eksport CSV)
function Group-IssueRows($Issues) {
    # „Grupuj”: jeden wiersz na rodzaj problemu (ten sam poziom i IssueKey – liczby zastąpione '#') z liczbą i listą serwerów
    $g = [ordered]@{}
    foreach ($i in @($Issues)) {
        if (-not $i) { continue }
        $k = "$($i.Rank)|$($i.IssueKey)"
        if (-not $g.Contains($k)) { $g[$k] = New-Object System.Collections.Generic.List[object] }
        $g[$k].Add($i)
    }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($k in $g.Keys) {
        $l = $g[$k]; $f = $l[0]
        $seen = @{}; $same = $true
        foreach ($x in $l) { $seen["$($x.Server)"] = 1; if ("$($x.Message)" -ne "$($f.Message)") { $same = $false } }
        $srv = [string[]]@($seen.Keys); [Array]::Sort($srv, [StringComparer]::OrdinalIgnoreCase); $n = $srv.Count   # liczba serwerów (kilka problemów z tym kluczem na jednym serwerze to jeden serwer)
        # różne liczby w treści (dni, procenty) – opis z klucza problemu, z '#' w miejscu liczb
        $msg = if ($same) { "$($f.Message)" } else { ("$($f.IssueKey)" -split '\|', 3)[-1] }
        $rows.Add([pscustomobject]@{ Severity = $f.Severity; Server = "$n × $(Join-Short $srv 3)"; Category = $f.Category; Message = $msg; ServerList = ($srv -join ', ')
            ServerKey = $(if ($n -eq 1) { $f.ServerKey } else { '' }); Section = $f.Section; Rank = $f.Rank; SevColor = $f.SevColor; SevBg = $f.SevBg; Flag = $f.Flag; IssueKey = $f.IssueKey; Ignored = $f.Ignored
            _Count = $n; _Items = [object[]]$l.ToArray(); _Search = ("$($srv -join ' ') $($f.Category) $msg $($f.Message)").ToLowerInvariant() })
    }
    Get-SortedRows ([object[]]$rows.ToArray()) @(@{ Path = 'Rank'; Desc = $false }, @{ Path = '_Count'; Desc = $true }, @{ Path = 'Message'; Desc = $false })
}
function Show-IssueGroup($Row) {
    # dwuklik / menu na zgrupowanym problemie: pojedyncze problemy, filtr po najdłuższym fragmencie opisu bez liczb
    $part = @("$($Row.Message)" -split '#' | ForEach-Object { $_.Trim() } | Sort-Object Length -Descending)[0]
    $ui.chkGroup.IsChecked = $false
    $ui.txtIssueFilter.Text = "$part".ToLowerInvariant()
    Update-Overview
}
function Update-Overview {
    $showIgnored = [bool]$ui.chkIgnored.IsChecked
    $grouped = [bool]$ui.chkGroup.IsChecked
    $o = Get-OverviewData $showIgnored
    $script:AllIssues = $o.Issues
    $rows = $script:AllIssues
    if ($grouped) { $rows = Group-IssueRows $o.Issues }
    # zaznaczenie i przewinięcie przetrwają odświeżenie w trakcie skanu; widok zgrupowany ma osobne sortowanie
    Set-GridRows $ui.gridIssues $(if ($grouped) { 'issues:group' } else { 'issues' }) $rows -Keep -Filter { Update-IssueFilter }
    $dt = Format-RowDetail $ui.gridIssues.SelectedItem
    if ($ui.dIssueDetail.Text -ne $dt) { $ui.dIssueDetail.Text = $dt }
    $ui.txtIssuesTitle.Text = "$(if ($showIgnored) { 'Wyciszone problemy' } else { 'Wykryte problemy' })$(if ($grouped) { ' – zgrupowane' })"
    $ui.chkIgnored.Content = if ($o.Ignored) { "Wyciszone ($($o.Ignored))" } else { 'Wyciszone' }
    Set-GridRows $ui.gridServers 'servers' $o.Servers -Keep -NewColumns
    $ui.tTotal.Text   = "$($script:Servers.Count)"
    $ui.tOnline.Text  = "$($o.Online)"
    $ui.tOffline.Text = "$($o.Offline)"
    $ui.tOffline.Foreground = Brush $(if ($o.Offline) { '#FF7A86' } else { '#E4E8EF' })
    $ui.tCrit.Text    = "$($o.Crit)"
    $ui.tWarn.Text    = "$($o.Warn)"
    $ui.tHv.Text = if ($o.Hosts) { "$($o.Hosts) / $($o.VmRun)" } else { '0' }
    $ui.tileHv.ToolTip = "Hosty Hyper-V: $($o.Hosts), maszyny działające: $($o.VmRun) z $($o.VmAll) – kliknij, aby otworzyć widok Hyper-V"
}
function Update-IssueFilter {
    if ($null -eq $ui.gridIssues.ItemsSource) { return }
    $view = [System.Windows.Data.CollectionViewSource]::GetDefaultView($ui.gridIssues.ItemsSource)
    if (-not $view) { return }
    $t = $ui.txtIssueFilter.Text.Trim().ToLowerInvariant()
    $rank = if ($ui.rbSevCrit.IsChecked) { 0 } elseif ($ui.rbSevWarn.IsChecked) { 1 } elseif ($ui.rbSevInfo.IsChecked) { 2 } else { -1 }
    if (-not $t -and $rank -lt 0) { $view.Filter = $null }
    else {
        $view.Filter = [Predicate[object]]({
            param($o)
            if ($rank -ge 0 -and $o.Rank -ne $rank) { return $false }
            if ($t) { return "$($o._Search)".Contains($t) }
            $true
        }.GetNewClosure())
    }
    $ui.txtIssuesCount.Text = "$($view.Count) z $(@($ui.gridIssues.ItemsSource).Count)"   # Count widoku (po filtrze) bez kopiowania wierszy do tablicy
}
#endregion

#region ── Widok Hyper-V (wszystkie hosty i maszyny) ────────────────────────────
function Get-ServerByGuest([hashtable]$ByDisplay, $Row, [hashtable]$ByVm, [string]$HostDisplay) {
    # jak Find-VmForServer: najpierw identyfikator i nazwa VM z danych gościa (działa też dla wyłączonej maszyny bez KVP), potem nazwa gościa z KVP albo nazwa VM
    if ($ByVm) {
        $id = "$($Row.PSObject.Properties['Id'].Value)"
        if ($id -and $ByVm.ContainsKey($id)) { return $ByVm[$id] }
        $nk = "$HostDisplay|$("$($Row.Name)".ToUpperInvariant())"
        if ($ByVm.ContainsKey($nk)) { return $ByVm[$nk] }
    }
    $g = "$($Row.PSObject.Properties['GuestFQDN'].Value)"; $it = $null
    if ($g) { $it = $ByDisplay[(Get-DisplayName $g)] }
    if (-not $it) { $it = $ByDisplay["$($Row.Name)".ToUpperInvariant()] }
    # serwer fizyczny albo na innej platformie (VMware, KVM…) nie jest tą maszyną – zgodność nazwy jest przypadkowa (jak w Find-VmForServer)
    if ($it) { $gs = Get-DataSystem $script:Data[$it.Name]; if ($gs -and -not "$($gs.PSObject.Properties['HvVmId'].Value)" -and $gs.PSObject.Properties['Hypervisor'] -and "$($gs.Hypervisor)" -ne 'Hyper-V') { return $null } }
    $it
}
function Get-HardwareSummary($D) {
    # Skrót sprzętu (kolumna „Sprzęt” hostów Hyper-V): model · procesory (rdzenie fizyczne) · RAM, np. Dell PowerEdge R750 · 2×Xeon Gold 6338 (64 rdz.) · 512 GB
    $s = Get-DataSystem $D
    if (-not $s) { return '' }
    $hw = @(Get-DataHardware $D)
    $mf = (Get-HwValue $hw 'Komputer' 'Producent') -replace '^Hewlett[- ]Packard Enterprise$', 'HPE' -replace '^Hewlett-Packard$', 'HP' -replace ',?\s+(Inc\.?|Corporation|Corp\.?|Co\.,?\s*Ltd\.?|Ltd\.?|GmbH|LLC)$', ''
    $md = Get-HwValue $hw 'Komputer' 'Model'
    $model = if (-not $md) { "$($s.Model)" -replace '^Dell Inc\.', 'Dell' } elseif ($mf -and -not $md.StartsWith($mf, [StringComparison]::OrdinalIgnoreCase)) { "$mf $md" } else { $md }
    $cn = ("$($s.CPUName)" -replace '\((R|TM)\)', '' -replace '\s*@\s*[\d.]+\s*GHz\s*$', '' -replace '\s+CPU\b', '' -replace '\s+\d+-Core Processor$', '' -replace '^(Intel|AMD)\s+', '' -replace '\s+', ' ').Trim()
    $n = [int]$s.PSObject.Properties['CpuSockets'].Value; $c = [int]$s.PSObject.Properties['CpuCores'].Value
    $cpu = if ($n -gt 1) { "$n×$cn" } else { $cn }
    if ($c) { $cpu += " ($c rdz.)" }
    $ram = if ((Get-HwValue $hw 'Pamięć' 'Razem') -match '^(\d+(?:\.\d+)?) GB') { $Matches[1] } else { [math]::Round([double]$s.RamGB) }
    (@($model.Trim(), $cpu, "$ram GB") | Where-Object { $_ }) -join ' · '
}
function Get-GuestMaps {
    # Serwery z listy według nazwy krótkiej i według maszyny z danych gościa (Get-ServerByGuest) – widok Hyper-V i raport infrastruktury
    $byDisplay = @{}; $byVm = @{}
    foreach ($it in $script:Servers) {
        if (-not $byDisplay.ContainsKey($it.Display)) { $byDisplay[$it.Display] = $it }
        # maszyna gościa wg jego danych (także ostatnich udanych – serwer offline): identyfikator VM, a w starszych danych host + nazwa VM
        $gs = Get-DataSystem $script:Data[$it.Name]
        if (-not $gs) { continue }
        if ($gs.PSObject.Properties['HvVmId'] -and $gs.HvVmId) { if (-not $byVm.ContainsKey("$($gs.HvVmId)")) { $byVm["$($gs.HvVmId)"] = $it } }
        elseif ($gs.PSObject.Properties['HvVmName'] -and $gs.HvVmName -and $gs.PSObject.Properties['HvHost'] -and $gs.HvHost) { $nk = "$(Get-DisplayName "$($gs.HvHost)")|$("$($gs.HvVmName)".ToUpperInvariant())"; if (-not $byVm.ContainsKey($nk)) { $byVm[$nk] = $it } }
    }
    @{ ByDisplay = $byDisplay; ByVm = $byVm }
}
function Get-VmData {
    if (-not $script:VmIndex) { Update-VmIndex }
    $gm = Get-GuestMaps; $byDisplay = $gm.ByDisplay; $byVm = $gm.ByVm
    # Hosty
    $hosts = New-Object System.Collections.Generic.List[object]
    $oldCp = 0; $cpuSum = 0; $ramSum = 0.0; $run = 0; $tot = 0
    foreach ($it in $script:Servers) {
        $d = $script:Data[$it.Name]
        if (-not $d -or $d.Offline -or -not $d.PSObject.Properties['System'] -or -not $d.System -or -not $d.System.IsHyperV) { continue }
        $s = $d.System
        $lp = [int]$s.HvLogicalCpus; $vr = [int]$s.HvVcpuRunning; $ram = [double]$s.RamGB; $as = [double]$s.HvRamAssignedGB
        $ratio = if ($lp) { [math]::Round($vr / $lp, 2) } else { $null }
        $pct = if ($ram) { [math]::Round($as / $ram * 100) } else { $null }
        $cp = @($d.Checkpoints | Where-Object { $_ -and "$($_.Type)" -notlike '*Replica' -and [double]$_.AgeDays -gt $Config.CheckpointWarnDays }).Count   # jak w analizie
        $oldCp += $cp; $cpuSum += $vr; $ramSum += $as; $run += [int]$s.HvVmRunning; $tot += [int]$s.HvVmTotal
        $flag = if ($d._Crit) { 'crit' } elseif (($ratio -and $ratio -gt $Config.VcpuRatioWarn) -or ($pct -and $pct -ge $Config.HostRamWarnPct)) { 'warn' } else { '' }
        $hosts.Add([pscustomobject]@{
            Key = $it.Name; Host = $it.Display; HvCluster = $(if ($s.PSObject.Properties['HvCluster']) { "$($s.HvCluster)" } else { '' })
            # współczynnik na początku i zawsze z 2 miejscami po kropce – sortowanie tekstu porównuje liczby po kolei (2.50 > 2.25, 3.00 > 2.50)
            Vms = "$($s.HvVmRunning) / $($s.HvVmTotal)"; VCpuRatio = $(if ($ratio) { "$($ratio.ToString('0.00', [Globalization.CultureInfo]::InvariantCulture)) : 1 ($vr / $lp)" } else { '' }); RamPct = $pct
            HvRamAssignedGB = $as; RamGB = $ram; Checkpoints = $cp; Crit = [int]$d._Crit; Warn = [int]$d._Warn; Scanned = $d.ScannedAt; HwSummary = (Get-HardwareSummary $d); Flag = $flag
        })
    }
    # Maszyny
    $vms = New-Object System.Collections.Generic.List[object]
    $linux = 0
    foreach ($e in @($script:VmIndex.All)) {
        $r = $e.Row
        $lin = "$($r.PSObject.Properties['Linux'].Value)" -eq 'Tak'
        $rpl = "$($r.PSObject.Properties['ReplicationMode'].Value)" -match 'Replica'
        if ($lin) { $linux++ }
        $srv = if ($rpl) { $null } else { Get-ServerByGuest $byDisplay $r $byVm $e.HostDisplay }
        $gst = if ($rpl) { 'replika (Hyper-V Replica)' } elseif ($lin) { 'Linux – nie skanujemy' } elseif (-not $srv) { '' } else { switch ($srv.Status) { 'ok' { "OK$(if ($srv.Crit) { ", krytyczne: $($srv.Crit)" } elseif ($srv.Warn) { ", ostrzeżenia: $($srv.Warn)" })" } 'offline' { 'Brak połączenia' } 'skipped' { 'Pominięty' } default { 'Nieskanowany' } } }
        $flag = "$($r.Flag)"
        if (-not $flag -and $srv -and $srv.Status -eq 'offline' -and "$($r.State)" -eq 'Running') { $flag = 'warn' }
        $vms.Add([pscustomobject]@{
            Host = $e.HostDisplay; VM = $r.Name; State = "$($r.State)"; Heartbeat = "$($r.Heartbeat)"; UptimeDays = $r.UptimeDays; CPU = $r.CPU; MemGB = $r.MemGB
            DynamicMem = $r.DynamicMem; Gen = $r.Gen; Version = "$($r.Version)"; Replication = "$($r.Replication)"; Checkpoints = $r.PSObject.Properties['Checkpoints'].Value
            DisksGB = $r.DisksGB; GuestOS = "$($r.PSObject.Properties['GuestOS'].Value)"; GuestFQDN = "$($r.PSObject.Properties['GuestFQDN'].Value)"; GuestIP = "$($r.PSObject.Properties['GuestIP'].Value)"
            OnList = $(if ($srv) { 'Tak' } else { '' }); GuestStatus = $gst; Flag = $(if (($lin -or $rpl) -and -not $flag) { 'muted' } else { $flag })
            _HostKey = $e.Host; _ServerKey = $(if ($srv) { $srv.Name } else { '' }); _Linux = ($lin -or $rpl)
            _Search = ("$($e.HostDisplay) $($r.Name) $($r.State) $($r.PSObject.Properties['GuestOS'].Value) $($r.PSObject.Properties['GuestFQDN'].Value) $($r.PSObject.Properties['GuestIP'].Value) $gst").ToLowerInvariant()
        })
    }
    @{ Hosts = [object[]]$hosts.ToArray(); Vms = (Get-SortedRows ([object[]]$vms.ToArray()) @(@{ Path = 'Host'; Desc = $false }, @{ Path = 'VM'; Desc = $false })); Run = $run; Total = $tot; Cpu = $cpuSum; Ram = $ramSum; OldCheckpoints = $oldCp; Linux = $linux }
}
function Update-VmView {
    $v = Get-VmData
    # odświeżenie w trakcie skanu zachowuje zaznaczenie, przewinięcie i ręcznie zmienione szerokości kolumn
    Set-GridRows $ui.gridHosts 'vmhosts' $v.Hosts -Keep -NewColumns
    Set-GridRows $ui.gridVms 'vms' $v.Vms -Keep -NewColumns -Filter { Update-VmFilter }
    $ui.vHosts.Text = "$(@($v.Hosts).Count)"
    $ui.vVms.Text = "$($v.Run) / $($v.Total)"
    $ui.vCpu.Text = "$($v.Cpu)"
    $ui.vRam.Text = "$([math]::Round($v.Ram))"
    $ui.vCheckpoints.Text = "$($v.OldCheckpoints)"
    $ui.vLinux.Text = "$($v.Linux)"
}
function Update-VmFilter {
    if ($null -eq $ui.gridVms.ItemsSource) { return }
    $view = [System.Windows.Data.CollectionViewSource]::GetDefaultView($ui.gridVms.ItemsSource)
    if (-not $view) { return }
    $t = $ui.txtVmFilter.Text.Trim().ToLowerInvariant()
    $mode = if ($ui.vfRunning.IsChecked) { 'run' } elseif ($ui.vfOff.IsChecked) { 'off' } elseif ($ui.vfProblems.IsChecked) { 'prob' } elseif ($ui.vfNotListed.IsChecked) { 'nl' } else { '' }
    if (-not $t -and -not $mode) { $view.Filter = $null }
    else {
        $view.Filter = [Predicate[object]]({
            param($o)
            switch ($mode) {
                'run'  { if ($o.State -ne 'Running') { return $false } }
                'off'  { if ($o.State -eq 'Running') { return $false } }
                'prob' { if ($o.Flag -notin 'warn', 'crit') { return $false } }
                'nl'   { if ($o.OnList -or $o._Linux) { return $false } }
            }
            if ($t) { return "$($o._Search)".Contains($t) }
            $true
        }.GetNewClosure())
    }
    $ui.txtVmCount.Text = "$(@($view).Count) z $(@($ui.gridVms.ItemsSource).Count)"
}
function Add-VmsToList {
    # Maszyny Windows spoza listy (zaznaczone albo – po wyraźnym pytaniu – wszystkie widoczne) → lista serwerów; Linux pomijany
    $sel = @($ui.gridVms.SelectedItems)
    $visible = -not $sel.Count
    if ($visible) { $sel = @([System.Windows.Data.CollectionViewSource]::GetDefaultView($ui.gridVms.ItemsSource)) }
    $cand = @($sel | Where-Object { $_ -and -not $_.OnList -and -not $_._Linux })
    if (-not $cand.Count) { Show-Toast 'Brak maszyn Windows spoza listy wśród wybranych.' 'info'; return }
    $all = @($cand | ForEach-Object { if ($_.GuestFQDN) { $_.GuestFQDN } else { $_.VM } } | Sort-Object -Unique)
    # tylko poprawne nazwy hostów: nazwa VM z Hyper-V bywa opisem („SQL01 - produkcja”), a lista w pliku jest cięta na pierwszej spacji
    $names = @($all | Where-Object { "$_" -match '^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}(\.[A-Za-z0-9_-]{1,63})*$' })
    $bad = @($all | Where-Object { $names -notcontains $_ })
    if (-not $names.Count) { Show-Message "Żadna z wybranych maszyn nie ma poprawnej nazwy hosta (np. nazwa VM z opisem, a nazwa gościa nieznana – maszyna wyłączona): $($bad -join ', ')`n`nDodaj je ręcznie pod właściwą nazwą DNS." 'Dodaj maszyny do listy' 'info'; return }
    $txt = "$(if ($visible) { 'Nie zaznaczono maszyn – dodać do listy serwerów wszystkie widoczne maszyny Windows spoza listy' } else { 'Dodać do listy serwerów zaznaczone maszyny' }) ($($names.Count))?`n`n$($names -join ', ')"
    if ($bad.Count) { $txt += "`n`nPominięte ($($bad.Count)) – to nie jest poprawna nazwa hosta (np. nazwa VM z opisem, a nazwa gościa nieznana); dodaj je ręcznie pod nazwą DNS: $($bad -join ', ')" }
    $dom = "$env:USERDNSDOMAIN".ToLowerInvariant()
    $other = @(if ($dom) { $names | Where-Object { "$_".Contains('.') -and -not "$_".ToLowerInvariant().EndsWith(".$dom") } })
    if ($other.Count) { $txt += "`n`nSpoza domeny $dom ($($other.Count)) – nazwę zgłasza system gościa, sprawdź, czy to właściwe serwery: $($other -join ', ')" }
    $unknown = @($cand | Where-Object { -not $_.GuestOS }).Count
    if ($unknown) { $txt += "`n`nU $unknown maszyn system gościa jest nieznany (np. maszyna wyłączona) – jeśli to Linux, zostanie rozpoznany i pominięty po skanie hosta." }
    if (-not (Confirm-Action -Text $txt -Title 'Dodaj maszyny do listy' -ConfirmText 'Dodaj' -Tone 'info')) { return }
    $n = 0
    foreach ($x in $names) { if (Add-ServerEntry $x) { $n++ } }
    Save-ServerList
    Write-Log "Dodano do listy maszyny wirtualne: $n ($(Join-Short $names 10))" 'OK' 'Lista'
    Show-Toast "Dodano maszyn: $n" 'ok'
    Refresh-ServerList
    Request-UiRefresh -All
}
#endregion

#region ── Widok serwera ────────────────────────────────────────────────────────
function Add-Chip([string]$Text, [string]$Kind = '', [string]$Tip = '') {
    $fg, $bg = switch ($Kind) {
        'warn' { '#FFC46B', '#26FFB547' }
        'crit' { '#FF7A86', '#26FF5C6C' }
        'ok'   { '#5EE3AE', '#2034D399' }
        'info' { '#8CB0FF', '#1E2A44' }
        default { '#C3CAD6', '#1E252F' }
    }
    $b = New-Object System.Windows.Controls.Border
    $b.CornerRadius = New-Object System.Windows.CornerRadius 7
    $b.Padding = New-Object System.Windows.Thickness -ArgumentList 10, 3, 10, 3
    $b.Margin  = New-Object System.Windows.Thickness -ArgumentList 0, 0, 6, 6
    $b.Background = Brush $bg
    if ($Tip) { $b.ToolTip = $Tip }
    $tb = New-Object System.Windows.Controls.TextBlock
    $tb.Text = $Text; $tb.FontSize = 12; $tb.Foreground = Brush $fg
    $b.Child = $tb
    [void]$ui.dChips.Children.Add($b)
}
function Get-MetricColor($v) { if ($v -ge 90) { '#FF5C6C' } elseif ($v -ge 75) { '#FFB547' } else { '#34D399' } }

function Get-StatusFlag([string]$Status) { switch ($Status) { 'Błąd' { 'crit' } 'Krytyczne' { 'crit' } 'Uwaga' { 'warn' } 'Zalecenie' { 'info' } 'Info' { 'info' } default { '' } } }
function Get-DiagnosticsRows([string]$Name, $D) {
    # Sekcja „Diagnoza połączenia”: przyczyna, zalecenie, stan maszyny na hoście Hyper-V i wyniki prób ze stacji
    $dg = $null
    if ($D.PSObject.Properties['_ManualDiag'] -and $D._ManualDiag) { $dg = $D._ManualDiag }
    elseif ($D.PSObject.Properties['Diag'] -and $D.Diag) { $dg = $D.Diag }
    $rows = New-Object System.Collections.Generic.List[object]
    if ($dg) {
        $rows.Add([pscustomobject]@{ Check = 'Przyczyna'; Value = "$($dg.Cause)"; Status = $(if ($D.Offline) { 'Błąd' } else { 'Info' }); Flag = $(if ($D.Offline) { 'crit' } else { 'info' }) })
        if ($dg.Remedy) { $rows.Add([pscustomobject]@{ Check = 'Zalecenie'; Value = "$($dg.Remedy)"; Status = 'Info'; Flag = 'info' }) }
        if ($dg.Notes) { $rows.Add([pscustomobject]@{ Check = 'Uwagi'; Value = "$($dg.Notes)"; Status = 'Uwaga'; Flag = 'warn' }) }
    }
    $vm = Find-VmForServer $Name $D
    if ($vm) {
        $st = "$($vm.Row.State)"
        $rows.Add([pscustomobject]@{ Check = 'Maszyna wirtualna na hoście'; Value = "$($vm.Row.Name) na $($vm.HostDisplay): $(Get-VmStateText $st)$(if ("$($vm.Row.Heartbeat)") { ", heartbeat: $($vm.Row.Heartbeat)" }) (dane z $($vm.ScannedAt))"; Status = $(if ($st -ne 'Running') { 'Uwaga' } else { 'Info' }); Flag = $(if ($st -ne 'Running') { 'warn' } else { 'info' }) })
    } elseif ($D.Offline -and ($lh = Get-LastHvHost $D)) {
        # maszyny nie ma w danych żadnego dostępnego hosta – pokaż host z ostatnich danych gościa i jego stan
        $hk = Find-ServerKey $lh
        $hd = $hk -and (Test-NetworkDown $script:Data[$hk])
        $rows.Add([pscustomobject]@{ Check = 'Host Hyper-V (wg ostatnich danych)'; Value = "$(Get-DisplayName $lh)$(if ($hd) { ' – też nie odpowiada' } elseif ($hk -and $script:Data[$hk] -and $script:Data[$hk].Offline) { ' – skan hosta też się nie udał (przyczyna w szczegółach hosta)' } elseif (-not $hk) { ' – nie ma go na liście serwerów (dodaj go, żeby widzieć stan maszyny)' } else { ' – maszyny nie ma na tym hoście (przeniesiona albo usunięta?)' })"; Status = $(if ($hd) { 'Uwaga' } else { 'Info' }); Flag = $(if ($hd) { 'warn' } else { 'info' }) })
    }
    if ($D.PSObject.Properties['_Last'] -and $D._Last) {
        $ls = $D._Last
        $rows.Add([pscustomobject]@{ Check = 'Ostatnie udane dane'; Value = "$($ls.ScannedAt)$(if ($ls.System) { " – $($ls.System.OS)$(if ($ls.IPv4) { ", $($ls.IPv4)" })" })"; Status = 'Info'; Flag = '' })
    }
    if ($dg) {
        foreach ($c in @($dg.Checks)) { if ($c) { $rows.Add([pscustomobject]@{ Check = "$($c.Check)"; Value = "$($c.PSObject.Properties['Value'].Value)$($c.PSObject.Properties['Result'].Value)"; Status = "$($c.Status)"; Flag = (Get-StatusFlag "$($c.Status)") }) } }
        $rows.Add([pscustomobject]@{ Check = 'Czas diagnozy'; Value = "$($dg.DurationSec) s"; Status = ''; Flag = '' })
    }
    [object[]]$rows.ToArray()
}
function Get-HardwareRows($D, [string]$Name) {
    # Sekcja „Sprzęt i konfiguracja”: dane z serwera, a dla maszyny wirtualnej (za grupą Komputer) przydział zasobów – dla gościa Hyper-V z danych
    # hosta w pamięci (wiersz maszyny z sekcji Hyper-V i jej dyski z sekcji Hyper-V: dyski VM), bez wczytywania migawek z dysku
    $rows = @(foreach ($x in $D.Hardware) { if ($x) { $x } })
    $s = $D.System
    if (-not $s -or -not ($s.PSObject.Properties['IsVirtual'] -and $s.IsVirtual)) { return $rows }
    $add = New-Object System.Collections.Generic.List[object]
    $g = 'Przydział na hoście Hyper-V'
    $row = { param($i, $v, $l) $add.Add([pscustomobject]@{ Group = $g; Item = "$i"; Value = "$v"; Live = "$l"; Flag = '' }) }
    $vm = Find-VmForServer $Name $D
    if ($vm) {
        $r = $vm.Row
        $cl = if ($vm.Cluster) { " (klaster $($vm.Cluster))" } else { '' }
        & $row 'Host' "$($vm.HostDisplay)$cl" "dane hosta z $($vm.ScannedAt)"
        & $row 'Maszyna wirtualna' "$($r.Name)" (Get-VmStateText "$($r.State)")
        & $row 'Generacja i wersja konfiguracji' "generacja $($r.Gen), wersja $($r.Version)" ''
        & $row 'vCPU' "$($r.CPU)" $(if ("$($r.PSObject.Properties['CpuUsage'].Value)" -ne '') { "obciążenie $($r.CpuUsage)%" })
        $dyn = "$($r.DynamicMem)" -eq 'Tak'
        $mn = "$($r.PSObject.Properties['MemMinGB'].Value)"; $mx = "$($r.PSObject.Properties['MemMaxGB'].Value)"
        $mem = if (-not $dyn) { "statyczna, $($r.MemStartupGB) GB" } elseif ($mn -and $mx) { "dynamiczna, startowa $($r.MemStartupGB) GB, zakres $mn–$mx GB" } else { "dynamiczna, startowa $($r.MemStartupGB) GB$(if ($mx) { ", maks. $mx GB" })" }
        & $row 'RAM' $mem "przydzielona $($r.MemGB) GB$(if ($dyn -and "$($r.PSObject.Properties['MemDemandGB'].Value)" -ne '') { ", zapotrzebowanie $($r.MemDemandGB) GB" })"
        # dyski z sekcji Hyper-V: dyski VM hosta (bez dysków pass-through i na udziałach SMB, których host nie odczytuje); po samym wierszu maszyny – łączny rozmiar
        $hd = $script:Data[$vm.Host]
        $vd = @(if ($hd -and $hd.PSObject.Properties['VMStorage']) { foreach ($x in @($hd.VMStorage)) { if ($x -and "$($x.VM)" -eq "$($r.Name)") { $x } } })
        # rozmiar maksymalny bywa nieznany (dysk na udziale SMB, plik VHD nieczytelny dla hosta) – suma tylko znanych, bez „maks.”, gdy żaden nie jest znany
        $max = 0.0; $nk = 0; foreach ($x in $vd) { if ("$($x.MaxGB)" -ne '') { $max += [double]$x.MaxGB } else { $nk++ } }
        $used = if ("$($r.DisksGB)" -ne '') { "zajęte na hoście $($r.DisksGB) GB (z checkpointami)" } else { '' }
        & $row 'Dyski wirtualne (razem)' $(if ($vd.Count) { "liczba: $($vd.Count)$(if ($nk -lt $vd.Count) { ", maks. $([math]::Round($max, 1)) GB" })$(if ($nk) { " (rozmiar nieznany: $nk)" })" } else { 'szczegóły dysków niedostępne w danych hosta' }) $used
        $tp = @{ Dynamic = 'dynamiczny'; Fixed = 'stały'; Differencing = 'różnicowy' }
        $i = 0
        foreach ($x in $vd) { $i++; & $row "Dysk wirtualny $i" ((@("$($x.Disk)", $(if ($tp.ContainsKey("$($x.Type)")) { $tp["$($x.Type)"] } else { "$($x.Type)" }), $(if ("$($x.MaxGB)" -ne '') { "maks. $($x.MaxGB) GB" })) | Where-Object { $_ }) -join ' · ') ((@($(if ("$($x.CurrentGB)" -ne '') { "obecnie $($x.CurrentGB) GB" }), $(if ("$($x.VolumeFreeGB)" -ne '') { "wolne na wolumenie $($x.VolumeFreeGB) GB" })) | Where-Object { $_ }) -join ', ') }
    } elseif ("$($s.PSObject.Properties['Hypervisor'].Value)" -eq 'Hyper-V') {
        $hn = "$($s.PSObject.Properties['HvHost'].Value)"; $hk = Find-ServerKey $hn
        $hd = if ($hk) { $script:Data[$hk] } else { $null }
        # indeks maszyn odświeża się po wczytaniu wyników i po skanie (Complete-Load, Complete-Scan) – wcześniej brak maszyny nie jest rozstrzygający
        $why = if (-not $hn) { 'host nieznany – brak danych usług integracji w systemie gościa' } elseif (-not $hk) { 'hosta nie ma na liście serwerów – dodaj go, żeby widzieć przydział zasobów' } elseif (-not $hd -or $hd.Offline) { 'brak aktualnych danych hosta (nie skanowano albo brak połączenia)' } elseif (@($hd.PSObject.Properties['Skipped'].Value) -contains 'HyperV' -or @($hd.PSObject.Properties['Failed'].Value) -contains 'HyperV') { 'w skanie hosta sekcja „Hyper-V: maszyny” była pominięta albo nie udało się jej zebrać' } elseif (-not $script:VmIndex -or (Get-Operation 'Load') -or (Get-Operation 'Scan')) { 'dane hostów są jeszcze uzupełniane (wczytywanie wyników albo skan w toku) – przydział pojawi się po zakończeniu' } else { 'maszyny nie ma w danych hosta (przeniesiona albo usunięta?)' }
        & $row 'Host' $(if ($hn) { Get-DisplayName $hn } else { 'nieznany' }) $why
    } else {
        $g = 'Przydział zasobów'
        & $row 'Źródło danych' "maszyna wirtualna $($s.Hypervisor): procesory, pamięć i dyski widziane z systemu gościa" 'program nie odczytuje konfiguracji hosta tej platformy'
    }
    @(foreach ($x in $rows) { if ("$($x.Group)" -eq 'Komputer') { $x } }) + [object[]]$add.ToArray() + @(foreach ($x in $rows) { if ("$($x.Group)" -ne 'Komputer') { $x } })
}
function Get-SectionRows($D, [string]$Key, [string]$Name = $script:CurrentServer) {
    switch ($Key) {
        'Issues' {
            # aktywne problemy, a na końcu wyciszone (wyszarzone) – prawy klik przywraca
            @(foreach ($i in @($D._Issues) + @($D._Ignored)) {
                if (-not $i) { continue }
                [pscustomobject]@{ Severity = $(if ($i.Ignored) { "$($i.Severity) (wyciszony)" } else { $i.Severity }); Category = $i.Category; Message = $i.Message; Flag = $(if ($i.Ignored) { 'muted' } else { $i.Flag }); _Issue = $i }
            })
        }
        # pętle foreach zamiast potoków Where-Object – sekcje liczone przy każdym otwarciu serwera mają tysiące wierszy
        'Changes'     { @(foreach ($x in $D._Changes) { if ($x) { $x } }) }
        'Diagnostics' { @(Get-DiagnosticsRows $Name $D) }
        'History'     { @(Get-AvailabilityHistory $Name) }
        'HvHost'      { @(foreach ($x in $D._HvHost) { if ($x) { $x } }) }
        'Cve'         { @(Get-CveRows $D) }
        'Hardware'    { @(Get-HardwareRows $D $Name) }
        'System'  {
            if ($D.System) {
                foreach ($p in $D.System.PSObject.Properties) {
                    $v = if ($p.Value -is [bool]) { if ($p.Value) { 'Tak' } else { 'Nie' } } elseif ($p.Name -eq 'HotFixIds') { "$(@("$($p.Value)" -split ',' | Where-Object { $_ }).Count) poprawek" } elseif ($p.Value -is [array]) { @($p.Value) -join ', ' } else { "$($p.Value)" }
                    $f = if (($p.Name -eq 'PendingReboot' -and $p.Value) -or ($p.Name -eq 'UptimeDays' -and $p.Value -gt $Config.UptimeWarnDays) -or
                             ($p.Name -eq 'LastHotfixDays' -and $p.Value -gt $Config.PatchWarnDays) -or
                             ($p.Name -eq 'CommitUsedPct' -and "$($p.Value)" -ne '' -and $p.Value -ge $Config.CommitWarnPct) -or
                             ($p.Name -eq 'ResourceExhaustion' -and $p.Value -gt 0) -or
                             ($p.Name -eq 'TimeOffsetSec' -and "$($p.Value)" -ne '' -and [math]::Abs([double]$p.Value - $script:StationOffset) -ge $Config.TimeSkewWarnSec)) { 'warn' } else { '' }
                    [pscustomobject]@{ Property = (Get-Header $p.Name); Value = $v; Flag = $f }
                }
            }
        }
        default {
            $rows = @(foreach ($x in $D.$Key) { if ($null -ne $x) { $x } })
            # lekka kopia danych: z dużych sekcji zostały tylko wiersze oznaczone
            if (-not $rows.Count -and $D.PSObject.Properties['_Slim'] -and $D._Flagged -and $D._Flagged.ContainsKey($Key)) { $rows = @($D._Flagged[$Key]) }
            $rows
        }
    }
}
function Test-SectionShown($D, [string]$Key) {
    if ($D.PSObject.Properties['Unsupported'] -and $D.Unsupported) { return ($Key -in 'Issues', 'History') }
    if ($D.Offline) { return ($Key -in 'Issues', 'Diagnostics', 'History') }
    if ($Key -eq 'Diagnostics') { return [bool]($D.PSObject.Properties['_ManualDiag'] -and $D._ManualDiag) }
    if ($Key -eq 'Cve') { return [bool]($D.PSObject.Properties['_CveSum'] -and $D._CveSum -and $D._CveSum.State -eq 'Ok' -and $D._CveSum.Missing) }
    if (@($D.Skipped) -contains $Key) { return $false }                     # pominięta w ustawieniach skanu
    if ($Key -in 'HyperV', 'Checkpoints', 'VMStorage', 'HvHost' -and -not $D.System.IsHyperV) { return $false }
    if ($Key -eq 'LocalUsers' -and $D.System.IsDC) { return $false }
    if ($Key -eq 'DomainController' -and -not $D.System.IsDC) { return $false }
    if ($Key -eq 'ADSecurity' -and -not $D.System.IsDC) { return $false }
    if ($Key -eq 'Cluster' -and -not ($D.System.PSObject.Properties['HvCluster'] -and $D.System.HvCluster) -and -not @($D.PSObject.Properties['Cluster'].Value | Where-Object { $_ }).Count) { return $false }
    # starsze migawki: sekcja tablicowa jest zawsze dodawana przy wczytaniu (pusta), więc o jej istnieniu mówi lista _Present
    if ($Key -in 'Downtime', 'Timings', 'ADSecurity', 'Backup', 'AppRoles', 'Hardware' -and ($D.PSObject.Properties['_Present'] -and @($D._Present) -notcontains $Key)) { return $false }
    if ($Key -in 'Downtime', 'Timings', 'ADSecurity', 'Backup', 'AppRoles', 'Hardware' -and -not $D.PSObject.Properties[$Key]) { return $false }
    if ($Key -in 'Backup', 'AppRoles' -and -not @($D.$Key | Where-Object { $_ }).Count) { return $false }   # brak oprogramowania kopii / ról na serwerze
    $true
}
function Get-WorstFlag($Rows) {
    # jedno przejście bez potoku; pierwszy 'crit' kończy szukanie
    $w = ''
    foreach ($r in $Rows) { switch ("$($r.Flag)") { 'crit' { return 'crit' } 'warn' { $w = 'warn' } 'info' { if (-not $w) { $w = 'info' } } } }
    $w
}

function Show-ServerDetail([string]$Name) {
    $script:CurrentServer = $Name
    $ui.dChips.Children.Clear()
    $item = if ($Name) { Get-ServerItem $Name } else { $null }
    $ui.btnRescan.IsEnabled = [bool]$item -and -not (Get-Operation 'Scan')
    $ui.btnDiag.IsEnabled = [bool]$item
    $d = if ($Name) { $script:Data[$Name] } else { $null }
    $ui.dCpu.Text = '–'; $ui.dRam.Text = '–'; $ui.pCpu.Value = 0; $ui.pRam.Value = 0; $ui.dCrit.Text = '0'; $ui.dWarn.Text = '0'
    $clear = { $ui.lstSections.ItemsSource = $null; $ui.gridDetail.ItemsSource = $null; $ui.gridDetail.Tag = $null; $ui.dSectionTitle.Text = ''; $ui.dSectionCount.Text = ''; $ui.dRowDetail.Text = '' }
    if (-not $item) { $ui.dName.Text = 'Wybierz serwer z listy po lewej'; $ui.dOS.Text = ''; & $clear; return }
    $ui.dName.Text = $item.Display
    if (-not $d) { $ui.dOS.Text = "$Name – jeszcze nie skanowano. Użyj przycisku Skanuj ponownie."; & $clear; return }
    if (-not $d.Offline -and $d.PSObject.Properties['_Slim']) {
        # $script:window – z taktu silnika w pętli okna modalnego $window wskazywałby (zakres dynamiczny) parametr $Window z Invoke-Dialog
        $old = $script:window.Cursor; $script:window.Cursor = [System.Windows.Input.Cursors]::Wait
        try { $d = Get-ServerFull $Name } finally { $script:window.Cursor = $old }
    }
    $ui.dCrit.Text = "$($d._Crit)"; $ui.dWarn.Text = "$($d._Warn)"
    $av = if ($script:AvailStats) { $script:AvailStats[$Name.ToLowerInvariant()] } else { $null }
    if ($d.PSObject.Properties['Unsupported'] -and $d.Unsupported) {
        $ui.dOS.Text = "$Name – $($d.Unsupported)"
        Add-Chip 'Nie skanujemy' ''
    } elseif ($d.Offline) {
        $ls = Get-DataSystem $d
        $ui.dOS.Text = "$Name – brak połączenia$(if ($ls) { " (ostatnio: $($ls.OS))" })"
        $cause = if ($d.PSObject.Properties['Diag'] -and $d.Diag) { "$($d.Diag.Cause)" } else { Get-ShortText $d.Error 120 }
        Add-Chip "Próba: $($d.ScannedAt)" 'crit'
        Add-Chip (Get-ShortText $cause 90) 'crit' $cause
        if ($av -and $av.FailSince) { Add-Chip "Bez połączenia od $($av.FailSince)" 'warn' }
        if ($av -and $av.LastOk) { Add-Chip "Ostatni udany skan $($av.LastOk)" }
        elseif ($d.PSObject.Properties['_Last'] -and $d._Last) { Add-Chip "Ostatnie dane z $($d._Last.ScannedAt)" }
        $vm = Find-VmForServer $Name $d
        if ($vm) { Add-Chip "VM $($vm.Row.Name) na $($vm.HostDisplay): $(Get-VmStateText "$($vm.Row.State)")" $(if ("$($vm.Row.State)" -ne 'Running') { 'warn' } else { 'info' }) }
        if ($d.PSObject.Properties['Diag'] -and $d.Diag -and $d.Diag.Ip) { Add-Chip "IP $($d.Diag.Ip)" }
    } else {
        $s = $d.System
        $ui.dOS.Text = "$($s.OS), build $($s.Build), $($s.DomainRole) – $($s.FQDN)"
        Add-Chip "Uptime $($s.UptimeDays) dni" $(if ($s.UptimeDays -gt $Config.UptimeWarnDays) { 'warn' } else { '' })
        Add-Chip "Ostatni start $($s.LastBoot)"
        $ip = (@($d.Network) | Where-Object { $_.IPv4 } | Select-Object -First 1).IPv4
        if ($ip) { Add-Chip "IP $ip" }
        if ($s.LastHotfixDays -ge 0) { Add-Chip "Aktualizacja $($s.LastHotfixDays) dni temu" $(if ($s.LastHotfixDays -gt $Config.PatchWarnDays) { 'warn' } else { 'ok' }) }
        $cs = $d.PSObject.Properties['_CveSum'].Value
        if ($cs -and $cs.State -eq 'Ok') {
            Add-Chip $(if ($cs.Missing) { "CVE: brak $($cs.Missing) poprawek$(if ($cs.Expl) { ", wykorzystywane: $($cs.Expl)" })" } else { 'CVE: poprawki aktualne' }) $(if ($cs.Expl) { 'crit' } elseif ($cs.Crit) { 'warn' } elseif ($cs.Missing) { 'info' } else { 'ok' }) "$($cs.Product), dane Microsoft od $($cs.From)$(if ($cs.Method -like 'KB*') { ' – ocena według zainstalowanych KB' } elseif ($cs.Method -eq 'Hotpatch') { ' – według kompilacji Hotpatch' })"
        }
        if ($s.PendingReboot) { Add-Chip 'Wymaga restartu' 'warn' }
        if ($s.IsDC) { Add-Chip 'Kontroler domeny' }
        if ($s.IsHyperV) { Add-Chip "Host Hyper-V, maszyny $(if ($s.PSObject.Properties['HvVmTotal']) { "$($s.HvVmRunning)/$($s.HvVmTotal)" } else { @($d.HyperV).Count })" 'info' }
        if ($s.PSObject.Properties['HvCluster'] -and $s.HvCluster) { Add-Chip "Klaster $($s.HvCluster)" 'info' $s.HvClusterNodes }
        if ($s.PSObject.Properties['HvHost'] -and $s.HvHost) { Add-Chip "VM na $(Get-DisplayName "$($s.HvHost)")" 'info' "Maszyna $($s.HvVmName) na hoście $($s.HvHost)" }
        elseif ($s.PSObject.Properties['Hypervisor'] -and $s.Hypervisor) { Add-Chip "Maszyna wirtualna ($($s.Hypervisor))" 'info' }
        if ($s.AV) { Add-Chip "$($s.AV)" }
        if ($s.PSObject.Properties['TimeOffsetSec'] -and "$($s.TimeOffsetSec)" -ne '') { $o = [math]::Round([double]$s.TimeOffsetSec - $script:StationOffset, 1); Add-Chip "Czas $(if ($o -gt 0) { '+' })$o s" $(if ([math]::Abs($o) -ge $Config.TimeSkewWarnSec) { 'warn' } else { '' }) }
        if (@($d.Skipped | Where-Object { $_ }).Count) { Add-Chip "Pominięte sekcje: $(@($d.Skipped | Where-Object { $_ }).Count)" }
        if (@($d._Ignored).Count) { Add-Chip "Wyciszone problemy: $(@($d._Ignored).Count)" }
        if ($av -and $av.Seen) { Add-Chip "Dostępność 30 dni: $(Get-AvailabilityText $Name)" $(if ($av.Ok -lt $av.Seen) { 'warn' } else { 'ok' }) }
        Add-Chip "$($s.Cores) vCPU, $($s.RamGB) GB RAM"
        Add-Chip "Skan $($d.ScannedAt), $($d.DurationSec) s" '' $(Join-Short (@($d.Timings) | Select-Object -First 5 | ForEach-Object { "$($_.Section) $($_.Sec) s" }) 5)
        $ui.dCpu.Text = "$($s.CpuLoad)%"; $ui.pCpu.Value = [double]$s.CpuLoad; $ui.pCpu.Foreground = Brush (Get-MetricColor $s.CpuLoad)
        $ui.dRam.Text = "$($s.RamUsedPct)%"; $ui.pRam.Value = [double]$s.RamUsedPct; $ui.pRam.Foreground = Brush (Get-MetricColor $s.RamUsedPct)
    }

    $nav = New-Object System.Collections.Generic.List[object]
    foreach ($sec in $script:Sections) {
        if (-not (Test-SectionShown $d $sec.Key)) { continue }
        $rows = @(Get-SectionRows $d $sec.Key $Name)
        $bg, $fg = switch (Get-WorstFlag $rows) {
            'crit'  { '#33FF5C6C', '#FF7A86' }
            'warn'  { '#33FFB547', '#FFC46B' }
            default { '#1CFFFFFF', '#8791A5' }
        }
        $nav.Add([pscustomobject]@{ Key = $sec.Key; Header = $sec.Header; Count = $rows.Count; BadgeBg = $bg; BadgeFg = $fg; Rows = $rows })
    }
    $ui.lstSections.ItemsSource = $nav
    $want = if ($script:PendingSection) { $script:PendingSection } else { $script:CurrentSection }
    $script:PendingSection = $null
    $sel = $nav | Where-Object { $_.Key -eq $want } | Select-Object -First 1
    if (-not $sel) { $sel = $nav[0] }
    $ui.lstSections.SelectedItem = $sel
}

function Show-Section {
    $sel = $ui.lstSections.SelectedItem
    if (-not $sel) { return }
    $script:CurrentSection = $sel.Key
    $ui.dSectionTitle.Text = $sel.Header
    Save-GridWidths $ui.gridDetail   # szerokości kolumn zapamiętane dla sekcji (przed ItemsSource = $null, które usuwa kolumny)
    $ui.gridDetail.ItemsSource = $null
    $ui.gridDetail.Columns.Clear()
    $rows = @($sel.Rows)
    Set-GridRows $ui.gridDetail "detail:$($sel.Key)" $rows   # sortowanie zapamiętane dla tej sekcji (także po zmianie serwera)
    $ui.dRowDetail.Text = ''
    Update-DetailFilter   # licznik pozycji i komunikat o pustej tabeli – z uwzględnieniem filtra
}
function Update-DetailFilter {
    if ($null -eq $ui.gridDetail.ItemsSource) { return }
    $view = [System.Windows.Data.CollectionViewSource]::GetDefaultView($ui.gridDetail.ItemsSource)
    if (-not $view) { return }
    $t = $ui.txtGridFilter.Text.Trim()
    if (-not $t) { $view.Filter = $null; Update-DetailCount $view ''; return }
    $view.Filter = [Predicate[object]]({
        param($o)
        foreach ($p in $o.PSObject.Properties) { if ($p.Name -notlike '_*' -and "$($p.Value)".IndexOf($t, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
        $false
    }.GetNewClosure())
    Update-DetailCount $view $t
}
function Update-DetailCount($View, [string]$Text) {
    # filtr zostaje po zmianie sekcji i serwera – licznik „X z Y” i osobny komunikat, żeby pusta tabela nie wyglądała na pustą sekcję
    $total = @($ui.gridDetail.ItemsSource).Count
    $shown = if ($Text) { @($View).Count } else { $total }
    $ui.dSectionCount.Text = if ($Text) { "$shown z $total pozycji" } else { "$total pozycji" }
    $ui.dEmpty.Text = if ($total) { 'Brak wierszy pasujących do filtra „{0}”' -f $Text } else { 'Brak pozycji w tej sekcji' }
    $ui.dEmpty.Visibility = if ($shown) { 'Collapsed' } else { 'Visible' }
}
function Select-Server([string]$Key, [string]$Section) {
    $item = Get-ServerItem $Key
    if (-not $item) { return }
    $ui.txtServerFilter.Text = ''
    if (-not $ui.sfAll.IsChecked) { $ui.sfAll.IsChecked = $true }
    # filtr listy od razu, nie po opóźnieniu – inaczej serwera spoza starego filtra nie da się zaznaczyć
    $script:FilterPending.Remove('servers'); Update-ServerFilter
    $script:PendingSection = $Section
    $script:Refreshing = $true   # bez obsługi SelectionChanged – szczegóły pokazujemy niżej raz
    try { $ui.lstServers.SelectedItems.Clear(); $ui.lstServers.SelectedItem = $item } finally { $script:Refreshing = $false }
    $ui.lstServers.ScrollIntoView($item)
    if ($ui.rbServer.IsChecked) { Show-ServerDetail $Key } else { $script:CurrentServer = $Key; $ui.rbServer.IsChecked = $true }
}
#endregion

#region ── Silnik operacji w tle (skan, wczytywanie migawek, diagnostyka) ───────
# Pule wątków jak w AD-ManagerDiamond: każdy serwer to osobne zadanie (PowerShell w puli), więc ma własny limit czasu,
# a wynik – razem z zapisem migawki, parsowaniem JSON i diagnostyką niedostępności – przygotowuje wątek tła.
# Wątek okna (timer) tylko odbiera gotowe obiekty, z budżetem czasu na takt, i odświeża widoki co ~1,5 s (rzadziej, gdy odświeżenie jest kosztowne).
#   Remote – skan (do ThrottleLimit naraz), Local – wczytywanie migawek z dysku (kilka wątków),
#   Aux – diagnoza na żądanie i dane CVE (mała osobna pula: nie czekają w kolejce za setkami zadań skanu),
#   Health – weryfikacja stanu (osobna pula: nie czeka za skanem i nie zabiera mu miejsc w puli Remote).
$script:Ops       = New-Object System.Collections.ArrayList
$script:Pools     = @{ Remote = $null; Local = $null; Aux = $null; Health = $null }
$script:Abandoned = New-Object System.Collections.ArrayList
$script:AbandonAfterSec = 15
$script:OpId      = 0
$script:InTick    = $false
$script:UiDirty   = @{ List = $false; Overview = $false; Vms = $false; Detail = $false; Health = $false }
$script:LastUiRefresh = [Diagnostics.Stopwatch]::StartNew()
$script:UiRefreshMs = 1500     # odstęp odświeżania widoków w trakcie operacji – rośnie z kosztem odświeżenia (Invoke-UiRefresh)
$script:CredProbe = $false     # skan z hasłem niesprawdzonym w domenie: 2 serwery naraz, aż któryś przyjmie poświadczenia (Get-EnginePool)
$script:PendingRetry = $null   # zaplanowana ponowna próba po skanie: @{ Targets; State; Due } – start w takcie silnika (Update-Operations)

function New-EnginePool([int]$Max) {
    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    try { $iss.ExecutionPolicy = [Microsoft.PowerShell.ExecutionPolicy]::Bypass } catch { }
    $pool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, [Math]::Max(1, $Max), $iss, $Host)
    $pool.ThreadOptions = [System.Management.Automation.Runspaces.PSThreadOptions]::ReuseThread
    $pool.Open()
    $pool
}
function Get-EnginePool([string]$Kind) {
    $max = switch ($Kind) { 'Local' { [Math]::Max(2, [Math]::Min(6, [Environment]::ProcessorCount)) } 'Aux' { [Math]::Max(2, [Math]::Min(8, [int]$Config.ThrottleLimit)) } 'Health' { [Math]::Max(2, [Math]::Min(50, [int]$Config.ThrottleLimit)) } default { [int]$Config.ThrottleLimit } }
    if ($Kind -eq 'Remote' -and $script:CredProbe) { $max = [Math]::Min($max, 2) }   # ochrona konta (Start-Scan, Complete-CredProbe)
    if ($Kind -eq 'Health' -and $script:Cred -and $script:CredVerified -ne $true) { $max = [Math]::Min($max, 2) }   # to samo dla weryfikacji stanu (Receive-HealthResult)
    # zadanie porzucone (zawieszone wywołanie WinRM/LDAP/DNS) nadal zajmuje miejsce w puli – limit rośnie o ich liczbę (najwyżej dwukrotnie)
    $max += [Math]::Min($max, @($script:Abandoned | Where-Object { $_.Pool -eq $Kind }).Count)
    if (-not $script:Pools[$Kind]) { $script:Pools[$Kind] = New-EnginePool $max }
    else { try { [void]$script:Pools[$Kind].SetMaxRunspaces($max) } catch { } }
    $script:Pools[$Kind]
}
function Get-Operation([string]$Kind) { @($script:Ops | Where-Object { $_.Kind -eq $Kind })[0] }

function Start-Operation {
    <#
        -Items: @(@{ Target; Opt }) – jedno zadanie na element (Opt trafia do wątku jako $Opt)
        -TimeoutSec: limit jednego zadania liczony od chwili, gdy zadanie faktycznie ruszyło (nie od kolejki)
        -OnResult { param($op, $r) } po każdym wyniku, -OnComplete { param($op) } po wszystkich (także po przerwaniu)
    #>
    param([string]$Kind, [string]$Name, [object[]]$Items, [string]$Pool = 'Remote', [int]$TimeoutSec = 0, [int]$TotalTimeoutSec = 0,
          [scriptblock]$OnResult, [scriptblock]$OnComplete, [hashtable]$State = @{})
    $pl = Get-EnginePool $Pool
    $script:OpId++
    $op = @{
        Id = $script:OpId; Kind = $Kind; Name = $Name; Pool = $Pool; Items = New-Object System.Collections.ArrayList; Total = @($Items).Count; Done = 0; Failed = 0
        Cancelled = $false; CancelAt = $null; CancelReason = ''; Started = Get-Date; TimeoutSec = $TimeoutSec; TotalTimeoutSec = $TotalTimeoutSec
        OnResult = $OnResult; OnComplete = $OnComplete; State = $State
        Sync = [hashtable]::Synchronized(@{ Started = [hashtable]::Synchronized(@{}) })
    }
    foreach ($x in @($Items)) {
        $ps = [System.Management.Automation.PowerShell]::Create()
        $ps.RunspacePool = $pl
        [void]$ps.AddScript($script:WorkerScript).AddArgument($Kind).AddArgument($x.Target).AddArgument($x.Opt).AddArgument($op.Sync)
        [void]$op.Items.Add(@{ Target = $x.Target; PS = $ps; Handle = $ps.BeginInvoke(); Finished = $false; Stopping = $false; StopAt = $null; TimedOut = $false })
    }
    if (-not $script:Ops.Count -and -not $script:Headless -and $ui) { $script:IdleStatus = "$($ui.txtStatus.Text)" }
    [void]$script:Ops.Add($op)
    if ($script:EngineTimer) { $script:EngineTimer.Start() }
    Update-StatusBar
    $op
}
function Stop-Operation($Op, [string]$Reason = 'Przerwano') {
    # Zadania, które nie zareagują (np. zablokowane wywołanie WMI), po AbandonAfterSec są porzucane (Update-Operations)
    if ($Op.Cancelled) { return }
    $Op.Cancelled = $true; $Op.CancelAt = Get-Date; $Op.CancelReason = $Reason
    foreach ($it in $Op.Items) { if (-not $it.Finished -and -not $it.Handle.IsCompleted) { try { [void]$it.PS.BeginStop($null, $null) } catch { } } }
    Write-Log "$($Op.Name) – przerywanie: $Reason" 'WARN' $Op.Name
    Update-StatusBar
}
function Stop-AllOperations([string]$Reason = 'Przerwano') {
    # przerwanie anuluje też zaplanowaną ponowną próbę (Complete-Scan)
    if ($script:PendingRetry) { Write-Log "Ponowna próba dla $(@($script:PendingRetry.Targets).Count) serwerów – anulowano: $Reason" 'WARN' 'Skan'; $script:PendingRetry = $null; Update-StatusBar }
    foreach ($op in @($script:Ops)) { Stop-Operation $op $Reason }
}

function Get-ItemResult($Op, $Item) {
    $r = $null; $endErr = ''
    # wyjątek z EndInvoke (np. skrypt wątku się nie kompiluje) nie ginie – najgłębsza przyczyna trafia do opisu błędu
    try { $out = $Item.PS.EndInvoke($Item.Handle); if ($out -and $out.Count) { $r = $out[0] } } catch { $ex = $_.Exception; while ($ex.InnerException) { $ex = $ex.InnerException }; $endErr = "$($ex.Message)" }
    if (-not $r) {
        $msg = if ($Item.TimedOut) { "Przekroczono limit czasu jednego serwera ($($Op.TimeoutSec) s)" } elseif ($Op.Cancelled) { $Op.CancelReason } elseif ($endErr) { $endErr }
               elseif ($Item.PS.Streams.Error.Count) { "$($Item.PS.Streams.Error[0].Exception.Message)" } else { 'Zadanie nie zwróciło wyniku.' }
        $id = if ($Item.TimedOut) { 'SrTimeout' } elseif ($Op.Cancelled) { 'SrCancelled' } else { 'SrNoResult' }
        $st = $Op.Sync.Started[$Item.Target]
        $r = [pscustomobject]@{ Mode = $Op.Kind; Name = $Item.Target; Ok = $false; Data = $null; Prev = $null; Last = $null; Error = $msg; ErrorId = $id; ErrorCode = ''
                                Diag = $null; SnapFile = ''; SnapError = ''; LatestFile = ''; PrevFile = ''; ScannedAt = ''; ReceivedUtc = $null
                                DurationSec = $(if ($st) { [math]::Round(([DateTime]::UtcNow - $st).TotalSeconds, 1) } else { 0 }) }
    }
    try { $Item.PS.Dispose() } catch { }
    $r
}
function Complete-OperationItem($Op, $Item, $Result) {
    $Item.Finished = $true
    $Op.Done++
    if (-not $Result.Ok) { $Op.Failed++ }
    if ($Op.OnResult) {
        try { $null = & $Op.OnResult $Op $Result }
        catch { Write-Log "Błąd obsługi wyniku ($($Result.Name)): $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]" 'ERROR' $Op.Name }
    }
}
function Update-Operations {
    # Takt silnika (wątek okna albo pętla trybu bez okna): odbiór wyników z budżetem czasu, limity czasu, porzucanie zawieszonych zadań
    if ($script:InTick) { return }
    $script:InTick = $true
    $budget = [Diagnostics.Stopwatch]::StartNew()
    try {
        foreach ($a in @($script:Abandoned)) { if ($a.Handle.IsCompleted) { try { [void]$a.PS.EndInvoke($a.Handle) } catch { }; try { $a.PS.Dispose() } catch { }; $script:Abandoned.Remove($a); if ($script:Pools[$a.Pool]) { [void](Get-EnginePool $a.Pool) } } }
        $pr = $script:PendingRetry
        # trwający skan – ponowna próba po nim; serwery usunięte z listy w czasie oczekiwania są pomijane (czas UTC: zmiana czasu nie wydłuża oczekiwania)
        if ($pr -and [DateTime]::UtcNow -ge $pr.Due -and -not (Get-Operation 'Scan')) { $script:PendingRetry = $null; $tg = @($pr.Targets | Where-Object { Get-ServerItem $_ }); if ($tg.Count) { Start-Scan $tg $pr.State } else { Invoke-PendingReanalysis } }
        foreach ($op in @($script:Ops)) {
            if (-not $op.Cancelled -and $op.TotalTimeoutSec -gt 0 -and ((Get-Date) - $op.Started).TotalSeconds -gt $op.TotalTimeoutSec) { Stop-Operation $op "Przekroczono limit czasu całego skanu ($($op.TotalTimeoutSec) s)" }
            $abandon = $op.Cancelled -and $op.CancelAt -and ((Get-Date) - $op.CancelAt).TotalSeconds -ge $script:AbandonAfterSec
            foreach ($it in $op.Items) {
                if ($it.Finished) { continue }
                if ($budget.ElapsedMilliseconds -gt 300) { break }   # reszta wyników w kolejnym takcie – okno ma reagować
                if ($it.Handle.IsCompleted) { Complete-OperationItem $op $it (Get-ItemResult $op $it); continue }
                if ($abandon -or ($it.Stopping -and ((Get-Date) - $it.StopAt).TotalSeconds -ge $script:AbandonAfterSec)) {
                    $st = $op.Sync.Started[$it.Target]
                    # zadanie, które ruszyło, dalej zajmuje miejsce w puli – limit puli rośnie o nie (Get-EnginePool), żeby kolejka nie stała
                    [void]$script:Abandoned.Add(@{ PS = $it.PS; Handle = $it.Handle; Pool = $(if ($st) { $op.Pool } else { '' }) }); if ($st) { [void](Get-EnginePool $op.Pool) }
                    $r = [pscustomobject]@{ Mode = $op.Kind; Name = $it.Target; Ok = $false; Data = $null; Prev = $null; Last = $null
                                            Error = $(if ($it.TimedOut) { "Przekroczono limit czasu jednego serwera ($($op.TimeoutSec) s); zadanie nie odpowiedziało na przerwanie" } else { "$($op.CancelReason) (zadanie porzucone)" })
                                            ErrorId = $(if ($it.TimedOut) { 'SrTimeout' } else { 'SrCancelled' }); ErrorCode = ''; Diag = $null; SnapFile = ''; SnapError = ''; LatestFile = ''; PrevFile = ''; ScannedAt = ''; ReceivedUtc = $null
                                            DurationSec = $(if ($st) { [math]::Round(([DateTime]::UtcNow - $st).TotalSeconds, 1) } else { 0 }) }
                    Complete-OperationItem $op $it $r
                    continue
                }
                if ($op.TimeoutSec -gt 0 -and -not $it.Stopping) {
                    $st = $op.Sync.Started[$it.Target]
                    if ($st -and ([DateTime]::UtcNow - $st).TotalSeconds -gt $op.TimeoutSec) {
                        $it.Stopping = $true; $it.TimedOut = $true; $it.StopAt = Get-Date
                        try { [void]$it.PS.BeginStop($null, $null) } catch { }
                    }
                }
            }
            if ($op.Done -ge $op.Total) {
                [void]$script:Ops.Remove($op)
                if (-not $script:Ops.Count) { Update-StatusBar }   # komunikat sprzed operacji, zanim OnComplete uruchomi kolejną (Start-Operation zapamiętuje pasek)
                if ($op.OnComplete) {
                    try { $null = & $op.OnComplete $op }
                    catch { Write-Log "Błąd po zakończeniu operacji: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]" 'ERROR' $op.Name }
                }
            }
        }
    }
    catch { Write-Log "Błąd silnika operacji: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]" 'ERROR' 'Program' }
    finally {
        $script:InTick = $false
        if ($script:Ops.Count -eq 0 -and $script:EngineTimer -and -not $script:Abandoned.Count -and -not $script:PendingRetry) { $script:EngineTimer.Stop() }
    }
    if (-not $script:Headless) {
        Update-StatusBar
        if ($script:LastUiRefresh.ElapsedMilliseconds -ge $script:UiRefreshMs -or $script:Ops.Count -eq 0) { Invoke-UiRefresh }
        # Okna z wynikami – dopiero po zwolnieniu taktu (okno modalne nie wstrzymuje odbioru wyników pozostałych serwerów)
        # DispatcherTimer wznawia się dopiero po powrocie z Tick – bez ponownego uzbrojenia okno modalne (i blokada PIN-em
        # czekająca na odblokowanie) zatrzymałoby odbiór wyników i limity czasu serwerów
        if ($script:PendingDialogs.Count -and $script:EngineTimer -and $script:EngineTimer.IsEnabled) { $script:EngineTimer.Stop(); $script:EngineTimer.Start() }
        while ($script:PendingDialogs.Count) {
            $pd = $script:PendingDialogs[0]; $script:PendingDialogs.RemoveAt(0)
            Show-Message $pd.Text $pd.Title $pd.Tone
        }
    }
}

function Request-UiRefresh([switch]$All, [switch]$List, [switch]$Detail) {
    if ($All) { foreach ($k in @($script:UiDirty.Keys)) { $script:UiDirty[$k] = $true } }
    else { $script:UiDirty.Overview = $true; $script:UiDirty.Vms = $true; if ($List) { $script:UiDirty.List = $true }; if ($Detail) { $script:UiDirty.Detail = $true } }
    if (-not $script:Ops.Count) { Invoke-UiRefresh }
}
function Invoke-UiRefresh {
    # Odświeżenie widoków, które się zmieniły – tylko widocznych (pozostałe przy przełączeniu widoku)
    # Następne w trakcie operacji najwcześniej po 3× czasie tego odświeżenia, liczonym od jego końca (Update-Operations): przy dużej
    # flocie przebudowa tabel nie zajmuje całego wątku okna – kliknięcia i odbiór wyników mają czas między odświeżeniami
    if ($script:Headless -or -not $ui) { return }
    $refreshSw = [Diagnostics.Stopwatch]::StartNew()
    try {
        if ($script:UiDirty.List) { Refresh-ServerList; $script:UiDirty.List = $false }
        if ($script:UiDirty.Overview -and $ui.viewOverview.Visibility -eq 'Visible') { Update-Overview; $script:UiDirty.Overview = $false }
        if ($script:UiDirty.Vms -and $ui.viewVms.Visibility -eq 'Visible') { Update-VmView; $script:UiDirty.Vms = $false }
        if ($script:UiDirty.Detail -and $ui.viewServer.Visibility -eq 'Visible') { Show-ServerDetail $script:CurrentServer; $script:UiDirty.Detail = $false }
        if ($script:UiDirty.Health -and $ui.viewHealth.Visibility -eq 'Visible') { Update-HealthView; $script:UiDirty.Health = $false }
    } catch { Write-Log "Błąd odświeżania widoku: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]" 'ERROR' 'Program' }
    finally { $script:UiRefreshMs = [Math]::Min(15000, [Math]::Max(1500, 3 * $refreshSw.ElapsedMilliseconds)); $script:LastUiRefresh.Restart() }
}
$script:IdleStatus = ''   # komunikat paska stanu przywracany, gdy nie ma już żadnej operacji (Update-StatusBar)
function Update-StatusBar {
    if ($script:Headless -or -not $ui) { return }
    $ops = @($script:Ops)
    if (-not $ops.Count) {
        $ui.statusDot.Fill = Brush '#5EE3AE'
        $ui.prg.Visibility = 'Collapsed'
        $ui.btnCancelOps.Visibility = if ($script:PendingRetry) { 'Visible' } else { 'Collapsed' }   # „Przerwij” anuluje zaplanowaną ponowną próbę
        if ($script:IdleStatus) { $ui.txtStatus.Text = $script:IdleStatus + $(if ($script:PendingRetry) { "   •   start ponownej próby za $([int][Math]::Max(0, [Math]::Ceiling(($script:PendingRetry.Due - [DateTime]::UtcNow).TotalSeconds))) s" }) }   # ostatni komunikat sprzed operacji albo podsumowanie skanu/wczytania
        Set-ScanUi $false
        return
    }
    $total = 0; $done = 0
    $parts = foreach ($op in $ops) {
        $total += $op.Total; $done += $op.Done
        $el = [int]((Get-Date) - $op.Started).TotalSeconds
        $running = $op.Sync.Started.Count - $op.Done   # Count bez wyliczania kluczy – wątki tła dopisują je w tym czasie
        $t = '{0}: {1} z {2}' -f $op.Name, $op.Done, $op.Total
        if ($op.Kind -eq 'Scan') { $t += ", w toku $([Math]::Max(0, $running))"; $slow = Update-ScanItems $op; if ($slow) { $t += ", najdłużej: $slow" } }
        if ($op.Failed) { $t += ", bez danych: $($op.Failed)" }
        if ($op.Cancelled) { $t += ' – przerywanie…' }
        "$t, $el s"
    }
    $ui.txtStatus.Text = (@($parts) -join '   •   ')
    $ui.statusDot.Fill = Brush '#4C7DF0'
    $ui.prg.Visibility = 'Visible'
    $ui.prg.Value = if ($total) { [double]$done / $total * 100 } else { 0 }
    $ui.btnCancelOps.Visibility = 'Visible'
    Set-ScanUi ([bool](Get-Operation 'Scan'))
}
function Update-ScanItems($Op) {
    # Pozycje listy serwerów w trakcie skanu: zadania, które już ruszyły, pokazują „skanowanie… N s” (czas z Sync.Started – odczyt
    # indeksem, bez wyliczania kluczy dopisywanych przez wątki tła); zwraca najdłużej skanowany serwer (od 30 s) do paska stanu
    $now = [DateTime]::UtcNow; $top = $null; $topSec = 29
    foreach ($x in $Op.Items) {
        if ($x.Finished) { continue }
        $t0 = $Op.Sync.Started[$x.Target]
        if (-not $t0) { continue }
        $sec = [int]($now - $t0).TotalSeconds
        $li = Get-ServerItem $x.Target
        if ($li) { $li.Color = '#4C7DF0'; $li.Sub = "skanowanie… $sec s"; $script:UiDirty.List = $true }
        if ($sec -gt $topSec) { $topSec = $sec; $top = $x.Target }
    }
    if ($top) { "$(Get-DisplayName $top) $topSec s" }
}
function Set-ScanUi([bool]$On) {
    if (-not $ui) { return }
    $ui.btnScanText.Text = if ($On) { 'Przerwij skan' } else { 'Skanuj wszystkie' }
    $ui.btnScanIcon.Text = Get-Glyph $(if ($On) { 'E71A' } else { 'E768' })
    $ui.btnAD.IsEnabled = -not $On
    $ui.btnFile.IsEnabled = -not $On
    $ui.btnCred.IsEnabled = -not $On
    $ui.btnRescan.IsEnabled = (-not $On) -and [bool]$script:CurrentServer
}

# ── Skan ──
function Get-ScanOrder([string[]]$Targets) {
    # Hosty Hyper-V i serwery, które ostatnio skanowały się najdłużej – na początek kolejki (nie wydłużają końcówki skanu)
    @($Targets | Sort-Object @{ e = { $d = $script:Data[$_]; if ($d -and $d.PSObject.Properties['System'] -and $d.System -and $d.System.IsHyperV) { 0 } else { 1 } } }, @{ e = { $d = $script:Data[$_]; if ($d -and $d.PSObject.Properties['DurationSec'] -and $d.DurationSec) { -[double]$d.DurationSec } else { 0 } } })
}
function Start-Scan([string[]]$Targets, $RetryOf) {
    # -RetryOf: stan skanu, po którym ponawiamy serwery z błędem chwilowym (liczniki trafiają do niego)
    if (Get-Operation 'Scan') { Show-Toast 'Skan już trwa – poczekaj na jego zakończenie albo go przerwij.' 'warn'; return }
    $Targets = @($Targets | Where-Object { $_ } | Select-Object -Unique)
    if (-not $Targets.Count) { Show-Message 'Lista serwerów jest pusta. Dodaj serwery ręcznie, z pliku lub z Active Directory.' 'Przegląd serwerów' 'warn'; return }
    $days = 0
    if ($RetryOf) { $days = $RetryOf.Days }
    elseif ($ui -and $ui.txtDays) {
        # poza zakresem 1–180: powyżej 180 – 180, inaczej liczba dni z ustawień; z komunikatem, nie po cichu
        if (-not [int]::TryParse($ui.txtDays.Text, [ref]$days) -or $days -lt 1 -or $days -gt 180) { $was = "$($ui.txtDays.Text)".Trim(); $days = $(if ($days -gt 180) { 180 } else { [int]$Config.EventDays }); $ui.txtDays.Text = "$days"; Show-Toast "Zakres zdarzeń musi wynosić od 1 do 180 dni (wpisano: $(if ($was) { $was } else { 'puste pole' })) – użyto $days." 'warn' 6 }
    } else { $days = $Config.EventDays }
    # Linux (rozpoznany na hoście Hyper-V) nie jest skanowany
    $linux = @($Targets | Where-Object { Test-LinuxGuest $_ })
    foreach ($n in $linux) { Register-ServerData $n ([pscustomobject]@{ Unsupported = 'Linux (wg hosta Hyper-V) – nie skanujemy'; Offline = $false; ScannedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm') }) $null }
    if ($linux.Count) { Write-Log "Pominięto maszyny z Linuksem: $(Join-Short ($linux | ForEach-Object { Get-DisplayName $_ }) 10)" 'INFO' 'Skan' }
    $Targets = @($Targets | Where-Object { $linux -notcontains $_ })
    if (-not $Targets.Count) { Request-UiRefresh -List; return }
    # nowy skan zastępuje zaplanowaną ponowną próbę dla serwerów, które obejmuje (pozostałe – po nim, Update-Operations)
    if (-not $RetryOf -and $script:PendingRetry) { $script:PendingRetry.Targets = @($script:PendingRetry.Targets | Where-Object { $Targets -notcontains $_ }); if (-not $script:PendingRetry.Targets.Count) { $script:PendingRetry = $null } }

    # folder skanu: znacznik czasu (kolejność migawek = kolejność nazw); dwa skany w tej samej sekundzie dostają przyrostek _2, _3…
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $snapDir = Join-Path $Config.SnapshotDir $stamp
    for ($n = 2; Test-Path -LiteralPath $snapDir; $n++) { $snapDir = Join-Path $Config.SnapshotDir "$($stamp)_$n" }
    try { New-Item -ItemType Directory -Force -Path $snapDir -ErrorAction Stop | Out-Null }
    catch { Write-Log "Nie można utworzyć folderu migawek $snapDir`: $($_.Exception.Message)" 'ERROR' 'Skan'; Show-Message "Nie można utworzyć folderu migawek:`n$snapDir`n`n$($_.Exception.Message)" 'Skan' 'crit'; return }
    $skipList = [string[]]@($Config.SkipSections | Where-Object { $_ })
    $collectorText = $Collector.ToString()
    $collectorArgs = @($days, [string[]]$Config.Folders, [int]$Config.MaxEvents, [bool]$Config.IncludeWarnings, $skipList, [int[]]@($Config.ExposedPorts))
    $items = foreach ($t in (Get-ScanOrder $Targets)) {
        $last = Get-LastOnlineSnapshot $t
        @{ Target = $t; Opt = @{
            CollectorText = $collectorText; CollectorArgs = $collectorArgs; Credential = $script:Cred; ConnectTimeoutSec = [int]$Config.ConnectTimeoutSec
            SnapDir = $snapDir; SafeName = (Get-SafeName $t); Compress = [bool]$Config.CompressSnapshots; ArrayKeys = [string[]]$script:ArrayKeys
            PrevFile = $last; LastOnlineFile = $last; OlderFiles = (Get-OlderOnlineSnapshots $t $last); DiffKeys = [string[]]@($script:DiffDefs.Keys); DiagPorts = [int[]]@($Config.DiagPorts); DiagTimeoutMs = [int]$Config.DiagTimeoutMs; Days = $days
            Preflight = [bool]$Config.Preflight
        } }
        $it = Get-ServerItem $t
        if ($it) { $it.Color = '#56688F'; $it.Sub = $(if ($RetryOf) { 'ponowna próba…' } else { 'w kolejce do skanu…' }) }   # szaroniebieski – w kolejce; niebieski – w toku (Update-ScanItems)
    }
    $state = @{ SnapDir = $snapDir; Ok = 0; Offline = 0; Timeout = 0; Cancelled = 0; Errors = 0; AuthFails = 0; FailAt = @{}; Days = $days; Targets = $Targets; RetryOf = $RetryOf }
    $who = if ($script:Cred) { $script:Cred.UserName } else { "$env:USERDOMAIN\$env:USERNAME" }
    # Ochrona konta: hasło niesprawdzone w domenie (Test-Credential bez dostępu do kontrolera) – najpierw 2 serwery naraz, a nie ThrottleLimit
    # nieudanych logowań jednocześnie; pełna równoległość po pierwszym serwerze, który przyjmie poświadczenia (Complete-CredProbe)
    $script:CredProbe = [bool]($script:Cred -and $script:CredVerified -ne $true)
    if ($script:CredProbe) { Write-Log "Hasło konta $who nie zostało sprawdzone w domenie – skan zaczyna od 2 serwerów naraz, aż któryś przyjmie poświadczenia (ochrona przed zablokowaniem konta)" 'INFO' 'Skan' }
    if ($RetryOf) { Write-Log ("Ponowna próba dla {0} serwerów z błędem, który może być chwilowy: {1}" -f $Targets.Count, (Join-Short ($Targets | ForEach-Object { Get-DisplayName $_ }) 10)) 'INFO' 'Skan' }
    else { Write-Log ("Skan – start: {0} serwerów (równolegle {1}, limit {2} s na serwer, zdarzenia z {3} dni{4}), konto {5}" -f $Targets.Count, $Config.ThrottleLimit, $Config.ServerTimeoutSec, $days, $(if ($skipList.Count) { ", pominięte sekcje: $($skipList.Count)" } else { '' }), $who) 'INFO' 'Skan' }
    [void](Start-Operation -Kind 'Scan' -Name $(if ($RetryOf) { 'Ponowna próba' } else { 'Skan' }) -Items @($items) -Pool 'Remote' -TimeoutSec ([int]$Config.ServerTimeoutSec) -TotalTimeoutSec ([int]$Config.ScanTimeoutSec) -State $state `
        -OnResult { param($op, $r) Receive-ScanResult $op $r } -OnComplete { param($op) Complete-Scan $op })
    Request-UiRefresh -List
}
function Get-NowText { Get-Date -Format 'yyyy-MM-dd HH:mm' }
function Complete-CredProbe {
    # serwer przyjął poświadczenia niesprawdzone wcześniej w domenie (Start-Scan) – dalej pełna równoległość skanu; wstrzymane po odmowach
    # sprawdzanie automatyczne stanu (Suspend-HealthAuto) rusza znowu
    if ($script:HealthAuthBlock) { Resume-HealthAuto "serwer przyjął poświadczenia konta $($script:HealthAuthBlock) (skan)" }
    if (-not $script:CredProbe) { return }
    $script:CredProbe = $false; $script:CredVerified = $true
    [void](Get-EnginePool 'Remote')
    Write-Log "Serwer przyjął poświadczenia konta $($script:Cred.UserName) – skan dalej z pełną równoległością ($($Config.ThrottleLimit))" 'INFO' 'Skan'
}
function Receive-ScanResult($Op, $R) {
    $name = $R.Name
    $st = $Op.State
    $prevData = $script:Data[$name]
    if ($R.Ok) {
        $d = $R.Data
        $d | Add-Member -NotePropertyName ScannedAt -NotePropertyValue (Get-NowText) -Force
        $d | Add-Member -NotePropertyName _File -NotePropertyValue "$($R.SnapFile)" -Force
        $d | Add-Member -NotePropertyName _PrevFile -NotePropertyValue "$($R.PrevFile)" -Force
        if ($R.SnapFile) { Add-SnapshotIndexEntry $name $R.SnapFile $false }
        if ($R.SnapError) { Write-Log "[$(Get-DisplayName $name)] Nie zapisano migawki: $($R.SnapError)" 'ERROR' 'Skan' }
        [void]$script:FreshScan.Add($name)
        Register-ServerData $name $d $R.Prev
        $dd = $script:Data[$name]
        $st.Ok++
        $slow = Join-Short (@($d.Timings) | Select-Object -First 2 | ForEach-Object { "$($_.Section) $($_.Sec) s" }) 2
        Write-Log ("[{0}] OK – {1} s; krytyczne {2}, ostrzeżenia {3}{4}{5}" -f (Get-DisplayName $name), $d.DurationSec, $dd._Crit, $dd._Warn, $(if ($slow) { "; najdłużej: $slow" }), $(if (@($d.Errors).Count) { "; nie zebrano sekcji: $(@($d.Errors).Count)" })) 'OK' 'Skan'
        if (@($d.PSObject.Properties['Truncated'].Value).Count) { Write-Log "[$(Get-DisplayName $name)] Osiągnięto limit pobieranych zdarzeń: $(@($d.Truncated) -join '; ') – zwiększ limit w Ustawieniach" 'WARN' 'Skan' }
        Add-AvailabilityRecord $name 'OK' $d.DurationSec $dd._Crit $dd._Warn '' ''
        $st.AuthFails = 0
        Complete-CredProbe
    }
    elseif ($R.ErrorId -eq 'SrCancelled') {
        # Przerwany skan nie zmienia danych serwera (to nie jest niedostępność)
        $st.Cancelled++
        Update-ServerItem $name
        if (-not $prevData) { $it = Get-ServerItem $name; if ($it) { $it.Color = '#4A5263'; $it.Sub = 'skan przerwany' } }
    }
    elseif ($R.ErrorId -eq 'SrNoResult' -or (-not "$($R.ErrorId)" -and -not $R.Diag)) {
        # Błąd programu w wątku tła (zadanie bez wyniku albo wyjątek poza obsługą błędów połączenia) – to nie jest niedostępność serwera:
        # dane, dziennik dostępności i ponowna próba bez zmian, przyczyna w dzienniku
        $st.Errors++
        Write-Log "[$(Get-DisplayName $name)] Błąd programu podczas skanu (to nie jest brak połączenia): $($R.Error)" 'ERROR' 'Program'
        Update-ServerItem $name
        if (-not $prevData) { $it = Get-ServerItem $name; if ($it) { $it.Color = '#4A5263'; $it.Sub = 'błąd programu – szczegóły w dzienniku' } }
    }
    elseif ($R.ErrorId -eq 'SrTimeout') {
        $st.Timeout++
        $note = "Skan $(Get-NowText) przerwano po przekroczeniu limitu czasu ($($Config.ServerTimeoutSec) s)"
        if ($prevData -and -not $prevData.Offline -and -not ($prevData.PSObject.Properties['Unsupported'] -and $prevData.Unsupported)) {
            # zostają poprzednie dane z ostrzeżeniem (nie „brak połączenia”)
            $note += " – pokazane dane z $($prevData.ScannedAt)"
            $prevData | Add-Member -NotePropertyName _ScanNote -NotePropertyValue $note -Force
            $i = New-Issue $name 'Ostrzeżenie' 'Skan' $note 'History'
            $prevData | Add-Member -NotePropertyName _AllIssues -NotePropertyValue @(@(@($prevData._AllIssues | Where-Object { $_ -and ($_.Category -ne 'Skan' -or $_.Section -ne 'History') }) + $i) | Sort-Object Rank) -Force
            Split-ServerIssues $name $prevData
            if ($script:FullCache.Contains($name)) { $script:FullCache[$name] | Add-Member -NotePropertyName _ScanNote -NotePropertyValue $note -Force; $script:FullCache.Remove($name) }
            Update-ServerItem $name
        } else {
            $dg = Get-WinRmErrorInfo -Message $R.Error -ErrorId 'SrTimeout'
            $d = [pscustomobject]@{ Offline = $true; Error = $R.Error; ErrorId = 'SrTimeout'; Diag = [pscustomobject]@{ Class = 'Timeout'; Cause = $dg.Cause; Remedy = $dg.Remedy; Notes = ''; Ip = ''; Checks = @(); DurationSec = 0 }; ScannedAt = (Get-NowText) }
            Register-ServerData $name $d $null
        }
        Write-Log "[$(Get-DisplayName $name)] $($R.Error)" 'WARN' 'Skan'
        if (-not $st.RetryOf) { Add-AvailabilityRecord $name 'Limit czasu' $R.DurationSec 0 0 'Timeout' $R.Error }   # porażka skanu już zapisana przez skan główny
    }
    else {
        $st.Offline++
        $st.FailAt[$name] = [DateTime]::UtcNow   # chwila porażki (UTC) – ponowna próba najwcześniej RetryDelaySec później (Complete-Scan)
        $last = $R.Last
        if (-not $last -and $prevData -and $prevData.PSObject.Properties['_Last']) { $last = $prevData._Last }
        $d = [pscustomobject]@{ Offline = $true; Error = $R.Error; ErrorId = $R.ErrorId; ErrorCode = $R.ErrorCode; Diag = $R.Diag; _Last = $last; ScannedAt = (Get-NowText); _File = "$($R.SnapFile)"; DurationSec = $R.DurationSec }
        if ($R.SnapFile) { Add-SnapshotIndexEntry $name $R.SnapFile $true }
        [void]$script:FreshScan.Add($name)
        Register-ServerData $name $d $null
        $cls = if ($R.Diag) { "$($R.Diag.Class)" } else { '' }
        $cause = if ($R.Diag) { "$($R.Diag.Cause)" } else { Get-ShortText $R.Error 200 }
        Write-Log ("[{0}] Brak połączenia – {1}{2}{3}" -f (Get-DisplayName $name), $cause, $(if ($R.Diag -and $R.Diag.Ports) { " (porty: $($R.Diag.Ports))" }), $(if ($R.Diag -and $R.Diag.Notes) { "; $($R.Diag.Notes)" })) $(if ($cls -eq 'Remote') { 'WARN' } else { 'ERROR' }) 'Skan'
        if (-not $st.RetryOf) { Add-AvailabilityRecord $name $(if ($cls -eq 'Remote') { 'Błąd zbierania danych' } else { 'Brak połączenia' }) $R.DurationSec 0 0 $cls $cause }
        if ($cls -eq 'Remote') { Complete-CredProbe }   # serwer odpowiedział po zalogowaniu (brak danych to nie odmowa poświadczeń)
        # Ochrona konta: kilka odmów logowania z rzędu bez żadnego sukcesu = złe hasło – przerwij, zanim konto zostanie zablokowane w domenie
        if ($cls -eq 'Auth' -and $script:Cred) {
            $st.AuthFails++
            if ($st.AuthFails -ge 3 -and $st.Ok -eq 0 -and -not $Op.Cancelled) {
                Stop-Operation $Op 'Przerwano: kolejne serwery odrzucają poświadczenia (ochrona przed zablokowaniem konta)'
                [void]$script:PendingDialogs.Add(@{ Text = "Trzy kolejne serwery odrzuciły poświadczenia konta $($script:Cred.UserName), a żaden ich nie przyjął. Skan przerwano, żeby nie zablokować konta w domenie.`n`nSprawdź hasło (przycisk Konto) i uruchom skan ponownie."; Title = 'Skan przerwany'; Tone = 'crit' })
                Suspend-HealthAuto "$($script:Cred.UserName)"   # te same poświadczenia w weryfikacji stanu – bez tur automatycznych do zmiany konta lub hasła
            }
        }
    }
    $script:UiDirty.List = $true; $script:UiDirty.Overview = $true; $script:UiDirty.Vms = $true
    if ($name -eq $script:CurrentServer) { $script:UiDirty.Detail = $true }
}
function Update-OfflineAnalysis {
    # Po skanie/wczytaniu: dane hostów Hyper-V są świeże – ponowna analiza niedostępnych serwerów (stan ich maszyn wirtualnych)
    foreach ($k in @($script:Data.Keys)) {
        $d = $script:Data[$k]
        if ($d -and $d.Offline) { Register-ServerData $k $d $null }
    }
}
function Test-TransientFailure($D) {
    # Błąd, który może zniknąć za chwilę: serwer w trakcie restartu, WinRM jeszcze nie wystartował (usługa z opóźnionym startem),
    # chwilowy błąd sieci lub limit powłok. DNS, zapora, uprawnienia i Kerberos nie miną same – nie ponawiamy (ochrona konta).
    if (-not $D -or -not $D.Offline -or "$($D.ErrorId)" -in 'SrCancelled', 'SrTimeout', 'CollectorFatal', 'ParseError', 'NoData') { return $false }
    $cls = if ($D.PSObject.Properties['Diag'] -and $D.Diag) { "$($D.Diag.Class)" } else { '' }
    $cls -in '', 'Offline', 'WinRM', 'Network', 'Unknown', 'Limit'
}
function Test-FailingBefore([string]$Name, [datetime]$Since) {
    # serwer bez połączenia już przed podaną chwilą (statystyka dostępności: FailSince, z dokładnością do minuty) – np. wyłączony od tygodni
    $av = if ($script:AvailStats) { $script:AvailStats[$Name.ToLowerInvariant()] } else { $null }
    [bool]($av -and $av.FailSince -and [string]::CompareOrdinal("$($av.FailSince)", $Since.ToString('yyyy-MM-dd HH:mm')) -lt 0)
}
$script:RetryDelaySec = 60   # ponowna próba najwcześniej tyle sekund po porażce serwera (restart, opóźniony start WinRM)
function Complete-Scan($Op) {
    $st = $Op.State
    $el = [int]((Get-Date) - $Op.Started).TotalSeconds
    try { if ((Test-Path -LiteralPath $st.SnapDir) -and -not (Get-ChildItem -LiteralPath $st.SnapDir -Force)) { Remove-Item -LiteralPath $st.SnapDir -Force } } catch { }
    Remove-OldSnapshots
    Sync-AvailabilityStats   # zaległe wpisy dziennika dostępności, nowa doba, wpisy skanu bez okna
    Update-VmIndex
    Update-OfflineAnalysis
    Update-StationClock
    foreach ($t in @($st.Targets)) { Update-ServerItem $t }
    $retry = @(); $wait = 0
    if ($st.RetryOf) {
        # wynik ponownej próby: serwery, które teraz odpowiedziały, przechodzą do udanych w liczniku skanu głównego
        $p = $st.RetryOf
        $p.Ok += $st.Ok; $p.Timeout += $st.Timeout; $p.Errors += $st.Errors; $p.Offline = [Math]::Max(0, $p.Offline - $st.Ok - $st.Timeout - $st.Errors)
        $script:LastScanState = $p
        $msg = "Ponowna próba zakończona w $el s: odpowiedziało $($st.Ok) z $($st.Targets.Count)$(if ($st.Offline) { ", nadal bez połączenia $($st.Offline)" })$(if ($st.Errors) { ", błąd programu $($st.Errors)" })"
    } else {
        $script:LastScanState = $st
        if (-not $Op.Cancelled) { Update-StationNetwork $st }
        # błąd chwilowy, ale nie serwery bez połączenia już przed tym skanem (wyłączone od dawna – druga runda testu portu i diagnozy nic nie da)
        if ($Config.RetryFailed -and -not $Op.Cancelled -and -not $script:StationNetIssue) { $retry = @($st.Targets | Where-Object { $script:FreshScan.Contains($_) -and (Test-TransientFailure $script:Data[$_]) -and -not (Test-FailingBefore $_ $Op.Started) }) }
        if ($retry.Count) {
            # start najwcześniej RetryDelaySec po porażce serwera (restartujący się serwer nie dostaje ponowienia po kilku sekundach) – w takcie silnika
            $due = [DateTime]::UtcNow
            foreach ($t in $retry) { $f = $st.FailAt[$t]; if ($f -and $f.AddSeconds($script:RetryDelaySec) -gt $due) { $due = $f.AddSeconds($script:RetryDelaySec) } }
            # skan części serwerów w czasie oczekiwania na ponowną próbę po wcześniejszym skanie: dopisanie do niej (bez gubienia jej serwerów)
            if ($script:PendingRetry) { $script:PendingRetry.Targets = @(@($script:PendingRetry.Targets) + @($retry | Where-Object { $script:PendingRetry.Targets -notcontains $_ })); if ($due -gt $script:PendingRetry.Due) { $script:PendingRetry.Due = $due } }
            else { $script:PendingRetry = @{ Targets = $retry; State = $st; Due = $due } }
            $wait = [int][Math]::Ceiling(($script:PendingRetry.Due - [DateTime]::UtcNow).TotalSeconds)
        }
        $msg = "Skan zakończony w $el s: $($st.Ok) OK, bez połączenia $($st.Offline)$(if ($st.Timeout) { ", limit czasu $($st.Timeout)" })$(if ($st.Cancelled) { ", przerwane $($st.Cancelled)" })$(if ($st.Errors) { ", błąd programu $($st.Errors)" })$(if ($retry.Count) { "; ponowna próba: $($retry.Count)" })"
    }
    Write-Log "$msg$(if ($wait -gt 0) { " (za $wait s)" })" $(if ($st.Offline -or $st.Timeout -or $st.Errors -or $Op.Cancelled) { 'WARN' } else { 'OK' }) 'Skan'
    if (-not $script:Headless) {
        $ui.txtStatus.Text = $msg; $script:IdleStatus = $msg
        $ui.txtLastScan.Text = "Ostatni skan: $(Get-NowText)"
        Show-Toast $msg $(if ($Op.Cancelled) { 'warn' } elseif ($st.Offline -or $st.Errors) { 'warn' } else { 'ok' }) 6
        Request-UiRefresh -All
    }
    Start-CveUpdate -Auto   # nowy system w flocie albo stare dane CVE
    Invoke-PendingReanalysis
}
function Invoke-PendingReanalysis {
    # ustawienia zmienione w trakcie skanu/wczytywania – ponowna analiza po zakończeniu operacji (także po zaplanowanej ponownej próbie)
    if ($script:ReanalyzePending -and -not (Get-Operation 'Scan') -and -not (Get-Operation 'Load') -and -not $script:PendingRetry) { $script:ReanalyzePending = $false; Start-SnapshotLoad -Reanalyze }
    elseif ($script:ReloadNames.Count) { Start-SnapshotLoad -Added }   # serwery dodane ponownie w trakcie wczytywania
}
$script:ReanalyzePending = $false

# ── Wczytywanie wyników z dysku (start programu, ponowna analiza po zmianie ustawień) ──
function Start-SnapshotLoad([switch]$Reanalyze, [switch]$Added) {
    # -Added: tylko serwery dodane ponownie do listy, z migawkami na dysku (Add-ServerEntry) – dane pozostałych zostają w pamięci
    if (Get-Operation 'Load') { return }
    $only = @($script:ReloadNames.Keys)
    $script:ReloadNames.Clear()
    if ($Added) { if (-not $only.Count) { return } } else { $only = @(); Update-SnapshotIndex; Sync-AvailabilityStats }
    $items = foreach ($it in @($script:Servers)) {
        if ($only.Count -and $only -notcontains $it.Name) { continue }
        $files = @(Get-SnapshotEntries $it.Name | ForEach-Object { @{ Path = $_.Path; Offline = $_.Offline } })
        if (-not $files.Count) { continue }
        if ($files.Count -gt 6) { $files = $files[0..5] }
        # serwer niedostępny od wielu skanów: dołącz ostatnią udaną migawkę (ostatnie znane dane, host Hyper-V gościa)
        $on = Get-LastOnlineSnapshot $it.Name
        if ($on -and @($files | ForEach-Object { $_.Path }) -notcontains $on) { $files += @{ Path = $on; Offline = $false } }
        $online = [string[]]@(Get-SnapshotEntries $it.Name | Where-Object { -not $_.Offline } | Select-Object -First 12 | ForEach-Object { $_.Path })
        @{ Target = $it.Name; Opt = @{ Files = $files; ArrayKeys = [string[]]$script:ArrayKeys; OnlineFiles = $online; DiffKeys = [string[]]@($script:DiffDefs.Keys) } }
    }
    $items = @($items)
    if (-not $items.Count) { return }
    if ($Reanalyze) { $script:FreshScan.Clear() }
    if (-not $script:Headless) { $ui.txtStatus.Text = "Wczytywanie wyników z dysku: 0 z $($items.Count)…" }
    [void](Start-Operation -Kind 'Load' -Name $(if ($Reanalyze) { 'Ponowna analiza' } elseif ($Added) { 'Wczytywanie wyników dodanych serwerów' } else { 'Wczytywanie wyników' }) -Items $items -Pool 'Local' -State @{ Last = $null; Bad = 0; Cancelled = 0; Reanalyze = [bool]$Reanalyze; Added = [bool]$Added } `
        -OnResult { param($op, $r) Receive-LoadResult $op $r } -OnComplete { param($op) Complete-Load $op })
}
function Receive-LoadResult($Op, $R) {
    $name = $R.Name
    if ($R.ErrorId -eq 'SrCancelled') { $Op.State.Cancelled++; return }   # przerwane wczytywanie to nie nieczytelna migawka (Complete-Load)
    if ($R.Error) { Write-Log "[$(Get-DisplayName $name)] $($R.Error)" 'WARN' 'Migawki' }
    if (-not $R.Ok -or -not $R.Data) { $Op.State.Bad++; return }
    if ($script:FreshScan.Contains($name)) { return }   # w tej sesji jest już nowszy wynik skanu
    if (-not (Get-ServerItem $name)) { return }   # usunięty z listy w trakcie wczytywania – bez osieroconych danych (kafelki Hyper-V, raport)
    $old = $script:Data[$name]
    if ($Op.State.Reanalyze -and $old -and -not ($old.PSObject.Properties['_File'] -and $old._File)) {
        # ponowna analiza: dane tylko z tej sesji, bez pliku (limit czasu bez wcześniejszych danych, Linux, nieudany zapis migawki) –
        # zostają (starsza migawka z dysku udawałaby aktualny wynik), analizowane od nowa z nowymi progami
        Register-ServerData $name $old $null
    } else {
        $d = $R.Data
        $d | Add-Member -NotePropertyName ScannedAt -NotePropertyValue $R.ScannedAt -Force
        $d | Add-Member -NotePropertyName _File -NotePropertyValue "$($R.LatestFile)" -Force
        $d | Add-Member -NotePropertyName _PrevFile -NotePropertyValue "$($R.PrevFile)" -Force
        if ($d.Offline) { $d | Add-Member -NotePropertyName _Last -NotePropertyValue $R.Last -Force }
        # ponowna analiza tej samej migawki: stan z tej sesji, którego nie ma w pliku (ostrzeżenie o limicie czasu, ręczna diagnoza)
        if ($Op.State.Reanalyze -and $old -and "$($old._File)" -eq "$($R.LatestFile)") { foreach ($k in @('_ScanNote', '_ManualDiag') + @(if ($d.Offline) { 'Diag' })) { if ($old.PSObject.Properties[$k]) { $d | Add-Member -NotePropertyName $k -NotePropertyValue $old.$k -Force } } }
        Register-ServerData $name $d $R.Prev
        if (-not $Op.State.Last -or [string]::CompareOrdinal($R.ScannedAt, $Op.State.Last) -gt 0) { $Op.State.Last = $R.ScannedAt }
    }
    $script:UiDirty.List = $true; $script:UiDirty.Overview = $true; $script:UiDirty.Vms = $true
    if ($name -eq $script:CurrentServer) { $script:UiDirty.Detail = $true }
}
function Complete-Load($Op) {
    Update-VmIndex
    Update-OfflineAnalysis
    Update-StationClock
    $el = [math]::Round(((Get-Date) - $Op.Started).TotalSeconds, 1)
    $off = @($script:Data.Values | Where-Object { $_ -and $_.Offline }).Count
    $n = $Op.Done - $Op.State.Bad - $Op.State.Cancelled
    Write-Log ("{0}: {1} serwerów w {2} s{3}{4}{5}" -f $Op.Name, $n, $el, $(if ($off) { ", bez połączenia przy ostatniej próbie: $off" }), $(if ($Op.State.Bad) { ", nieczytelne: $($Op.State.Bad)" }), $(if ($Op.Cancelled) { " – przerwano ($($Op.CancelReason)), nie wczytano: $($Op.State.Cancelled)" })) $(if ($Op.Cancelled) { 'WARN' } else { 'INFO' }) 'Migawki'
    if (-not $script:Headless) {
        if ($Op.State.Last -and -not $Op.State.Added) { $ui.txtLastScan.Text = "Wyniki z ostatniego skanu: $($Op.State.Last)" }
        $ui.txtStatus.Text = if ($Op.Cancelled) { "$($Op.Name) – przerwano: wczytano wyniki $n z $($Op.Total) serwerów" } else { "Wczytano wyniki $n serwerów" }; $script:IdleStatus = $ui.txtStatus.Text
        Request-UiRefresh -All
    }
    if ($Op.Cancelled) { return }   # przerwane (przycisk Przerwij, zamykanie) – bez automatycznego pobierania CVE i ponownej analizy
    Start-CveUpdate -Auto   # dane CVE dla systemów z floty (pierwsze pobranie albo odświeżenie)
    Invoke-PendingReanalysis
}

# ── Diagnostyka połączenia na żądanie ──
function Start-Diagnostics([string[]]$Targets) {
    $Targets = @($Targets | Where-Object { $_ } | Select-Object -Unique)
    if (-not $Targets.Count) { return }
    $items = foreach ($t in $Targets) {
        $d = $script:Data[$t]
        @{ Target = $t; Opt = @{ ErrorText = $(if ($d -and $d.Offline) { "$($d.Error)" } else { '' }); ErrorId = $(if ($d -and $d.Offline) { "$($d.ErrorId)" } else { '' }); ErrorCode = ''; DiagPorts = [int[]]@($Config.DiagPorts); DiagTimeoutMs = [int]$Config.DiagTimeoutMs } }
    }
    Write-Log "Diagnostyka połączenia: $(Join-Short ($Targets | ForEach-Object { Get-DisplayName $_ }) 8)" 'INFO' 'Diagnoza'
    [void](Start-Operation -Kind 'Diag' -Name 'Diagnoza' -Items @($items) -Pool 'Aux' -TimeoutSec 120 -State @{ Single = ($Targets.Count -eq 1) } `
        -OnResult { param($op, $r) Receive-DiagResult $op $r } -OnComplete { param($op) Request-UiRefresh -All })
}
function Receive-DiagResult($Op, $R) {
    $name = $R.Name
    if (-not $R.Ok -or -not $R.Diag) {
        Write-Log "[$(Get-DisplayName $name)] Diagnoza nie powiodła się: $($R.Error)" 'ERROR' 'Diagnoza'
        if ($Op.State.Single -and $R.ErrorId -ne 'SrCancelled') { Show-Toast "Diagnoza $(Get-DisplayName $name) nie powiodła się: $(Get-ShortText $R.Error 120)" 'warn' 6 }   # nie tylko wpis w dzienniku
        return
    }
    $dg = $R.Diag
    $d = $script:Data[$name]
    if ($d) {
        if ($d.Offline) { $d | Add-Member -NotePropertyName Diag -NotePropertyValue $dg -Force; Register-ServerData $name $d $null }
        else {
            $d | Add-Member -NotePropertyName _ManualDiag -NotePropertyValue $dg -Force
            if ($script:FullCache.Contains($name)) { $script:FullCache[$name] | Add-Member -NotePropertyName _ManualDiag -NotePropertyValue $dg -Force }
        }
    }
    $okWinRm = $dg.Ports -match '5985 otwarty'
    Write-Log ("[{0}] Diagnoza: {1} – {2}; porty: {3}{4}" -f (Get-DisplayName $name), $(if ($okWinRm -and -not ($d -and $d.Offline)) { 'WinRM osiągalny' } else { $dg.Class }), $dg.Cause, $dg.Ports, $(if ($dg.Notes) { "; $($dg.Notes)" })) $(if ($okWinRm) { 'OK' } else { 'WARN' }) 'Diagnoza'
    if ($Op.State.Single -and -not $script:Headless) {
        $lines = @($dg.Checks | ForEach-Object { "• $($_.Check): $($_.PSObject.Properties['Value'].Value)" })
        $txt = "Przyczyna: $($dg.Cause)`n$(if ($dg.Remedy) { "Zalecenie: $($dg.Remedy)`n" })$(if ($dg.Notes) { "Uwagi: $($dg.Notes)`n" })`n$($lines -join "`n")"
        [void]$script:PendingDialogs.Add(@{ Text = $txt; Title = "Diagnoza połączenia – $(Get-DisplayName $name)"; Tone = $(if ($okWinRm -and -not ($d -and $d.Offline)) { 'ok' } else { 'warn' }) })
    }
    if ($name -eq $script:CurrentServer) { $script:CurrentSection = 'Diagnostics'; $script:UiDirty.Detail = $true }
}
$script:PendingDialogs = New-Object System.Collections.ArrayList
#endregion

#region ── Raport HTML ──────────────────────────────────────────────────────────
# Podsumowanie (domyślne): problemy, stan serwerów, niedostępność z diagnozą, Hyper-V, a dla każdego serwera jego problemy
# i wiersze wymagające uwagi – mały plik także przy kilkuset serwerach. Pełny: wszystkie sekcje każdego serwera (wczytywane
# kolejno z migawek, do 500 wierszy na sekcję). Zapis strumieniowy – bez budowania całego dokumentu w pamięci.
function HtmlEnc($s) { [System.Net.WebUtility]::HtmlEncode("$s") }
# Flag wiersza bywa wartością z JSON serwera (kolektor, wiersze Hyper-V) – do atrybutu class trafiają tylko znane klasy
function HtmlFlag($f) { if ("$f" -cin 'crit', 'warn', 'info', 'muted') { "$f" } else { '' } }
function Write-HtmlTable([System.IO.TextWriter]$W, $Rows, [int]$Cap = 0) {
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $Rows.Count) { $W.Write('<p class="muted">Brak pozycji</p>'); return }
    $cols = @($Rows[0].PSObject.Properties.Name | Where-Object { $_ -notin 'Flag', 'Key' -and $_ -notlike '_*' })
    $W.Write('<div class="wrap"><table><thead><tr>')
    foreach ($c in $cols) { $W.Write('<th>'); $W.Write([System.Net.WebUtility]::HtmlEncode((Get-Header $c))); $W.Write('</th>') }
    $W.Write('</tr></thead><tbody>')
    $n = 0
    foreach ($r in $Rows) {
        if ($Cap -gt 0 -and $n -ge $Cap) { break }
        $n++
        $W.Write('<tr class="'); $W.Write((HtmlFlag $r.Flag)); $W.Write('">')
        foreach ($c in $cols) { $W.Write('<td>'); $W.Write([System.Net.WebUtility]::HtmlEncode("$($r.$c)")); $W.Write('</td>') }
        $W.Write('</tr>')
    }
    $W.Write('</tbody></table></div>')
    if ($Cap -gt 0 -and $Rows.Count -gt $Cap) { $W.Write("<p class=""muted"">… i $($Rows.Count - $Cap) kolejnych wierszy (pełna lista w programie)</p>") }
}
function Write-HtmlIssues([System.IO.TextWriter]$W, $Issues, [switch]$WithServer) {
    $Issues = @($Issues | Where-Object { $_ })
    if (-not $Issues.Count) { $W.Write('<p class="muted">Brak problemów</p>'); return }
    $W.Write('<div class="wrap"><table><thead><tr><th>Poziom</th>')
    if ($WithServer) { $W.Write('<th>Serwer</th>') }
    $W.Write('<th>Kategoria</th><th>Opis</th></tr></thead><tbody>')
    foreach ($i in $Issues) {
        $W.Write("<tr><td><span class=""pill p-$(HtmlFlag $i.Flag)"">$(HtmlEnc $i.Severity)</span></td>")
        if ($WithServer) { $W.Write("<td>$(HtmlEnc $i.Server)</td>") }
        $W.Write("<td>$(HtmlEnc $i.Category)</td><td>$(HtmlEnc $i.Message)</td></tr>")
    }
    $W.Write('</tbody></table></div>')
}
# Wygląd raportów HTML (przegląd serwerów, infrastruktura Hyper-V): motyw jasny albo ciemny wg systemu, wydruk zawsze w jasnych kolorach
$script:ReportCss = @'
:root{--bg:#0f1318;--panel:#161b22;--line:#242b36;--text:#e4e8ef;--muted:#8791a5;--crit:#ff7a86;--warn:#ffc46b;--info:#8cc0ff;--ok:#4fd1a1}
@media (prefers-color-scheme:light){:root{--bg:#f4f6f9;--panel:#fff;--line:#e2e6ee;--text:#1a1f29;--muted:#667085;--crit:#d92d3f;--warn:#b86e00;--info:#2463c9;--ok:#138a5e}}
*{box-sizing:border-box}body{margin:0;padding:32px;background:var(--bg);color:var(--text);font:14px/1.45 "Segoe UI",system-ui,sans-serif}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 12px}h3{font-size:14px;margin:22px 0 8px}
.muted{color:var(--muted)}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:22px 0}
.tile{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}.tile b{display:block;font-size:28px;font-weight:600}
.wrap{overflow-x:auto;background:var(--panel);border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:12.5px}th{text-align:left;color:var(--muted);font-weight:600;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-word;max-width:640px}tr:last-child td{border-bottom:0}
tr.crit td{color:var(--crit)}tr.warn td{color:var(--warn)}tr.info td{color:var(--info)}tr.muted td{color:var(--muted)}
.pill{display:inline-block;padding:1px 9px;border-radius:9px;font-size:11.5px;font-weight:600;white-space:nowrap}
.p-crit{color:var(--crit);background:color-mix(in srgb,var(--crit) 16%,transparent)}.p-warn{color:var(--warn);background:color-mix(in srgb,var(--warn) 16%,transparent)}.p-info{color:var(--info);background:color-mix(in srgb,var(--info) 16%,transparent)}
details{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin:10px 0;padding:0 18px}
details>div{padding-bottom:18px}summary{cursor:pointer;padding:14px 0;font-weight:600;font-size:15px}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:10px}
button{font:inherit;background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:7px;padding:6px 14px;cursor:pointer;margin-right:6px}
@media print{details{break-inside:avoid}button{display:none}}
@media print{:root{--bg:#fff;--panel:#fff;--line:#d0d5dd;--text:#111;--muted:#555;--crit:#b42318;--warn:#8a5300;--info:#1d4ed8;--ok:#067647}.wrap{overflow:visible}}
'@
function Export-HtmlReport {
    param([ValidateSet('Summary', 'Full')][string]$Mode = 'Summary', [string]$Path = '', [switch]$NoOpen)
    if (-not $script:Data.Count) { Show-Message 'Brak danych. Najpierw wykonaj skan.' 'Raport HTML' 'warn'; return $null }
    if (-not $Path) {
        New-Item -ItemType Directory -Force -Path $Config.ReportDir | Out-Null
        $Path = Join-Path $Config.ReportDir ('Przeglad_serwerow_{0:yyyyMMdd_HHmm}{1}.html' -f (Get-Date), $(if ($Mode -eq 'Full') { '_pelny' } else { '' }))
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $o = Get-OverviewData $false
    $v = Get-VmData
    $css = $script:ReportCss
    $enc = New-Object System.Text.UTF8Encoding $true
    $w = New-Object System.IO.StreamWriter($Path, $false, $enc)
    try {
        $now = Get-Date -Format 'yyyy-MM-dd HH:mm'
        $w.Write("<!DOCTYPE html><html lang=""pl""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width,initial-scale=1""><title>Przegląd serwerów $now</title><style>$css</style></head><body>")
        $w.Write("<h1>Przegląd serwerów</h1><div class=""muted"">Wygenerowano $now przez $(HtmlEnc "$env:USERDOMAIN\$env:USERNAME"), domena $(HtmlEnc $env:USERDNSDOMAIN) – raport $(if ($Mode -eq 'Full') { 'pełny' } else { 'podsumowanie' }), wersja programu $script:AppVersion</div>")
        $tiles = @(@('Serwery', $script:Servers.Count, ''), @('Odpowiada', $o.Online, 'var(--ok)'), @('Bez połączenia', $o.Offline, 'var(--crit)'), @('Krytyczne', $o.Crit, 'var(--crit)'), @('Ostrzeżenia', $o.Warn, 'var(--warn)'), @('Hyper-V: hosty / VM', "$($o.Hosts) / $($o.VmRun)", 'var(--info)'))
        $w.Write('<div class="tiles">')
        foreach ($t in $tiles) { $w.Write("<div class=""tile""><span class=""muted"">$($t[0])</span><b style=""color:$($t[2])"">$($t[1])</b></div>") }
        $w.Write('</div><h2>Wykryte problemy</h2>')
        Write-HtmlIssues $w $o.Issues -WithServer
        $w.Write('<h2>Stan serwerów</h2>')
        Write-HtmlTable $w $o.Servers
        # Niedostępność z diagnozą
        $off = @(foreach ($it in $script:Servers) {
            $d = $script:Data[$it.Name]
            if (-not $d -or -not $d.Offline) { continue }
            $dg = if ($d.PSObject.Properties['Diag']) { $d.Diag } else { $null }
            $vm = Find-VmForServer $it.Name $d
            $st = if ($script:AvailStats) { $script:AvailStats[$it.Name.ToLowerInvariant()] } else { $null }
            [pscustomobject]@{
                Server = $it.Display; Status = $(if ($dg) { Get-DiagClassText "$($dg.Class)" } else { '' }); Reason = $(if ($dg) { "$($dg.Cause)" } else { Get-ShortText $d.Error 200 })
                Note = $(if ($dg) { (@($dg.Notes, $dg.Remedy) | Where-Object { $_ }) -join ' ' } else { '' })
                Ports = $(if ($dg) { "$($dg.Ports)" } else { '' }); HvHost = $(if ($vm) { "$($vm.HostDisplay): $(Get-VmStateText "$($vm.Row.State)")" } else { '' })
                LastOk = $(if ($st) { $st.LastOk } else { '' }); Scanned = $d.ScannedAt; Flag = $(if ($d._Crit) { 'crit' } else { 'warn' })
            }
        })
        if ($off.Count) { $w.Write("<h2>Niedostępne serwery – diagnoza <span class=""muted"">($($off.Count))</span></h2>"); Write-HtmlTable $w $off }
        if (@($v.Hosts).Count) {
            $w.Write("<h2>Hyper-V: hosty <span class=""muted"">($(@($v.Hosts).Count))</span></h2>")
            Write-HtmlTable $w $v.Hosts
            $vmRows = if ($Mode -eq 'Full') { @($v.Vms) } else { @($v.Vms | Where-Object { $_.Flag -in 'crit', 'warn' -or ($_.OnList -ne 'Tak' -and -not $_._Linux) }) }
            $w.Write("<h2>Maszyny wirtualne$(if ($Mode -ne 'Full') { ' – wymagające uwagi i spoza listy' }) <span class=""muted"">($($vmRows.Count) z $(@($v.Vms).Count))</span></h2>")
            Write-HtmlTable $w $vmRows
        }
        $w.Write('<h2>Szczegóły serwerów</h2>')
        $w.Write('<button onclick="document.querySelectorAll(''details'').forEach(d=>d.open=true)">Rozwiń wszystkie</button><button onclick="document.querySelectorAll(''details'').forEach(d=>d.open=false)">Zwiń wszystkie</button>')
        foreach ($it in $script:Servers) {
            $d = $script:Data[$it.Name]
            if (-not $d) { continue }
            if ($Mode -eq 'Full' -and -not $d.Offline) { $d = Get-ServerFull $it.Name -NoCache }
            $os = if ($d.Offline) { 'brak połączenia' } elseif ($d.PSObject.Properties['Unsupported'] -and $d.Unsupported) { "$($d.Unsupported)" } else { "$($d.System.OS)" }
            $w.Write("<details><summary><span class=""dot"" style=""background:$(HtmlEnc $it.Color)""></span>$(HtmlEnc $it.Display) <span class=""muted"">$(HtmlEnc $os)</span>")
            if ($d._Crit) { $w.Write(" <span class=""pill p-crit"">$($d._Crit)</span>") }
            if ($d._Warn) { $w.Write(" <span class=""pill p-warn"">$($d._Warn)</span>") }
            $w.Write('</summary><div>')
            $w.Write('<h3>Problemy</h3>')
            Write-HtmlIssues $w $d._Issues
            if ($d.Offline) {
                $rows = @(Get-DiagnosticsRows $it.Name $d)
                if ($rows.Count) { $w.Write('<h3>Diagnoza połączenia</h3>'); Write-HtmlTable $w $rows }
            } elseif (-not ($d.PSObject.Properties['Unsupported'] -and $d.Unsupported)) {
                foreach ($sec in $script:Sections) {
                    if ($sec.Key -in 'Issues', 'History', 'Diagnostics') { continue }
                    if (-not (Test-SectionShown $d $sec.Key)) { continue }
                    $rows = @(Get-SectionRows $d $sec.Key $it.Name)
                    if ($Mode -ne 'Full') {
                        # podsumowanie: tylko wiersze oznaczone (wymagające uwagi); System i zmiany – w całości
                        if ($sec.Key -notin 'System', 'Changes', 'HvHost') { $rows = @($rows | Where-Object { "$($_.Flag)" -in 'crit', 'warn', 'info' }) }
                        if (-not $rows.Count -or $sec.Key -eq 'System') { continue }
                    }
                    $w.Write("<h3>$(HtmlEnc $sec.Header) <span class=""muted"">($($rows.Count))</span></h3>")
                    Write-HtmlTable $w $rows $(if ($Mode -eq 'Full') { 500 } else { 200 })
                }
            }
            $w.Write('</div></details>')
        }
        $w.Write('</body></html>')
    } finally { $w.Dispose() }
    $kb = [math]::Round((Get-Item -LiteralPath $Path).Length / 1KB)
    Write-Log "Raport HTML ($(if ($Mode -eq 'Full') { 'pełny' } else { 'podsumowanie' })): $Path ($kb KB, $([math]::Round($sw.Elapsed.TotalSeconds, 1)) s)" 'OK' 'Raport'
    if (-not $NoOpen -and -not $script:Headless) {
        Show-Toast "Zapisano raport: $([IO.Path]::GetFileName($Path)) ($kb KB)" 'ok'
        try { Start-Process $Path } catch { Write-Log "Nie udało się otworzyć raportu: $($_.Exception.Message)" 'WARN' 'Raport' }
    }
    $Path
}
#endregion

#region ── Inwentaryzacja sprzętu (CSV) ─────────────────────────────────────────
# Jeden wiersz na serwer z listy: sprzęt (sekcja Sprzęt i konfiguracja), system i przydział maszyny na hoście Hyper-V. Dane z pamięci (bez wczytywania
# migawek); serwer bez połączenia – ostatnie znane dane (kolumna „Dane z”), nieskanowany – „brak danych”.
function Get-HardwareInventory {
    if (-not $script:VmIndex) { Update-VmIndex }
    @(foreach ($it in @($script:Servers)) {
        $d = $script:Data[$it.Name]
        $s = Get-DataSystem $d
        $hw = @(Get-DataHardware $d)
        $vm = if ($d) { Find-VmForServer $it.Name $d } else { $null }
        $hv = if ($s) { "$($s.PSObject.Properties['Hypervisor'].Value)" } else { '' }
        $kind = if ($s -and -not $hv) { 'fizyczny' } elseif ($hv -eq 'Hyper-V' -or $vm) { 'maszyna Hyper-V' } elseif ($hv -eq 'VMware') { 'VMware' } elseif ($hv) { "inna platforma ($hv)" } else { 'brak danych' }
        $ram = if ((Get-HwValue $hw 'Pamięć' 'Razem') -match '^(\d+(?:\.\d+)?) GB') { [double]$Matches[1] } elseif ($s -and "$($s.RamGB)" -ne '') { [double]$s.RamGB } else { '' }
        $ctl = @(foreach ($r in $hw) { if ("$($r.Group)" -eq 'Kontrolery dysków') { if ("$($r.Value)" -match 'liczba: (\d+)') { "$($Matches[1]) × $($r.Item)" } else { "$($r.Item)" } } }) -join ', '
        $at = if (-not $d) { '' } elseif ($d.Offline -and $d.PSObject.Properties['_Last'] -and $d._Last) { "$($d._Last.ScannedAt)" } elseif ($d.Offline) { '' } else { "$($d.ScannedAt)" }
        $model = Get-HwValue $hw 'Komputer' 'Model'
        [pscustomobject]@{
            Serwer = $it.Display; Rodzaj = $kind; Producent = (Get-HwValue $hw 'Komputer' 'Producent'); Model = $(if ($model) { $model } elseif ($s) { "$($s.Model)" } else { '' })
            'Numer seryjny' = (Get-HwValue $hw 'Komputer' 'Numer seryjny'); Procesor = $(if ($s) { ("$($s.CPUName)" -replace '\s+', ' ').Trim() } else { '' })
            Gniazda = $(if ($s) { $s.PSObject.Properties['CpuSockets'].Value } else { '' }); Rdzenie = $(if ($s) { $s.PSObject.Properties['CpuCores'].Value } else { '' }); 'Wątki' = $(if ($s) { $s.Cores } else { '' })
            'RAM GB' = $ram; 'Moduły RAM' = (Get-HwValue $hw 'Pamięć' 'Moduły'); Dyski = (Get-HwValue $hw 'Dyski' 'Razem'); Kontroler = $ctl
            System = $(if ($s) { "$($s.OS)" } else { '' }); Kompilacja = $(if ($s) { "$($s.Build)" } else { '' })
            'Host Hyper-V' = $(if ($vm) { $vm.HostDisplay } elseif ($s -and "$($s.PSObject.Properties['HvHost'].Value)") { Get-DisplayName "$($s.HvHost)" } else { '' })
            'vCPU (przydział)' = $(if ($vm) { $vm.Row.CPU } else { '' }); 'RAM przydzielony GB' = $(if ($vm) { if ([double]$vm.Row.MemGB -gt 0) { $vm.Row.MemGB } else { $vm.Row.MemStartupGB } } else { '' })
            'Dane z' = $at
        }
    })
}
function Export-HardwareInventory {
    $rows = @(Get-HardwareInventory)
    if (-not $rows.Count) { Show-Toast 'Lista serwerów jest pusta.' 'info'; return }
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $dlg.Filter = 'CSV (*.csv)|*.csv'
    try { New-Item -ItemType Directory -Force -Path $Config.ReportDir -ErrorAction Stop | Out-Null; $dlg.InitialDirectory = $Config.ReportDir } catch { }
    $dlg.FileName = "Inwentaryzacja_sprzetu_$(Get-Date -Format yyyyMMdd_HHmm).csv"
    if ($dlg.ShowDialog($script:window) -ne $true) { return }
    Export-RowsToCsv $rows $dlg.FileName
    $none = @($rows | Where-Object { $_.Rodzaj -eq 'brak danych' }).Count
    Write-Log "Inwentaryzacja sprzętu ($($rows.Count) serwerów$(if ($none) { ", bez danych: $none" })): $($dlg.FileName)" 'OK' 'Eksport'
    Show-Toast "Zapisano inwentaryzację sprzętu ($($rows.Count) serwerów): $([IO.Path]::GetFileName($dlg.FileName))" 'ok'
}
#endregion

#region ── Raport infrastruktury Hyper-V (HTML) ─────────────────────────────────
# Zestawienie, a nie lista problemów: hosty i klastry Hyper-V z przydziałem zasobów, maszyny wirtualne z rolami i usługami gości, role i usługi
# wszystkich serwerów z listy oraz serwery poza Hyper-V. Dane z pamięci programu (sekcje System, Sprzęt, Hyper-V, dyski VM, Role aplikacyjne i Udziały
# nie są odciążane – HeavyKeys); host bez połączenia – maszyny z jego ostatniej udanej migawki (same sekcje Hyper-V, bez parsowania całego pliku).

# Katalog: klucz → 'kategoria|nazwa|rola nadrzędna'. Klucze ról to nazwy funkcji Windows (System.RoleKeys), klucze 'svc:…' – aplikacje rozpoznane
# po nazwach usług (System.AppServices). Rola nadrzędna (np. AD CS) nie jest pokazywana, gdy serwer ma którąś z jej usług ról.
$script:RoleCategories = [ordered]@{ ID = 'Tożsamość i certyfikaty'; NET = 'Infrastruktura sieciowa'; FS = 'Pliki i wydruk'; WEB = 'WWW i aplikacje'; DB = 'Bazy danych'; MAIL = 'Poczta i współpraca'; RDS = 'Pulpity zdalne'; VIRT = 'Wirtualizacja i klastry'; BAK = 'Kopie zapasowe'; MGMT = 'Zarządzanie i monitorowanie' }
$script:RoleCatalog = [ordered]@{
    'AD-Domain-Services' = 'ID|AD DS – kontroler domeny'; 'AD-Certificate' = 'ID|AD CS – usługi certyfikatów'; 'ADCS-Cert-Authority' = 'ID|AD CS – urząd certyfikacji|AD-Certificate'
    'ADCS-Web-Enrollment' = 'ID|AD CS – rejestracja przez WWW|AD-Certificate'; 'ADCS-Online-Cert' = 'ID|AD CS – responder OCSP|AD-Certificate'; 'ADCS-Enroll-Web-Pol' = 'ID|AD CS – zasady rejestracji (CEP)|AD-Certificate'
    'ADCS-Enroll-Web-Svc' = 'ID|AD CS – usługa rejestracji (CES)|AD-Certificate'; 'ADCS-Device-Enrollment' = 'ID|AD CS – rejestracja urządzeń (NDES)|AD-Certificate'
    'ADFS-Federation' = 'ID|AD FS – usługi federacyjne'; 'ADLDS' = 'ID|AD LDS'; 'ADRMS' = 'ID|AD RMS'; 'svc:EntraConnect' = 'ID|Microsoft Entra Connect (ADSync)'
    'DNS' = 'NET|DNS – serwer'; 'DHCP' = 'NET|DHCP – serwer'; 'NPAS' = 'NET|NPS – serwer zasad sieciowych (RADIUS)'; 'RemoteAccess' = 'NET|Dostęp zdalny'; 'DirectAccess-VPN' = 'NET|DirectAccess i VPN|RemoteAccess'
    'Routing' = 'NET|Routing|RemoteAccess'; 'Web-Application-Proxy' = 'NET|Web Application Proxy|RemoteAccess'; 'NLB' = 'NET|Równoważenie obciążenia sieciowego (NLB)'
    'FS-FileServer' = 'FS|Serwer plików'; 'FS-DFS-Namespace' = 'FS|DFS – przestrzenie nazw'; 'FS-DFS-Replication' = 'FS|DFS – replikacja'; 'FS-Resource-Manager' = 'FS|Menedżer zasobów serwera plików (FSRM)'
    'FS-Data-Deduplication' = 'FS|Deduplikacja danych'; 'FS-iSCSITarget-Server' = 'FS|Serwer docelowy iSCSI'; 'FS-NFS-Service' = 'FS|Serwer NFS'; 'Print-Services' = 'FS|Usługi drukowania'; 'Print-Server' = 'FS|Serwer wydruku|Print-Services'
    'Web-Server' = 'WEB|IIS – serwer WWW'; 'Web-Ftp-Server' = 'WEB|IIS – serwer FTP'; 'SMTP-Server' = 'WEB|Serwer SMTP'; 'svc:Apache' = 'WEB|Apache HTTP Server'; 'svc:Tomcat' = 'WEB|Apache Tomcat'; 'svc:nginx' = 'WEB|nginx'
    'svc:SQL' = 'DB|SQL Server'; 'svc:SSRS' = 'DB|SQL Server Reporting Services'; 'svc:PBIRS' = 'DB|Power BI Report Server'; 'svc:SSAS' = 'DB|SQL Server Analysis Services'; 'svc:SSIS' = 'DB|SQL Server Integration Services'
    'svc:Oracle' = 'DB|Oracle Database'; 'svc:MySQL' = 'DB|MySQL'; 'svc:MariaDB' = 'DB|MariaDB'; 'svc:PostgreSQL' = 'DB|PostgreSQL'; 'svc:MongoDB' = 'DB|MongoDB'
    'svc:Exchange' = 'MAIL|Exchange Server'; 'svc:SharePoint' = 'MAIL|SharePoint Server'
    'Remote-Desktop-Services' = 'RDS|Usługi pulpitu zdalnego (RDS)'; 'RDS-RD-Server' = 'RDS|RDS – host sesji|Remote-Desktop-Services'; 'RDS-Connection-Broker' = 'RDS|RDS – broker połączeń|Remote-Desktop-Services'
    'RDS-Gateway' = 'RDS|RDS – brama|Remote-Desktop-Services'; 'RDS-Licensing' = 'RDS|RDS – licencjonowanie|Remote-Desktop-Services'; 'RDS-Web-Access' = 'RDS|RDS – dostęp przez WWW|Remote-Desktop-Services'
    'RDS-Virtualization' = 'RDS|RDS – host wirtualizacji|Remote-Desktop-Services'; 'svc:CitrixVDA' = 'RDS|Citrix VDA'; 'svc:CitrixDDC' = 'RDS|Citrix Delivery Controller'
    'Hyper-V' = 'VIRT|Hyper-V – host'; 'Failover-Clustering' = 'VIRT|Klaster pracy awaryjnej'; 'Storage-Replica' = 'VIRT|Storage Replica'; 'Containers' = 'VIRT|Kontenery Windows'; 'svc:Docker' = 'VIRT|Docker'
    'Windows-Server-Backup' = 'BAK|Kopia zapasowa Windows Server'; 'svc:VeeamBR' = 'BAK|Veeam Backup & Replication'; 'svc:VeeamAgent' = 'BAK|Veeam Agent'
    'UpdateServices' = 'MGMT|WSUS'; 'WDS' = 'MGMT|Usługi wdrażania systemu Windows (WDS)'; 'VolumeActivation' = 'MGMT|Usługi aktywacji zbiorczej (KMS)'; 'svc:ConfigMgr' = 'MGMT|Configuration Manager – serwer lokacji'
    'svc:SCOM' = 'MGMT|Operations Manager – serwer zarządzania'; 'svc:Zabbix' = 'MGMT|Zabbix Agent'
}
# Migawki sprzed pola RoleKeys: role z nazw wyświetlanych (System.Roles, w języku systemu) – angielskie i polskie nazwy ról Windows Server.
# Usługi plików i magazynowania są zainstalowane na każdym serwerze – serwer plików tylko przy udziałach użytkowników (klucz FS?).
$script:RoleDisplayMap = [ordered]@{
    'Domain Services|domenowe' = 'AD-Domain-Services'; 'Certificate Services|certyfikatów' = 'AD-Certificate'; 'Federation Services|federacyjne' = 'ADFS-Federation'; 'Lightweight Directory|\bLDS\b' = 'ADLDS'
    'Rights Management|zarządzania prawami' = 'ADRMS'; '\bDNS\b' = 'DNS'; '\bDHCP\b' = 'DHCP'; '^(File and Storage Services|Usługi plików i magazynowania)$' = 'FS?'; '^(File Services|Usługi plików)$' = 'FS-FileServer'
    'Print|drukowania' = 'Print-Services'; 'Remote Desktop|pulpitu zdalnego|Terminal Services|terminalowe' = 'Remote-Desktop-Services'; 'Update Services' = 'UpdateServices'; '^Hyper-V$' = 'Hyper-V'
    'Network Policy|zasad sieciowych' = 'NPAS'; '^(Remote Access|Dostęp zdalny)$' = 'RemoteAccess'; 'Deployment Services|wdrażania' = 'WDS'; '\(IIS\)' = 'Web-Server'; 'Volume Activation|aktywacji zbiorczej' = 'VolumeActivation'
}
$script:RoleCatalogIdx = $null   # klucz katalogu → @{ N = pozycja; P = części wpisu } (Get-RoleCatalogIdx)
$script:SsisVersions = @{ '100' = '2008'; '110' = '2012'; '120' = '2014'; '130' = '2016'; '140' = '2017'; '150' = '2019'; '160' = '2022'; '170' = '2025' }

function Get-RoleCatalogIdx {
    if (-not $script:RoleCatalogIdx) { $ix = @{}; foreach ($k in $script:RoleCatalog.Keys) { $ix[$k] = @{ N = $ix.Count; P = $script:RoleCatalog[$k].Split('|') } }; $script:RoleCatalogIdx = $ix }
    $script:RoleCatalogIdx
}
function Get-PlCount([int]$N, [string]$One, [string]$Few, [string]$Many) {
    # liczba z polską formą rzeczownika: 1 witryna, 2–4 witryny (bez 12–14), 5 witryn
    $m10 = $N % 10; $m100 = $N % 100
    "$N $(if ($N -eq 1) { $One } elseif ($m10 -ge 2 -and $m10 -le 4 -and ($m100 -lt 12 -or $m100 -gt 14)) { $Few } else { $Many })"
}
function Format-SizeGB($Gb) { $g = [double]$Gb; if ($g -ge 1024) { "$([math]::Round($g / 1024, 1)) TB" } elseif ($g -lt 10) { "$([math]::Round($g, 1)) GB" } else { "$([math]::Round($g)) GB" } }
function Test-DataSection($D, [string]$Key) {
    # sekcja zebrana w bieżących danych serwera (nie pominięta, bez błędu); serwer bez połączenia ma tylko System i Sprzęt z ostatniej migawki
    if (-not $D -or $D.Offline) { return $false }
    $pr = $D.PSObject.Properties['_Present']
    (-not $pr -or @($pr.Value) -contains $Key) -and @($D.PSObject.Properties['Skipped'].Value) -notcontains $Key -and @($D.PSObject.Properties['Failed'].Value) -notcontains $Key
}
function Get-SnapshotSections([string]$Path, [string[]]$Keys) {
    # Wybrane sekcje tablicowe migawki bez parsowania całego pliku (płaskie wiersze bez nawiasów klamrowych w tekstach – jak Get-SnapshotSummary);
    # wiersz z nawiasem klamrowym w tekście (np. nazwa maszyny z „{” albo „}]”) – cała migawka. Unavailable: sekcje z $Keys pominięte, niezebrane
    # (tablice Skipped/Failed najwyższego poziomu – za wszystkimi sekcjami, więc ostatnie wystąpienie) albo nieobecne (starsza wersja programu)
    $t = Read-SnapshotText $Path
    $h = @{}; $na = [System.Collections.Generic.List[string]]::new()
    foreach ($n in 'Skipped', 'Failed') { $m = [regex]::Match($t, '"' + $n + '":\[([^\]]*)\]', [Text.RegularExpressions.RegexOptions]::RightToLeft); if ($m.Success) { foreach ($v in [regex]::Matches($m.Groups[1].Value, '"([^"]*)"')) { $na.Add($v.Groups[1].Value) } } }
    $full = $false
    foreach ($k in $Keys) {
        if (-not $t.Contains('"' + $k + '":')) { $h[$k] = @(); $na.Add($k); continue }
        $m = [regex]::Match($t, '"' + $k + '":(\[(?:\{[^{}]*\},?)*\])')
        if (-not $m.Success) { $full = $true; break }
        try { $h[$k] = @(($m.Groups[1].Value | ConvertFrom-Json) | Where-Object { $_ }) } catch { $full = $true; break }
    }
    if ($full) {
        $o = ConvertFrom-ServerJson $t $script:ArrayKeys
        $na.Clear(); foreach ($n in 'Skipped', 'Failed') { foreach ($v in @($o.PSObject.Properties[$n].Value)) { if ($v) { $na.Add("$v") } } }
        foreach ($x in $Keys) { $h[$x] = @(foreach ($r in @($o.PSObject.Properties[$x].Value)) { if ($r) { $r } }); if (@($o._Present) -notcontains $x) { $na.Add($x) } }
    }
    $h.Unavailable = [string[]]@($Keys | Where-Object { $na.Contains($_) })
    $h
}
function Get-ServerRoles($D) {
    # Role i usługi serwera: wpisy { Key; Name; Cat; Label; Detail } w kolejności katalogu. Derived – role ustalone z nazw wyświetlanych (migawka sprzed
    # pola RoleKeys). Szczegóły (wersje i instancje SQL, witryny IIS, zakresy DHCP, strefy DNS, udziały) tylko z bieżących danych serwera.
    $s = Get-DataSystem $D
    if (-not $s) { return @{ Items = @(); Derived = $false; AppsKnown = $false; Text = '' } }
    $keys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $derived = -not $s.PSObject.Properties['RoleKeys']
    if (-not $derived) { foreach ($k in @($s.RoleKeys)) { if ($k) { [void]$keys.Add("$k") } } }
    else { foreach ($n in ("$($s.PSObject.Properties['Roles'].Value)" -split ',\s*')) { if ($n) { foreach ($p in $script:RoleDisplayMap.Keys) { if ($n -match $p) { [void]$keys.Add($script:RoleDisplayMap[$p]); break } } } } }
    if ($s.IsDC) { [void]$keys.Add('AD-Domain-Services') }
    if ($s.IsHyperV) { [void]$keys.Add('Hyper-V') }
    $ar = @(if (Test-DataSection $D 'AppRoles') { foreach ($r in $D.AppRoles) { if ($r) { $r } } })
    $cnt = { param($Role, $Like) $n = 0; foreach ($r in $ar) { if ("$($r.Role)" -eq $Role -and "$($r.Check)" -like $Like -and "$($r.Check)" -notlike '* – certyfikat *') { $n++ } }; $n }
    # serwer plików: udziały poza systemowymi (także WSUS i Configuration Manager), ukrytymi ($) i drukarkami (MSFT_SmbShare zwraca też kolejki wydruku,
    # ścieżka „<drukarka>,LocalsplOnly”) – usługa roli Serwer plików bywa instalowana przy pierwszym udostępnieniu folderu
    $shares = $null
    if (Test-DataSection $D 'Shares') { $shares = 0; foreach ($r in $D.Shares) { if ($r -and "$($r.Name)" -notmatch '\$$|^(NETLOGON|SYSVOL|CertEnroll|REMINST|WsusContent|UpdateServicesPackages|WSUSTemp|SMS_SITE|SMS_[A-Z0-9]{3})$' -and "$($r.Path)" -notmatch ',LocalsplOnly$') { $shares++ } } }
    if ($keys.Remove('FS?')) { if ($shares) { [void]$keys.Add('FS-FileServer') } }
    elseif ($null -ne $shares -and -not $shares) { [void]$keys.Remove('FS-FileServer') }
    # aplikacje z usług: klucz → instancja → stan (kilka usług jednej aplikacji, np. Exchange – działająca wygrywa, wyłączona przegrywa). Instancja z usługą
    # wyłączoną (typ uruchomienia Wyłączony) to oprogramowanie zainstalowane, ale nieużywane – nie jest rolą serwera (także w liczbie instancji SQL)
    $apps = @{}
    foreach ($e in @($s.PSObject.Properties['AppServices'].Value)) {
        if (-not $e) { continue }
        $k, $i, $st = "$e" -split '\|', 3
        if (-not $script:RoleCatalog.Contains("svc:$k")) { continue }
        if (-not $apps.ContainsKey($k)) { $apps[$k] = [ordered]@{} }
        $cur = $apps[$k]["$i"]
        if ($null -eq $cur -or ($cur -ne 'Running' -and ($st -eq 'Running' -or $cur -eq 'Disabled'))) { $apps[$k]["$i"] = "$st" }
    }
    $off = @{}
    foreach ($k in @($apps.Keys)) { foreach ($i in @($apps[$k].Keys)) { if ($apps[$k][$i] -eq 'Disabled') { $apps[$k].Remove($i); $off["$k|$i"] = 1 } }; if (-not $apps[$k].Count) { $apps.Remove($k) } }
    $sqlRows = @(foreach ($r in $ar) { if ("$($r.Role)" -eq 'SQL Server' -and "$($r.Check)" -like '* – wersja' -and -not $off.ContainsKey('SQL|' + ("$($r.Check)" -replace '^SQL \(domyślna\) – wersja$', 'MSSQLSERVER' -replace '^SQL\\(.*) – wersja$', '$1'))) { $r } })
    if ($sqlRows.Count -and -not $apps.ContainsKey('SQL')) { $apps['SQL'] = [ordered]@{}; foreach ($r in $sqlRows) { $apps['SQL']["$($r.Check)"] = '' } }   # migawka sprzed pola AppServices
    # tylko klucze serwera (z katalogu, bez ról nadrzędnych przy obecnej usłudze roli), w kolejności katalogu; ::new() zamiast New-Object – kilkaset serwerów
    $ix = Get-RoleCatalogIdx
    $drop = @{}
    foreach ($k in $keys) { $c = $ix[$k]; if ($c -and $c.P.Count -gt 2) { $drop[$c.P[2]] = 1 } }
    $sel = [System.Collections.Generic.SortedList[int,string]]::new()
    foreach ($k in $keys) { $c = $ix[$k]; if ($c -and -not $drop.ContainsKey($k)) { $sel[$c.N] = $k } }
    foreach ($k in $apps.Keys) { $sel[$ix["svc:$k"].N] = "svc:$k" }
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($ck in $sel.Values) {
        $isApp = $ck.StartsWith('svc:'); $ak = if ($isApp) { $ck.Substring(4) } else { '' }
        $pp = $ix[$ck].P
        $label = $pp[1]; $det = [System.Collections.Generic.List[string]]::new()
        switch ($ck) {
            'AD-Domain-Services' { if ($s.Domain) { $det.Add("$($s.Domain)") }; if ("$($s.PSObject.Properties['DomainRoleId'].Value)" -eq '5') { $det.Add('PDC') } }
            'DNS'                { $n = & $cnt 'DNS' 'Strefa *'; if ($n) { $det.Add((Get-PlCount $n 'strefa' 'strefy' 'stref')) } }
            'DHCP'               { $n = & $cnt 'DHCP' 'Zakres *'; if ($n) { $det.Add((Get-PlCount $n 'zakres' 'zakresy' 'zakresów')) } }
            'Web-Server'         { $n = & $cnt 'IIS' 'Witryna *'; if ($n) { $det.Add((Get-PlCount $n 'witryna' 'witryny' 'witryn')) } }
            'FS-FileServer'      { if ($null -ne $shares) { $det.Add((Get-PlCount $shares 'udział' 'udziały' 'udziałów')) } }
            'Hyper-V'            { if ("$($s.PSObject.Properties['HvVmTotal'].Value)" -ne '') { $det.Add((Get-PlCount ([int]$s.HvVmTotal) 'maszyna' 'maszyny' 'maszyn')) } }
            'Failover-Clustering' { if ("$($s.PSObject.Properties['HvCluster'].Value)") { $det.Add("$($s.HvCluster)") } }
            'svc:SQL' {
                $vers = [System.Collections.Generic.List[string]]::new(); $eds = [System.Collections.Generic.List[string]]::new()
                foreach ($r in $sqlRows) {
                    $m = [regex]::Match("$($r.Value)", '^SQL Server (\d{4}(?:/\d{4}(?: R2)?)?)\s*([^,;]*)')
                    if (-not $m.Success) { continue }
                    if (-not $vers.Contains($m.Groups[1].Value)) { $vers.Add($m.Groups[1].Value) }
                    $ed = ($m.Groups[2].Value -replace '\s*\(64-bit\)', '' -replace '\s*Edition\b', '').Trim(); if ($ed -and -not $eds.Contains($ed)) { $eds.Add($ed) }
                }
                if ($vers.Count) { $label = 'SQL Server ' + ((@($vers) | Sort-Object) -join ', ') }
                $det.Add((Get-PlCount ([math]::Max($apps['SQL'].Count, $sqlRows.Count)) 'instancja' 'instancje' 'instancji'))
                if ($eds.Count) { $det.Add(($eds -join '/')) }
            }
        }
        if ($isApp) {
            $a = $apps[$ak]
            $inst = @(foreach ($i in $a.Keys) { if ($i -and $ak -ne 'SQL') { if ($ak -eq 'SSIS' -and $script:SsisVersions.ContainsKey($i)) { $script:SsisVersions[$i] } elseif ($ak -eq 'MySQL' -and $i -match '^(\d)(\d)$') { "$($Matches[1]).$($Matches[2])" } else { $i } } })
            if ($inst.Count) { $det.Add(($inst -join ', ')) }
            # stan usług: wszystkie zatrzymane albo zatrzymane tylko niektóre instancje (wyłączone pominięte wyżej)
            $stop = @(foreach ($i in $a.Keys) { if ($a[$i] -and $a[$i] -ne 'Running') { $i } })
            if ($stop.Count -and $stop.Count -eq $a.Count) { $det.Add('usługa zatrzymana') }
            elseif ($stop.Count) { $det.Add("zatrzymane: $($stop -join ', ')") }
        }
        $items.Add([pscustomobject]@{ Key = $ck; Name = $pp[1]; Cat = $pp[0]; Label = $label; Detail = ($det -join ', ') })
    }
    $arr = [object[]]$items.ToArray()
    @{ Items = $arr; Derived = $derived; AppsKnown = [bool]$s.PSObject.Properties['AppServices']; Text = ((@(foreach ($i in $arr) { if ($i.Detail) { "$($i.Label) ($($i.Detail))" } else { $i.Label } })) -join ', ') }
}
function Get-InfraVmState([string]$State) { switch ($State) { 'Running' { 'działa' } 'Off' { 'wyłączona' } 'Saved' { 'zapisana (Saved)' } 'Paused' { 'wstrzymana' } default { Get-VmStateText $State } } }
function Get-InfraCapacity($HostList) {
    # Sumy przydziału zasobów hostów z listą maszyn (każda maszyna raz; repliki poza liczbą maszyn, vCPU i RAM – jak w liczniku hosta – ale ich dyski zajmują miejsce)
    $c = @{ Hosts = 0; Vms = 0; Run = 0; Rep = 0; Linux = 0; VcpuRun = 0; VcpuAll = 0; Threads = 0; RamHost = 0.0; RamAsg = 0.0; RamStart = 0.0; RamMax = 0.0; DiskUsed = 0.0; DiskMax = 0.0; DiskCnt = 0; DiskUnk = 0; DiskNA = 0 }
    foreach ($hr in $HostList) {
        if ($hr.NoList) { continue }
        $s = $hr.S
        $thr = [int]$s.PSObject.Properties['HvLogicalCpus'].Value; if (-not $thr) { $thr = [int]$s.Cores }
        $c.Hosts++; $c.Threads += $thr; $c.RamHost += [double]$s.RamGB
        foreach ($e in $hr.Vms) {
            $r = $e.Row
            $c.DiskUsed += [double]$r.DisksGB; $c.DiskMax += $e.DiskMax; $c.DiskCnt += $e.DiskCnt; $c.DiskUnk += $e.DiskUnk; if ($e.DiskNA) { $c.DiskNA++ }
            if ($e.Replica) { $c.Rep++; continue }
            $c.Vms++; if ($e.Linux) { $c.Linux++ }
            $c.VcpuAll += [int]$r.CPU
            $st = [double]$r.MemStartupGB; $c.RamStart += $st
            $mx = "$($r.PSObject.Properties['MemMaxGB'].Value)"
            $c.RamMax += $(if ("$($r.DynamicMem)" -eq 'Tak' -and $mx -ne '') { [double]$mx } else { $st })
            if ($e.Running) { $c.Run++; $c.VcpuRun += [int]$r.CPU; $c.RamAsg += [double]$r.MemGB }
        }
    }
    $c
}
function Get-InfraDiskCount($C) {
    # liczba dysków VM; maszyny hosta z pominiętą albo niezebraną sekcją dysków (VMStorage) mają liczbę nieznaną, nie 0
    if (-not $C.DiskNA) { "$($C.DiskCnt)" } elseif (-not $C.DiskCnt) { 'liczba dysków nieznana' } else { "$($C.DiskCnt) (liczba dysków nieznana dla $(Get-PlCount $C.DiskNA 'maszyny' 'maszyn' 'maszyn'))" }
}
function Get-InfraData {
    # Dane raportu: serwery (rodzaj, miejsce, role), hosty z maszynami – w klastrze bez powtórzeń maszyny zgłoszonej przez kilka węzłów (skany węzłów
    # z różnych chwil, migracja między nimi) – role zbiorczo i uwagi o niedostępnych danych
    if (-not $script:VmIndex) { Update-VmIndex }
    $gm = Get-GuestMaps
    $notes = [System.Collections.Generic.List[string]]::new()
    $srv = [ordered]@{}; $byComp = @{}
    foreach ($it in @($script:Servers)) {
        $d = $script:Data[$it.Name]
        $s = Get-DataSystem $d
        $st = if (-not $d) { 'none' } elseif ($d.PSObject.Properties['Unsupported'] -and $d.Unsupported) { 'skipped' } elseif ($d.Offline) { 'offline' } else { 'ok' }
        $at = if ($st -eq 'ok') { "$($d.ScannedAt)" } elseif ($d -and $d.PSObject.Properties['_Last'] -and $d._Last) { "$($d._Last.ScannedAt)" } else { '' }
        $vm = if ($d) { Find-VmForServer $it.Name $d } else { $null }
        $hv = if ($s) { "$($s.PSObject.Properties['Hypervisor'].Value)" } else { '' }
        $kind = if (-not $s) { 'unknown' } elseif ($s.IsHyperV) { 'host' } elseif ($vm -or $hv -eq 'Hyper-V') { 'hvvm' } elseif ($hv -eq 'VMware') { 'vmware' } elseif ($hv) { 'other' } else { 'physical' }
        $hn = if ($vm) { $vm.HostDisplay } elseif ($s -and "$($s.PSObject.Properties['HvHost'].Value)") { Get-DisplayName "$($s.HvHost)" } else { '' }
        $place = switch ($kind) { 'host' { 'host Hyper-V' } 'hvvm' { if ($hn) { $hn } else { 'Hyper-V, host nieznany' } } 'vmware' { 'VMware' } 'other' { $hv } 'physical' { 'fizyczny' } default { '' } }
        $why = ''
        if ($st -eq 'offline') { $dg = $d.PSObject.Properties['Diag'].Value; $why = if ($dg) { (@((Get-DiagClassText "$($dg.Class)"), "$($dg.Cause)") | Where-Object { $_ }) -join ': ' } else { Get-ShortText "$($d.Error)" 160 } }
        elseif ($st -eq 'skipped') { $why = "$($d.Unsupported)" }
        $ro = Get-ServerRoles $d
        # ta sama maszyna pod kolejną nazwą z listy (alias DNS, nazwa klastra, adres IP – jak w uwagach przeglądu; nazwa razem z domeną): w zestawieniu raz, pod pierwszą nazwą
        $alias = ''
        if ($st -eq 'ok' -and $d.PSObject.Properties['System'] -and $d.System -and $d.System.ComputerName) { $cn = "$($d.System.ComputerName)|$($d.System.Domain)".ToUpperInvariant(); if ($byComp.ContainsKey($cn)) { $alias = $byComp[$cn] } else { $byComp[$cn] = $it.Name } }
        if ($alias) { $notes.Add("Nazwa $($it.Display) wskazuje na ten sam serwer co $($srv[$alias].Display) (alias, nazwa klastra albo adres IP) – w zestawieniu hostów, ról i serwerów liczony raz, jako $($srv[$alias].Display).") }
        $srv[$it.Name] = [pscustomobject]@{ Key = $it.Name; Display = $it.Display; Status = $st; At = $at; S = $s; D = $d; Kind = $kind; HostName = $hn; Place = $place; Hv = $hv
            Roles = $ro.Items; Derived = $ro.Derived; AppsKnown = $ro.AppsKnown; RoleText = $ro.Text; Vm = $vm; VmE = $null; InHost = [bool]$vm; Why = $why; Alias = $alias }
    }
    # Hosty: maszyny z bieżących danych, a host bez połączenia – z ostatniej udanej migawki; dyski VM według nazwy maszyny
    $hostList = [System.Collections.Generic.List[object]]::new()
    $entries = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $srv.Values) {
        if ($r.Kind -ne 'host' -or $r.Alias) { continue }
        $hr = [pscustomobject]@{ Key = $r.Key; Display = $r.Display; Rec = $r; S = $r.S; Cluster = "$($r.S.PSObject.Properties['HvCluster'].Value)"; At = $r.At; Stale = $false; NoList = ''; DiskNA = $false
            Moved = ([System.Collections.Generic.List[string]]::new()); Vms = ([System.Collections.Generic.List[object]]::new()) }
        $rows = @(); $stor = @()
        # sekcja Hyper-V pominięta albo niezebrana (w bieżącym skanie albo w ostatniej udanej migawce hosta bez połączenia) – brak listy, host poza sumami;
        # pominięta sekcja dysków (VMStorage) – liczba dysków maszyn nieznana
        if ($r.Status -eq 'ok') {
            if (Test-DataSection $r.D 'HyperV') { $rows = @($r.D.HyperV); $stor = @($r.D.VMStorage); $hr.DiskNA = -not (Test-DataSection $r.D 'VMStorage') }
            else { $hr.NoList = 'lista maszyn niedostępna – w skanie hosta sekcja Hyper-V: maszyny była pominięta albo nie udało się jej zebrać' }
        } else {
            $p = Get-LastOnlineSnapshot $r.Key
            if (-not $p) { $hr.NoList = 'host bez połączenia i bez udanej migawki – lista maszyn nieznana' }
            else {
                try {
                    $x = Get-SnapshotSections $p @('HyperV', 'VMStorage'); $at = ([IO.File]::GetLastWriteTime($p)).ToString('yyyy-MM-dd HH:mm')
                    if ($x.Unavailable -contains 'HyperV') { $hr.NoList = "lista maszyn niedostępna – w ostatniej udanej migawce hosta ($at) sekcja Hyper-V: maszyny była pominięta albo nie udało się jej zebrać" }
                    else { $rows = @($x.HyperV); $stor = @($x.VMStorage); $hr.DiskNA = $x.Unavailable -contains 'VMStorage'; $hr.Stale = $true; $hr.At = $at }
                }
                catch { $hr.NoList = "nie udało się odczytać ostatniej migawki hosta: $($_.Exception.Message)" }
            }
        }
        $dk = @{}
        foreach ($v in $stor) { if ($v -and $v.VM) { $n = "$($v.VM)".ToUpperInvariant(); if (-not $dk.ContainsKey($n)) { $dk[$n] = [System.Collections.Generic.List[object]]::new() }; $dk[$n].Add($v) } }
        foreach ($row in $rows) {
            if (-not $row) { continue }
            $mx = 0.0; $unk = 0; $cnt = 0
            $vd = $dk["$($row.Name)".ToUpperInvariant()]
            if ($vd) { foreach ($v in $vd) { $cnt++; if ("$($v.MaxGB)" -ne '') { $mx += [double]$v.MaxGB } else { $unk++ } } }
            $entries.Add([pscustomobject]@{ Row = $row; Host = $hr; At = $hr.At; Stale = $hr.Stale; Id = "$($row.PSObject.Properties['Id'].Value)"
                Replica = ("$($row.PSObject.Properties['ReplicationMode'].Value)" -match 'Replica'); Linux = ("$($row.PSObject.Properties['Linux'].Value)" -eq 'Tak'); Running = ("$($row.State)" -like 'Running*')
                DiskCnt = $cnt; DiskMax = $mx; DiskUnk = $unk; DiskNA = $hr.DiskNA; Srv = $null; Notes = ([System.Collections.Generic.List[string]]::new()) })
        }
        $hostList.Add($hr)
    }
    # Ta sama maszyna (identyfikator VM) w klastrze zgłoszona przez kilka węzłów – liczona raz, z najświeższych danych: bieżący skan przed migawką hosta
    # bez połączenia, potem najpóźniejszy skan, potem maszyna działająca. Replika ma ten sam identyfikator co maszyna główna – osobna pozycja.
    $groups = [ordered]@{}
    foreach ($e in $entries) {
        $k = ("$(if ($e.Host.Cluster) { 'c:' + $e.Host.Cluster } else { 'h:' + $e.Host.Key })|$(if ($e.Id) { $e.Id } else { 'n:' + $e.Row.Name })|$($e.Replica)").ToLowerInvariant()
        if (-not $groups.Contains($k)) { $groups[$k] = [System.Collections.Generic.List[object]]::new() }
        $groups[$k].Add($e)
    }
    $dups = 0
    $kept = [System.Collections.Generic.List[object]]::new()
    foreach ($g in $groups.Values) {
        $best = $g[0]
        foreach ($o in $g) { if ((-not $o.Stale -and $best.Stale) -or ($o.Stale -eq $best.Stale -and ("$($o.At)" -gt "$($best.At)" -or ("$($o.At)" -eq "$($best.At)" -and $o.Running -and -not $best.Running)))) { $best = $o } }
        foreach ($o in $g) { if (-not [object]::ReferenceEquals($o, $best)) { $best.Notes.Add("zgłoszona też przez $($o.Host.Display) (dane z $($o.At)) – liczona raz"); $dups++ } }
        $kept.Add($best)
    }
    # Maszyna z migawki hosta bez połączenia, która jest w bieżących danych innego hosta (spoza klastra hosta albo host autonomiczny: przeniesiona
    # po awarii hosta, przełączenie repliki) – liczona raz, z bieżących danych
    $live = @{}
    foreach ($e in $kept) { if (-not $e.Stale -and -not $e.Replica -and $e.Id -and -not $live.ContainsKey($e.Id)) { $live[$e.Id] = $e } }
    foreach ($e in $kept) {
        $l = if ($e.Stale -and -not $e.Replica -and $e.Id) { $live[$e.Id] } else { $null }
        if ($l) { $l.Notes.Add("zgłoszona też przez $($e.Host.Display) (migawka hosta bez połączenia z $($e.At)) – liczona raz"); $e.Host.Moved.Add("$($e.Row.Name) – przeniesiona na $($l.Host.Display)"); continue }
        $e.Host.Vms.Add($e)
    }
    foreach ($hr in $hostList) {
        foreach ($e in $hr.Vms) {
            if ($e.Replica) { continue }
            $it = Get-ServerByGuest $gm.ByDisplay $e.Row $gm.ByVm $hr.Display
            if (-not $it -or -not $srv.Contains($it.Name)) { continue }
            $sr = $srv[$it.Name]; if ($sr.Alias) { $sr = $srv[$sr.Alias] }
            $e.Srv = $sr; $sr.InHost = $true
            # miejsce serwera wg maszyny z zestawienia (po usunięciu powtórzeń; działająca ma pierwszeństwo, np. przed starą kopią na innym hoście)
            if ($sr.Kind -in 'hvvm', 'unknown' -and (-not $sr.VmE -or ($e.Running -and -not $sr.VmE.Running))) { $sr.VmE = $e; $sr.HostName = $hr.Display; $sr.Place = $hr.Display }
        }
    }
    $hostArr = [object[]]$hostList.ToArray()
    $clusters = [ordered]@{}
    foreach ($hr in @($hostArr | Sort-Object Cluster, Display)) { if ($hr.Cluster) { if (-not $clusters.Contains($hr.Cluster)) { $clusters[$hr.Cluster] = [System.Collections.Generic.List[object]]::new() }; $clusters[$hr.Cluster].Add($hr) } }
    $roles = [ordered]@{}
    foreach ($r in $srv.Values) { if ($r.Alias) { continue }; foreach ($i in $r.Roles) { if (-not $roles.Contains($i.Key)) { $roles[$i.Key] = [System.Collections.Generic.List[object]]::new() }; $roles[$i.Key].Add([pscustomobject]@{ R = $r; I = $i }) } }
    # Uwagi o zakresie danych (co jest niedostępne albo pochodzi ze starszych danych)
    $all = @($srv.Values)
    $nDer = @($all | Where-Object { $_.S -and $_.Derived }).Count
    if ($nDer) { $notes.Add("Role $(Get-PlCount $nDer 'serwera' 'serwerów' 'serwerów') (oznaczone *) ustalono z nazw wyświetlanych ról Windows – dane sprzed aktualizacji programu; pełna lista ról, usług ról i aplikacji (SQL Server, Exchange, Veeam…) pojawi się po najbliższym skanie.") }
    $nApp = @($all | Where-Object { $_.S -and -not $_.Derived -and -not $_.AppsKnown }).Count
    if ($nApp) { $notes.Add("Aplikacje rozpoznawane po usługach (SQL Server, Exchange, Veeam…) dla $(Get-PlCount $nApp 'serwera' 'serwerów' 'serwerów') pojawią się po najbliższym skanie.") }
    $nOff = @($all | Where-Object { $_.S -and $_.Status -ne 'ok' }).Count
    if ($nOff) { $notes.Add("Serwery bez połączenia ($nOff): role i system z ostatniej udanej migawki, bez szczegółów (instancje SQL, witryny IIS, zakresy DHCP, strefy DNS, udziały).") }
    foreach ($hr in @($hostArr | Where-Object { $_.Stale })) { $notes.Add("Host $($hr.Display) bez połączenia – maszyny z ostatniego udanego skanu hosta ($($hr.At)); maszyny przeniesione od tego czasu na inne hosty z listy są liczone raz$(if ($hr.Moved.Count) { ' (' + ($hr.Moved -join '; ') + ')' }).") }
    foreach ($hr in @($hostArr | Where-Object { $_.NoList })) { $notes.Add("Host $($hr.Display): $($hr.NoList) – jego maszyny nie są wliczone do sum.") }
    if ($dups) { $notes.Add("Maszyny zgłoszone przez kilka węzłów klastra (skany węzłów z różnych chwil, migracja w trakcie) liczone raz: $dups.") }
    foreach ($cn in $clusters.Keys) {
        $nodes = [System.Collections.Generic.List[string]]::new()
        foreach ($hr in $clusters[$cn]) { foreach ($nn in ("$($hr.S.PSObject.Properties['HvClusterNodes'].Value)" -split ',\s*')) { $nn = ($nn -replace '\s*\(.*$', '').Trim(); if ($nn -and -not $nodes.Contains($nn.ToUpperInvariant())) { $nodes.Add($nn.ToUpperInvariant()) } } }
        $miss = @($nodes | Where-Object { -not (Find-ServerKey $_) })
        if ($miss.Count) { $notes.Add("Klaster ${cn}: węzły spoza listy serwerów ($($miss -join ', ')) – ich maszyny nie są w zestawieniu.") }
    }
    $ats = @($all | ForEach-Object { $_.At } | Where-Object { $_ } | Sort-Object)
    # listy → tablice (PS 5.1: @(List[object]) rzuca „Argument types do not match”)
    foreach ($hr in $hostArr) { $hr.Vms = [object[]]$hr.Vms.ToArray() }
    foreach ($h in $clusters, $roles) { foreach ($k in @($h.Keys)) { $h[$k] = [object[]]$h[$k].ToArray() } }
    @{
        Servers = $all; Hosts = $hostArr; Clusters = $clusters; Alone = @($hostArr | Where-Object { -not $_.Cluster } | Sort-Object Display); Roles = $roles; Notes = [string[]]$notes.ToArray(); Dups = $dups
        Vms = @(foreach ($hr in $hostArr) { foreach ($e in $hr.Vms) { $e } }); From = $(if ($ats.Count) { $ats[0] } else { '' }); To = $(if ($ats.Count) { $ats[-1] } else { '' })
    }
}
function Write-InfraCapacity([System.IO.TextWriter]$W, $C) {
    # Linia przydziału zasobów (host, klaster, całość) jako etykiety
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $p = [System.Collections.Generic.List[string]]::new()
    $p.Add("Maszyny: <b>$($C.Run)</b> działa z <b>$($C.Vms)</b>$(if ($C.Linux) { ", Linux: $($C.Linux)" })$(if ($C.Rep) { ", repliki: $($C.Rep)" })")
    if ($C.Threads) { $p.Add("vCPU działających : wątki <b>$($C.VcpuRun) : $($C.Threads)</b> ($(([math]::Round($C.VcpuRun / $C.Threads, 2)).ToString('0.00', $inv)) : 1)") }
    $p.Add("vCPU wszystkich maszyn: <b>$($C.VcpuAll)</b>")
    if ($C.RamHost) { $p.Add("RAM przydzielony: <b>$(Format-SizeGB $C.RamAsg)</b> z $(Format-SizeGB $C.RamHost) ($([math]::Round($C.RamAsg / $C.RamHost * 100))%)") }
    $p.Add("RAM startowy: <b>$(Format-SizeGB $C.RamStart)</b>$(if ($C.RamMax -gt $C.RamStart) { ", maks. z pamięcią dynamiczną $(Format-SizeGB $C.RamMax)" })")
    $p.Add("Dyski VM: <b>$(Get-InfraDiskCount $C)</b>, zajęte $(Format-SizeGB $C.DiskUsed)$(if ($C.DiskMax) { ", maks. $(Format-SizeGB $C.DiskMax)" })$(if ($C.DiskUnk) { " (rozmiar nieznany: $($C.DiskUnk))" })")
    $W.Write('<div class="cap">'); foreach ($t in $p) { $W.Write("<span>$t</span>") }; $W.Write('</div>')
}
function Export-InfrastructureReport {
    # Raport HTML „Infrastruktura Hyper-V – zestawienie ról i zasobów”: bez problemów i poziomów ważności, wszystkie wartości kodowane (HtmlEnc)
    param([string]$Path = '', [switch]$NoOpen)
    if (-not $script:Data.Count) { Show-Message 'Brak danych. Najpierw wykonaj skan.' 'Raport infrastruktury Hyper-V' 'warn'; return $null }
    if (-not $Path) {
        New-Item -ItemType Directory -Force -Path $Config.ReportDir | Out-Null
        $Path = Join-Path $Config.ReportDir ('Infrastruktura_HyperV_{0:yyyyMMdd_HHmm}.html' -f (Get-Date))
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $x = Get-InfraData
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $css = $script:ReportCss + @'
.tile small{display:block;color:var(--muted);font-size:12px;margin-top:4px}.tile b{font-size:24px}
nav{margin:14px 0 4px}nav a{color:var(--info);margin-right:16px;text-decoration:none}
.note{margin:10px 0 0;padding-left:20px;font-size:13px}.note li{margin:3px 0}
.host{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 18px 16px;margin:14px 0}.host h3{margin:2px 0 8px;font-size:15px}
.host .wrap{border-radius:8px}.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:3px 18px;margin:4px 0 8px;font-size:13px}.kv span{color:var(--muted);margin-right:6px}
.cap{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0 12px}.cap span{border:1px solid var(--line);border-radius:7px;padding:3px 9px;font-size:12.5px}
h2.cl{border-top:1px solid var(--line);padding-top:18px}
@media print{body{padding:0;font-size:12px}.host{break-inside:auto;border-color:#bbb}h2,h3{break-after:avoid}tr{break-inside:avoid}nav{display:none}}
'@
    # wpisy tabeli ról: „serwer (miejsce): szczegóły” – miejsce to host Hyper-V, „fizyczny”, „VMware”…
    $stTxt = @{ offline = 'bez połączenia'; skipped = 'pominięty'; none = 'nieskanowany'; ok = '' }
    $srvRef = { param($R) "$($R.Display)$(if ($R.Derived) { '*' }) ($((@($R.Place, $stTxt[$R.Status]) | Where-Object { $_ }) -join ', '))" }
    $enc = New-Object System.Text.UTF8Encoding $true
    $w = New-Object System.IO.StreamWriter($Path, $false, $enc)
    try {
        $now = Get-Date -Format 'yyyy-MM-dd HH:mm'
        $title = 'Infrastruktura Hyper-V – zestawienie ról i zasobów'
        $all = @($x.Servers)
        $cnt = @{}; foreach ($k in 'ok', 'offline', 'none', 'skipped') { $cnt[$k] = @($all | Where-Object { $_.Status -eq $k }).Count }
        $w.Write("<!DOCTYPE html><html lang=""pl""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width,initial-scale=1""><title>$(HtmlEnc $title) $now</title><style>$css</style></head><body>")
        $w.Write("<h1>$(HtmlEnc $title)</h1><div class=""muted"">Wygenerowano $now przez $(HtmlEnc "$env:USERDOMAIN\$env:USERNAME"), domena $(HtmlEnc $env:USERDNSDOMAIN), wersja programu $script:AppVersion. ")
        $w.Write("Dane z okresu: $(if ($x.From) { "$(HtmlEnc $x.From) – $(HtmlEnc $x.To)" } else { 'brak danych' }). Serwery na liście: $($all.Count) – z aktualnymi danymi: $($cnt.ok), bez połączenia: $($cnt.offline), nieskanowane: $($cnt.none)$(if ($cnt.skipped) { ", pominięte: $($cnt.skipped)" }).</div>")
        if ($x.Notes.Count) { $w.Write('<ul class="note muted">'); foreach ($n in $x.Notes) { $w.Write("<li>$(HtmlEnc $n)</li>") }; $w.Write('</ul>') }
        $w.Write('<nav><a href="#role">Role i usługi</a><a href="#hosty">Hosty i maszyny wirtualne</a><a href="#poza">Serwery poza Hyper-V</a><a href="#brak">Bez danych i Linux</a></nav>')
        # Kafelki: sumy ze wszystkich hostów z listą maszyn
        $c = Get-InfraCapacity $x.Hosts
        $outs = @($all | Where-Object { $_.Kind -in 'physical', 'vmware', 'other' -and -not $_.Alias })
        $nPhys = @($outs | Where-Object { $_.Kind -eq 'physical' }).Count; $nVmw = @($outs | Where-Object { $_.Kind -eq 'vmware' }).Count
        $tiles = @(
            @('Hosty Hyper-V', "$(@($x.Hosts).Count)", "klastry: $($x.Clusters.Count), hosty autonomiczne: $(@($x.Alone).Count)$(if (@($x.Hosts | Where-Object { $_.Rec.Status -ne 'ok' }).Count) { ", bez połączenia: $(@($x.Hosts | Where-Object { $_.Rec.Status -ne 'ok' }).Count)" })"),
            @('Maszyny wirtualne', "$($c.Run) / $($c.Vms)", "działające / wszystkie$(if ($c.Linux) { ", Linux: $($c.Linux)" })$(if ($c.Rep) { ", repliki: $($c.Rep)" })"),
            @('vCPU : wątki hostów', $(if ($c.Threads) { "$(([math]::Round($c.VcpuRun / $c.Threads, 2)).ToString('0.00', $inv)) : 1" } else { '–' }), "vCPU działających $($c.VcpuRun) / wątki $($c.Threads); wszystkie maszyny: $($c.VcpuAll) vCPU"),
            @('RAM przydzielony', $(if ($c.RamHost) { "$([math]::Round($c.RamAsg / $c.RamHost * 100))%" } else { '–' }), "$(Format-SizeGB $c.RamAsg) z $(Format-SizeGB $c.RamHost) RAM hostów; startowy $(Format-SizeGB $c.RamStart)$(if ($c.RamMax -gt $c.RamStart) { ", maks. $(Format-SizeGB $c.RamMax)" })"),
            @('Dyski VM', (Format-SizeGB $c.DiskUsed), "zajęte (pliki z checkpointami, także replik)$(if ($c.DiskMax) { ", maks. $(Format-SizeGB $c.DiskMax)" }); $(if ($c.DiskNA -and -not $c.DiskCnt) { 'liczba dysków nieznana' } else { "dysków: $(Get-InfraDiskCount $c)" })"),
            @('Serwery poza Hyper-V', "$($outs.Count)", "fizyczne: $nPhys, VMware: $nVmw, inne: $($outs.Count - $nPhys - $nVmw)")
        )
        $w.Write('<div class="tiles">')
        foreach ($t in $tiles) { $w.Write("<div class=""tile""><span class=""muted"">$(HtmlEnc $t[0])</span><b>$(HtmlEnc $t[1])</b><small>$(HtmlEnc $t[2])</small></div>") }
        $w.Write('</div>')

        # Role i usługi: wiersz na rolę, wszystkie serwery z listy (także fizyczne i spoza Hyper-V), kolejność kategorii z katalogu
        $catIdx = @{}; $i = 0; foreach ($k in $script:RoleCategories.Keys) { $catIdx[$k] = $i++ }
        $rr = @(foreach ($ck in $x.Roles.Keys) {
            $pp = $script:RoleCatalog[$ck].Split('|')
            $ents = @($x.Roles[$ck] | Sort-Object { $_.R.Display })
            $where = @(foreach ($e in $ents) { $sfx = (@($(if ($e.I.Label -ne $e.I.Name) { $e.I.Label }), $e.I.Detail) | Where-Object { $_ }) -join ', '; "$(& $srvRef $e.R)$(if ($sfx) { ': ' + $sfx })" })
            [pscustomobject]@{ 'Rola / usługa' = $pp[1]; Kategoria = $script:RoleCategories[$pp[0]]; Serwery = $ents.Count; 'Gdzie działa' = ($where -join '; '); _Sort = ('{0:D2}|{1}' -f $catIdx[$pp[0]], $pp[1]) }
        })
        $w.Write("<h2 id=""role"">Role i usługi <span class=""muted"">($($rr.Count))</span></h2>")
        Write-HtmlTable $w @($rr | Sort-Object _Sort)
        if (@($all | Where-Object { $_.Derived -and $_.S }).Count) { $w.Write('<p class="muted">* role ustalone z nazw wyświetlanych ról Windows (dane sprzed aktualizacji programu) – dokładna lista po najbliższym skanie</p>') }

        # Hosty i maszyny: zestawienie hostów, potem klastry (węzły z sumami klastra) i hosty autonomiczne
        $w.Write("<h2 id=""hosty"">Hosty i maszyny wirtualne <span class=""muted"">($(Get-PlCount (@($x.Hosts).Count) 'host' 'hosty' 'hostów'))</span></h2>")
        $hrow = { param($hr)
            $s = $hr.S; $hc = Get-InfraCapacity @($hr)
            [pscustomobject]@{
                Host = $hr.Display; Klaster = $hr.Cluster; 'Sprzęt' = (Get-HardwareSummary $hr.Rec.D); 'Maszyny (działa / wszystkie)' = $(if ($hr.NoList) { 'lista niedostępna' } else { "$($hc.Run) / $($hc.Vms)" })
                'vCPU : wątki' = $(if ($hc.Threads -and -not $hr.NoList) { "$($hc.VcpuRun) : $($hc.Threads) ($(([math]::Round($hc.VcpuRun / $hc.Threads, 2)).ToString('0.00', $inv)) : 1)" } else { '' })
                'RAM przydzielony' = $(if ($hc.RamHost -and -not $hr.NoList) { "$(Format-SizeGB $hc.RamAsg) z $(Format-SizeGB $hc.RamHost) ($([math]::Round($hc.RamAsg / $hc.RamHost * 100))%)" } else { '' })
                'Dyski VM' = $(if ($hr.NoList) { '' } else { "$(Get-InfraDiskCount $hc), zajęte $(Format-SizeGB $hc.DiskUsed)" }); 'Dane z' = "$($hr.At)$(if ($hr.Stale) { ' (host bez połączenia)' })"
                Flag = $(if ($hr.Rec.Status -ne 'ok') { 'muted' } else { '' })
            } }
        $ordered = @(foreach ($cn in $x.Clusters.Keys) { $x.Clusters[$cn] }) + @($x.Alone)
        Write-HtmlTable $w @(foreach ($hr in $ordered) { & $hrow $hr })
        $vmTable = { param($hr)
            $rows = @(foreach ($e in @($hr.Vms | Sort-Object { "$($_.Row.Name)" })) {
                $r = $e.Row; $sr = $e.Srv
                $dyn = "$($r.DynamicMem)" -eq 'Tak'; $mn = "$($r.PSObject.Properties['MemMinGB'].Value)"; $mx = "$($r.PSObject.Properties['MemMaxGB'].Value)"
                $ram = if ($dyn) { (@($(if ($e.Running) { "przydzielona $($r.MemGB) GB" }), "startowa $($r.MemStartupGB) GB", $(if ($mn -and $mx) { "dynamiczna $mn–$mx GB" } else { 'dynamiczna' })) | Where-Object { $_ }) -join '; ' } else { "$($r.MemStartupGB) GB (statyczna)" }
                $dsk = (@($(if ($e.DiskNA) { 'liczba dysków nieznana' } elseif ($e.DiskCnt) { Get-PlCount $e.DiskCnt 'dysk' 'dyski' 'dysków' }), $(if ($e.DiskMax) { "maks. $(Format-SizeGB $e.DiskMax)" }), $(if ("$($r.DisksGB)" -ne '') { "zajęte $(Format-SizeGB $r.DisksGB)" }), $(if ($e.DiskUnk) { "rozmiar nieznany: $($e.DiskUnk)" })) | Where-Object { $_ }) -join ', '
                $who = if ($sr) { "$($sr.Display)$(if ($sr.Status -ne 'ok') { " ($($stTxt[$sr.Status]))" })" } elseif ($e.Replica) { 'replika' } elseif ($e.Linux) { 'Linux (nie skanowany)' } else { 'spoza listy' }
                $os = "$($r.PSObject.Properties['GuestOS'].Value)"; if (-not $os -and $sr -and $sr.S) { $os = "$($sr.S.OS)" }
                $nt = [System.Collections.Generic.List[string]]::new()
                if ($e.Replica) { $nt.Add("replika Hyper-V Replica$(if ("$($r.Replication)") { ", stan $($r.Replication)" })") }
                elseif ("$($r.PSObject.Properties['ReplicationMode'].Value)" -eq 'Primary') { $nt.Add("replikowana$(if ("$($r.Replication)") { " ($($r.Replication))" })") }
                if (-not $e.Running -and "$($r.PSObject.Properties['StateSince'].Value)") { $nt.Add("w tym stanie od $($r.StateSince)") }
                if ([int]$r.PSObject.Properties['Checkpoints'].Value) { $nt.Add("checkpointy: $($r.Checkpoints)") }
                if ($hr.Cluster -and "$($r.PSObject.Properties['Clustered'].Value)" -ne 'Tak') { $nt.Add('nie jest rolą klastra') }
                foreach ($n in $e.Notes) { $nt.Add($n) }
                [pscustomobject]@{
                    Maszyna = "$($r.Name)"; Stan = (Get-InfraVmState "$($r.State)"); 'Serwer na liście' = $who; 'System gościa' = $os; 'Role i usługi' = $(if ($sr) { "$($sr.RoleText)$(if ($sr.Derived -and $sr.RoleText) { ' *' })" } else { '' })
                    vCPU = $r.CPU; 'Pamięć' = $ram; Dyski = $dsk; 'Adresy IP' = "$($r.PSObject.Properties['GuestIP'].Value)"; 'Generacja / wersja' = "$($r.Gen) / $($r.Version)"; Uwagi = ($nt -join '; ')
                    Flag = $(if (-not $e.Running -or $e.Replica) { 'muted' } else { '' })
                }
            })
            Write-HtmlTable $w $rows
        }
        $hostCard = { param($hr)
            $s = $hr.S; $hw = @(Get-DataHardware $hr.Rec.D)
            $sub = (@($(if ($hr.Cluster) { "klaster $($hr.Cluster)" }), $(if ($hr.Rec.Status -ne 'ok') { (@($stTxt[$hr.Rec.Status], $hr.Rec.Why) | Where-Object { $_ }) -join ': ' })) | Where-Object { $_ }) -join ' · '
            $w.Write("<div class=""host""><h3>$(HtmlEnc $hr.Display)$(if ($sub) { ' <span class="muted">· ' + (HtmlEnc $sub) + '</span>' })</h3><div class=""kv"">")
            $thr = [int]$s.PSObject.Properties['HvLogicalCpus'].Value
            $kv = [ordered]@{
                'Sprzęt' = (Get-HardwareSummary $hr.Rec.D); 'Procesory' = "gniazda: $($s.PSObject.Properties['CpuSockets'].Value), rdzenie: $($s.PSObject.Properties['CpuCores'].Value), wątki: $($s.Cores)$(if ($thr -and $thr -ne [int]$s.Cores) { " (procesory logiczne hiperwizora: $thr)" })"
                'RAM' = $(if ((Get-HwValue $hw 'Pamięć' 'Razem') -match '^(\d+(?:\.\d+)?) GB') { "$($Matches[1]) GB" } else { "$($s.RamGB) GB" }); 'System' = "$($s.OS) ($($s.Build))"
                'Uptime' = "$([math]::Round([double]$s.UptimeDays)) dni"; 'Dane z' = "$($hr.Rec.At)$(if ($hr.Stale -and $hr.At -ne $hr.Rec.At) { " (maszyny: $($hr.At))" })"
            }
            if ($hr.Cluster) { $kv['Klaster'] = "$($hr.Cluster)$(if ("$($s.PSObject.Properties['HvClusterNodes'].Value)") { ': ' + $s.HvClusterNodes })" }
            foreach ($k in $kv.Keys) { if ("$($kv[$k])".Trim()) { $w.Write("<div><span>$(HtmlEnc $k)</span>$(HtmlEnc $kv[$k])</div>") } }
            $w.Write('</div>')
            if ($hr.NoList) { $w.Write("<p class=""muted"">$(HtmlEnc $hr.NoList)</p>") }
            else { Write-InfraCapacity $w (Get-InfraCapacity @($hr)); & $vmTable $hr }
            if ($hr.Moved.Count) { $w.Write("<p class=""muted"">Maszyny z migawki hosta, które są teraz w bieżących danych innego hosta (liczone tam): $(HtmlEnc ($hr.Moved -join '; '))</p>") }
            $w.Write('</div>')
        }
        foreach ($cn in $x.Clusters.Keys) {
            $nodes = @($x.Clusters[$cn])
            $w.Write("<h2 class=""cl"">Klaster $(HtmlEnc $cn) <span class=""muted"">(węzły na liście: $($nodes.Count))</span></h2><div class=""muted"">Suma klastra:</div>")
            Write-InfraCapacity $w (Get-InfraCapacity $nodes)
            foreach ($hr in $nodes) { & $hostCard $hr }
        }
        if (@($x.Alone).Count) {
            $w.Write("<h2 class=""cl"">Hosty autonomiczne <span class=""muted"">($(@($x.Alone).Count))</span></h2>")
            foreach ($hr in $x.Alone) { & $hostCard $hr }
        }
        if (-not @($x.Hosts).Count) { $w.Write('<p class="muted">Brak hostów Hyper-V z danymi na liście serwerów.</p>') }

        # Serwery poza Hyper-V (fizyczne, VMware, inne platformy) i goście Hyper-V spoza zestawienia hostów
        $w.Write("<h2 id=""poza"">Serwery poza Hyper-V <span class=""muted"">($($outs.Count))</span></h2>")
        $res = { param($R) $s = $R.S; if ($R.Kind -eq 'physical') { Get-HardwareSummary $R.D } else { (@("$($s.Cores) vCPU", "$([math]::Round([double]$s.RamGB, 1)) GB RAM") | Where-Object { $_ }) -join ' · ' } }
        Write-HtmlTable $w @(foreach ($r in @($outs | Sort-Object { $_.Kind -ne 'physical' }, Display)) {
            [pscustomobject]@{ Serwer = $r.Display; Platforma = $(if ($r.Kind -eq 'physical') { 'fizyczny' } else { "maszyna wirtualna $($r.Hv)" }); 'Sprzęt / zasoby' = (& $res $r); System = "$($r.S.OS)"
                'Role i usługi' = "$($r.RoleText)$(if ($r.Derived -and $r.RoleText) { ' *' })"; 'Dane z' = "$($r.At)$(if ($r.Status -ne 'ok') { " ($($stTxt[$r.Status]))" })"; Flag = $(if ($r.Status -ne 'ok') { 'muted' } else { '' }) }
        })
        $orph = @($all | Where-Object { $_.Kind -eq 'hvvm' -and -not $_.InHost -and -not $_.Alias } | Sort-Object Display)
        if ($orph.Count) {
            $w.Write("<h3>Maszyny Hyper-V na hostach spoza zestawienia <span class=""muted"">($($orph.Count))</span></h3>")
            Write-HtmlTable $w @(foreach ($r in $orph) {
                $hk = Find-ServerKey $r.HostName
                [pscustomobject]@{ Serwer = $r.Display; 'Host (wg gościa)' = $r.HostName; 'Zasoby (widziane w systemie gościa)' = (& $res $r); System = "$($r.S.OS)"; 'Role i usługi' = "$($r.RoleText)$(if ($r.Derived -and $r.RoleText) { ' *' })"
                    'Dane z' = "$($r.At)$(if ($r.Status -ne 'ok') { " ($($stTxt[$r.Status]))" })"; Uwagi = $(if (-not $r.HostName) { 'host nieznany (brak danych usług integracji)' } elseif (-not $hk) { 'hosta nie ma na liście serwerów' } else { 'maszyny nie ma w danych hosta (host bez danych albo maszyna przeniesiona)' }); Flag = '' }
            })
        }

        # Serwery bez aktualnych danych i maszyny z Linuksem
        $w.Write('<h2 id="brak">Serwery bez danych lub bez połączenia</h2>')
        Write-HtmlTable $w @(foreach ($r in @($all | Where-Object { $_.Status -ne 'ok' } | Sort-Object Status, Display)) {
            [pscustomobject]@{ Serwer = $r.Display; Stan = $(switch ($r.Status) { 'offline' { 'bez połączenia' } 'skipped' { 'pominięty' } default { 'nie skanowano' } }); Przyczyna = $r.Why
                'Ostatnie dane z' = $(if ($r.At) { $r.At } else { 'brak' }); 'Platforma / host' = $r.Place; System = $(if ($r.S) { "$($r.S.OS)" } else { '' }); 'Role i usługi (ostatnie znane)' = "$($r.RoleText)$(if ($r.Derived -and $r.RoleText) { ' *' })"; Flag = '' }
        })
        $lin = @($x.Vms | Where-Object { $_.Linux -and -not $_.Replica } | Sort-Object { $_.Host.Display }, { "$($_.Row.Name)" })
        $w.Write("<h3>Maszyny z Linuksem (nie skanowane) <span class=""muted"">($($lin.Count))</span></h3>")
        Write-HtmlTable $w @(foreach ($e in $lin) { [pscustomobject]@{ Maszyna = "$($e.Row.Name)"; Host = $e.Host.Display; Stan = (Get-InfraVmState "$($e.Row.State)"); 'System gościa' = "$($e.Row.GuestOS)"; 'Adresy IP' = "$($e.Row.PSObject.Properties['GuestIP'].Value)"; vCPU = $e.Row.CPU; 'RAM [GB]' = $e.Row.MemStartupGB; Flag = '' } })
        $w.Write('</body></html>')
    } finally { $w.Dispose() }
    $kb = [math]::Round((Get-Item -LiteralPath $Path).Length / 1KB)
    Write-Log "Raport infrastruktury Hyper-V: $Path ($kb KB, $([math]::Round($sw.Elapsed.TotalSeconds, 1)) s)" 'OK' 'Raport'
    if (-not $NoOpen -and -not $script:Headless) {
        Show-Toast "Zapisano raport infrastruktury Hyper-V: $([IO.Path]::GetFileName($Path)) ($kb KB)" 'ok'
        try { Start-Process $Path } catch { Write-Log "Nie udało się otworzyć raportu: $($_.Exception.Message)" 'WARN' 'Raport' }
    }
    $Path
}
#endregion

#region ── Weryfikacja stanu serwerów: uruchamianie, ocena, widok, eksport ──────
# Lekkie sprawdzenie bieżącego stanu ($HealthCollector, kilka sekund na serwer) – osobna operacja silnika z własną pulą wątków (Health), więc
# nie czeka za pełnym skanem i go nie zakłóca. Wynik każdego serwera jest w pamięci i w Cache\health_last.json (ostatnie sprawdzenie widać po
# ponownym uruchomieniu); bez migawek, dziennika dostępności i wpływu na analizę skanów. Status i ustalenia ocenia stacja wg progów z Ustawień.
$script:Health     = @{}   # nazwa serwera z listy → wynik ostatniego sprawdzenia
$script:HealthGen  = 0     # zmiana progów albo wyciszeń – ocena od nowa (ocena jest zapamiętywana w wyniku, Get-HealthState)
$script:HealthBusy = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)   # serwery w trwającym sprawdzeniu
$script:HealthAutoNext = $null   # następne sprawdzenie automatyczne (UTC); $null – wyłączone
$script:HealthAuthBlock = ''     # konto, którego poświadczenia odrzuciły kolejne serwery – sprawdzanie automatyczne wstrzymane do zmiany konta lub hasła
$script:HealthLastRun  = ''      # koniec ostatniego sprawdzenia w tej sesji
$script:HealthMeta = @{
    'Krytyczny'      = @{ C = '#FF6B78'; B = '#2EFF5C6C'; I = 'EA39'; F = 'crit' }
    'Ostrzeżenie'    = @{ C = '#FFC15E'; B = '#2EFFB547'; I = 'E7BA'; F = 'warn' }
    'OK'             = @{ C = '#4FD1A1'; B = '#264FD1A1'; I = 'E930'; F = '' }
    'Nie sprawdzono' = @{ C = '#8791A5'; B = '#1E252F'; I = 'E9CE'; F = 'muted' }
    'Pominięty'      = @{ C = '#8791A5'; B = '#1E252F'; I = 'E738'; F = 'muted' }
}
function Get-HealthCacheFile { Join-Path $Config.CacheDir 'health_last.json' }
function Format-HealthUptime($Hours) { if ($null -eq $Hours -or "$Hours" -eq '') { '?' } elseif ([double]$Hours -lt 48) { "$([math]::Round([double]$Hours, 1)) h" } else { "$([math]::Round([double]$Hours / 24, 1)) dni" } }
function Get-HealthStoppedServices($D, $C) {
    # Usługi automatyczne niedziałające po odfiltrowaniu (jak w analizie skanu): lista pomijanych (Ustawienia → Listy), start wyzwalany zdarzeniem
    # zakończony kodem 0 albo 1077 (usługa sama kończy pracę) oraz opóźniony start w pierwszych 10 minutach po uruchomieniu (jeszcze nie ruszyła)
    @(foreach ($s in @($D.AutoStopped)) {
        if (-not $s) { continue }
        $skip = $false
        foreach ($p in @($C.IgnoredStoppedServices)) { if ("$($s.Name)" -like $p) { $skip = $true; break } }
        if ($skip -or ($s.Trigger -and "$($s.ExitCode)" -in '0', '1077') -or ($s.Delayed -and "$($D.UptimeHours)" -ne '' -and [double]$D.UptimeHours -lt (10 / 60))) { continue }
        $s
    })
}
function Get-HealthExitNote([string]$Code) { switch -regex ($Code) { '^0?$' { '' } '^1067$' { ' – proces usługi zakończył się nieoczekiwanie (kod 1067)' } '^1066/' { " – usługa zgłosiła własny błąd (kod $Code)" } '^1077$' { ' – nie była uruchamiana od startu systemu (kod 1077)' } default { " (kod wyjścia $Code)" } } }
function Get-HealthFindings($H, $C, [double]$StationOffset = 0) {
    # Ocena wyniku weryfikacji: ustalenia (poziom, obszar, opis). $C – progi ($Config), $StationOffset – korekta zegara stacji (mediana serwerów,
    # Update-StationClock), jak w analizie skanu. Bez stanu programu, więc da się ją sprawdzić osobno.
    # Opisy bez przykładowych treści zdarzeń i nazw procesów (są w szczegółach) – wyciszenie ustalenia działa także przy kolejnych sprawdzeniach.
    # Klucz wyciszenia (Get-IssueKey) zamienia tylko liczby: w opisie żadnych części zmiennych między sprawdzeniami (źródło zdarzenia, znak
    # różnicy czasu, stan usługi, właściciel CSV, kod heartbeatu, lista przyczyn restartu) – te są w szczegółach (Format-HealthDetail)
    $f = New-Object System.Collections.Generic.List[object]
    function F([string]$Sev, [string]$Area, [string]$Text) { $f.Add([pscustomobject]@{ Severity = $Sev; Area = $Area; Text = $Text }) }
    if (-not $H) { return }
    if (-not $H.Ok) {
        $cause = if ("$($H.DiagCause)") { "$($H.DiagCause)" } else { Get-ShortText "$($H.Error)" 200 }
        if ("$($H.ErrorId)" -eq 'SrTimeout') { F 'Krytyczny' 'Łączność' 'Sprawdzenie nie zakończyło się w limicie czasu – serwer odpowiada bardzo wolno albo WinRM się zawiesił' }
        elseif ("$($H.DiagClass)" -eq 'Remote') { F 'Ostrzeżenie' 'Łączność' $(if ("$($H.DiagCause)") { "$($H.DiagCause)" } else { "Serwer odpowiada, ale weryfikacja się nie powiodła: $cause" }) }
        else { F 'Krytyczny' 'Łączność' "Brak połączenia: $cause" }
        return $f.ToArray()
    }
    $d = $H.Data
    if (-not $d) { F 'Ostrzeżenie' 'Weryfikacja' 'Serwer nie zwrócił wyniku weryfikacji'; return $f.ToArray() }
    $isHv = [bool]($d.HyperV -or @($d.KeyServices | Where-Object { $_ -and "$($_.Name)" -eq 'vmms' }).Count)
    $al = @($d.Alarms | Where-Object { $_ })
    # stabilność: nieoczekiwane wyłączenie (Kernel-Power 41, EventLog 6008) i BSOD (BugCheck 1001) w ciągu doby; które z tych zdarzeń wystąpiły – w szczegółach
    $unexp = @($al | Where-Object { ("$($_.Source)" -eq 'Microsoft-Windows-Kernel-Power' -and [int]$_.Id -eq 41) -or ("$($_.Source)" -eq 'EventLog' -and [int]$_.Id -eq 6008) })
    if ($unexp.Count) { F 'Krytyczny' 'Stabilność' "Nieoczekiwane wyłączenie lub reset w ciągu 24 h (Kernel-Power 41 lub EventLog 6008), ostatnio $(@($unexp | Sort-Object Last -Descending)[0].Last)" }
    $bsod = @($al | Where-Object { [int]$_.Id -eq 1001 })
    if ($bsod.Count) { F 'Krytyczny' 'Stabilność' "Awaria systemu (BSOD, BugCheck 1001) w ciągu 24 h: $([int](@($bsod | Measure-Object Count -Sum).Sum)), ostatnio $(@($bsod | Sort-Object Last -Descending)[0].Last)" }
    # zdarzenia: sumy System + Application
    $ev = @($d.Events | Where-Object { $_ })
    $sum = @{ C1 = 0; E1 = 0; W1 = 0; C24 = 0; E24 = 0; W24 = 0 }
    foreach ($l in $ev) { foreach ($k in @($sum.Keys)) { $sum[$k] += [int]$l.$k } }
    if ($sum.C1) { F 'Krytyczny' 'Zdarzenia' "Zdarzenia krytyczne w ostatniej godzinie: $($sum.C1) (źródła w szczegółach)" }
    # kluczowe usługi ról (stan, np. Stopped albo Start Pending – w szczegółach)
    $keyNames = @($d.KeyServices | Where-Object { $_ } | ForEach-Object { "$($_.Name)" })
    foreach ($k in @($d.KeyServices | Where-Object { $_ -and "$($_.State)" -ne 'Running' })) { F $(if ("$($k.Sev)" -eq 'warn') { 'Ostrzeżenie' } else { 'Krytyczny' }) 'Usługi' "Kluczowa usługa roli $($k.Role) nie działa: $($k.DisplayName) ($($k.Name))" }
    # dyski (lokalne wolumeny i CSV, których właścicielem jest ten węzeł); duży wolumen z co najmniej DiskMinFreeGB wolnego – ostrzeżenie zamiast krytycznego
    foreach ($v in @($d.Volumes | Where-Object { $_ -and "$($_.FreePct)" -ne '' })) {
        $p = [double]$v.FreePct
        $big = [int]$C.DiskMinFreeGB -gt 0 -and [double]$v.FreeGB -ge [int]$C.DiskMinFreeGB
        $txt = "Mało miejsca na dysku $($v.Drive)$(if ("$($v.Label)") { " ($($v.Label))" }): $p% wolnego ($($v.FreeGB) z $($v.SizeGB) GB)"
        if ($p -lt [int]$C.DiskCritPct -and -not $big) { F 'Krytyczny' 'Dyski' $txt }
        elseif ($p -lt [int]$C.DiskWarnPct -or $p -lt [int]$C.DiskCritPct) { F 'Ostrzeżenie' 'Dyski' $txt }
    }
    # dysk fizyczny: tylko Warning i Unhealthy (Unknown albo brak stanu – bez oceny, jak w skanie); stan operacyjny w szczegółach
    $pdSev = @{ 'Warning' = 'Ostrzeżenie'; 'Unhealthy' = 'Krytyczny' }
    foreach ($x in @($d.PhysicalDisksBad | Where-Object { $_ -and $pdSev.ContainsKey("$($_.Health)") })) { F $pdSev["$($x.Health)"] 'Dyski' "Dysk fizyczny w stanie $($x.Health): $($x.Name)$(if ("$($x.Serial)") { ", nr ser. $($x.Serial)" })" }
    # klaster i maszyny wirtualne (nazwa klastra, stan i właściciel CSV – w szczegółach)
    $cl = $d.Cluster
    if ($cl) {
        foreach ($x in @($cl.NodesBad | Where-Object { $_ })) { F $(if ("$($x.State)" -eq 'Down') { 'Krytyczny' } else { 'Ostrzeżenie' }) 'Klaster' "Węzeł klastra w stanie $($x.State): $($x.Name)" }
        foreach ($x in @($cl.CsvBad | Where-Object { $_ })) { F 'Krytyczny' 'Klaster' "Wolumen CSV klastra nie jest Online: $($x.Name)" }
        foreach ($x in @($cl.GroupsBad | Where-Object { $_ })) { F $(if ("$($x.State)" -eq 'Failed') { 'Krytyczny' } else { 'Ostrzeżenie' }) 'Klaster' "Rola klastra w stanie $($x.State): $($x.Name)$(if ("$($x.Type)") { " ($($x.Type))" })" }
    }
    foreach ($x in @($d.HyperV.Bad | Where-Object { $_ })) { F $(if ("$($x.Sev)" -eq 'crit') { 'Krytyczny' } else { 'Ostrzeżenie' }) 'Hyper-V' "Maszyna wirtualna $($x.Name) $($x.Why)" }
    # kontroler domeny
    $dc = $d.Dc
    if ($dc) {
        foreach ($x in @($dc.ReplFailures | Where-Object { $_ })) { F 'Krytyczny' 'Active Directory' "Replikacja AD z $($x.Partner) nie działa: błędów z rzędu $($x.Count)$(if ("$($x.First)") { " od $($x.First)" }), ostatni błąd $($x.LastError)" }   # „kod N” zostałby w kluczu wyciszenia (Get-IssueKey), a kod ostatniego błędu się zmienia
        if ("$($dc.SysvolReady)" -eq '0') { F 'Krytyczny' 'Active Directory' 'SysvolReady = 0 – kontroler domeny nie udostępnia SYSVOL ani NETLOGON (zasady grupy i skrypty logowania)' }
        else { foreach ($x in 'Sysvol', 'Netlogon') { if ($null -ne $dc.$x -and -not $dc.$x) { F 'Krytyczny' 'Active Directory' "Kontroler domeny nie udostępnia udziału $($x.ToUpperInvariant())" } } }
        if ([int]$dc.DsErrors) { F 'Ostrzeżenie' 'Active Directory' "Błędy w dzienniku Directory Service w ciągu 24 h: $([int]$dc.DsErrors)" }
        if ([int]$dc.DfsrErrors) { F 'Ostrzeżenie' 'Active Directory' "Błędy w dzienniku DFS Replication (SYSVOL) w ciągu 24 h: $([int]$dc.DfsrErrors)" }
    }
    # błędy sprawdzeń (połączenie działa, padło jedno sprawdzenie)
    foreach ($e in @($d.Errors | Where-Object { $_ })) { F 'Ostrzeżenie' 'Weryfikacja' "Nie udało się sprawdzić – $e" }
    # usługi automatyczne (bez kluczowych – te wyżej)
    foreach ($s in @(Get-HealthStoppedServices $d $C | Where-Object { $keyNames -notcontains "$($_.Name)" })) { F 'Ostrzeżenie' 'Usługi' "Usługa automatyczna nie działa: $($s.DisplayName) ($($s.Name))$(Get-HealthExitNote "$($s.ExitCode)")" }
    # dużo zdarzeń
    if ($sum.E1 -ge [int]$C.HealthErr1hWarn) { F 'Ostrzeżenie' 'Zdarzenia' "Dużo błędów w dziennikach System i Application w ostatniej godzinie: $($sum.E1) (próg $($C.HealthErr1hWarn))" }
    if ($sum.E24 -ge [int]$C.HealthErr24hWarn) { F 'Ostrzeżenie' 'Zdarzenia' "Dużo błędów w dziennikach System i Application w ciągu 24 h: $($sum.E24) (próg $($C.HealthErr24hWarn))" }
    if ($sum.W24 -ge [int]$C.HealthWarn24hWarn) { F 'Ostrzeżenie' 'Zdarzenia' "Dużo ostrzeżeń w dziennikach System i Application w ciągu 24 h: $($sum.W24) (próg $($C.HealthWarn24hWarn))" }
    # zdarzenia alarmowe z doby: dysk, NTFS, sprzęt (WHEA), awarie usług
    $kind = @{ 'disk' = 'Błędy dysku'; 'ntfs' = 'Błędy systemu plików NTFS'; 'microsoft-windows-ntfs' = 'Błędy systemu plików NTFS'; 'microsoft-windows-whea-logger' = 'Błędy sprzętowe (WHEA)'; 'service control manager' = 'Awaria usługi' }
    foreach ($a in @($al | Where-Object { $kind.ContainsKey("$($_.Source)".ToLowerInvariant()) })) { F 'Ostrzeżenie' 'Zdarzenia' "$($kind["$($a.Source)".ToLowerInvariant()]) ($($a.Source) $($a.Id)) w ciągu 24 h: $($a.Count), ostatnio $($a.Last)" }
    # obciążenie
    if ("$($d.CpuPct)" -ne '' -and [int]$d.CpuPct -ge [int]$C.HealthCpuWarnPct) { F 'Ostrzeżenie' 'Wydajność' "Wysokie obciążenie CPU: $($d.CpuPct)% (średnia z pomiarów, próg $($C.HealthCpuWarnPct)%)" }
    # host Hyper-V: zajęty RAM to pamięć maszyn – liczy się zapas wolnej pamięci (jak w analizie skanu)
    if ($isHv) { if ("$($d.RamFreeGB)" -ne '' -and [double]$d.RamFreeGB -lt [int]$C.HvHostMinFreeGB) { F 'Ostrzeżenie' 'Wydajność' "Mało wolnej pamięci na hoście Hyper-V: $($d.RamFreeGB) GB (próg $($C.HvHostMinFreeGB) GB)" } }
    elseif ("$($d.RamPct)" -ne '' -and [int]$d.RamPct -ge [int]$C.RamWarnPct) { F 'Ostrzeżenie' 'Wydajność' "Wysokie użycie RAM: $($d.RamPct)% (próg $($C.RamWarnPct)%)" }
    if ("$($d.CommitPct)" -ne '' -and [int]$d.CommitPct -ge [int]$C.CommitWarnPct) { F 'Ostrzeżenie' 'Wydajność' "Wysokie użycie pamięci wirtualnej (commit): $($d.CommitPct)% (próg $($C.CommitWarnPct)%)" }
    # restart, certyfikaty, karty sieciowe, czas, IIS
    if (@($d.PendingReboot | Where-Object { $_ }).Count) { F 'Ostrzeżenie' 'System' 'Oczekuje na restart (przyczyny w szczegółach)' }   # lista przyczyn (CBS, Windows Update …) rośnie w trakcie instalacji
    foreach ($x in @($d.Certs | Where-Object { $_ })) { F 'Ostrzeżenie' 'Certyfikaty' $(if ([int]$x.DaysLeft -lt 0) { "Certyfikat komputera wygasł $(-[int]$x.DaysLeft) dni temu: $($x.Subject) (ważny do $($x.NotAfter))" } else { "Certyfikat komputera wygasa za $([int]$x.DaysLeft) dni: $($x.Subject) (ważny do $($x.NotAfter))" }) }
    $upEver = @($H.UpEver | Where-Object { $_ })
    foreach ($x in @($d.Adapters | Where-Object { $_ -and "$($_.Status)" -notin 'Up', 'Disabled' })) {
        $used = [bool]$x.Configured -or ($upEver -contains "$($x.Name)")
        if ($used) { F 'Ostrzeżenie' 'Sieć' "Karta sieciowa nie działa: $($x.Name) ($($x.Description))$(if ($x.Configured) { ' – ma ręcznie ustawiony adres IP' } else { ' – działała przy poprzednim sprawdzeniu' })" }
        else { F 'Info' 'Sieć' "Karta sieciowa rozłączona (prawdopodobnie nieużywany port): $($x.Name) ($($x.Description))" }
    }
    # różnica czasu: wartość bezwzględna i jeden opis dla obu poziomów – kierunek (znak) i korekta zegara stacji są w szczegółach
    if ("$($H.TimeOffsetSec)" -ne '') {
        $o = [math]::Abs([math]::Round([double]$H.TimeOffsetSec - $StationOffset, 1))
        $tt = "Różnica czasu względem stacji: $o s (ostrzeżenie od $([int]$C.TimeSkewWarnSec) s, krytyczny od $([int]$C.TimeSkewCritSec) s; Kerberos toleruje domyślnie 300 s)"
        if ($o -ge [int]$C.TimeSkewCritSec) { F 'Krytyczny' 'Czas' $tt } elseif ($o -ge [int]$C.TimeSkewWarnSec) { F 'Ostrzeżenie' 'Czas' $tt }
    }
    foreach ($x in @($d.Iis | Where-Object { $_ })) { F 'Ostrzeżenie' 'Usługi' "IIS: $("$($x.Type)".ToLowerInvariant()) $($x.Name) zatrzymana, a uruchamia się automatycznie" }
    # informacje (bez wpływu na status)
    if ("$($d.UptimeHours)" -ne '' -and [double]$d.UptimeHours -lt 24) { F 'Info' 'System' "Serwer uruchomiony ponownie $(Format-HealthUptime $d.UptimeHours) temu (ostatni start $($d.LastBoot))" }
    if ([int]$d.PendingFileRename) { F 'Info' 'System' "Oczekujące operacje na plikach przy restarcie (PendingFileRenameOperations): $([int]$d.PendingFileRename) – zwykle po instalacji albo aktualizacji programu; nie zmienia statusu" }
    foreach ($l in @($ev | Where-Object { $_.Capped })) { F 'Info' 'Zdarzenia' "Dziennik $($l.Log): osiągnięto limit $($l.Read) zdarzeń – liczniki z 24 h obejmują ostatnie $($l.CoveredHours) h" }
    $f.ToArray()
}
function Get-HealthState([string]$Name) {
    # Status i ustalenia serwera (problemy w formacie New-Issue: wyciszanie, menu, kolory); zapamiętane w wyniku do zmiany progów lub wyciszeń
    $h = $script:Health[$Name]
    if (-not $h) { return $null }
    $c = $h.PSObject.Properties['_Eval']
    if ($c -and $c.Value -and $h._Gen -eq $script:HealthGen) { return $c.Value }
    $iss = @(foreach ($x in @(Get-HealthFindings $h $Config ([double]$script:StationOffset))) { $i = New-Issue $Name $x.Severity $x.Area $x.Text 'Health'; if (Test-IssueIgnored $Name $i.IssueKey) { $i.Ignored = $true; $i.Flag = 'muted' }; $i })
    $act = @($iss | Where-Object { -not $_.Ignored })
    $st = if (@($act | Where-Object { $_.Rank -eq 0 }).Count) { 'Krytyczny' } elseif (@($act | Where-Object { $_.Rank -eq 1 }).Count) { 'Ostrzeżenie' } else { 'OK' }
    $iss = @(@($act | Where-Object { $_.Rank -eq 0 }) + @($act | Where-Object { $_.Rank -eq 1 }) + @($act | Where-Object { $_.Rank -ge 2 }) + @($iss | Where-Object { $_.Ignored }))   # kolejność ustaleń w poziomie zostaje (Sort-Object w 5.1 nie jest stabilny)
    $ev = [pscustomobject]@{ Status = $st; Issues = [object[]]$iss; Stopped = $(if ($h.Ok -and $h.Data -and $null -ne $h.Data.AutoStopped) { @(Get-HealthStoppedServices $h.Data $Config).Count } else { $null }) }
    $h | Add-Member -NotePropertyName _Eval -NotePropertyValue $ev -Force
    $h | Add-Member -NotePropertyName _Gen -NotePropertyValue $script:HealthGen -Force
    $ev
}
function Format-HealthDetail($H, $C, [double]$StationOffset = 0) {
    # Panel szczegółów (i raport HTML): pełne listy z ostatniego sprawdzenia – tekst do zaznaczenia i skopiowania; także zmienne części, których
    # nie ma w opisach ustaleń (kierunek różnicy czasu, stan usług, właściciel CSV, heartbeat) – $StationOffset jak w Get-HealthFindings
    if (-not $H) { return 'Serwer nie był jeszcze sprawdzany – zaznacz go i kliknij „Sprawdź zaznaczone” albo prawy klik → Sprawdź stan.' }
    $buf = New-Object System.Collections.Generic.List[string]   # nazwa inna niż pętle ($lg): zmienne nie rozróżniają wielkości liter
    $sec = { param([string]$Title, $Lines) $Lines = @($Lines | Where-Object { "$_" }); if ($Lines.Count) { $buf.Add(''); $buf.Add($Title); foreach ($x in $Lines) { $buf.Add("  • $x") } } }
    $buf.Add("$(Get-DisplayName $H.Name) – sprawdzono $($H.CheckedAt)$(if ("$($H.DurationSec)" -ne '') { ", czas $($H.DurationSec) s" })$(if ("$($H.WinRmMs)" -ne '') { ", odpowiedź WinRM $($H.WinRmMs) ms" })")
    if (-not $H.Ok) {
        $buf.Add("Brak wyniku: $(if ("$($H.DiagCause)") { $H.DiagCause } else { $H.Error })")
        if ("$($H.DiagRemedy)") { $buf.Add("Zalecenie: $($H.DiagRemedy)") }
        if ("$($H.Error)" -and "$($H.DiagCause)") { $buf.Add("Błąd: $(Get-ShortText $H.Error 400)") }
        $buf.Add('Szczegóły próby połączenia: prawy klik → Diagnozuj połączenie.')
        return ($buf -join [Environment]::NewLine)
    }
    $d = $H.Data
    # różnica czasu ze znakiem (+ – zegar serwera przed stacją) i po korekcie zegara stacji (mediana serwerów)
    $tz = ''
    if ("$($H.TimeOffsetSec)" -ne '') {
        $sg = { param([double]$x) "$(if ($x -gt 0) { '+' })$x" }; $tof = [math]::Round([double]$H.TimeOffsetSec - $StationOffset, 1)
        $tz = " · różnica czasu względem stacji $(& $sg $H.TimeOffsetSec) s$(if ($StationOffset) { " (po uwzględnieniu przesunięcia zegara stacji o $StationOffset s: $(& $sg $tof) s)" })$(if ([math]::Abs($tof) -ge [int]$C.TimeSkewWarnSec) { if ($tof -gt 0) { ' – zegar serwera się spieszy' } else { ' – zegar serwera się spóźnia' } })"
    }
    $buf.Add("System: $($d.OS) $($d.Build)$(if ("$($d.Model)") { " · $($d.Model)" }) · ostatni start $($d.LastBoot) (uptime $(Format-HealthUptime $d.UptimeHours))$(if ("$($d.PSVersion)") { " · PowerShell $($d.PSVersion)" })")
    $buf.Add("CPU $($d.CpuPct)%$(if (@($d.CpuSamples).Count) { " (pomiary: $(@($d.CpuSamples) -join ', '))" } elseif ("$($d.CpuSource)") { " ($($d.CpuSource))" }) · RAM $($d.RamPct)% (wolne $($d.RamFreeGB) z $($d.RamGB) GB) · pamięć wirtualna $($d.CommitPct)%$tz")
    if (@($d.Roles | Where-Object { $_ }).Count) { $buf.Add("Role: $(@($d.Roles | Where-Object { $_ }) -join ', ')") }
    $stop = @(Get-HealthStoppedServices $d $C)
    $all = @($d.AutoStopped | Where-Object { $_ })
    & $sec "Usługi automatyczne niedziałające ($($stop.Count)$(if ($all.Count -gt $stop.Count) { "; pominięte wg listy i startu wyzwalanego: $($all.Count - $stop.Count)" })):" @($stop | ForEach-Object { "$($_.DisplayName) ($($_.Name)) – $($_.State)$(Get-HealthExitNote "$($_.ExitCode)")$(if ($_.Delayed) { ' [opóźniony start]' })$(if ($_.Trigger) { ' [start wyzwalany]' })" })
    & $sec 'Kluczowe usługi ról:' @($d.KeyServices | Where-Object { $_ } | ForEach-Object { "$($_.Role): $($_.DisplayName) ($($_.Name)) – $($_.State)" })
    $ev = @($d.Events | Where-Object { $_ })
    & $sec 'Zdarzenia (krytyczne / błędy / ostrzeżenia):' @($ev | ForEach-Object { "$($_.Log): 1 h $($_.C1)/$($_.E1)/$($_.W1) · 24 h $($_.C24)/$($_.E24)/$($_.W24) (odczytano $($_.Read)$(if ($_.Capped) { "; limit – dane z ostatnich $($_.CoveredHours) h" }))" })
    & $sec 'Najczęstsze i krytyczne zdarzenia z 24 h:' @(foreach ($lg in $ev) { foreach ($t in @($lg.Top | Where-Object { $_ })) { "$($lg.Log): $($t.Source) (ID $($t.Id), $(switch ([int]$t.Level) { 1 { 'krytyczne' } 2 { 'błąd' } default { 'ostrzeżenie' } })) ×$($t.Count), ostatnio $($t.Last)$(if ("$($t.Message)") { " – $($t.Message)" })" } })
    & $sec 'Zdarzenia alarmowe z 24 h (dysk, NTFS, WHEA, wyłączenia, BSOD, awarie usług):' @($d.Alarms | Where-Object { $_ } | ForEach-Object { "$($_.Source) $($_.Id) ×$($_.Count), ostatnio $($_.Last)$(if ("$($_.Message)") { " – $($_.Message)" })" })
    $pc = @($d.TopCpu | Where-Object { $_ } | ForEach-Object { "$($_.Name) (PID $($_.Pid)) $($_.Cpu)%" }); $pm = @($d.TopMem | Where-Object { $_ } | ForEach-Object { "$($_.Name) (PID $($_.Pid)) $($_.MB) MB" })
    & $sec 'Najbardziej obciążające procesy (CPU w okresie pomiaru, pamięć – zestaw roboczy):' @($(if ($pc.Count) { "CPU: $($pc -join ' · ')" }), $(if ($pm.Count) { "Pamięć: $($pm -join ' · ')" }))
    & $sec 'Wolumeny:' @($d.Volumes | Where-Object { $_ } | ForEach-Object { "$($_.Drive)$(if ("$($_.Label)") { " ($($_.Label))" }) – $($_.FreePct)% wolnego ($($_.FreeGB) z $($_.SizeGB) GB)" })
    if ("$($d.PhysicalDiskCount)" -ne '') { & $sec "Dyski fizyczne ($($d.PhysicalDiskCount)):" @(if (@($d.PhysicalDisksBad).Count) { @($d.PhysicalDisksBad | Where-Object { $_ } | ForEach-Object { "$($_.Name) $($_.Media) – $($_.Health) ($($_.Status))" }) } else { 'wszystkie w stanie Healthy' }) }
    & $sec 'Karty sieciowe (fizyczne):' @($d.Adapters | Where-Object { $_ } | ForEach-Object { "$($_.Name) ($($_.Description)) – $($_.Status)$(if ("$($_.Status)" -eq 'Up' -and "$($_.Speed)") { ", $($_.Speed)" })" })
    & $sec 'Certyfikaty komputera wygasające lub wygasłe:' @($d.Certs | Where-Object { $_ } | ForEach-Object { "$($_.Subject) – ważny do $($_.NotAfter) ($($_.DaysLeft) dni), wystawca $($_.Issuer), odcisk $($_.Thumbprint)" })
    & $sec 'Oczekujący restart:' @($(if (@($d.PendingReboot).Count) { @($d.PendingReboot) -join ', ' }), $(if ([int]$d.PendingFileRename) { "operacje na plikach przy restarcie: $([int]$d.PendingFileRename)" }))
    if ($d.HyperV) { & $sec "Hyper-V: maszyny działające $($d.HyperV.Running) z $($d.HyperV.Total)$(if ([int]$d.HyperV.Replicas) { ", repliki: $($d.HyperV.Replicas)" }):" @(if (@($d.HyperV.Bad).Count) { @($d.HyperV.Bad | Where-Object { $_ } | ForEach-Object { $vs = @($(if ("$($_.Why)" -notlike "*($($_.State))*") { "$($_.State)" }), $(if ("$($_.Heartbeat)" -match '^(LostCommunication|NoContact|Error)') { "heartbeat $($_.Heartbeat)" }) | Where-Object { $_ }); "$($_.Name)$(if ($vs.Count) { " ($($vs -join ', '))" }): $($_.Why)" }) } else { 'wszystkie maszyny bez problemów' }) }
    if ($d.Cluster) { $cl = $d.Cluster; & $sec "Klaster $($cl.Name) (węzły: $($cl.Nodes), CSV: $($cl.Csv), role: $($cl.Groups)):" @(@($cl.NodesBad | Where-Object { $_ } | ForEach-Object { "węzeł $($_.Name) – $($_.State)" }) + @($cl.CsvBad | Where-Object { $_ } | ForEach-Object { "CSV $($_.Name) – $($_.State)$(if ("$($_.Owner)") { ", właściciel $($_.Owner)" })" }) + @($cl.GroupsBad | Where-Object { $_ } | ForEach-Object { "rola $($_.Name) – $($_.State)" }) + @(if (-not (@($cl.NodesBad).Count + @($cl.CsvBad).Count + @($cl.GroupsBad).Count)) { 'węzły Up, wolumeny CSV Online, role bez awarii' })) }
    if ($d.Dc) {
        $dc = $d.Dc
        $yn = { param($v) if ($null -eq $v) { '?' } elseif ($v) { 'tak' } else { 'NIE' } }
        $rp = if ($dc.ReplSource -ne 'Get-ADReplicationFailure') { 'replikacja AD: brak modułu ActiveDirectory albo błąd odczytu – ocena z dzienników' } elseif (@($dc.ReplFailures).Count) { "replikacja AD – błędy: $(@($dc.ReplFailures | Where-Object { $_ } | ForEach-Object { "$($_.Partner) (×$($_.Count), kod $($_.LastError), od $($_.First))" }) -join '; ')" } else { 'replikacja AD: bez błędów (Get-ADReplicationFailure)' }
        & $sec 'Kontroler domeny:' @("udziały SYSVOL: $(& $yn $dc.Sysvol), NETLOGON: $(& $yn $dc.Netlogon)$(if ("$($dc.SysvolReady)" -ne '') { ", SysvolReady: $($dc.SysvolReady)" })", $rp, "Directory Service – błędy z 24 h: $([int]$dc.DsErrors)$(if ("$($dc.DsErrorsLast)") { "; ostatni: $($dc.DsErrorsLast)" })", "DFS Replication – błędy z 24 h: $([int]$dc.DfsrErrors)$(if ("$($dc.DfsrErrorsLast)") { "; ostatni: $($dc.DfsrErrorsLast)" })")
    }
    & $sec 'IIS – zatrzymane witryny i pule aplikacji:' @($d.Iis | Where-Object { $_ } | ForEach-Object { "$($_.Type) $($_.Name) – $($_.State)" })
    & $sec 'Nie udało się sprawdzić:' @($d.Errors | Where-Object { $_ })
    $buf -join [Environment]::NewLine
}
function Get-HealthRows {
    # Wiersz na każdy serwer z listy (także niesprawdzony); kolumny tabeli „Weryfikacja stanu”, eksportu CSV i raportu HTML
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($it in $script:Servers) {
        $name = $it.Name
        $h = $script:Health[$name]
        $row = [ordered]@{ Key = $name; Status = 'Nie sprawdzono'; Server = $it.Display; WinRmMs = $null; UptimeDays = $null; AutoStopped = $null; KeyServices = ''; Ev1h = ''; Ev24h = ''; CpuPct = $null; MemPct = $null; MinFreePct = $null; Reboot = ''; Note = ''; Checked = ''; Flag = 'muted'; _SevColor = ''; _SevBg = ''; _Icon = ''; _Search = '' }
        if (Test-LinuxGuest $name) { $row.Status = 'Pominięty'; $row.Note = 'Linux (wg hosta Hyper-V) – nie sprawdzamy' }
        elseif ($h) {
            $ev = Get-HealthState $name
            $row.Status = $ev.Status; $row.Checked = "$($h.CheckedAt)"; $row.WinRmMs = $h.WinRmMs
            $first = @($ev.Issues | Where-Object { -not $_.Ignored })[0]
            if ($first) { $row.Note = $first.Message }
            if ($h.Ok -and $h.Data) {
                $d = $h.Data
                if ("$($d.UptimeHours)" -ne '') { $row.UptimeDays = [math]::Round([double]$d.UptimeHours / 24, 1) }
                $row.AutoStopped = $ev.Stopped
                $ks = @($d.KeyServices | Where-Object { $_ })
                $kb = @($ks | Where-Object { "$($_.State)" -ne 'Running' })
                $row.KeyServices = if ($kb.Count) { "Nie działa: $(@($kb | ForEach-Object { $_.Name }) -join ', ')" } elseif (@($ks | Where-Object { $_.Name -ne 'WinRM' }).Count) { "$(@($ks | Where-Object { $_.Name -ne 'WinRM' } | ForEach-Object { $_.Name }) -join ', '): OK" } else { '' }
                $ev24 = @($d.Events | Where-Object { $_ })
                if ($ev24.Count) {
                    $s = @{ C1 = 0; E1 = 0; W1 = 0; C24 = 0; E24 = 0; W24 = 0 }; foreach ($l in $ev24) { foreach ($k in @($s.Keys)) { $s[$k] += [int]$l.$k } }
                    $row.Ev1h = "$($s.C1)/$($s.E1)/$($s.W1)"; $row.Ev24h = "$($s.C24)/$($s.E24)/$($s.W24)$(if (@($ev24 | Where-Object { $_.Capped }).Count) { '+' })"
                }
                $row.CpuPct = $d.CpuPct; $row.MemPct = $d.RamPct
                $row.MinFreePct = (@($d.Volumes | Where-Object { $_ -and "$($_.FreePct)" -ne '' }) | Measure-Object FreePct -Minimum).Minimum
                $row.Reboot = if (@($d.PendingReboot | Where-Object { $_ }).Count) { 'Tak' } else { '' }
            }
            $row.Flag = $script:HealthMeta[$ev.Status].F
        }
        if ($script:HealthBusy.Contains($name)) { $row.Checked = if ($h) { "sprawdzanie… (poprzednio $($h.CheckedAt))" } else { 'sprawdzanie…' } }
        $m = $script:HealthMeta[$row.Status]
        $row._SevColor = $m.C; $row._SevBg = $m.B; $row._Icon = Get-Glyph $m.I
        $row._Search = ("$name $($row.Status) $($row.Note) $($row.KeyServices)").ToLowerInvariant()
        $rows.Add([pscustomobject]$row)
    }
    , $rows.ToArray()
}
function Update-HealthView {
    if (-not $ui -or -not $ui.gridHealth) { return }
    $rows = Get-SortedRows (Get-HealthRows) @(@{ Path = 'Status'; Desc = $false }, @{ Path = 'Server'; Desc = $false })
    Set-GridRows $ui.gridHealth 'health' $rows -Keep -Filter { Update-HealthFilter }
    $cnt = @{}; foreach ($r in $rows) { $cnt[$r.Status] = 1 + [int]$cnt[$r.Status] }
    $ui.hChecked.Text = "$(@($rows).Count - [int]$cnt['Nie sprawdzono'] - [int]$cnt['Pominięty'])"
    $ui.hOk.Text = "$([int]$cnt['OK'])"; $ui.hWarn.Text = "$([int]$cnt['Ostrzeżenie'])"; $ui.hCrit.Text = "$([int]$cnt['Krytyczny'])"; $ui.hNone.Text = "$([int]$cnt['Nie sprawdzono'])"
    $ui.hCrit.Foreground = Brush $(if ($cnt['Krytyczny']) { '#FF7A86' } else { '#E4E8EF' })
    Update-HealthAutoUi
    Update-HealthDetail
}
function Update-HealthFilter {
    if ($null -eq $ui.gridHealth.ItemsSource) { return }
    $view = [System.Windows.Data.CollectionViewSource]::GetDefaultView($ui.gridHealth.ItemsSource)
    if (-not $view) { return }
    $t = $ui.txtHealthFilter.Text.Trim().ToLowerInvariant()
    $prob = [bool]$ui.hfProblems.IsChecked
    if (-not $t -and -not $prob) { $view.Filter = $null }
    else {
        $view.Filter = [Predicate[object]]({
            param($o)
            if ($prob -and $o.Status -ne 'Krytyczny' -and $o.Status -ne 'Ostrzeżenie') { return $false }
            if ($t) { return "$($o._Search)".Contains($t) }
            $true
        }.GetNewClosure())
    }
    $ui.txtHealthCount.Text = "$($view.Count) z $(@($ui.gridHealth.ItemsSource).Count)"
}
function Update-HealthDetail {
    $row = $ui.gridHealth.SelectedItem
    if (-not $row) {
        $ui.gridHealthFindings.ItemsSource = $null; $ui.dHealthDetail.Text = ''; $ui.txtHealthFindTitle.Text = 'Ustalenia'
        $ui.dHealthEmpty.Text = 'Zaznacz serwer w tabeli powyżej'; $ui.dHealthEmpty.Visibility = 'Visible'
        return
    }
    $h = $script:Health[$row.Key]
    $ev = Get-HealthState $row.Key
    $iss = @(if ($ev) { $ev.Issues })
    Set-GridRows $ui.gridHealthFindings 'health:findings' $iss -Keep
    $ui.txtHealthFindTitle.Text = "Ustalenia – $($row.Server)$(if ($ev) { " ($($ev.Status))" })"
    $ui.dHealthEmpty.Text = if (-not $h) { 'Serwer nie był jeszcze sprawdzany' } else { 'Brak ustaleń – serwer działa poprawnie' }
    $ui.dHealthEmpty.Visibility = if ($iss.Count) { 'Collapsed' } else { 'Visible' }
    $txt = Format-HealthDetail $h $Config ([double]$script:StationOffset)
    if ($ui.dHealthDetail.Text -ne $txt) { $ui.dHealthDetail.Text = $txt }   # bez zmian – zostaje przewinięcie i zaznaczenie tekstu
}
function Update-HealthAutoUi {
    if (-not $ui -or -not $ui.chkHealthAuto) { return }
    $m = [int]$Config.HealthAutoMinutes
    $ui.chkHealthAuto.IsChecked = ($m -gt 0)
    if ($m -gt 0 -and -not $ui.txtHealthAutoMin.IsKeyboardFocusWithin) { $ui.txtHealthAutoMin.Text = "$m" }
    elseif (-not "$($ui.txtHealthAutoMin.Text)".Trim()) { $ui.txtHealthAutoMin.Text = '15' }
    $last = $script:HealthLastRun
    if (-not $last) { $last = "$(@($script:Health.Values | Where-Object { $_ } | ForEach-Object { "$($_.CheckedAt)" } | Sort-Object -Descending)[0])" }
    $ui.txtHealthLast.Text = "$(if ($last) { "Ostatnie sprawdzenie: $last" } else { 'Jeszcze nie sprawdzano' })$(if (Get-Operation 'Health') { ' · sprawdzanie w toku…' } elseif ($script:HealthAuthBlock -and $m -gt 0) { " · automatyczne wstrzymane: serwery odrzuciły poświadczenia konta $($script:HealthAuthBlock) – zmień konto lub hasło" } elseif ($script:HealthAutoNext) { " · następne automatyczne o $($script:HealthAutoNext.ToLocalTime().ToString('HH:mm'))" }) · usługi automatyczne i kluczowe usługi ról, zdarzenia z 1 h i 24 h, CPU, RAM, dyski, restart, certyfikaty, karty sieciowe, Hyper-V, klaster, AD"
}
function Set-HealthUi {
    if (-not $ui -or -not $ui.btnHealthAllText) { return }
    $on = [bool](Get-Operation 'Health')
    $ui.btnHealthAllText.Text = if ($on) { 'Przerwij sprawdzanie' } else { 'Sprawdź wszystkie' }
    $ui.btnHealthAllIcon.Text = Get-Glyph $(if ($on) { 'E71A' } else { 'E95E' })
    $ui.btnHealthSel.IsEnabled = -not $on
    Update-HealthAutoUi
}

# ── Uruchamianie i odbiór wyników ──
function Start-HealthCheck([string[]]$Targets, [switch]$Auto) {
    if ($Auto -and $script:HealthAuthBlock) { return }   # ochrona konta: automatyczne wstrzymane do zmiany konta lub hasła (Suspend-HealthAuto)
    if (Get-Operation 'Health') { if (-not $Auto) { Show-Toast 'Weryfikacja stanu już trwa – poczekaj na jej zakończenie albo ją przerwij.' 'warn' }; return }
    $Targets = @($Targets | Where-Object { $_ -and (Get-ServerItem $_) -and -not (Test-LinuxGuest $_) } | Select-Object -Unique)
    if (-not $Targets.Count) { if (-not $Auto) { Show-Toast 'Brak serwerów do sprawdzenia (maszyny z Linuksem są pomijane).' 'info' }; Update-HealthAuto; return }
    $text = $HealthCollector.ToString()
    $hArgs = @([int]$Config.HealthMaxEvents, [int]$Config.HealthCertDays)
    $items = foreach ($t in $Targets) {
        [void]$script:HealthBusy.Add($t)
        @{ Target = $t; Opt = @{ HealthText = $text; HealthArgs = $hArgs; Credential = $script:Cred; ConnectTimeoutSec = [int]$Config.ConnectTimeoutSec; Preflight = [bool]$Config.Preflight; DiagPorts = [int[]]@($Config.DiagPorts); DiagTimeoutMs = [int]$Config.DiagTimeoutMs } }
    }
    # limit jednego serwera: co najmniej limit połączenia WinRM + czas na samo sprawdzenie i diagnozę niedostępności
    $tmo = [Math]::Max([int]$Config.HealthTimeoutSec, [int]$Config.ConnectTimeoutSec + 30)
    if (-not $Auto -or $Targets.Count -le 20) { Write-Log ("Weryfikacja stanu – start: {0}{1}" -f $(if ($Targets.Count -le 8) { Join-Short ($Targets | ForEach-Object { Get-DisplayName $_ }) 8 } else { "$($Targets.Count) serwerów" }), $(if ($Auto) { ' (automatycznie)' })) 'INFO' 'Weryfikacja' }
    [void](Start-Operation -Kind 'Health' -Name 'Weryfikacja stanu' -Items @($items) -Pool 'Health' -TimeoutSec $tmo -State @{ Ok = 0; Warn = 0; Crit = 0; Offline = 0; Cancelled = 0; Errors = 0; AuthFails = 0; AnyOk = $false; NewCrit = 0; Auto = [bool]$Auto } `
        -OnResult { param($op, $r) Receive-HealthResult $op $r } -OnComplete { param($op) Complete-HealthCheck $op })
    Set-HealthUi
    $script:UiDirty.Health = $true
}
function Receive-HealthResult($Op, $R) {
    $name = $R.Name
    [void]$script:HealthBusy.Remove($name)
    $script:UiDirty.Health = $true
    $st = $Op.State
    if ($R.ErrorId -eq 'SrCancelled') { $st.Cancelled++; return }   # przerwane sprawdzenie nie zmienia poprzedniego wyniku
    if (-not (Get-ServerItem $name)) { return }                     # usunięty z listy w trakcie sprawdzania
    if ($R.ErrorId -eq 'SrNoResult' -or (-not $R.Ok -and -not "$($R.ErrorId)" -and -not $R.Diag)) {
        $st.Errors++; Write-Log "[$(Get-DisplayName $name)] Błąd programu podczas weryfikacji stanu (to nie jest brak połączenia): $($R.Error)" 'ERROR' 'Program'; return
    }
    $prev = $script:Health[$name]
    $prevSt = if ($prev) { "$((Get-HealthState $name).Status)" } else { '' }
    # karty sieciowe, które działały w którymś sprawdzeniu: rozłączenie takiej karty to ostrzeżenie, a portu nigdy nieużywanego – informacja
    $up = @(@($prev.UpEver) + @(if ($R.Ok -and $R.Data) { @($R.Data.Adapters | Where-Object { $_ -and "$($_.Status)" -eq 'Up' } | ForEach-Object { "$($_.Name)" }) }) | Where-Object { $_ } | Select-Object -Unique)
    $dg = $R.Diag
    $h = [pscustomobject]@{
        Name = $name; CheckedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); Ok = [bool]$R.Ok; Error = "$($R.Error)"; ErrorId = "$($R.ErrorId)"
        DiagClass = $(if ($dg) { "$($dg.Class)" } else { '' }); DiagCause = $(if ($dg) { "$($dg.Cause)" } else { '' }); DiagRemedy = $(if ($dg) { "$($dg.Remedy)" } else { '' })
        WinRmMs = $R.PSObject.Properties['WinRmMs'].Value; TimeOffsetSec = $R.PSObject.Properties['TimeOffsetSec'].Value; DurationSec = $R.DurationSec
        UpEver = [string[]]$up; Data = $(if ($R.Ok) { $R.Data } else { $null }); Json = $(if ($R.Ok) { "$($R.PSObject.Properties['Json'].Value)" } else { '' })
    }
    $script:Health[$name] = $h
    $ev = Get-HealthState $name
    switch ($ev.Status) { 'Krytyczny' { $st.Crit++ } 'Ostrzeżenie' { $st.Warn++ } default { $st.Ok++ } }
    if (-not $R.Ok -and $h.DiagClass -ne 'Remote') { $st.Offline++ }
    if ($ev.Status -eq 'Krytyczny' -and $prevSt -ne 'Krytyczny') { $st.NewCrit++ }
    # dziennik: serwery z problemem (w sprawdzeniu automatycznym – tylko zmiana statusu) i powrót do OK
    $act = @($ev.Issues | Where-Object { -not $_.Ignored })
    if ($ev.Status -ne 'OK' -and (-not $st.Auto -or $ev.Status -ne $prevSt)) { Write-Log ("[{0}] Weryfikacja stanu: {1} – {2}{3}" -f (Get-DisplayName $name), $ev.Status, $act[0].Message, $(if ($act.Count -gt 1) { " (+$($act.Count - 1))" })) $(if ($ev.Status -eq 'Krytyczny') { 'ERROR' } else { 'WARN' }) 'Weryfikacja' }
    elseif ($ev.Status -eq 'OK' -and $prevSt -and $prevSt -ne 'OK') { Write-Log "[$(Get-DisplayName $name)] Weryfikacja stanu: OK (wcześniej: $prevSt)" 'OK' 'Weryfikacja' }
    # ochrona konta jak przy skanie: poświadczenia niesprawdzone w domenie – 2 serwery naraz, aż któryś je przyjmie; 3 odmowy z rzędu – przerwanie
    if ($R.Ok -or $h.DiagClass -eq 'Remote') {
        $st.AnyOk = $true; $st.AuthFails = 0
        if ($script:Cred -and $script:CredVerified -ne $true) { $script:CredVerified = $true; [void](Get-EnginePool 'Health'); Write-Log "Serwer przyjął poświadczenia konta $($script:Cred.UserName) – weryfikacja stanu dalej z pełną równoległością" 'INFO' 'Weryfikacja' }
        if ($script:HealthAuthBlock) { Resume-HealthAuto "serwer przyjął poświadczenia konta $($script:HealthAuthBlock)" }
    } elseif ($h.DiagClass -eq 'Auth' -and $script:Cred) {
        $st.AuthFails++
        if ($st.AuthFails -ge 3 -and -not $st.AnyOk -and -not $Op.Cancelled) {
            Stop-Operation $Op 'Przerwano: kolejne serwery odrzucają poświadczenia (ochrona przed zablokowaniem konta)'
            $st.AuthAbort = $true; $st.AuthUser = "$($script:Cred.UserName)"
            Suspend-HealthAuto "$($script:Cred.UserName)"
            # okno tylko po sprawdzeniu uruchomionym ręcznie i bez drugiego takiego w kolejce; po turze automatycznej – komunikat w rogu okna, pasek stanu i dziennik (Complete-HealthCheck)
            if (-not $st.Auto -and -not @($script:PendingDialogs | Where-Object { $_.Title -eq 'Weryfikacja przerwana' }).Count) {
                [void]$script:PendingDialogs.Add(@{ Text = "Trzy kolejne serwery odrzuciły poświadczenia konta $($script:Cred.UserName), a żaden ich nie przyjął. Weryfikację stanu przerwano, żeby nie zablokować konta w domenie.`n`nSprawdź hasło (przycisk konta) i uruchom sprawdzenie ponownie.$(if ([int]$Config.HealthAutoMinutes -gt 0) { ' Sprawdzanie automatyczne jest wstrzymane do zmiany konta lub hasła.' })"; Title = 'Weryfikacja przerwana'; Tone = 'crit' })
            }
        }
    }
}
function Complete-HealthCheck($Op) {
    $st = $Op.State
    $script:HealthBusy.Clear()
    $el = [int]((Get-Date) - $Op.Started).TotalSeconds
    Save-HealthCache
    $script:HealthLastRun = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $msg = "Weryfikacja stanu zakończona w $el s: OK $($st.Ok), ostrzeżenia $($st.Warn), krytyczne $($st.Crit)$(if ($st.Offline) { " (bez połączenia: $($st.Offline))" })$(if ($st.Cancelled) { ", przerwane $($st.Cancelled)" })$(if ($st.Errors) { ", błąd programu $($st.Errors)" })$(if ($st.AuthAbort) { '; przerwano – serwery odrzucają poświadczenia' + $(if ($script:HealthAuthBlock -and [int]$Config.HealthAutoMinutes -gt 0) { ', sprawdzanie automatyczne wstrzymane do zmiany konta lub hasła' } else { '' }) })"
    Write-Log $msg $(if ($st.Crit -or $st.Errors -or $Op.Cancelled) { 'WARN' } else { 'OK' }) 'Weryfikacja'
    Update-HealthAuto   # następne automatyczne – N minut od końca tego sprawdzenia
    if (-not $script:Headless -and $ui) {
        $ui.txtStatus.Text = $msg; $script:IdleStatus = $msg
        if (-not $st.Auto) { Show-Toast $msg $(if ($st.Crit) { 'crit' } elseif ($st.Warn -or $Op.Cancelled -or $st.Errors) { 'warn' } else { 'ok' }) 6 }
        elseif ($st.AuthAbort) { Show-Toast "Weryfikacja automatyczna przerwana: serwery odrzucają poświadczenia konta $($st.AuthUser). Sprawdzanie automatyczne wstrzymane – zmień konto lub hasło (przycisk konta)." 'crit' 15 }
        elseif ($st.NewCrit) { Show-Toast "Weryfikacja automatyczna: nowy stan krytyczny na $(Get-PlCount $st.NewCrit 'serwerze' 'serwerach' 'serwerach')" 'crit' 8 }
        Set-HealthUi
    }
    $script:UiDirty.Health = $true
}
function Update-HealthAuto {
    # sprawdzanie automatyczne co HealthAutoMinutes (0 = wyłączone), liczone od końca ostatniego sprawdzenia albo od zmiany ustawienia;
    # wstrzymane po odrzuceniu poświadczeń (Suspend-HealthAuto) – do zmiany konta lub hasła
    $m = [int]$Config.HealthAutoMinutes
    $script:HealthAutoNext = if ($m -gt 0 -and -not $script:HealthAuthBlock) { [DateTime]::UtcNow.AddMinutes($m) } else { $null }
    Update-HealthAutoUi
}
function Suspend-HealthAuto([string]$User) {
    # ochrona konta: kolejne serwery odrzuciły poświadczenia (weryfikacja stanu albo skan) – bez dalszych tur automatycznych (każda to kolejne
    # nieudane logowania, czyli blokada konta w domenie) do zmiany konta lub hasła albo sprawdzenia, w którym serwer przyjmie poświadczenia
    if (-not $script:HealthAuthBlock -and [int]$Config.HealthAutoMinutes -gt 0) { Write-Log "Sprawdzanie automatyczne stanu wstrzymane: serwery odrzucają poświadczenia konta $User – wznowi się po zmianie konta lub hasła (przycisk konta)" 'ERROR' 'Weryfikacja' }
    $script:HealthAuthBlock = $User; $script:HealthAutoNext = $null
    Update-HealthAutoUi
}
function Resume-HealthAuto([string]$Why) {
    if (-not $script:HealthAuthBlock) { return }
    $script:HealthAuthBlock = ''
    if ([int]$Config.HealthAutoMinutes -gt 0) { Write-Log "Sprawdzanie automatyczne stanu wznowione: $Why" 'INFO' 'Weryfikacja' }
    Update-HealthAuto
}
function Invoke-HealthAuto {
    if ($script:HealthAuthBlock -or -not $script:HealthAutoNext -or [DateTime]::UtcNow -lt $script:HealthAutoNext) { return }
    if (Get-Operation 'Health') { Update-HealthAuto; return }   # sprawdzenie już trwa – ta tura jest pomijana
    $script:HealthAutoNext = $null
    Start-HealthCheck @($script:Servers | ForEach-Object { $_.Name }) -Auto
}
function Set-HealthAutoFromUi {
    # pole „Auto co … min” w widoku: zaznaczone – interwał z pola (1–1440, domyślnie 15), odznaczone – wyłączone; zapis w settings.json
    $m = 0
    if ($ui.chkHealthAuto.IsChecked) { if (-not [int]::TryParse("$($ui.txtHealthAutoMin.Text)".Trim(), [ref]$m) -or $m -lt 1 -or $m -gt 1440) { $m = 15 } }
    if ($m -eq [int]$Config.HealthAutoMinutes) { Update-HealthAutoUi; return }
    $Config.HealthAutoMinutes = $m
    try { Save-UserSettings } catch { Write-Log "Nie zapisano ustawień: $($_.Exception.Message)" 'WARN' 'Ustawienia' }
    Write-Log $(if ($m) { "Weryfikacja stanu: automatycznie co $m min" } else { 'Weryfikacja stanu: sprawdzanie automatyczne wyłączone' }) 'INFO' 'Weryfikacja'
    Update-HealthAuto
}

# ── Zapis i odczyt ostatniego wyniku (Cache\health_last.json) ──
function Save-HealthCache {
    # JSON z serwera (Json) wstawiany bez ponownej serializacji – zapis kilkuset wyników trwa ułamek sekundy; wczytane z pliku – serializowane raz
    $f = Get-HealthCacheFile
    try {
        $parts = foreach ($it in $script:Servers) {
            $h = $script:Health[$it.Name]
            if (-not $h) { continue }
            if ($h.Ok -and $h.Data -and -not $h.Json) { $h.Json = ConvertTo-Json -InputObject $h.Data -Depth 8 -Compress }
            $meta = [pscustomobject]@{ Name = $h.Name; CheckedAt = $h.CheckedAt; Ok = $h.Ok; Error = $h.Error; ErrorId = $h.ErrorId; DiagClass = $h.DiagClass; DiagCause = $h.DiagCause; DiagRemedy = $h.DiagRemedy
                                       WinRmMs = $h.WinRmMs; TimeOffsetSec = $h.TimeOffsetSec; DurationSec = $h.DurationSec; UpEver = [string[]]@($h.UpEver | Where-Object { $_ }) } | ConvertTo-Json -Depth 3 -Compress
            $meta.Substring(0, $meta.Length - 1) + ',"Data":' + $(if ($h.Ok -and $h.Json) { $h.Json } else { 'null' }) + '}'
        }
        Write-SnapshotText $f ('{"Version":1,"Saved":"' + (Get-Date -Format 's') + '","Results":[' + (@($parts) -join ',') + ']}')
    } catch { Write-Log "Nie zapisano wyników weryfikacji stanu w $f`: $($_.Exception.Message)" 'WARN' 'Weryfikacja' }
}
function Import-HealthCache {
    $f = Get-HealthCacheFile
    if (-not (Test-Path -LiteralPath $f)) { return }
    try {
        $j = [IO.File]::ReadAllText($f, [Text.Encoding]::UTF8) | ConvertFrom-Json
        $n = 0
        foreach ($x in @($j.Results)) {
            if (-not $x -or -not "$($x.Name)" -or -not (Get-ServerItem "$($x.Name)")) { continue }
            $script:Health["$($x.Name)"] = [pscustomobject]@{
                Name = "$($x.Name)"; CheckedAt = "$($x.CheckedAt)"; Ok = [bool]$x.Ok; Error = "$($x.Error)"; ErrorId = "$($x.ErrorId)"; DiagClass = "$($x.DiagClass)"; DiagCause = "$($x.DiagCause)"; DiagRemedy = "$($x.DiagRemedy)"
                WinRmMs = $x.WinRmMs; TimeOffsetSec = $x.TimeOffsetSec; DurationSec = $x.DurationSec; UpEver = [string[]]@($x.UpEver | Where-Object { $_ }); Data = $x.Data; Json = ''
            }
            $n++
        }
        if ($n) { Write-Log "Weryfikacja stanu: wczytano ostatnie wyniki $n serwerów ($f)" 'INFO' 'Weryfikacja' }
    } catch { Write-Log "Nie wczytano wyników weryfikacji stanu z $f`: $($_.Exception.Message)" 'WARN' 'Weryfikacja' }
}

# ── Eksport HTML (CSV – Export-GridCsv) ──
function Export-HealthReport {
    param([object[]]$Rows, [string]$Path = '', [switch]$NoOpen)
    $Rows = @($Rows | Where-Object { $_ })
    if (-not $Rows.Count) { Show-Toast 'Brak wierszy do eksportu.' 'info'; return $null }
    if (-not $Path) { New-Item -ItemType Directory -Force -Path $Config.ReportDir | Out-Null; $Path = Join-Path $Config.ReportDir ('Weryfikacja_stanu_{0:yyyyMMdd_HHmm}.html' -f (Get-Date)) }
    $css = $script:ReportCss + '.p-{color:var(--ok);background:color-mix(in srgb,var(--ok) 16%,transparent)}.p-muted{color:var(--muted)}pre{white-space:pre-wrap;word-break:break-word;font:12px/1.5 Consolas,monospace;margin:12px 0 0}'
    $w = New-Object System.IO.StreamWriter($Path, $false, (New-Object System.Text.UTF8Encoding $true))
    try {
        $now = Get-Date -Format 'yyyy-MM-dd HH:mm'
        $w.Write("<!DOCTYPE html><html lang=""pl""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width,initial-scale=1""><title>Weryfikacja stanu serwerów $now</title><style>$css</style></head><body>")
        $w.Write("<h1>Weryfikacja stanu serwerów</h1><div class=""muted"">Wygenerowano $now przez $(HtmlEnc "$env:USERDOMAIN\$env:USERNAME"), wersja programu $(HtmlEnc $script:AppVersion) – $($Rows.Count) serwerów (widok programu z filtrem). Zdarzenia: krytyczne / błędy / ostrzeżenia z dzienników System i Application.</div>")
        $cnt = @{}; foreach ($r in $Rows) { $cnt["$($r.Status)"] = 1 + [int]$cnt["$($r.Status)"] }
        $w.Write('<div class="tiles">')
        foreach ($t in @(@('Krytyczny', 'var(--crit)'), @('Ostrzeżenie', 'var(--warn)'), @('OK', 'var(--ok)'), @('Nie sprawdzono', ''))) { $w.Write("<div class=""tile""><span class=""muted"">$(HtmlEnc $t[0])</span><b style=""color:$($t[1])"">$([int]$cnt[$t[0]])</b></div>") }
        $w.Write('</div><h2>Stan serwerów</h2>')
        Write-HtmlTable $w @($Rows | Select-Object Status, Server, WinRmMs, UptimeDays, AutoStopped, KeyServices, Ev1h, Ev24h, CpuPct, MemPct, MinFreePct, Reboot, Note, Checked, Flag)
        $w.Write('<h2>Szczegóły</h2><button onclick="document.querySelectorAll(''details'').forEach(d=>d.open=true)">Rozwiń wszystkie</button><button onclick="document.querySelectorAll(''details'').forEach(d=>d.open=false)">Zwiń wszystkie</button>')
        foreach ($r in $Rows) {
            $ev = Get-HealthState $r.Key
            $w.Write("<details$(if ($r.Status -eq 'Krytyczny' -or $r.Status -eq 'Ostrzeżenie') { ' open' })><summary><span class=""pill p-$(HtmlFlag $r.Flag)"">$(HtmlEnc $r.Status)</span> $(HtmlEnc $r.Server) <span class=""muted"">$(HtmlEnc $r.Checked)</span></summary><div>")
            if ($ev) { Write-HtmlIssues $w @($ev.Issues | Where-Object { -not $_.Ignored }) }
            $w.Write("<pre>$(HtmlEnc (Format-HealthDetail $script:Health[$r.Key] $Config ([double]$script:StationOffset)))</pre></div></details>")
        }
        $w.Write('</body></html>')
    } finally { $w.Dispose() }
    Write-Log "Raport weryfikacji stanu (HTML, $($Rows.Count) serwerów): $Path" 'OK' 'Eksport'
    if (-not $NoOpen -and -not $script:Headless) {
        Show-Toast "Zapisano raport: $([IO.Path]::GetFileName($Path))" 'ok'
        try { Start-Process $Path } catch { Write-Log "Nie udało się otworzyć raportu: $($_.Exception.Message)" 'WARN' 'Raport' }
    }
    $Path
}
#endregion

#region ── Okno Ustawienia ─────────────────────────────────────────────────────
function New-SettingsDialog {
    $dlg = New-UiElement $script:SettingsXamlText
    $c = Get-NamedElements $dlg $script:SettingsXamlText
    $c.sSubtitle.Text = "Domyślnie skanowane jest wszystko. Zmiany zapisują się w $($Config.SettingsFile); wartości domyślne pochodzą z bloku `$Config w skrypcie."
    $checks = New-Object System.Collections.Generic.List[object]
    $inputs = @{}
    foreach ($grp in $script:SectionGroups.Keys) {
        $h = New-Object System.Windows.Controls.TextBlock
        $h.Text = $grp; $h.FontWeight = 'SemiBold'; $h.Foreground = Brush '#8791A5'
        $h.Margin = New-Object System.Windows.Thickness -ArgumentList 0, 12, 0, 4
        [void]$c.sSections.Children.Add($h)
        foreach ($k in $script:SectionGroups[$grp]) {
            $sec = @($script:Sections | Where-Object { $_.Key -eq $k })[0]
            $cb = New-Object System.Windows.Controls.CheckBox
            $cb.Content = if ($sec) { $sec.Header } else { $k }
            $cb.Tag = $k; $cb.Margin = New-Object System.Windows.Thickness -ArgumentList 0, 3, 0, 3
            [void]$c.sSections.Children.Add($cb); $checks.Add($cb)
        }
    }
    $lastGroup = ''
    foreach ($d in $script:SettingDefs) {
        if ($d.Group -ne $lastGroup) {
            $lastGroup = $d.Group
            $gh = New-Object System.Windows.Controls.TextBlock
            $gh.Text = $d.Group; $gh.FontWeight = 'SemiBold'; $gh.Foreground = Brush '#8CB0FF'; $gh.FontSize = 12.5
            $gh.Margin = New-Object System.Windows.Thickness -ArgumentList 0, $(if ($c.sParams.Children.Count) { 18 } else { 4 }), 0, 6
            [void]$c.sParams.Children.Add($gh)
        }
        if ($d.Type -eq 'bool') {
            $cb = New-Object System.Windows.Controls.CheckBox
            $cb.Content = $d.Label; $cb.Margin = New-Object System.Windows.Thickness -ArgumentList 0, 6, 0, 6
            [void]$c.sParams.Children.Add($cb); $inputs[$d.Key] = $cb
        } elseif ($d.Type -in 'list', 'intlist') {
            $lb = New-Object System.Windows.Controls.TextBlock
            $lb.Text = $d.Label; $lb.Foreground = Brush '#C3CAD6'; $lb.TextWrapping = 'Wrap'
            $lb.Margin = New-Object System.Windows.Thickness -ArgumentList 0, 10, 0, 4
            $tb = New-Object System.Windows.Controls.TextBox
            $tb.Style = $dlg.FindResource('MultiText'); $tb.Height = 96
            [void]$c.sParams.Children.Add($lb); [void]$c.sParams.Children.Add($tb); $inputs[$d.Key] = $tb
        } elseif ($d.Type -eq 'string') {
            $lb = New-Object System.Windows.Controls.TextBlock
            $lb.Text = $d.Label; $lb.Foreground = Brush '#C3CAD6'; $lb.TextWrapping = 'Wrap'
            $lb.Margin = New-Object System.Windows.Thickness -ArgumentList 0, 8, 0, 4
            $tb = New-Object System.Windows.Controls.TextBox
            $tb.Tag = $(if ($d.Hint) { $d.Hint } else { 'np. OU=Serwery,DC=firma,DC=local' })
            [void]$c.sParams.Children.Add($lb); [void]$c.sParams.Children.Add($tb); $inputs[$d.Key] = $tb
        } else {
            $g = New-Object System.Windows.Controls.Grid
            $g.Margin = New-Object System.Windows.Thickness -ArgumentList 0, 3, 0, 3
            $col2 = New-Object System.Windows.Controls.ColumnDefinition; $col2.Width = New-Object System.Windows.GridLength 90
            [void]$g.ColumnDefinitions.Add((New-Object System.Windows.Controls.ColumnDefinition)); [void]$g.ColumnDefinitions.Add($col2)
            $lb = New-Object System.Windows.Controls.TextBlock
            $lb.Text = $d.Label; $lb.Foreground = Brush '#C3CAD6'; $lb.TextWrapping = 'Wrap'; $lb.VerticalAlignment = 'Center'
            $lb.Margin = New-Object System.Windows.Thickness -ArgumentList 0, 0, 12, 0
            $tb = New-Object System.Windows.Controls.TextBox
            $tb.TextAlignment = 'Center'; $tb.Padding = New-Object System.Windows.Thickness -ArgumentList 6, 3, 6, 3
            $tb.ToolTip = "Zakres: $($d.Min)–$($d.Max)"
            [System.Windows.Controls.Grid]::SetColumn($tb, 1)
            [void]$g.Children.Add($lb); [void]$g.Children.Add($tb); [void]$c.sParams.Children.Add($g); $inputs[$d.Key] = $tb
        }
    }
    # stan okna trzymamy w zmiennej skryptu – handlery WPF wywołują funkcje skryptu i muszą go widzieć
    $script:SetDlg = @{ Dialog = $dlg; Controls = $c; Checks = $checks; Inputs = $inputs; Saved = $false; PinChanged = $false }
    $c.sAll.Add_Click({ foreach ($cb in $script:SetDlg.Checks) { $cb.IsChecked = $true } })
    $c.sNone.Add_Click({ foreach ($cb in $script:SetDlg.Checks) { $cb.IsChecked = $false } })
    $c.sDefaults.Add_Click({ Set-SettingsDialogValues $script:ConfigDefaults })
    $c.sSave.Add_Click({ Invoke-UiAction 'Ustawienia' { Save-SettingsDialog } })
    $c.sIgnored.Add_Click({ Invoke-UiAction 'Ustawienia' { Show-IgnoredIssuesDialog } })
    $c.sFolder.Add_Click({ try { Start-Process explorer.exe -ArgumentList "`"$Base`"" } catch { } })
    $c.sCve.Add_Click({ Invoke-UiAction 'CVE' { Start-CveUpdate -Force } })
    $c.sPinSet.Add_Click({ Invoke-UiAction 'Blokada' { Set-PinFromSettings } })
    $c.sPinClear.Add_Click({ Invoke-UiAction 'Blokada' { Clear-PinFromSettings } })
    $c.sPinAtStart.IsChecked = [bool]$script:LockCfg.RequireAtStart
    Update-PinState
    Set-SettingsDialogValues (Get-ConfigSnapshot)
    $dlg.Add_SourceInitialized({ param($s, $e) Set-DarkTitleBar $s })
    $dlg
}
function Update-PinState {
    $c = $script:SetDlg.Controls
    $on = Test-PinConfigured
    $c.sPinState.Text = if ($on) { "PIN ustawiony ($($script:LockCfg.Length) cyfr). Blokada: przycisk z kłódką, Ctrl+Shift+L, po bezczynności (ustawienie po prawej)." } else { 'PIN nie jest ustawiony – blokada programu jest wyłączona.' }
    $c.sPinSet.Content = if ($on) { 'Zmień PIN…' } else { 'Ustaw PIN…' }
    $c.sPinClear.IsEnabled = $on
    $c.sPinAtStart.IsEnabled = $on
}
function Set-PinFromSettings {
    if ((Test-PinConfigured) -and -not (Confirm-Pin 'Podaj obecny PIN, aby go zmienić')) { return }
    $pin = Show-SetPinDialog
    if (-not $pin) { return }
    Set-LockPin $pin
    $script:LockCfg.RequireAtStart = [bool]$script:SetDlg.Controls.sPinAtStart.IsChecked
    Save-UserSettings
    Write-Log 'Ustawiono nowy PIN blokady programu.' 'OK' 'Blokada'
    Update-PinState
    $btn = $ui['btnLock']; if ($btn) { $btn.Visibility = 'Visible' }
    Show-Toast 'Ustawiono PIN blokady.' 'ok'
}
function Clear-PinFromSettings {
    if (-not (Test-PinConfigured)) { return }
    if (-not (Confirm-Pin 'Podaj PIN, aby wyłączyć blokadę')) { return }
    Set-LockPin ''
    Save-UserSettings
    Write-Log 'Usunięto PIN – blokada programu wyłączona.' 'WARN' 'Blokada'
    Update-PinState
    $btn = $ui['btnLock']; if ($btn) { $btn.Visibility = 'Collapsed' }
}
function Set-SettingsDialogValues([hashtable]$V) {
    foreach ($cb in $script:SetDlg.Checks) { $cb.IsChecked = (@($V.SkipSections) -notcontains $cb.Tag) }
    foreach ($d in $script:SettingDefs) {
        $ctl = $script:SetDlg.Inputs[$d.Key]
        if ($d.Type -eq 'bool') { $ctl.IsChecked = [bool]$V[$d.Key] }
        elseif ($d.Type -in 'list', 'intlist') { $ctl.Text = (@($V[$d.Key]) -join [Environment]::NewLine) }
        else { $ctl.Text = "$($V[$d.Key])" }
    }
}
function Read-SettingsDialogValues {
    $V = @{}
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($d in $script:SettingDefs) {
        $ctl = $script:SetDlg.Inputs[$d.Key]
        if ($d.Type -eq 'bool') { $V[$d.Key] = [bool]$ctl.IsChecked; continue }
        if ($d.Type -eq 'string') {
            $t = "$($ctl.Text)".Trim()
            if ($d.Key -eq 'AdSearchBase' -and $t -and $t -notmatch '^(OU|CN|DC)=') { $bad.Add("$($d.Label): podaj nazwę wyróżniającą, np. OU=Serwery,DC=firma,DC=local") }
            if ($d.Key -eq 'CveProxy' -and $t -and $t -notmatch '^https?://[^\s/]+') { $bad.Add("$($d.Label): podaj adres w postaci http://serwer:port") }
            $V[$d.Key] = $t; continue
        }
        if ($d.Type -in 'list', 'intlist') {
            $items = @("$($ctl.Text)" -split '\r?\n|;' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            if ($d.Type -eq 'intlist') {
                $wrong = New-Object System.Collections.Generic.List[string]
                foreach ($i in $items) { $n = 0; if (-not [int]::TryParse($i, [ref]$n) -or $n -lt 1 -or $n -gt 65535) { $wrong.Add($i) } }
                if ($wrong.Count) { $bad.Add("$($d.Label): niepoprawne wartości: $($wrong -join ', ')") }
            }
            $V[$d.Key] = $items
            continue
        }
        $n = 0
        if (-not [int]::TryParse("$($ctl.Text)".Trim(), [ref]$n) -or $n -lt $d.Min -or $n -gt $d.Max) { $bad.Add("$($d.Label): podaj liczbę od $($d.Min) do $($d.Max)") }
        else { $V[$d.Key] = $n }
    }
    if ($V.ContainsKey('DiskCritPct') -and $V.ContainsKey('DiskWarnPct') -and $V.DiskCritPct -gt $V.DiskWarnPct) { $bad.Add('Dysk: próg krytyczny nie może być wyższy niż próg ostrzeżenia') }
    if ($V.ContainsKey('TimeSkewWarnSec') -and $V.ContainsKey('TimeSkewCritSec') -and $V.TimeSkewWarnSec -gt $V.TimeSkewCritSec) { $bad.Add('Różnica czasu: próg ostrzeżenia nie może być wyższy niż próg krytyczny') }
    if ($V.ContainsKey('ServerTimeoutSec') -and $V.ContainsKey('ConnectTimeoutSec') -and $V.ServerTimeoutSec -le $V.ConnectTimeoutSec) { $bad.Add('Limit czasu jednego serwera musi być dłuższy niż limit nawiązania połączenia') }
    $V.SkipSections = [string[]]@($script:SetDlg.Checks | Where-Object { -not $_.IsChecked } | ForEach-Object { "$($_.Tag)" })
    if ($V.SkipSections.Count -ge $script:SetDlg.Checks.Count) { $bad.Add('Zaznacz co najmniej jedną sekcję do skanowania') }
    [pscustomobject]@{ Values = $V; Errors = $bad.ToArray() }
}
function Save-SettingsDialog {
    $r = Read-SettingsDialogValues
    if ($r.Errors.Count) { Show-Message ($r.Errors -join [Environment]::NewLine) 'Ustawienia' 'warn'; return }
    $before = Get-ConfigSnapshot
    Set-ConfigFromValues $r.Values
    $script:LockCfg.RequireAtStart = [bool]$script:SetDlg.Controls.sPinAtStart.IsChecked
    try { Save-UserSettings } catch { Show-Message "Nie udało się zapisać $($Config.SettingsFile): $($_.Exception.Message)" 'Ustawienia' 'crit'; return }
    # co się zmieniło – do dziennika (bez list, żeby wpis był czytelny)
    $chg = @(foreach ($d in $script:SettingDefs) { $a = "$(@($before[$d.Key]) -join ',')"; $b = "$(@($Config[$d.Key]) -join ',')"; if ($a -ne $b) { if ($d.Type -in 'list', 'intlist') { $d.Key } else { "$($d.Key): $a → $b" } } })
    if ((@($before.SkipSections) -join ',') -ne (@($Config.SkipSections) -join ',')) { $chg += "pominięte sekcje: $(@($Config.SkipSections).Count)" }
    Write-Log ("Zapisano ustawienia{0}" -f $(if ($chg.Count) { ': ' + ($chg -join '; ') } else { ' (bez zmian)' })) 'INFO' 'Ustawienia'
    $script:SetDlg.Saved = $true
    $script:SetDlg.Changed = [bool]$chg.Count
    $script:SetDlg.Dialog.Close()
}
function Update-SettingsButton {
    $n = @($Config.SkipSections | Where-Object { $_ }).Count
    $ui.txtSkipCount.Text = "$n"
    $ui.txtSkipCount.Visibility = if ($n) { 'Visible' } else { 'Collapsed' }
    $ui.btnSettings.ToolTip = if ($n) { "Ustawienia – pomijane sekcje skanu: $n" } else { 'Ustawienia (skanowane są wszystkie sekcje)' }
}
function Show-SettingsDialog {
    $cveBefore = "$($Config.CveCheck)|$($Config.CveMonths)|$($Config.CveProxy)"
    $autoBefore = [int]$Config.HealthAutoMinutes
    try { $dlg = New-SettingsDialog } catch { Show-Message "Nie udało się otworzyć okna ustawień: $($_.Exception.Message)" 'Ustawienia' 'crit'; return }
    $dlg.Tag = @{ Result = $false }
    if ($script:UnlockState.Locked) { Wait-Unlocked }
    Register-IdleActivity -Window $dlg
    $dlg.Owner = $window
    # jak okno główne: nie większe niż obszar roboczy (1366x768, 150 %), żeby „Zapisz” nie chowało się pod paskiem zadań; obie kolumny się przewijają
    $wa = [System.Windows.SystemParameters]::WorkArea
    $dlg.Width = [Math]::Min($dlg.Width, $wa.Width); $dlg.Height = [Math]::Min($dlg.Height, $wa.Height); $dlg.MinWidth = [Math]::Min($dlg.MinWidth, $wa.Width); $dlg.MinHeight = [Math]::Min($dlg.MinHeight, $wa.Height)
    [void]$dlg.ShowDialog()
    if ($script:SetDlg -and $script:SetDlg.Saved) {
        $ui.txtDays.Text = "$($Config.EventDays)"
        Update-SettingsButton
        foreach ($k in @($script:Pools.Keys)) { if ($script:Pools[$k]) { [void](Get-EnginePool $k) } }   # nowy limit równoległości
        # weryfikacja stanu: ocena wyników wg nowych progów (bez nowego sprawdzenia), nowy interwał sprawdzania automatycznego
        $script:HealthGen++; $script:UiDirty.Health = $true
        if ([int]$Config.HealthAutoMinutes -ne $autoBefore) { Update-HealthAuto }
        if (-not $script:Ops.Count) { Invoke-UiRefresh }
        if ($script:SetDlg.Changed) {
            # nowe progi i reguły: ponowna analiza zapisanych wyników (w tle, z migawek) – po trwającym skanie, jeśli trwa
            if ((Get-Operation 'Scan') -or (Get-Operation 'Load')) {
                $script:ReanalyzePending = $true
                Show-Toast 'Zapisano ustawienia – nowe progi zostaną zastosowane po zakończeniu trwającej operacji.' 'ok' 5
            } else {
                Start-SnapshotLoad -Reanalyze
                Show-Toast 'Zapisano ustawienia – nowe progi są stosowane do wczytanych wyników.' 'ok' 5
            }
        } else { Show-Toast 'Zapisano ustawienia.' 'ok' }
        # inny okres, proxy albo ponowne włączenie: dane CVE od nowa (wyłączenie: problemy CVE znikają przy ponownej analizie)
        if (-not $Config.CveCheck) { Set-CveIssue '' }
        elseif ("$($Config.CveCheck)|$($Config.CveMonths)|$($Config.CveProxy)" -ne $cveBefore) { Start-CveUpdate -Force -Restart }
    }
    $script:SetDlg = $null
}

# ── Wyciszone problemy ──
function Add-IgnoreRule($Issue, [switch]$AllServers) {
    if (-not $Issue -or -not $Issue.IssueKey) { return }
    $srv = if ($AllServers) { '*' } else { "$($Issue.ServerKey)" }
    $rule = [pscustomobject]@{ Server = $srv; Key = $Issue.IssueKey; Text = "$($Issue.Message)"; Added = (Get-Date -Format 'yyyy-MM-dd HH:mm'); By = "$env:USERDOMAIN\$env:USERNAME" }
    $Config.IgnoredIssues = @(@($Config.IgnoredIssues | Where-Object { $_ -and -not ($_.Key -eq $rule.Key -and $_.Server -eq $rule.Server) }) + $rule)
    Save-UserSettings
    Update-IgnoreRules
    Write-Log "Wyciszono problem $(if ($AllServers) { 'na wszystkich serwerach' } else { "na $(Get-DisplayName $srv)" }): $(Get-ShortText $Issue.Message 160)" 'INFO' 'Wyciszenia'
    Show-Toast 'Problem wyciszony – lista wyciszeń: Ustawienia → Wyciszone problemy, albo pole „Wyciszone” nad tabelą.' 'ok' 5
}
function Remove-IgnoreRule($Issue) {
    if (-not $Issue) { return }
    $before = @($Config.IgnoredIssues).Count
    $keys = Get-IssueKeyVariants $Issue.IssueKey   # także reguła zapisana dawnym formatem klucza
    $Config.IgnoredIssues = @($Config.IgnoredIssues | Where-Object { $_ -and -not ($keys -contains $_.Key -and ($_.Server -eq '*' -or $_.Server -eq $Issue.ServerKey)) })
    if (@($Config.IgnoredIssues).Count -eq $before) { return }
    Save-UserSettings
    Update-IgnoreRules
    Write-Log "Przywrócono problem: $(Get-ShortText $Issue.Message 160)" 'INFO' 'Wyciszenia'
}
function Update-IgnoreRules {
    # Reguły wyciszeń zmieniają tylko podział problemów – bez ponownej analizy
    Update-IgnoreSet
    $script:HealthGen++   # ustalenia weryfikacji stanu też (Get-HealthState)
    foreach ($k in @($script:Data.Keys)) { $d = $script:Data[$k]; if ($d -and $d.PSObject.Properties['_AllIssues']) { Split-ServerIssues $k $d; Update-ServerItem $k } }
    foreach ($k in @($script:FullCache.Keys)) { $d = $script:FullCache[$k]; if ($d -and $d.PSObject.Properties['_AllIssues']) { Split-ServerIssues $k $d } }
    Update-VmIndex
    Request-UiRefresh -All
}
function Update-IgnoredGrid {
    # Ile serwerów reguła ukrywa teraz (wyciszone problemy wczytanych wyników): zbyt szeroka reguła „*” albo martwa (0) od razu widoczna
    $hits = @{}
    $muted = New-Object System.Collections.Generic.List[object]
    foreach ($k in @($script:Data.Keys)) { $d = $script:Data[$k]; if ($d -and $d.PSObject.Properties['_Ignored']) { foreach ($i in @($d._Ignored)) { if ($i) { $muted.Add(@{ S = $k; K = $i.IssueKey }) } } } }
    foreach ($si in @((Get-StationClockIssue), $script:StationNetIssue, $script:CveIssue)) { if ($si -and (Test-IssueIgnored '(stacja)' $si.IssueKey)) { $muted.Add(@{ S = '(stacja)'; K = $si.IssueKey }) } }
    foreach ($k in @($script:Health.Keys)) { if (Get-ServerItem $k) { $hs = Get-HealthState $k; if ($hs) { foreach ($i in @($hs.Issues | Where-Object { $_.Ignored })) { $muted.Add(@{ S = $k; K = $i.IssueKey }) } } } }   # ustalenia weryfikacji stanu
    foreach ($m in $muted) { foreach ($v in (Get-IssueKeyVariants $m.K)) { foreach ($rk in "*|$v", "$($m.S)|$v") { if (-not $hits.ContainsKey($rk)) { $hits[$rk] = @{} }; $hits[$rk][$m.S] = $true } } }
    $rows = @($Config.IgnoredIssues | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Server = $(if ($_.Server -eq '*') { '* (wszystkie)' } else { Get-DisplayName $_.Server }); Text = $_.Text; Hits = [int]$(if ($hits.ContainsKey("$($_.Server)|$($_.Key)")) { $hits["$($_.Server)|$($_.Key)"].Count }); Added = $_.Added; By = $_.By; _Rule = $_ } })
    $script:IgDlg.Grid.ItemsSource = $rows
    $script:IgDlg.Info.Text = "Reguł: $($rows.Count). «Ukrywa teraz» – na ilu serwerach reguła wycisza problem w bieżących wynikach (0 = nic nie ukrywa: problem zniknął albo zmieniła się jego treść). Zaznacz reguły i kliknij «Usuń zaznaczone», aby problemy znów były zgłaszane."
}
function Show-IgnoredIssuesDialog {
    $body = @'
<Grid Height="380">
  <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
  <Border Style="{StaticResource Card}" Padding="1"><DataGrid x:Name="igGrid" Style="{StaticResource DarkGrid}" ColumnHeaderStyle="{StaticResource GridHeader}"/></Border>
  <TextBlock x:Name="igInfo" Grid.Row="1" Foreground="#7B8496" FontSize="12" TextWrapping="Wrap" Margin="2,8,0,0"/>
</Grid>
'@
    $w = New-Dialog -Title 'Wyciszone problemy' -Subtitle 'Wyciszony problem nie liczy się do kafelków i list. Reguła „*” działa na wszystkich serwerach.' -Body $body -Icon 'E7BA' -OkText 'Zamknij' -NoCancel -Width 900
    $grid = $w.FindName('igGrid')
    $grid.Add_AutoGeneratingColumn({ param($s, $e) if ($e.PropertyName -like '_*') { $e.Cancel = $true; return }; $e.Column.Header = switch ($e.PropertyName) { 'Server' { 'Serwer' } 'Text' { 'Problem (przykład)' } 'Hits' { 'Ukrywa teraz' } 'Added' { 'Dodano' } 'By' { 'Kto' } default { $e.PropertyName } } })
    # (bez GetNewClosure – domknięcie nie widzi zmiennych i funkcji skryptu; stan okna w $script:IgDlg)
    $script:IgDlg = @{ Grid = $grid; Info = $w.FindName('igInfo') }
    Update-IgnoredGrid
    $del = New-Object System.Windows.Controls.Button
    $del.Content = 'Usuń zaznaczone'; $del.Style = $w.FindResource('DangerButton')
    $del.Add_Click({
        $sel = @($script:IgDlg.Grid.SelectedItems | ForEach-Object { $_._Rule })
        if (-not $sel.Count) { return }
        $Config.IgnoredIssues = @($Config.IgnoredIssues | Where-Object { $sel -notcontains $_ })
        Save-UserSettings
        Update-IgnoreRules
        Write-Log "Usunięto reguły wyciszeń: $($sel.Count)" 'INFO' 'Wyciszenia'
        Update-IgnoredGrid
    })
    [void]$w.FindName('dlgExtra').Children.Add($del)
    [void](Invoke-Dialog $w)
}
#endregion

#region ── Tryb bez okna (-Scan) ───────────────────────────────────────────────
function Get-InstanceMutexName([string]$Kind) {
    $sha = [System.Security.Cryptography.SHA1]::Create()
    try { $h = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Base.ToLowerInvariant()))).Replace('-', '').Substring(0, 16) } finally { $sha.Dispose() }
    "Local\ServerReview_${Kind}_$h"
}
function Enter-InstanceMutex([string]$Kind) {
    # Jedna instancja na folder danych (dwie kopie nadpisywałyby listę serwerów i sprzątały sobie migawki)
    $m = New-Object System.Threading.Mutex($false, (Get-InstanceMutexName $Kind))
    $got = $false
    try { $got = $m.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $got = $true }
    if ($got) { return $m }
    $m.Dispose()
    $null
}
function Test-IsAdministrator {
    # Proces z pełnym tokenem administratora (po UAC); przy błędzie sprawdzenia – bez pytania
    try { return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
    catch { return $true }
}
function Get-UncPath([string]$Path) {
    # Dysk sieciowy zmapowany w sesji bez uprawnień nie jest widoczny w procesie po UAC (osobny token) – ścieżka UNC
    if ($Path -match '^([A-Za-z]):\\(.*)$') {
        $rest = $Matches[2]
        $dr = Get-PSDrive -Name $Matches[1] -PSProvider FileSystem -ErrorAction SilentlyContinue
        if ($dr -and "$($dr.DisplayRoot)" -like '\\*') { return ("$($dr.DisplayRoot)".TrimEnd('\') + '\' + $rest) }
    }
    $Path
}
function Show-StartMessage([string]$Text, [string]$Tone = 'warn') {
    # Komunikat przed zbudowaniem okna głównego (Show-Message wymaga okna)
    $body = '<TextBox x:Name="msgText" IsReadOnly="True" TextWrapping="Wrap" BorderThickness="0" Background="Transparent" Padding="0"/>'
    $w = New-Dialog -Title 'Uprawnienia administratora' -Body $body -Tone $Tone -NoCancel -Width 520
    $w.FindName('msgText').Text = $Text
    [void](Invoke-Dialog $w)
}
function Start-ElevatedInstance {
    <#
        Nowy proces programu jako administrator (okno UAC): ten sam powershell.exe z -File (i -ServerListFile).
        Blokada jednej kopii jest zwalniana przed startem – nowa kopia musi ją przejąć; przy odrzuconym UAC wraca.
        Zwraca $true, gdy nowy proces wystartował; $false (z komunikatem), gdy UAC odrzucono albo start się nie udał.
    #>
    if (-not $PSCommandPath) { Show-StartMessage 'Nie ustalono pliku programu – uruchom go jako administrator ręcznie (prawy klik → Uruchom jako administrator).'; return $false }
    $argList = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f (Get-UncPath $PSCommandPath)))
    if ($ServerListFile) {
        $slf = $ServerListFile; try { $slf = (Resolve-Path -LiteralPath $ServerListFile -ErrorAction Stop).ProviderPath } catch { }
        $argList += @('-ServerListFile', ('"{0}"' -f (Get-UncPath $slf)))
    }
    $sp = @{ FilePath = (Get-Process -Id $PID).Path; ArgumentList = $argList; Verb = 'RunAs'; ErrorAction = 'Stop' }
    if ($script:InstanceMutex) { try { $script:InstanceMutex.ReleaseMutex() } catch { }; $script:InstanceMutex.Dispose(); $script:InstanceMutex = $null }
    try {
        Start-Process @sp | Out-Null
        Write-Log 'Uruchomiono ponownie jako administrator (UAC) – ta kopia się kończy.' 'INFO' 'Program'
        return $true
    }
    catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        $cancelled = ($ex -is [System.ComponentModel.Win32Exception] -and $ex.NativeErrorCode -eq 1223)
        $script:InstanceMutex = Enter-InstanceMutex 'Gui'
        if (-not $script:InstanceMutex) { Show-StartMessage "Program jest już uruchomiony z tym folderem danych:`n$Base`n`nPrzełącz się do otwartego okna."; exit }
        $text = if ($cancelled) { 'Nie potwierdzono okna UAC – program działa dalej bez uprawnień administratora.' } else { "Nie udało się uruchomić programu jako administrator: $($ex.Message)`r`n`r`nProgram działa dalej bez uprawnień administratora." }
        Write-Log $text 'WARN' 'Program'
        Show-StartMessage $text
        return $false
    }
}
function Confirm-AdministratorStart {
    <#
        Start bez uprawnień administratora: informacja i propozycja ponownego uruchomienia jako administrator (UAC).
        Zwraca $false, gdy wystartowała nowa kopia z uprawnieniami (ta ma się zakończyć); $true – start bez zmian.
        Pytanie wyłącza ustawienie AdminPromptOnStart (Ustawienia → Dane, dziennik i blokada).
    #>
    if (Test-IsAdministrator) { return $true }
    if (-not $Config.AdminPromptOnStart) { Write-Log 'Program działa bez uprawnień administratora (pytanie wyłączone w ustawieniach).' 'INFO' 'Program'; return $true }
    $body = '<StackPanel><TextBlock x:Name="admText" TextWrapping="Wrap" Foreground="#C9D0DC" LineHeight="19"/><TextBlock x:Name="admHint" TextWrapping="Wrap" Foreground="#8A93A6" FontSize="12" Margin="0,12,0,0"/></StackPanel>'
    $w = New-Dialog -Title 'Uprawnienia administratora' -Subtitle 'Program uruchomiono bez uprawnień administratora' -Body $body -Tone 'warn' -Icon 'E7EF' -Width 540 -OkText 'Uruchom jako administrator' -CancelText 'Kontynuuj bez uprawnień'
    $w.FindName('admText').Text = "Przegląd serwerów najlepiej uruchamiać jako administrator: bez tego część operacji na tym komputerze może kończyć się odmową dostępu (np. zadania Harmonogramu zadań, foldery systemowe).`r`n`r`nUruchomić program ponownie jako administrator? Windows poprosi o potwierdzenie (UAC), a to okno się zamknie."
    $w.FindName('admHint').Text = 'Konto do skanowania serwerów wybierasz w programie (przycisk konta w nagłówku) – niezależnie od tego pytania. Pytanie wyłączysz w Ustawieniach → Dane, dziennik i blokada.'
    if (-not (Invoke-Dialog $w)) { Write-Log 'Program działa bez uprawnień administratora (wybrano „Kontynuuj bez uprawnień”).' 'INFO' 'Program'; return $true }
    return -not (Start-ElevatedInstance)
}
function Wait-Operations { while ($script:Ops.Count -or $script:Abandoned.Count -or $script:PendingRetry) { Update-Operations; if (-not $script:Ops.Count -and -not $script:PendingRetry) { break }; Start-Sleep -Milliseconds 300 } }
# ── Powiadomienia po skanie bez okna: e-mail (SMTP) i webhook ──
# Stan ostatniego powiadomienia (klucze problemów) w Cache\notify_state.json – „nowe” = nieobecne w poprzednim powiadomieniu
function Get-NotifyFile { Join-Path $Config.CacheDir 'notify_state.json' }
function Test-NotifyConfigured { [bool](($Config.SmtpServer -and $Config.SmtpFrom -and @($Config.SmtpTo | Where-Object { $_ }).Count) -or $Config.WebhookUrl) }
function Send-Notification([string]$Subject, [string]$Body, [string]$Attachment = '') {
    # Zwraca listę błędów (pusta = wysłano wszystkimi skonfigurowanymi kanałami)
    $errs = New-Object System.Collections.Generic.List[string]
    if ($Config.SmtpServer -and $Config.SmtpFrom -and @($Config.SmtpTo | Where-Object { $_ }).Count) {
        try {
            $m = @{ SmtpServer = $Config.SmtpServer; Port = $Config.SmtpPort; From = $Config.SmtpFrom; To = [string[]]@($Config.SmtpTo | Where-Object { $_ })
                    Subject = $Subject; Body = $Body; Encoding = [Text.Encoding]::UTF8; ErrorAction = 'Stop' }
            if ($Config.SmtpUseSsl) { $m.UseSsl = $true }
            if ($Attachment -and (Test-Path -LiteralPath $Attachment) -and (Get-Item -LiteralPath $Attachment).Length -lt 10MB) { $m.Attachments = $Attachment }
            Send-MailMessage @m -WarningAction SilentlyContinue
            Write-Log "Wysłano powiadomienie e-mail do: $(@($m.To) -join ', ')" 'OK' 'Powiadomienia'
        } catch { $errs.Add("e-mail: $($_.Exception.Message)") }
    }
    if ($Config.WebhookUrl) {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            # treść pochodzi z serwerów (np. nazwa konta i stacji z nieudanych logowań wybiera atakujący): link [opis](adres) rozbity spacją,
            # dla Slacka/Mattermost także znaczniki <…> (<!channel>, <adres|opis>) jako tekst i wzmianki @channel/@here/@all bez powiadomienia
            $noLink = '\]\('
            $payload = if ($Config.WebhookTeams) {
                $blocks = @(@{ type = 'TextBlock'; text = $Subject; weight = 'Bolder'; size = 'Medium'; wrap = $true }) +
                          @($Body -split "`r?`n" | Where-Object { $_ } | Select-Object -First 60 | ForEach-Object { @{ type = 'TextBlock'; text = ($_ -replace $noLink, '] ('); wrap = $true; spacing = 'None' } })
                @{ type = 'message'; attachments = @(@{ contentType = 'application/vnd.microsoft.card.adaptive'; content = @{ '$schema' = 'http://adaptivecards.io/schemas/adaptive-card.json'; type = 'AdaptiveCard'; version = '1.4'; body = $blocks } }) }
            } else { @{ text = ("*$Subject*`n$Body" -replace '&', '&amp;' -replace '<', '&lt;' -replace '>', '&gt;' -replace $noLink, '] (' -replace '(?<!\w)@(?=(?:channel|here|all|everyone)\b)', '@ ') } }
            $p = @{ Uri = $Config.WebhookUrl; Method = 'Post'; ContentType = 'application/json; charset=utf-8'; Body = [Text.Encoding]::UTF8.GetBytes(($payload | ConvertTo-Json -Depth 8 -Compress)); UseBasicParsing = $true; TimeoutSec = 60; ErrorAction = 'Stop' }
            if ($Config.CveProxy) { $p.Proxy = $Config.CveProxy; $p.ProxyUseDefaultCredentials = $true }
            else { try { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials } catch { } }
            [void](Invoke-WebRequest @p)
            Write-Log 'Wysłano powiadomienie webhook' 'OK' 'Powiadomienia'
        } catch { $errs.Add("webhook: $($_.Exception.Message)") }
    }
    foreach ($e in $errs) { Write-Log "Nie wysłano powiadomienia – $e" 'ERROR' 'Powiadomienia' }
    $errs.ToArray()
}
function Send-ScanNotification([string]$ReportPath) {
    if (-not (Test-NotifyConfigured)) { return }
    $maxRank = if ($Config.NotifyWarnings) { 1 } else { 0 }
    $cur = [ordered]@{}
    foreach ($k in @($script:Data.Keys)) {
        $d = $script:Data[$k]
        foreach ($i in @($d.PSObject.Properties['_Issues'].Value)) { if ($i -and $i.Rank -le $maxRank) { $cur["$k|$($i.IssueKey)"] = $i } }
    }
    # problemy domeny, klastra i hostów (Update-VmIndex, bez wyciszonych) – klucz z nazwą domeny/klastra, nie z serwera reprezentującego (zmiana DC lub węzła nie wysyła ich ponownie)
    foreach ($i in @($script:ClusterIssues)) { if ($i -and $i.Rank -le $maxRank) { $cur["$($i.Server)|$($i.IssueKey)"] = $i } }
    $old = @{}
    $f = Get-NotifyFile
    if (Test-Path -LiteralPath $f) { try { foreach ($x in @((Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json).Keys)) { $old["$x"] = $true } } catch { } }
    # stan zapisany przed zmianą formatu klucza (np. wersje Windows/SSL zamieniane dawniej na '#') – problem nie jest wysyłany ponownie jako nowy
    $seenOld = @{}
    $send = @(foreach ($key in $cur.Keys) { $i = $cur[$key]; $sk = $key.Substring(0, $key.IndexOf('|')); $hit = @(Get-IssueKeyVariants $i.IssueKey | ForEach-Object { "$sk|$_" } | Where-Object { $old.ContainsKey($_) }); foreach ($h in $hit) { $seenOld[$h] = 1 }; if (-not $Config.NotifyOnlyNew -or -not $hit.Count) { $i } })
    $gone = @($old.Keys | Where-Object { -not $cur.Contains($_) -and -not $seenOld.ContainsKey($_) }).Count
    if ($send.Count) {
        $crit = @($send | Where-Object { $_.Rank -eq 0 }).Count
        $srv  = @($send | ForEach-Object { $_.ServerKey } | Select-Object -Unique).Count
        $what = if ($Config.NotifyOnlyNew) { 'nowe problemy' } else { 'problemy' }
        $subject = "Przegląd serwerów: $what – krytyczne $crit$(if ($send.Count -gt $crit) { ", ostrzeżenia $($send.Count - $crit)" }) ($srv serw.)"
        $lines = @($send | Sort-Object Rank, Server | Select-Object -First 100 | ForEach-Object { "[$($_.Severity)] $($_.Server) – $($_.Category): $($_.Message)" })
        $body = ($lines -join "`r`n")
        if ($send.Count -gt 100) { $body += "`r`n… i $($send.Count - 100) więcej" }
        $tot = @($script:Data.Values | ForEach-Object { [int]$_.PSObject.Properties['_Crit'].Value } | Measure-Object -Sum).Sum + @($script:ClusterIssues | Where-Object { $_ -and $_.Rank -eq 0 }).Count
        $body += "`r`n`r`nWszystkich serwerów: $($script:Data.Count), aktywnych problemów krytycznych: $tot$(if ($Config.NotifyOnlyNew -and $gone) { ", rozwiązanych od poprzedniego powiadomienia: $gone" })."
        if ($ReportPath) { $body += "`r`nRaport: $ReportPath" }
        $errs = @(Send-Notification $subject $body $(if ($Config.SmtpAttachReport) { $ReportPath } else { '' }))
        if ($errs.Count) { return }   # stan bez zmian – przy następnym skanie powiadomienie zostanie wysłane ponownie
    } else { Write-Log "Brak $(if ($Config.NotifyOnlyNew) { 'nowych ' })problemów do powiadomienia" 'INFO' 'Powiadomienia' }
    try {
        New-Item -ItemType Directory -Force -Path $Config.CacheDir | Out-Null
        [IO.File]::WriteAllText($f, ([pscustomobject]@{ Sent = (Get-Date).ToString('s'); Keys = [string[]]@($cur.Keys) } | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding $false))
    } catch { Write-Log "Nie zapisano stanu powiadomień: $($_.Exception.Message)" 'WARN' 'Powiadomienia' }
}
function Invoke-TestNotification {
    $script:Headless = $true
    if (-not (Test-NotifyConfigured)) { Write-Log 'Powiadomienia nie są skonfigurowane (Ustawienia → Powiadomienia).' 'ERROR' 'Powiadomienia'; return 2 }
    $errs = @(Send-Notification 'Przegląd serwerów: wiadomość testowa' "Powiadomienia działają. Wysłano z $env:COMPUTERNAME ($env:USERDOMAIN\$env:USERNAME), $(Get-NowText).")
    if ($errs.Count) { return 1 } else { return 0 }
}

function Invoke-HeadlessScan {
    $script:Headless = $true
    $mx = Enter-InstanceMutex 'Scan'
    if (-not $mx) { Write-Log 'Inny skan bez okna z tego folderu danych jeszcze trwa – kończę.' 'ERROR' 'Skan'; return 2 }
    try {
        Write-Log ("Przegląd serwerów {0} – skan bez okna (PowerShell {1}, {2}\{3}, raport: {4})" -f $script:AppVersion, $PSVersionTable.PSVersion, $env:USERDOMAIN, $env:USERNAME, $(if ($NoReport) { 'brak' } else { $ReportMode })) 'INFO' 'Program'
        if ($script:BaseFallback) { Write-Log $script:BaseFallback 'WARN' 'Program' }
        $dw = Get-DataFolderWarning; if ($dw) { Write-Log $dw 'WARN' 'Program' }
        if ($script:SettingsWarning) { Write-Log $script:SettingsWarning 'WARN' 'Ustawienia' }
        if (-not (Test-Path -LiteralPath $Config.ServerListFile)) { Write-Log "Brak listy serwerów: $($Config.ServerListFile)" 'ERROR' 'Lista'; return 2 }
        [void](Import-ServerFile $Config.ServerListFile)
        if (-not $script:Servers.Count) { Write-Log 'Lista serwerów jest pusta.' 'ERROR' 'Lista'; return 2 }
        Initialize-AvailabilityStats
        # poprzednie wyniki: hosty Hyper-V (Linux, wyjaśnienie niedostępności), kolejność skanu; czekamy tylko na wczytanie migawek –
        # pobieranie danych CVE (Complete-Load) trwa równolegle ze skanem, a raport powstaje po zakończeniu obu (Wait-Operations niżej)
        Start-SnapshotLoad
        while (Get-Operation 'Load') { Update-Operations; if (Get-Operation 'Load') { Start-Sleep -Milliseconds 300 } }
        $script:LastScanState = $null
        Start-Scan @($script:Servers | ForEach-Object { $_.Name }); Wait-Operations
        $st = $script:LastScanState
        if (-not $st) { Write-Log 'Skan się nie odbył.' 'ERROR' 'Skan'; return 2 }
        $rep = ''
        if (-not $NoReport) { try { $rep = "$(@(Export-HtmlReport -Mode $ReportMode -NoOpen)[-1])" } catch { Write-Log "Nie utworzono raportu: $($_.Exception.Message)" 'ERROR' 'Raport' } }
        try { Send-ScanNotification $rep } catch { Write-Log "Błąd powiadomień: $($_.Exception.Message)" 'ERROR' 'Powiadomienia' }
        Remove-OldLogs
        if ($st.Offline -or $st.Timeout -or $st.Cancelled -or $st.Errors) { return 1 }   # Cancelled: limit czasu całego skanu; Errors: błąd programu w wątku skanu
        return 0
    } catch { Write-Log "Błąd skanu bez okna: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]" 'ERROR' 'Program'; return 2 }
    finally { try { $mx.ReleaseMutex() } catch { }; $mx.Dispose() }
}
if ($TestNotify) { exit (Invoke-TestNotification) }
if ($Scan) { exit (Invoke-HeadlessScan) }
#endregion

#region ── Okno główne ─────────────────────────────────────────────────────────
$script:InstanceMutex = Enter-InstanceMutex 'Gui'
if (-not $script:InstanceMutex) {
    # okna programu jeszcze nie ma – zwykły komunikat systemowy
    [void][System.Windows.MessageBox]::Show("Program jest już uruchomiony z tym folderem danych:`n$Base`n`nPrzełącz się do otwartego okna.", 'Przegląd serwerów', 'OK', 'Warning')
    return
}
Initialize-Native
# Bez uprawnień administratora: propozycja ponownego uruchomienia jako administrator (nowa kopia – ta się kończy)
if (-not (Confirm-AdministratorStart)) { return }
$window = New-UiElement $script:MainXaml
$ui = Get-NamedElements $window $script:MainXaml
$ui.lstServers.ItemsSource = $script:Servers
$ui.logList.ItemsSource = $script:LogItems
$ui.txtDays.Text = "$($Config.EventDays)"
$ui.txtVersion.Text = "v$script:AppVersion"
$ui.txtSubtitle.Text = "Domena $(if ($env:USERDNSDOMAIN) { $env:USERDNSDOMAIN.ToLowerInvariant() } else { '(stacja spoza domeny)' }), uruchomione jako $env:USERDOMAIN\$env:USERNAME"
$ui.btnCancelOps.Content = New-IconContent -Text 'Przerwij' -Icon 'E71A' -IconSize 11
$ui.btnLogCopy.Content = New-IconContent -Text '' -Icon 'E8C8' -IconSize 12
$ui.btnLogFile.Content = New-IconContent -Text '' -Icon 'E8E5' -IconSize 12
$ui.btnLogFolder.Content = New-IconContent -Text '' -Icon 'E838' -IconSize 12
$ui.btnLogClear.Content = New-IconContent -Text '' -Icon 'E894' -IconSize 12
$ui.btnLogHide.Content = New-IconContent -Text '' -Icon 'E70D' -IconSize 12
if (-not (Test-PinConfigured)) { $ui.btnLock.Visibility = 'Collapsed' }

# Rozmiar z ustawień, ale nie większy niż obszar roboczy ekranu (np. laptop 1366x768)
$work = [System.Windows.SystemParameters]::WorkArea
$window.Width = [Math]::Min([double]$script:UiState.WindowWidth, [Math]::Max(800, $work.Width))
$window.Height = [Math]::Min([double]$script:UiState.WindowHeight, [Math]::Max(600, $work.Height))
$window.MinWidth = [Math]::Min($window.MinWidth, $work.Width); $window.MinHeight = [Math]::Min($window.MinHeight, $work.Height)
if ($script:UiState.WindowMaximized) { $window.WindowState = 'Maximized' }

$script:EngineTimer = New-Object System.Windows.Threading.DispatcherTimer
$script:EngineTimer.Interval = [TimeSpan]::FromMilliseconds(300)
$script:EngineTimer.Add_Tick({ Update-Operations })
# weryfikacja stanu: sprawdzanie automatyczne co HealthAutoMinutes (Invoke-HealthAuto sprawdza termin co 20 s)
$script:HealthTimer = New-Object System.Windows.Threading.DispatcherTimer
$script:HealthTimer.Interval = [TimeSpan]::FromSeconds(20)
$script:HealthTimer.Add_Tick({ try { Invoke-HealthAuto } catch { Write-Log "Błąd sprawdzania automatycznego: $($_.Exception.Message) [linia $($_.InvocationInfo.ScriptLineNumber)]" 'ERROR' 'Weryfikacja' } })

function Update-CredLabel {
    if ($script:Cred) { $ui.txtCredUser.Text = $script:Cred.UserName; $ui.txtCredMode.Text = 'inne konto' }
    else { $ui.txtCredUser.Text = "$env:USERDOMAIN\$env:USERNAME"; $ui.txtCredMode.Text = 'bieżące konto' }
}
function Test-Credential([pscredential]$Cred) {
    # $true / $false – wynik sprawdzenia w domenie; $null – nie da się sprawdzić (konto lokalne, brak domeny)
    try {
        Add-Type -AssemblyName System.DirectoryServices.AccountManagement
        $user = $Cred.UserName; $dom = $env:USERDOMAIN
        if ($user -match '^([^\\]+)\\(.+)$') { $dom = $Matches[1]; $user = $Matches[2] } elseif ($user -match '^([^@]+)@(.+)$') { $user = $Matches[1]; $dom = $Matches[2] }
        if ($dom -in '.', $env:COMPUTERNAME) { return $null }
        $ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext([System.DirectoryServices.AccountManagement.ContextType]::Domain, $dom)
        try { return $ctx.ValidateCredentials($user, $Cred.GetNetworkCredential().Password, [System.DirectoryServices.AccountManagement.ContextOptions]::Negotiate) } finally { $ctx.Dispose() }
    } catch { return $null }
}
function Set-OtherCredential {
    $c = $null
    try { $c = Get-Credential -Message 'Konto z uprawnieniami administratora na serwerach' } catch { }
    if (-not $c) { return }
    # Jedna próba w domenie zamiast setek nieudanych logowań na serwerach (blokada konta)
    $ok = Test-Credential $c
    if ($ok -eq $false) { Write-Log "Odrzucono poświadczenia $($c.UserName) – błędne hasło lub konto zablokowane." 'ERROR' 'Konto'; Show-Message "Domena odrzuciła poświadczenia konta $($c.UserName) (błędne hasło, konto zablokowane lub wyłączone). Konto nie zostało zmienione." 'Konto' 'crit'; return }
    $script:Cred = $c
    $script:CredVerified = ($ok -eq $true)   # niesprawdzone w domenie: skan zaczyna od 2 serwerów naraz (Start-Scan, ochrona przed blokadą konta)
    Write-Log "Konto do połączeń: $($c.UserName)$(if ($null -eq $ok) { ' (nie sprawdzono w domenie)' } else { ' (sprawdzone w domenie)' })" 'INFO' 'Konto'
    Update-CredLabel
    Resume-HealthAuto "zmieniono konto do połączeń ($($c.UserName))"   # nowe konto lub hasło – koniec wstrzymania po odmowach poświadczeń (Suspend-HealthAuto)
    Show-Toast "Konto: $($c.UserName)" 'ok'
}

function Get-LogMaxHeight {
    # Najwyższy dziennik, przy którym pasek stanu (postęp, „Przerwij”) zostaje w oknie: wysokość okna minus pasek górny,
    # minimum widoku głównego, rozdzielacz (5 px) i pasek stanu; 0 – układ jeszcze nie policzony
    $g = $ui.rootGrid
    if (-not $g -or $g.ActualHeight -le 0) { return 0 }
    $rows = $g.RowDefinitions
    [Math]::Max(90, $g.ActualHeight - $rows[0].ActualHeight - $rows[1].MinHeight - 5 - $rows[4].ActualHeight)
}
function Set-LogVisible([bool]$Visible) {
    if (-not $Visible -and $script:UiState.LogVisible -and $ui.logRow.ActualHeight -gt 60) { $script:UiState.LogHeight = [int]$ui.logRow.ActualHeight }
    $script:UiState.LogVisible = $Visible
    if ($Visible) {
        # zapamiętana wysokość (np. z większego monitora) nie może wypchnąć paska stanu poza okno
        $h = [double][Math]::Max(90, [int]$script:UiState.LogHeight); $max = Get-LogMaxHeight
        if ($max -gt 0) { $h = [Math]::Min($h, $max) }
        $ui.logRow.Height = New-Object System.Windows.GridLength $h
        $ui.logPanel.Visibility = 'Visible'; $ui.logSplitter.Visibility = 'Visible'
        $script:LogUnread = 0; Update-LogBadge
        if ($script:LogItems.Count) { $ui.logList.ScrollIntoView($script:LogItems[$script:LogItems.Count - 1]) }
    } else {
        $ui.logRow.Height = New-Object System.Windows.GridLength 0
        $ui.logPanel.Visibility = 'Collapsed'; $ui.logSplitter.Visibility = 'Collapsed'
    }
}
# zmniejszenie okna przy otwartym dzienniku: dziennik się skraca, pasek stanu zostaje w oknie
$ui.rootGrid.Add_SizeChanged({ if ($script:UiState.LogVisible) { $m = Get-LogMaxHeight; if ($m -gt 0 -and $ui.logRow.ActualHeight -gt $m) { $ui.logRow.Height = New-Object System.Windows.GridLength ([double]$m) } } })
function Update-LogFilter {
    $view = [System.Windows.Data.CollectionViewSource]::GetDefaultView($script:LogItems)
    $t = $ui.txtLogFilter.Text.Trim().ToLowerInvariant()
    $lv = if ($ui.lfErr.IsChecked) { 2 } elseif ($ui.lfWarn.IsChecked) { 1 } else { 0 }
    if (-not $t -and -not $lv) { $view.Filter = $null; return }
    $view.Filter = [Predicate[object]]({
        param($o)
        if ($lv -eq 2 -and $o.Level -ne 'ERROR') { return $false }
        if ($lv -eq 1 -and $o.Level -notin 'WARN', 'ERROR') { return $false }
        if ($t) { return "$($o._Search)".Contains($t) }
        $true
    }.GetNewClosure())
}
function Show-View([string]$Name) {
    switch ($Name) { 'Overview' { $ui.rbOverview.IsChecked = $true } 'Vms' { $ui.rbVms.IsChecked = $true } 'Server' { $ui.rbServer.IsChecked = $true } 'Health' { $ui.rbHealth.IsChecked = $true } }
}
function Update-ViewSwitchLabels {
    # wąskie okno (1366 px albo 1920 px przy skalowaniu 150 %): krótkie podpisy przełącznika widoków – przyciski z prawej (Skanuj wszystkie) zostają widoczne
    $narrow = $window.ActualWidth -gt 0 -and $window.ActualWidth -lt 1480
    $ui.rbOverviewText.Text = if ($narrow) { 'Serwery' } else { 'Wszystkie serwery' }
    $ui.rbServerText.Text = if ($narrow) { 'Szczegóły' } else { 'Szczegóły serwera' }
    $ui.rbHealthText.Text = if ($narrow) { 'Weryfikacja' } else { 'Weryfikacja stanu' }
}
$window.Add_SizeChanged({ Update-ViewSwitchLabels })
function Set-ViewVisibility([string]$Name) { foreach ($v in 'Overview', 'Vms', 'Server', 'Health') { $ui["view$v"].Visibility = $(if ($v -eq $Name) { 'Visible' } else { 'Collapsed' }) } }
function Get-SelectedServerNames { @($ui.lstServers.SelectedItems | ForEach-Object { $_.Name }) }
function Export-GridCsv($Grid, [string]$Name) {
    if ($null -eq $Grid.ItemsSource) { return }
    $rows = @([System.Windows.Data.CollectionViewSource]::GetDefaultView($Grid.ItemsSource))
    if (-not $rows.Count) { Show-Toast 'Brak wierszy do eksportu.' 'info'; return }
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $dlg.Filter = 'CSV (*.csv)|*.csv'
    $dlg.FileName = "$(Get-SafeName $Name)_$(Get-Date -Format yyyyMMdd_HHmm).csv"
    if ($dlg.ShowDialog($window) -ne $true) { return }
    Export-RowsToCsv $rows $dlg.FileName
    Write-Log "Eksport CSV ($($rows.Count) wierszy): $($dlg.FileName)" 'OK' 'Eksport'
    Show-Toast "Zapisano $($rows.Count) wierszy: $([IO.Path]::GetFileName($dlg.FileName))" 'ok'
}
#endregion

#region ── Zdarzenia interfejsu ─────────────────────────────────────────────────
$onAutoColumn = {
    param($src, $e)
    if ($e.PropertyName -in 'Flag', 'Key', 'Rows' -or $e.PropertyName -like '_*') { $e.Cancel = $true; return }
    $e.Column.Header = Get-Header $e.PropertyName
    $e.Column.MaxWidth = 900
    # szerokość zmieniona ręcznie przed odświeżeniem tabeli (Save-GridWidths)
    $gw = if ($src.Tag -is [hashtable]) { $script:GridWidths[$src.Tag.Key] } else { $null }
    if ($gw -and $gw.ContainsKey($e.PropertyName)) { $e.Column.Width = New-Object System.Windows.Controls.DataGridLength ([double]$gw[$e.PropertyName]) }
    # właściwości obiektów PowerShell mają typ object, dla którego DataGrid wyłącza sortowanie – sortuje Invoke-GridSort
    $e.Column.CanUserSort = $true
    $e.Column.SortDirection = Get-SortDirection @(Get-GridSort $src) $e.Column.SortMemberPath
    if ($e.Column -is [System.Windows.Controls.DataGridTextColumn]) {
        $st = New-Object System.Windows.Style ([System.Windows.Controls.TextBlock])
        $st.Setters.Add((New-Object System.Windows.Setter -ArgumentList ([System.Windows.Controls.TextBlock]::TextTrimmingProperty), ([System.Windows.TextTrimming]::CharacterEllipsis)))
        $st.Setters.Add((New-Object System.Windows.Setter -ArgumentList ([System.Windows.FrameworkElement]::ToolTipProperty), (New-Object System.Windows.Data.Binding $e.PropertyName)))
        $e.Column.ElementStyle = $st
    }
}
foreach ($g in 'gridDetail', 'gridServers', 'gridHosts', 'gridVms') { $ui[$g].Add_AutoGeneratingColumn($onAutoColumn) }
$onGridSorting = {
    param($src, $e)
    $e.Handled = $true   # zawsze własne sortowanie – domyślne rzuca wyjątkiem przy mieszanych typach liczb
    try { Invoke-GridSort $src $e.Column } catch { Write-Log "Nie udało się posortować: $($_.Exception.Message)" 'WARN' 'Tabela' }
}
foreach ($g in 'gridDetail', 'gridServers', 'gridIssues', 'gridHosts', 'gridVms', 'gridHealth', 'gridHealthFindings') { $ui[$g].Add_Sorting($onGridSorting) }

# Widoki
$ui.rbOverview.Add_Checked({ Set-ViewVisibility 'Overview'; Invoke-UiAction 'Widok' { if ($script:UiDirty.Overview -or $null -eq $ui.gridIssues.ItemsSource) { Update-Overview; $script:UiDirty.Overview = $false } } })
$ui.rbVms.Add_Checked({ Set-ViewVisibility 'Vms'; Invoke-UiAction 'Widok' { Update-VmView; $script:UiDirty.Vms = $false } })
$ui.rbServer.Add_Checked({ Set-ViewVisibility 'Server'; Invoke-UiAction 'Widok' { Show-ServerDetail $script:CurrentServer; $script:UiDirty.Detail = $false } })
$ui.rbHealth.Add_Checked({ Set-ViewVisibility 'Health'; Invoke-UiAction 'Widok' { Update-HealthView; $script:UiDirty.Health = $false } })

# Filtry (z opóźnieniem – bez przeliczania po każdym znaku)
foreach ($rb in 'rbSevAll', 'rbSevCrit', 'rbSevWarn', 'rbSevInfo') { $ui[$rb].Add_Checked({ Update-IssueFilter }) }
$ui.txtIssueFilter.Add_TextChanged({ Request-Filter 'issues' { Update-IssueFilter } })
$ui.txtGridFilter.Add_TextChanged({ Request-Filter 'detail' { Update-DetailFilter } })
$ui.txtServerFilter.Add_TextChanged({ Request-Filter 'servers' { Update-ServerFilter } })
foreach ($rb in 'sfAll', 'sfProblems', 'sfOffline', 'sfHosts', 'sfVms', 'sfNew') { $ui[$rb].Add_Checked({ Update-ServerFilter }) }
$ui.chkIgnored.Add_Click({ Invoke-UiAction 'Widok' { Update-Overview } })
$ui.chkGroup.Add_Click({ Invoke-UiAction 'Widok' { Update-Overview } })
foreach ($rb in 'vfAll', 'vfRunning', 'vfOff', 'vfProblems', 'vfNotListed') { $ui[$rb].Add_Checked({ Update-VmFilter }) }
$ui.txtVmFilter.Add_TextChanged({ Request-Filter 'vms' { Update-VmFilter } })
foreach ($rb in 'hfAll', 'hfProblems') { $ui[$rb].Add_Checked({ Update-HealthFilter }) }
$ui.txtHealthFilter.Add_TextChanged({ Request-Filter 'health' { Update-HealthFilter } })
foreach ($rb in 'lfAll', 'lfWarn', 'lfErr') { $ui[$rb].Add_Checked({ Update-LogFilter }) }
$ui.txtLogFilter.Add_TextChanged({ Request-Filter 'log' { Update-LogFilter } })

# Kafelki = szybkie filtry
$ui.tileTotal.Add_MouseLeftButtonUp({ $ui.sfAll.IsChecked = $true; $ui.rbSevAll.IsChecked = $true })
$ui.tileOnline.Add_MouseLeftButtonUp({ $ui.sfAll.IsChecked = $true })
$ui.tileOffline.Add_MouseLeftButtonUp({ $ui.sfOffline.IsChecked = $true; $ui.txtIssueFilter.Text = 'łączność'; $ui.rbSevAll.IsChecked = $true })
$ui.tileCrit.Add_MouseLeftButtonUp({ $ui.rbSevCrit.IsChecked = $true; $ui.txtIssueFilter.Text = '' })
$ui.tileWarn.Add_MouseLeftButtonUp({ $ui.rbSevWarn.IsChecked = $true; $ui.txtIssueFilter.Text = '' })
$ui.tileHv.Add_MouseLeftButtonUp({ Show-View 'Vms' })

# Lista serwerów
$ui.lstServers.Add_SelectionChanged({
    if ($script:Refreshing) { return }
    $sel = @($ui.lstServers.SelectedItems)
    if ($sel.Count -ne 1) { return }   # kilka zaznaczonych – tylko do akcji z menu (skan, diagnoza, usunięcie)
    Invoke-UiAction 'Widok' {
        if ($ui.rbServer.IsChecked) { Show-ServerDetail $sel[0].Name }
        else { $script:CurrentServer = $sel[0].Name; $ui.rbServer.IsChecked = $true }
    }
})
$ui.lstSections.Add_SelectionChanged({ Invoke-UiAction 'Widok' { Show-Section } })

function Format-RowDetail($Row) {
    if (-not $Row) { return '' }
    $skip = 'Flag', 'Key', 'Rows', 'SevColor', 'SevBg', 'Rank', 'ServerKey', 'Section', 'IssueKey', 'Ignored'
    $lines = @($Row.PSObject.Properties | Where-Object { $skip -notcontains $_.Name -and $_.Name -notlike '_*' } | ForEach-Object { "{0}: {1}" -f (Get-Header $_.Name), $_.Value })
    $lines -join [Environment]::NewLine
}
$ui.gridDetail.Add_SelectionChanged({ $ui.dRowDetail.Text = Format-RowDetail $ui.gridDetail.SelectedItem })
$ui.gridIssues.Add_SelectionChanged({ if (-not $script:KeepSelection) { $ui.dIssueDetail.Text = Format-RowDetail $ui.gridIssues.SelectedItem } })   # odświeżenie w trakcie skanu nie czyści panelu
$ui.gridHealth.Add_SelectionChanged({ if (-not $script:KeepSelection) { Invoke-UiAction 'Widok' { Update-HealthDetail } } })

function Remove-SelectedServers {
    $sel = @($ui.lstServers.SelectedItems)
    if (-not $sel.Count -or (Get-Operation 'Scan')) { return }
    if ($sel.Count -gt 1 -and -not (Confirm-Action -Text "Usunąć z listy serwerów: $($sel.Count) ($(Join-Short ($sel | ForEach-Object { $_.Display }) 10))?`n`nMigawki na dysku zostaną (usuwa je limit przechowywania)." -Title 'Usuń z listy' -ConfirmText 'Usuń' -Danger)) { return }
    Remove-ServerEntries $sel
    Save-ServerList
    Write-Log "Usunięto z listy: $(Join-Short ($sel | ForEach-Object { $_.Display }) 15)" 'INFO' 'Lista'
    if (-not $script:CurrentServer -and $ui.rbServer.IsChecked) { Show-ServerDetail $null }
    Update-VmIndex
    Request-UiRefresh -All
}
$ui.lstServers.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Delete') { Invoke-UiAction 'Lista' { Remove-SelectedServers } } })

# Akcje serwera w menu kontekstowym (lista serwerów, „Stan serwerów”, tabele Hyper-V). Nazwy z chwili otwarcia menu –
# odświeżenie tabeli w trakcie skanu nie zmienia celu wybranej akcji.
function Add-ServerMenuItems($Menu, [string[]]$Names) {
    $script:MenuServers = [string[]]@($Names)
    $cnt = $script:MenuServers.Count
    $busy = [bool](Get-Operation 'Scan')
    [void]$Menu.Items.Add((New-MenuItem $(if ($cnt -gt 1) { "Skanuj zaznaczone ($cnt)" } else { 'Skanuj ten serwer' }) 'E768' { Start-Scan @($script:MenuServers) } -Enabled (-not $busy)))
    [void]$Menu.Items.Add((New-MenuItem $(if ($cnt -gt 1) { "Diagnozuj połączenie ($cnt)" } else { 'Diagnozuj połączenie' }) 'E9D9' { Start-Diagnostics @($script:MenuServers) }))
    [void]$Menu.Items.Add((New-MenuItem $(if ($cnt -gt 1) { "Sprawdź stan ($cnt)" } else { 'Sprawdź stan (weryfikacja)' }) 'E95E' { Start-HealthCheck @($script:MenuServers); Show-View 'Health' } -Enabled (-not [bool](Get-Operation 'Health'))))
    [void]$Menu.Items.Add((New-MenuItem 'Kopiuj nazwy' 'E8C8' { [System.Windows.Clipboard]::SetText(($script:MenuServers -join [Environment]::NewLine)); Show-Toast "Skopiowano nazw: $($script:MenuServers.Count)" 'ok' }))
    if ($cnt -ne 1) { return }
    [void]$Menu.Items.Add((New-MenuSeparator))
    [void]$Menu.Items.Add((New-MenuItem 'Połącz przez RDP' 'E7F4' { Start-Process mstsc.exe -ArgumentList "/v:$($script:MenuServers[0])" }))
    # nazwa w zmiennej środowiskowej nowej konsoli, nie w tekście -Command – żaden znak nazwy nie zostanie wykonany jako kod
    [void]$Menu.Items.Add((New-MenuItem 'PowerShell (Enter-PSSession)' 'E756' { $env:SERVERREVIEW_PSHOST = $script:MenuServers[0]; try { Start-Process powershell.exe -ArgumentList '-NoExit', '-Command', 'Enter-PSSession -ComputerName $env:SERVERREVIEW_PSHOST' } finally { $env:SERVERREVIEW_PSHOST = $null } }))
    [void]$Menu.Items.Add((New-MenuItem 'Zarządzanie komputerem' 'E770' { Start-Process compmgmt.msc -ArgumentList "/computer:\\$($script:MenuServers[0])" }))
    [void]$Menu.Items.Add((New-MenuItem 'Podgląd zdarzeń' 'E81C' { Start-Process eventvwr.exe -ArgumentList $script:MenuServers[0] }))
    [void]$Menu.Items.Add((New-MenuItem 'Usługi' 'E713' { Start-Process services.msc -ArgumentList "/computer:\\$($script:MenuServers[0])" }))
    [void]$Menu.Items.Add((New-MenuItem 'Otwórz udział C$' 'E838' { Start-Process explorer.exe -ArgumentList "\\$($script:MenuServers[0])\C$" }))
    $it = Get-ServerItem $script:MenuServers[0]
    if ($it -and $it.Kind -eq 'HV') { [void]$Menu.Items.Add((New-MenuItem 'Pokaż maszyny tego hosta' 'E8FD' { $h = (Get-ServerItem $script:MenuServers[0]).Display; Show-View 'Vms'; $ui.vfAll.IsChecked = $true; $ui.txtVmFilter.Text = $h.ToLowerInvariant() })) }
    if ($it -and $it.HvHost) { [void]$Menu.Items.Add((New-MenuItem "Przejdź do hosta $($it.HvHost)" 'E8FD' { $h = (Get-ServerItem $script:MenuServers[0]).HvHost; $hk = @($script:Servers | Where-Object { $_.Display -eq $h })[0]; if ($hk) { Select-Server $hk.Name 'HyperV' } else { Show-Toast "Host $h nie jest na liście serwerów." 'info' } })) }
}
# Menu kontekstowe listy serwerów (budowane przy otwarciu – zależy od zaznaczenia)
$ui.lstServers.ContextMenu = New-Object System.Windows.Controls.ContextMenu
$ui.lstServers.Add_ContextMenuOpening({
    param($s, $e)
    $m = $ui.lstServers.ContextMenu
    $m.Items.Clear()
    $names = @(Get-SelectedServerNames)
    if (-not $names.Count) { $e.Handled = $true; return }
    Add-ServerMenuItems $m $names
    [void]$m.Items.Add((New-MenuSeparator))
    [void]$m.Items.Add((New-MenuItem $(if ($names.Count -gt 1) { "Usuń z listy ($($names.Count))" } else { 'Usuń z listy' }) 'E74D' { Remove-SelectedServers } -Danger -Enabled (-not [bool](Get-Operation 'Scan'))))
})

# Menu problemów (przegląd i sekcja Problemy w szczegółach): wyciszanie
function Get-ContextIssue($Grid) {
    $r = $Grid.SelectedItem
    if (-not $r) { return $null }
    if ($r.PSObject.Properties['_Issue']) { return $r._Issue }
    if ($r.PSObject.Properties['IssueKey']) { return $r }
    $null
}
$script:IssueMenuOpening = {
    param($s, $e)
    $m = $s.ContextMenu
    $m.Items.Clear()
    $i = Get-ContextIssue $s
    if (-not $i) { $e.Handled = $true; return }
    if ($i.PSObject.Properties['_Items'] -and $i._Count -eq 1) { $i = $i._Items[0] }   # grupa z jednego serwera = zwykły problem
    $script:MenuIssue = $i
    if ($i.PSObject.Properties['_Items']) {
        # zgrupowany problem z wielu serwerów: wyciszenie całej grupy albo przejście do pojedynczych problemów
        if (-not $i.Ignored) { [void]$m.Items.Add((New-MenuItem "Wycisz na wszystkich serwerach ($($i._Count))" 'E74F' { Add-IgnoreRule $script:MenuIssue -AllServers })) }
        [void]$m.Items.Add((New-MenuItem "Pokaż pojedyncze problemy ($($i._Count))" 'E8FD' { Show-IssueGroup $script:MenuIssue }))
        [void]$m.Items.Add((New-MenuSeparator))
        [void]$m.Items.Add((New-MenuItem 'Kopiuj treść i listę serwerów' 'E8C8' { [System.Windows.Clipboard]::SetText("$($script:MenuIssue.Message)$([Environment]::NewLine)Serwery: $($script:MenuIssue.ServerList)"); Show-Toast 'Skopiowano.' 'ok' 2 }))
        return
    }
    if ($i.Ignored) {
        [void]$m.Items.Add((New-MenuItem 'Przywróć (usuń wyciszenie)' 'E767' { Remove-IgnoreRule $script:MenuIssue }))
    } else {
        [void]$m.Items.Add((New-MenuItem "Wycisz na serwerze $($i.Server)" 'E74F' { Add-IgnoreRule $script:MenuIssue }))
        [void]$m.Items.Add((New-MenuItem 'Wycisz na wszystkich serwerach' 'E74F' { Add-IgnoreRule $script:MenuIssue -AllServers }))
    }
    [void]$m.Items.Add((New-MenuSeparator))
    [void]$m.Items.Add((New-MenuItem 'Kopiuj treść' 'E8C8' { [System.Windows.Clipboard]::SetText("$($script:MenuIssue.Server): $($script:MenuIssue.Message)"); Show-Toast 'Skopiowano.' 'ok' 2 }))
    if ($s -eq $ui.gridIssues -and $i.ServerKey -and (Get-ServerItem $i.ServerKey)) { [void]$m.Items.Add((New-MenuItem 'Otwórz serwer' 'E9D9' { Select-Server $script:MenuIssue.ServerKey $script:MenuIssue.Section })) }
}
# Wiersze sekcji, które nie są problemem (usługi, oprogramowanie…): kopiowanie wiersza albo wartości komórki zamiast braku menu
$script:DetailMenuOpening = {
    param($s, $e)
    if (Get-ContextIssue $s) { & $script:IssueMenuOpening $s $e; return }
    $m = $s.ContextMenu
    $m.Items.Clear()
    $r = $s.SelectedItem
    if (-not $r) { $e.Handled = $true; return }
    $script:MenuRow = $r
    [void]$m.Items.Add((New-MenuItem 'Kopiuj wiersz' 'E8C8' { [System.Windows.Clipboard]::SetText((Format-RowDetail $script:MenuRow)); Show-Toast 'Skopiowano.' 'ok' 2 }))
    $p = "$($s.CurrentCell.Column.SortMemberPath)"   # kolumna komórki z fokusem (kliknięta prawym przyciskiem)
    if ($p -and $r.PSObject.Properties[$p] -and "$($r.$p)") { $script:MenuCell = "$($r.$p)"; [void]$m.Items.Add((New-MenuItem "Kopiuj wartość: $((Get-Header $p) -replace '_', '__')" 'E8C8' { [System.Windows.Clipboard]::SetText($script:MenuCell); Show-Toast 'Skopiowano.' 'ok' 2 })) }
}
$ui.gridIssues.ContextMenu = New-Object System.Windows.Controls.ContextMenu; $ui.gridIssues.Add_ContextMenuOpening($script:IssueMenuOpening)
$ui.gridHealthFindings.ContextMenu = New-Object System.Windows.Controls.ContextMenu; $ui.gridHealthFindings.Add_ContextMenuOpening($script:IssueMenuOpening)   # ustalenia weryfikacji stanu: wycisz / przywróć, kopiuj
$ui.gridDetail.ContextMenu = New-Object System.Windows.Controls.ContextMenu; $ui.gridDetail.Add_ContextMenuOpening($script:DetailMenuOpening)

$addHandler = {
    $names = @($ui.txtAdd.Text -split '[,;\s]+' | Where-Object { $_ })
    $n = 0
    foreach ($x in $names) { if (Add-ServerEntry $x) { $n++ } }
    if ($names.Count) {
        Save-ServerList; $ui.txtAdd.Text = ''
        Write-Log "Dodano do listy: $n ($(Join-Short $names 10))$(if ($n -lt $names.Count) { "; pominięto duplikaty: $($names.Count - $n)" })" 'INFO' 'Lista'
        Refresh-ServerList; Request-UiRefresh -All
    }
}
$ui.btnAdd.Add_Click({ Invoke-UiAction 'Lista' $addHandler })
$ui.txtAdd.Add_KeyDown({ param($s, $e); if ($e.Key -eq 'Return') { Invoke-UiAction 'Lista' $addHandler } })

$ui.btnAD.Add_Click({
    Invoke-UiAction 'Lista' {
        $old = $window.Cursor; $window.Cursor = [System.Windows.Input.Cursors]::Wait
        try { $found = @(Get-ServersFromAD) } catch { Show-Message "Nie udało się odpytać AD: $($_.Exception.Message)" 'Pobierz z AD' 'crit'; return } finally { $window.Cursor = $old }
        if (-not $found.Count) { Show-Message "Nie znaleziono aktywnych kont serwerów Windows w AD$(if ($Config.AdSearchBase) { " (OU: $($Config.AdSearchBase))" })." 'Pobierz z AD' 'info'; return }
        # nazwy krótkie z listy w zbiorze – bez przeszukiwania całej listy dla każdego konta z AD (tysiące kont × setki serwerów w wątku okna)
        $have = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($it in $script:Servers) { [void]$have.Add($it.Display) }
        $new = @($found | Where-Object { -not (Get-ServerItem $_.Name) -and -not $have.Contains((Get-DisplayName $_.Name)) })
        if (-not $new.Count) { Show-Toast "W AD jest $($found.Count) aktywnych serwerów – wszystkie są już na liście." 'info'; return }
        if (Confirm-Action -Text "W AD jest $($found.Count) aktywnych serwerów Windows (logowanie w ostatnich $($Config.AdInactiveDays) dniach$(if ($Config.AdSearchBase) { ", OU: $($Config.AdSearchBase)" })), z czego $($new.Count) nie ma jeszcze na liście:`n$(Join-Short ($new | ForEach-Object { Get-DisplayName $_.Name }) 20)`n`nDodać brakujące?" -Title 'Pobierz z AD' -ConfirmText 'Dodaj' -Tone 'info') {
            foreach ($f in ($new | Sort-Object Name)) { [void](Add-ServerEntry $f.Name $f.OS) }
            Save-ServerList
            Write-Log "Dodano z AD: $($new.Count) serwerów" 'OK' 'Lista'
            Refresh-ServerList; Request-UiRefresh -All
            Show-Toast "Dodano z AD: $($new.Count)" 'ok'
        }
    }
})
$ui.btnFile.Add_Click({
    Invoke-UiAction 'Lista' {
        $dlg = New-Object Microsoft.Win32.OpenFileDialog
        $dlg.Filter = 'Lista serwerów (*.txt;*.csv)|*.txt;*.csv|Wszystkie pliki|*.*'
        if ($dlg.ShowDialog($window) -eq $true) {
            $n = Import-ServerFile $dlg.FileName
            Save-ServerList
            Write-Log "Dodano z pliku $($dlg.FileName): $n serwerów" 'OK' 'Lista'
            Refresh-ServerList; Request-UiRefresh -All
            Show-Toast "Dodano z pliku: $n" 'ok'
        }
    }
})
$ui.btnCred.ContextMenu = New-Object System.Windows.Controls.ContextMenu
$ui.btnCred.Add_Click({
    $m = $ui.btnCred.ContextMenu
    $m.Items.Clear()
    [void]$m.Items.Add((New-MenuItem 'Użyj innego konta…' 'E77B' { Set-OtherCredential }))
    [void]$m.Items.Add((New-MenuItem "Wróć do bieżącego konta ($env:USERDOMAIN\$env:USERNAME)" 'E72C' { $script:Cred = $null; Update-CredLabel; Write-Log 'Konto do połączeń: bieżące' 'INFO' 'Konto'; Resume-HealthAuto 'konto do połączeń: bieżące' } -Enabled ([bool]$script:Cred)))
    $m.PlacementTarget = $ui.btnCred; $m.Placement = 'Bottom'; $m.IsOpen = $true
})
$ui.btnReport.ContextMenu = New-Object System.Windows.Controls.ContextMenu
$ui.btnReport.Add_Click({
    $m = $ui.btnReport.ContextMenu
    $m.Items.Clear()
    [void]$m.Items.Add((New-MenuItem 'Raport – podsumowanie (problemy, niedostępność, Hyper-V)' 'E8A5' { [void](Export-HtmlReport -Mode Summary) }))
    [void]$m.Items.Add((New-MenuItem 'Raport – pełny (wszystkie sekcje)' 'E8A5' {
        if ($script:Data.Count -gt 60 -and -not (Confirm-Action -Text "Pełny raport $($script:Data.Count) serwerów wczyta kolejno wszystkie migawki i może mieć kilkadziesiąt MB. Kontynuować?" -Title 'Raport pełny' -ConfirmText 'Utwórz' -Tone 'info')) { return }
        $old = $window.Cursor; $window.Cursor = [System.Windows.Input.Cursors]::Wait
        try { [void](Export-HtmlReport -Mode Full) } finally { $window.Cursor = $old }
    }))
    [void]$m.Items.Add((New-MenuItem 'Raport infrastruktury Hyper-V (HTML)' 'E8A5' {
        $old = $window.Cursor; $window.Cursor = [System.Windows.Input.Cursors]::Wait
        try { [void](Export-InfrastructureReport) } finally { $window.Cursor = $old }
    }))
    [void]$m.Items.Add((New-MenuItem 'Inwentaryzacja sprzętu (CSV, wszystkie serwery z listy)' 'E896' { Export-HardwareInventory }))
    [void]$m.Items.Add((New-MenuSeparator))
    [void]$m.Items.Add((New-MenuItem 'Otwórz folder raportów' 'E838' { New-Item -ItemType Directory -Force -Path $Config.ReportDir | Out-Null; Start-Process explorer.exe -ArgumentList "`"$($Config.ReportDir)`"" }))
    $m.PlacementTarget = $ui.btnReport; $m.Placement = 'Bottom'; $m.IsOpen = $true
})
$ui.btnScan.Add_Click({
    $op = Get-Operation 'Scan'
    if ($op) { Stop-Operation $op 'Skan przerwany przez użytkownika'; return }
    Invoke-UiAction 'Skan' { Start-Scan @($script:Servers | ForEach-Object { $_.Name }) }
})
$ui.btnCancelOps.Add_Click({ Stop-AllOperations 'Przerwano przez użytkownika'; Invoke-PendingReanalysis })   # po anulowaniu samej ponownej próby żadna operacja nie wywoła odłożonej analizy (trwający skan/wczytywanie – po nich)
$ui.btnRescan.Add_Click({ if ($script:CurrentServer) { Invoke-UiAction 'Skan' { Start-Scan @($script:CurrentServer) } } })
$ui.btnDiag.Add_Click({ if ($script:CurrentServer) { Invoke-UiAction 'Diagnoza' { Start-Diagnostics @($script:CurrentServer) } } })
$ui.btnSettings.Add_Click({ Invoke-UiAction 'Ustawienia' { Show-SettingsDialog } })
$ui.btnLock.Add_Click({ Invoke-UiAction 'Blokada' { Lock-Program } })
$ui.btnVmAdd.Add_Click({ Invoke-UiAction 'Lista' { Add-VmsToList } })
$ui.btnCsv.Add_Click({ Invoke-UiAction 'Eksport' { $sel = $ui.lstSections.SelectedItem; if ($sel) { Export-GridCsv $ui.gridDetail "$(Get-DisplayName $script:CurrentServer)_$($sel.Key)" } } })
$ui.btnIssuesCsv.Add_Click({ Invoke-UiAction 'Eksport' { Export-GridCsv $ui.gridIssues 'Problemy' } })
$ui.btnServersCsv.Add_Click({ Invoke-UiAction 'Eksport' { Export-GridCsv $ui.gridServers 'Stan_serwerow' } })
$ui.btnVmCsv.Add_Click({ Invoke-UiAction 'Eksport' { Export-GridCsv $ui.gridVms 'Maszyny_wirtualne' } })
# Weryfikacja stanu: „Sprawdź wszystkie” w trakcie sprawdzania przerywa je; „Sprawdź zaznaczone” – wiersze tabeli, a bez nich zaznaczenie listy serwerów
$ui.btnHealthAll.Add_Click({ $op = Get-Operation 'Health'; if ($op) { Stop-Operation $op 'Weryfikacja stanu przerwana przez użytkownika'; return }; Invoke-UiAction 'Weryfikacja' { Start-HealthCheck @($script:Servers | ForEach-Object { $_.Name }) } })
$ui.btnHealthSel.Add_Click({ Invoke-UiAction 'Weryfikacja' { $n = @($ui.gridHealth.SelectedItems | ForEach-Object { $_.Key }); if (-not $n.Count) { $n = @(Get-SelectedServerNames) }; if ($n.Count) { Start-HealthCheck $n } else { Show-Toast 'Zaznacz serwery w tabeli albo na liście po lewej.' 'info' } } })
$ui.btnHealthCsv.Add_Click({ Invoke-UiAction 'Eksport' { Export-GridCsv $ui.gridHealth 'Weryfikacja_stanu' } })
$ui.btnHealthHtml.Add_Click({ Invoke-UiAction 'Eksport' { if ($null -ne $ui.gridHealth.ItemsSource) { [void](Export-HealthReport -Rows @([System.Windows.Data.CollectionViewSource]::GetDefaultView($ui.gridHealth.ItemsSource))) } } })
$ui.chkHealthAuto.Add_Click({ Invoke-UiAction 'Weryfikacja' { Set-HealthAutoFromUi } })
$ui.txtHealthAutoMin.Add_LostFocus({ if ($ui.chkHealthAuto.IsChecked) { Invoke-UiAction 'Weryfikacja' { Set-HealthAutoFromUi } } })
$ui.txtHealthAutoMin.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return' -and $ui.chkHealthAuto.IsChecked) { Invoke-UiAction 'Weryfikacja' { Set-HealthAutoFromUi } } })

$ui.gridIssues.Add_MouseDoubleClick({ param($s, $e) $i = Get-ClickedRowItem $e; if ($i -and $i.ServerKey -and (Get-ServerItem $i.ServerKey)) { Invoke-UiAction 'Widok' { Select-Server $i.ServerKey $i.Section } } elseif ($i -and $i.PSObject.Properties['_Items'] -and $i._Count -gt 1) { Invoke-UiAction 'Widok' { Show-IssueGroup $i } } })
$ui.gridServers.Add_MouseDoubleClick({ param($s, $e) $r = Get-ClickedRowItem $e; if ($r) { Invoke-UiAction 'Widok' { Select-Server $r.Key 'Issues' } } })
$ui.gridHosts.Add_MouseDoubleClick({ param($s, $e) $r = Get-ClickedRowItem $e; if ($r) { Invoke-UiAction 'Widok' { Select-Server $r.Key 'HvHost' } } })
$ui.gridHealth.Add_MouseDoubleClick({ param($s, $e) $r = Get-ClickedRowItem $e; if ($r) { Invoke-UiAction 'Widok' { Select-Server $r.Key 'Issues' } } })
$ui.gridVms.Add_MouseDoubleClick({
    param($s, $e)
    $r = Get-ClickedRowItem $e
    if (-not $r) { return }
    Invoke-UiAction 'Widok' { if ($r._ServerKey) { Select-Server $r._ServerKey 'Issues' } else { Select-Server $r._HostKey 'HyperV' } }
})
# Enter w tabeli otwiera serwer z wiersza jak dwuklik (domyślnie DataGrid przechodzi Enterem do następnego wiersza)
function Open-GridRow($Grid, $Row) {
    if (-not $Row) { return }
    if ($Grid -eq $ui.gridIssues) { if ($Row.ServerKey -and (Get-ServerItem $Row.ServerKey)) { Select-Server $Row.ServerKey $Row.Section } elseif ($Row.PSObject.Properties['_Items'] -and $Row._Count -gt 1) { Show-IssueGroup $Row } }   # jak dwuklik
    elseif ($Grid -eq $ui.gridServers) { Select-Server $Row.Key 'Issues' }
    elseif ($Grid -eq $ui.gridHosts) { Select-Server $Row.Key 'HvHost' }
    elseif ($Grid -eq $ui.gridHealth) { Select-Server $Row.Key 'Issues' }
    elseif ($Row._ServerKey) { Select-Server $Row._ServerKey 'Issues' } else { Select-Server $Row._HostKey 'HyperV' }
}
# wiersz komórki z fokusem (źródło zdarzenia klawisza), a gdy fokus jest na samej tabeli – zaznaczony
foreach ($g in 'gridIssues', 'gridServers', 'gridHosts', 'gridVms', 'gridHealth') { $ui[$g].Add_PreviewKeyDown({ param($s, $e) if ($e.Key -eq 'Return' -and [System.Windows.Input.Keyboard]::Modifiers -eq 'None') { $r = Get-ClickedRowItem $e; if (-not $r) { $r = $s.SelectedItem }; if ($r) { $e.Handled = $true; Invoke-UiAction 'Widok' { Open-GridRow $s $r } } } }) }
# Menu tabel „Stan serwerów”, hostów i maszyn Hyper-V: akcje serwera jak na liście (maszyna – tylko gdy jest na liście)
$onGridServerMenu = {
    param($s, $e)
    $m = $s.ContextMenu
    $m.Items.Clear()
    $rows = @($s.SelectedItems)
    $isVm = $s -eq $ui.gridVms
    $names = @($rows | ForEach-Object { if ($isVm) { $_._ServerKey } else { $_.Key } } | Where-Object { $_ -and (Get-ServerItem $_) } | Select-Object -Unique)
    if ($rows.Count -eq 1 -and $names.Count) { $script:MenuGrid = $s; $script:MenuRow = $rows[0]; [void]$m.Items.Add((New-MenuItem 'Otwórz serwer' 'E8A7' { Open-GridRow $script:MenuGrid $script:MenuRow })); [void]$m.Items.Add((New-MenuSeparator)) }
    if ($names.Count) { Add-ServerMenuItems $m $names }
    if ($isVm) {
        $out = @($rows | Where-Object { -not $_.OnList -and -not $_._Linux }).Count
        $hk = if (-not $names.Count -and $rows.Count -eq 1 -and $rows[0]._HostKey -and (Get-ServerItem $rows[0]._HostKey)) { $rows[0]._HostKey } else { '' }
        if (($out -or $hk) -and $m.Items.Count) { [void]$m.Items.Add((New-MenuSeparator)) }
        if ($out) { [void]$m.Items.Add((New-MenuItem "Dodaj do listy serwerów ($out)" 'E710' { Add-VmsToList })) }
        if ($hk) { $script:MenuHost = $hk; [void]$m.Items.Add((New-MenuItem "Przejdź do hosta $($rows[0].Host)" 'E8FD' { Select-Server $script:MenuHost 'HyperV' })) }
    }
    if (-not $m.Items.Count) { $e.Handled = $true }
}
foreach ($g in 'gridServers', 'gridHosts', 'gridVms', 'gridHealth') { $ui[$g].ContextMenu = New-Object System.Windows.Controls.ContextMenu; $ui[$g].Add_ContextMenuOpening($onGridServerMenu) }

# Dziennik
$ui.btnLogToggle.Add_Click({ Set-LogVisible (-not $script:UiState.LogVisible) })
$ui.btnLogHide.Add_Click({ Set-LogVisible $false })
$ui.btnLogClear.Add_Click({ $script:LogItems.Clear() })
$ui.btnLogFile.Add_Click({ $f = Get-LogFile; if (Test-Path -LiteralPath $f) { Start-Process notepad.exe -ArgumentList "`"$f`"" } else { Start-Process explorer.exe -ArgumentList "`"$($Config.LogDir)`"" } })
$ui.btnLogFolder.Add_Click({ New-Item -ItemType Directory -Force -Path $Config.LogDir | Out-Null; Start-Process explorer.exe -ArgumentList "`"$($Config.LogDir)`"" })
$ui.btnLogCopy.Add_Click({
    $items = @($ui.logList.SelectedItems)
    if ($items.Count -eq 0) { $items = @([System.Windows.Data.CollectionViewSource]::GetDefaultView($script:LogItems)) }
    $text = (@($items | ForEach-Object { '{0} [{1}] [{2}] {3}' -f $_.Time, $_.Level, $_.Module, $_.Message }) -join [Environment]::NewLine)
    if ($text) { [System.Windows.Clipboard]::SetText($text); Show-Toast "Skopiowano wpisów: $($items.Count)" 'ok' }
})

# Skróty klawiszowe
$window.Add_PreviewKeyDown({
    param($s, $e)
    try {
        $mods = [System.Windows.Input.Keyboard]::Modifiers
        $none = [System.Windows.Input.ModifierKeys]::None
        $ctrl = [System.Windows.Input.ModifierKeys]::Control
        $shift = [System.Windows.Input.ModifierKeys]::Shift
        $key = $e.Key
        if ($key -eq [System.Windows.Input.Key]::F5 -and $mods -eq $none) { if (-not (Get-Operation 'Scan')) { Start-Scan @($script:Servers | ForEach-Object { $_.Name }) }; $e.Handled = $true }
        elseif ($key -eq [System.Windows.Input.Key]::F5 -and $mods -eq $shift) { $n = @(Get-SelectedServerNames); if ($n.Count -and -not (Get-Operation 'Scan')) { Start-Scan $n }; $e.Handled = $true }
        elseif ($key -eq [System.Windows.Input.Key]::F -and $mods -eq $ctrl) {
            $tb = if ($ui.viewServer.Visibility -eq 'Visible') { $ui.txtGridFilter } elseif ($ui.viewVms.Visibility -eq 'Visible') { $ui.txtVmFilter } elseif ($ui.viewHealth.Visibility -eq 'Visible') { $ui.txtHealthFilter } else { $ui.txtIssueFilter }
            [void]$tb.Focus(); $tb.SelectAll(); $e.Handled = $true
        }
        elseif ($key -eq [System.Windows.Input.Key]::L -and $mods -eq ($ctrl -bor $shift)) { $e.Handled = $true; Lock-Program }
        elseif ($key -eq [System.Windows.Input.Key]::L -and $mods -eq $ctrl) { Set-LogVisible (-not $script:UiState.LogVisible); $e.Handled = $true }
        elseif ($mods -eq $ctrl -and $key -eq [System.Windows.Input.Key]::D1) { Show-View 'Overview'; $e.Handled = $true }
        elseif ($mods -eq $ctrl -and $key -eq [System.Windows.Input.Key]::D2) { Show-View 'Vms'; $e.Handled = $true }
        elseif ($mods -eq $ctrl -and $key -eq [System.Windows.Input.Key]::D3) { Show-View 'Server'; $e.Handled = $true }
        elseif ($mods -eq $ctrl -and $key -eq [System.Windows.Input.Key]::D4) { Show-View 'Health'; $e.Handled = $true }
        elseif ($key -eq [System.Windows.Input.Key]::Escape -and $e.OriginalSource -is [System.Windows.Controls.TextBox] -and -not $e.OriginalSource.IsReadOnly) { $e.OriginalSource.Text = ''; $e.Handled = $true }
    } catch { Write-Log "Błąd skrótu klawiszowego: $($_.Exception.Message)" 'ERROR' 'Program' }
})
$window.Add_SourceInitialized({ param($s, $e) Set-DarkTitleBar $s })
$window.Dispatcher.Add_UnhandledException({
    param($s, $e)
    $e.Handled = $true
    Write-Log "Nieobsłużony błąd interfejsu: $($e.Exception.Message)" 'ERROR' 'Program'
    Show-Toast "Błąd: $(Get-ShortText $e.Exception.Message 160)" 'crit' 6
})
$window.Add_Closing({
    param($s, $e)
    try {
        if (@($script:Ops | Where-Object { $_.Kind -notin 'Cve', 'Health' }).Count -and -not $script:UnlockState.Emergency) {   # samo pobieranie CVE albo weryfikacja stanu – bez pytania
            # zamknięcie awaryjne z ekranu blokady w trakcie tego pytania też zamyka program
            if (-not (Confirm-Action -Text 'Trwa skan lub wczytywanie wyników. Zamknięcie programu je przerwie. Zamknąć mimo to?' -Title 'Zamknięcie programu' -ConfirmText 'Zamknij' -Danger) -and -not $script:UnlockState.Emergency) { $e.Cancel = $true; return }
        }
        Stop-AllOperations 'Zamykanie programu'
        $script:UiState.WindowMaximized = ($s.WindowState -eq 'Maximized')
        if ($s.WindowState -eq 'Normal') { $script:UiState.WindowWidth = [int]$s.ActualWidth; $script:UiState.WindowHeight = [int]$s.ActualHeight }
        if ($script:UiState.LogVisible) { $script:UiState.LogHeight = [int]$ui.logRow.ActualHeight }
        Write-AvailabilityPending   # ostatnia próba dopisania zaległych wpisów dziennika dostępności
        try { Save-UserSettings } catch { }
        Write-Log 'Zamknięto program.' 'INFO' 'Program'
    } catch { }
})
$window.Add_Loaded({
    Invoke-UiAction 'Program' {
        Remove-OldLogs
        if (Test-Path -LiteralPath $Config.ServerListFile) {
            try { [void](Import-ServerFile $Config.ServerListFile) } catch { Write-Log "Nie wczytano listy serwerów $($Config.ServerListFile): $($_.Exception.Message)" 'ERROR' 'Lista' }
        }
        Initialize-AvailabilityStats
        Refresh-ServerList
        Import-HealthCache   # ostatnie wyniki weryfikacji stanu (Cache\health_last.json)
        Update-HealthAuto; Set-HealthUi; $script:HealthTimer.Start()
        Update-SettingsButton
        Update-CredLabel
        Set-LogVisible ([bool]$script:UiState.LogVisible)
        Update-Overview
        if (-not $script:Servers.Count) { $ui.txtStatus.Text = 'Dodaj serwery: przycisk AD, Plik albo wpisz nazwę w polu po lewej' }
        else { $ui.txtStatus.Text = "Wczytano $($script:Servers.Count) serwerów z $($Config.ServerListFile)" }
        Write-Log ("Lista serwerów: {0} ({1})" -f $script:Servers.Count, $Config.ServerListFile) 'INFO' 'Lista'
        if ($script:BaseFallback) { Write-Log $script:BaseFallback 'WARN' 'Program' }
        $dw = Get-DataFolderWarning; if ($dw) { Write-Log $dw 'WARN' 'Program' }
        if ($script:SettingsWarning) { Write-Log $script:SettingsWarning 'WARN' 'Ustawienia' }
        if (-not $script:NativeOk) { Write-Log "Bez kodu natywnego (ciemny pasek tytułu, szybkie sortowanie): $script:NativeError" 'INFO' 'Program' }
        if ($script:LogFailed) { Write-Log "Nie można zapisywać dziennika w $($Config.LogDir)" 'WARN' 'Program' }
        Start-IdleLock   # przed wczytywaniem – błąd wczytywania nie może wyłączyć blokady po bezczynności
        Start-SnapshotLoad
        Start-CveUpdate -Auto   # dane CVE z pamięci podręcznej (i odświeżenie, gdy stare) – równolegle z wczytywaniem migawek
        # ustawienia nieczytelne (np. błąd po ręcznej edycji): nie tylko wpis w dzienniku – wyciszenia i PIN mogły zniknąć
        if ($script:SettingsWarning) { Show-Message $script:SettingsWarning 'Ustawienia' 'warn' }
    }
})
Register-IdleActivity -Window $window
#endregion

#region ── Uruchomienie ─────────────────────────────────────────────────────────
Write-Log ("Przegląd serwerów {0} – start (PowerShell {1}, {2}\{3}, dane: {4})" -f $script:AppVersion, $PSVersionTable.PSVersion, $env:USERDOMAIN, $env:USERNAME, $Base) 'INFO' 'Program'
try {
    if (Unlock-AtStart) {
        if (Test-PinConfigured) { Write-Log 'Program odblokowany PIN-em.' 'INFO' 'Blokada' }
        [void]$window.ShowDialog()
    }
}
finally {
    if ($script:IdleLock.Timer) { $script:IdleLock.Timer.Stop() }
    if ($script:EngineTimer) { $script:EngineTimer.Stop() }
    if ($script:HealthTimer) { $script:HealthTimer.Stop() }
    # Zadania jeszcze działające: przerwanie i krótka chwila na zakończenie (wątki tła nie blokują zamknięcia procesu)
    $deadline = (Get-Date).AddSeconds(5)
    foreach ($op in @($script:Ops)) { foreach ($it in $op.Items) { if (-not $it.Finished) { try { [void]$it.PS.BeginStop($null, $null) } catch { } } } }
    foreach ($op in @($script:Ops)) { foreach ($it in $op.Items) { $left = [int][Math]::Max(0, ($deadline - (Get-Date)).TotalMilliseconds); try { [void]$it.Handle.AsyncWaitHandle.WaitOne($left) } catch { } } }
    foreach ($k in @($script:Pools.Keys)) { $p = $script:Pools[$k]; if ($p) { try { $p.BeginClose($null, $null) | Out-Null } catch { } } }
    if ($script:InstanceMutex) { try { $script:InstanceMutex.ReleaseMutex() } catch { }; $script:InstanceMutex.Dispose() }
}
#endregion
