<#
    Kontrole CI dla ServerReview.ps1 (uruchamiane przez .github/workflows/ci.yml na windows-latest, Windows PowerShell 5.1).
    Plik musi być zapisany jako UTF-8 z BOM – inaczej Windows PowerShell 5.1 źle odczyta polskie znaki.
    Użycie: powershell.exe -NoProfile -File tools\ci.ps1 -Step Encoding|Syntax|Content|Analyzer|Collector
    Collector uruchamia na runnerze kolektor ($Collector) i skrypt weryfikacji stanu ($HealthCollector).
#>
param([Parameter(Mandatory)][ValidateSet('Encoding', 'Syntax', 'Content', 'Analyzer', 'Collector')][string]$Step)
$ErrorActionPreference = 'Stop'
$file = Join-Path (Split-Path $PSScriptRoot -Parent) 'ServerReview.ps1'
function Fail([string]$Msg, [int]$Line = 0) { Write-Output "::error file=ServerReview.ps1$(if ($Line) { ",line=$Line" })::$Msg" }

switch ($Step) {
    'Encoding' {
        $b = [IO.File]::ReadAllBytes($file)
        if ($b.Length -lt 3 -or $b[0] -ne 0xEF -or $b[1] -ne 0xBB -or $b[2] -ne 0xBF) { Fail 'Plik musi być zapisany jako UTF-8 z BOM (polskie znaki w Windows PowerShell 5.1)'; exit 1 }
        $t = [Text.Encoding]::UTF8.GetString($b)
        $lf = ([regex]::Matches($t, '(?<!\r)\n')).Count
        if ($lf) { Fail "$lf linii kończy się samym LF zamiast CRLF"; exit 1 }
        'Kodowanie: UTF-8 z BOM, CRLF'
    }
    'Syntax' {
        $tokens = $null; $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errs)
        foreach ($e in $errs) { Fail $e.Message $e.Extent.StartLineNumber }
        if ($errs) { exit 1 }
        "PowerShell $($PSVersionTable.PSVersion): bez błędów składni"
    }
    'Content' {
        # Treść kolektora, skryptu weryfikacji stanu i $boot (wykonywanych na serwerach): bez treści, którą PowerShell uznaje za podejrzaną
        # (zdarzenie 4104 na każdym serwerze, alarmy SIEM), kod wątków tła ($script:WorkerBody, tekst w here-stringu) bez błędów składni, XAML jako poprawny XML
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
        $bad = 0
        $sus = [scriptblock].GetMethod('CheckSuspiciousContent', [Reflection.BindingFlags]'NonPublic,Static')
        $col = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$Collector' }, $true)
        $hc = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$HealthCollector' }, $true)
        $wb = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:WorkerBody' }, $true)
        if (-not $col -or -not $hc -or -not $wb) { Fail 'Nie znaleziono $Collector, $HealthCollector albo $script:WorkerBody'; exit 1 }
        $we = $null; $wbAst = [System.Management.Automation.Language.Parser]::ParseInput($wb.Right.Expression.Value, [ref]$null, [ref]$we)
        foreach ($e in $we) { Fail "WorkerBody: $($e.Message)" ($wb.Extent.StartLineNumber + $e.Extent.StartLineNumber); $bad++ }
        $boot = $wbAst.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$boot' }, $true)
        if (-not $sus) { Write-Output '::warning::Brak ScriptBlock.CheckSuspiciousContent w tej wersji PowerShell – pominięto kontrolę treści podejrzanej' }
        else {
            foreach ($x in @(@{ N = 'kolektor ($Collector)'; A = $col.Right.Expression.ScriptBlock; L = $col.Extent.StartLineNumber }, @{ N = 'weryfikacja stanu ($HealthCollector)'; A = $hc.Right.Expression.ScriptBlock; L = $hc.Extent.StartLineNumber }, @{ N = '$boot'; A = $(if ($boot) { $boot.Right.Expression.ScriptBlock }); L = $wb.Extent.StartLineNumber })) {
                if (-not $x.A) { Fail "Nie znaleziono: $($x.N)"; $bad++; continue }
                $t = $x.A.Extent.Text
                $hit = $sus.Invoke($null, @(([scriptblock]::Create($t.Substring(1, $t.Length - 2))).Ast))
                if ($hit) { Fail "$($x.N) zawiera treść uznawaną przez PowerShell za podejrzaną: '$hit' (także w komentarzach)" $x.L; $bad++ }
            }
        }
        foreach ($x in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -match '^\s*<' -and $n.Value -match 'xmlns' }, $true)) {
            try { [void][xml]$x.Value } catch { Fail "XAML nie jest poprawnym XML: $($_.Exception.Message)" $x.Extent.StartLineNumber; $bad++ }
        }
        if ($bad) { exit 1 }
        'Kolektor, weryfikacja stanu i $boot bez treści podejrzanej, WorkerBody bez błędów składni, XAML poprawny'
    }
    'Analyzer' {
        Set-PSRepository PSGallery -InstallationPolicy Trusted
        Install-Module PSScriptAnalyzer -RequiredVersion 1.23.0 -Scope CurrentUser -Force
        # Błędy plus reguły wykrywające realne pomyłki (nie styl): przypisanie do zmiennej automatycznej ($input, $args, $_ …),
        # '=' zamiast '-eq' w warunku, '>' zamiast '-gt', zła składnia wywołania polecenia, wiszący znak ` na końcu linii
        $rules = 'PSAvoidAssignmentToAutomaticVariable', 'PSPossibleIncorrectUsageOfAssignmentOperator', 'PSPossibleIncorrectUsageOfRedirectionOperator',
                 'PSUseCmdletCorrectly', 'PSMisleadingBacktick'
        $res = @(Invoke-ScriptAnalyzer -Path $file -Severity Error) + @(Invoke-ScriptAnalyzer -Path $file -IncludeRule $rules)
        foreach ($r in $res) { Fail "[$($r.RuleName)] $($r.Message)" $r.Line }
        if ($res.Count) { "Znaleziono: $($res.Count)"; exit 1 }
        'PSScriptAnalyzer: bez uwag'
    }
    'Collector' {
        # Kolektor ($Collector) wyjęty z drzewa składni i uruchomiony na maszynie runnera (Windows Server, konto administratora)
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
        $as = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$Collector' }, $true)
        if (-not $as) { Fail 'Nie znaleziono $Collector'; exit 1 }
        $collector = & ([scriptblock]::Create($as.Right.Extent.Text))
        $ErrorActionPreference = 'Continue'
        $out = @(& $collector 7 @('C:\Windows\Temp') 1000 $false @() @(445, 3389, 5985) 2>&1)
        $json = $out | Where-Object { $_ -is [string] -and $_.StartsWith('{') } | Select-Object -Last 1
        if (-not $json) { Fail 'Kolektor nie zwrócił JSON'; $out | Select-Object -First 20 | ForEach-Object { "$_" }; exit 1 }
        $d = $json | ConvertFrom-Json
        if ($d.PSObject.Properties['Fatal']) { Fail "Kolektor przerwał pracę: $($d.Fatal)"; exit 1 }
        foreach ($o in @($out | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })) { Write-Output "::warning::Błąd poza sekcjami kolektora: $o" }
        "Czas: $($d.DurationSec) s, rozmiar JSON: $([math]::Round($json.Length / 1KB)) KB"
        $d.Timings | Select-Object -First 12 | Format-Table -AutoSize | Out-String
        foreach ($e in @($d.Errors)) { Write-Output "::warning::Sprawdzenie nie wykonane: $e" }
        $s = $d.System
        "System: $($s.OS) $($s.Build); aktywacja: $($s.LicenseStatus) ($($s.LicenseChannel)), pozostało dni: $($s.LicenseGraceDays)"
        # zestawienie infrastruktury (raport Hyper-V): role i funkcje (nazwy techniczne) oraz aplikacje serwerowe rozpoznane po usługach
        "Role (RoleKeys): $(@($s.RoleKeys) -join ', ')"
        "Aplikacje (AppServices): $(@($s.AppServices) -join ', ')"
        foreach ($k in 'Disks', 'Backup', 'AppRoles') { "${k}: $(@($d.$k | Where-Object { $_ }).Count) wierszy" }
        # Sprzęt i konfiguracja: wiersze w grupach i podsumowania – rzeczywiste dane maszyny runnera (maszyna wirtualna)
        $hw = @($d.Hardware | Where-Object { $_ })
        "Sprzęt i konfiguracja: $($hw.Count) wierszy – $((@($hw | Group-Object Group | ForEach-Object { "$($_.Name): $($_.Count)" })) -join ', ')"
        $hw | Where-Object { $_.Group -in 'Komputer', 'System' -or $_.Item -eq 'Razem' } | Select-Object -First 24 Group, Item, Value, Live | Format-Table -AutoSize -Wrap | Out-String -Width 220
        # nowe sekcje nie mogą kończyć się błędem na czystym systemie (Sprzęt: błąd grupy ma postać „Sprzęt i konfiguracja (Pamięć): …”)
        $bad = @($d.Errors | Where-Object { "$_" -match '^(Kopie zapasowe|Role aplikacyjne|Aktywacja Windows|Sprzęt i konfiguracja)( \([^)]*\))?:' })
        if (-not $hw.Count) { $bad += 'Sprzęt i konfiguracja: brak wierszy' }
        foreach ($e in $bad) { Fail "Nowa sekcja zakończona błędem: $e" }
        if ($bad.Count) { exit 1 }

        # Weryfikacja stanu ($HealthCollector) na runnerze: jeden JSON, znacznik czasu serwera, bez błędów sprawdzeń (każdy blok musi zadziałać na czystym systemie)
        $ha = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$HealthCollector' }, $true)
        if (-not $ha) { Fail 'Nie znaleziono $HealthCollector'; exit 1 }
        $health = & ([scriptblock]::Create($ha.Right.Extent.Text))
        $hout = @(& $health 5000 14 2>&1)
        $hjson = @($hout | Where-Object { $_ -is [string] -and $_.StartsWith('{') })
        if ($hjson.Count -ne 1) { Fail "Weryfikacja stanu: oczekiwano jednego JSON, jest $($hjson.Count)"; $hout | Select-Object -First 20 | ForEach-Object { "$_" }; exit 1 }
        if (-not @($hout | Where-Object { $_ -is [string] -and $_.StartsWith('@@SRTIME@@') }).Count) { Fail 'Weryfikacja stanu: brak znacznika czasu @@SRTIME@@'; exit 1 }
        # błąd wypisany poza sprawdzeniami (strumień błędów, 2>&1): na stacji to '@@SRERR@@', czyli ostrzeżenie „Nie udało się sprawdzić” na każdym serwerze – krok nie przechodzi
        $herr = @($hout | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
        foreach ($o in $herr) { $ln = $o.InvocationInfo.ScriptLineNumber; Fail "Weryfikacja stanu – błąd poza sprawdzeniami (na stacji: ostrzeżenie na każdym serwerze): $o" $(if ($ln -and -not $o.InvocationInfo.ScriptName) { $ha.Extent.StartLineNumber + $ln - 1 } else { 0 }) }
        foreach ($o in @($hout | Where-Object { -not ($_ -is [System.Management.Automation.ErrorRecord]) -and -not ($_ -is [string] -and ($_.StartsWith('{') -or $_.StartsWith('@@SRTIME@@'))) })) { Write-Output "::warning::Weryfikacja stanu – wyjście poza wynikiem: $o" }
        $hd = $hjson[0] | ConvertFrom-Json
        $j = { param($a) (@($a | Where-Object { $_ }) -join ', ') }
        "Weryfikacja stanu: $($hd.DurationSec) s, JSON $([math]::Round($hjson[0].Length / 1KB, 1)) KB; $($hd.OS) $($hd.Build); uptime $($hd.UptimeHours) h; CPU $($hd.CpuPct)% ($(& $j $hd.CpuSamples)); RAM $($hd.RamPct)%, commit $($hd.CommitPct)%"
        "  usługi automatyczne niedziałające: $(@($hd.AutoStopped | Where-Object { $_ }).Count) ($(& $j @($hd.AutoStopped | ForEach-Object { "$($_.Name) [kod $($_.ExitCode)$(if ($_.Trigger) { ', wyzwalana' })$(if ($_.Delayed) { ', opóźniona' })]" })))"
        "  kluczowe usługi: $(& $j @($hd.KeyServices | ForEach-Object { "$($_.Role)/$($_.Name)=$($_.State)" })); role: $(& $j $hd.Roles)"
        foreach ($l in @($hd.Events)) { "  zdarzenia $($l.Log): 1 h $($l.C1)/$($l.E1)/$($l.W1), 24 h $($l.C24)/$($l.E24)/$($l.W24), odczytano $($l.Read)$(if ($l.Capped) { ' (limit)' }); najczęstsze: $(& $j @($l.Top | ForEach-Object { "$($_.Source) $($_.Id) x$($_.Count)" }))" }
        "  alarmy (24 h): $(& $j @($hd.Alarms | ForEach-Object { "$($_.Source) $($_.Id) x$($_.Count)" })); oczekujący restart: $(& $j $hd.PendingReboot) (operacje na plikach: $($hd.PendingFileRename))"
        "  wolumeny: $(& $j @($hd.Volumes | ForEach-Object { "$($_.Drive) $($_.FreePct)%" })); dyski fizyczne: $($hd.PhysicalDiskCount) (poza Healthy: $(@($hd.PhysicalDisksBad | Where-Object { $_ }).Count)); karty: $(& $j @($hd.Adapters | ForEach-Object { "$($_.Name)=$($_.Status)" }))"
        "  certyfikaty wygasające: $(@($hd.Certs | Where-Object { $_ }).Count); procesy CPU: $(& $j @($hd.TopCpu | ForEach-Object { "$($_.Name) $($_.Cpu)%" })); pamięć: $(& $j @($hd.TopMem | ForEach-Object { "$($_.Name) $($_.MB) MB" }))"
        if ([double]$hd.DurationSec -gt 30) { Write-Output "::warning::Weryfikacja stanu trwała $($hd.DurationSec) s (cel: kilka sekund)" }
        foreach ($e in @($hd.Errors | Where-Object { $_ })) { Fail "Weryfikacja stanu – sprawdzenie nie wykonane: $e" }
        if (@($hd.Errors | Where-Object { $_ }).Count -or $herr.Count) { exit 1 }
    }
}
