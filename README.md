# ServerReview – Przegląd serwerów

Narzędzie z interfejsem graficznym (WPF) do zbiorczego audytu serwerów Windows w domenie. Łączy się równolegle przez WinRM ze wszystkimi serwerami z listy, zbiera stan systemu, sprzęt, konfigurację bezpieczeństwa i dane Hyper-V, wskazuje problemy i pokazuje, co zmieniło się od poprzedniego skanu. Gdy serwer nie odpowiada, program sam diagnozuje przyczynę i zapisuje ją w dzienniku dostępności.

Program jest przygotowany na większe środowiska: kilkaset serwerów, w tym kilkanaście–kilkadziesiąt hostów Hyper-V z maszynami wirtualnymi. Skanuje tylko Windows. Maszyny z Linuksem rozpoznaje na hostach Hyper-V i pomija.

Oprócz pełnego skanu program ma szybką [weryfikację stanu serwerów](#weryfikacja-stanu-serwerów): w kilka sekund na serwer sprawdza, czy działają usługi automatyczne i kluczowe usługi ról, czy w dziennikach z ostatniej godziny i doby nie ma zdarzeń krytycznych albo dużej liczby błędów, jakie jest obciążenie, miejsce na dyskach i stan ról (Hyper-V, klaster, kontroler domeny) – tak, żeby od razu ocenić, czy serwery działają produkcyjnie.

Cały program to jeden plik `ServerReview.ps1`. Nie wymaga instalacji ani dodatkowych modułów, a na serwerach niczego nie instaluje ani nie zmienia.

## Spis treści

- [Co sprawdza](#co-sprawdza)
- [Wymagania](#wymagania)
- [Uruchomienie](#uruchomienie)
- [Pierwsze kroki](#pierwsze-kroki)
- [Interfejs](#interfejs)
- [Weryfikacja stanu serwerów](#weryfikacja-stanu-serwerów)
- [Niedostępne serwery](#niedostępne-serwery)
- [Hyper-V i klastry](#hyper-v-i-klastry)
- [Sprzęt i inwentaryzacja](#sprzęt-i-inwentaryzacja)
- [Kopie zapasowe](#kopie-zapasowe)
- [Role aplikacyjne: SQL Server, IIS, DHCP, DNS](#role-aplikacyjne-sql-server-iis-dhcp-dns)
- [Bezpieczeństwo: utwardzenie, Active Directory](#bezpieczeństwo-utwardzenie-active-directory)
- [Podatności (CVE)](#podatności-cve)
- [Wykrywane problemy](#wykrywane-problemy)
- [Wyciszanie problemów](#wyciszanie-problemów)
- [Porównanie z poprzednim skanem](#porównanie-z-poprzednim-skanem)
- [Raport HTML](#raport-html)
- [Dziennik operacji i dziennik dostępności](#dziennik-operacji-i-dziennik-dostępności)
- [Blokada programu (PIN)](#blokada-programu-pin)
- [Ustawienia](#ustawienia)
- [Pliki programu](#pliki-programu)
- [Duże środowiska](#duże-środowiska)
- [Rozwiązywanie problemów](#rozwiązywanie-problemów)
- [Licencja](#licencja)

## Co sprawdza

| Obszar | Zbierane dane |
|---|---|
| **System** | uptime, oczekujący restart, data ostatniej aktualizacji, obciążenie CPU (pomiar chwilowy), użycie RAM i pamięci wirtualnej, zainstalowane role i usługi ról (nazwy techniczne), aplikacje serwerowe rozpoznane po usługach (SQL Server, Exchange, Veeam…), serwer WSUS, antywirus, źródło czasu i różnica zegara względem stacji, koniec wsparcia systemu, aktywacja Windows (stan, kanał licencji, serwer KMS), host Hyper-V, na którym działa maszyna |
| **Sprzęt** | producent, model, numer seryjny, obudowa, płyta główna, BIOS/UEFI i tryb rozruchu, TPM, procesory (gniazda, rdzenie, wątki), moduły pamięci (typ, prędkość, wolne gniazda), kontrolery dysków, dyski (typ, magistrala, pojemność, numer seryjny, firmware, zużycie, temperatura), karty sieciowe, edycja i wersja systemu; w maszynie wirtualnej zasoby widziane przez gościa i przydział na hoście Hyper-V – [szczegóły](#sprzęt-i-inwentaryzacja) |
| **Stabilność** | błędy i zdarzenia krytyczne z dzienników System, Application i Hyper-V, historia restartów i przestojów (kiedy serwer się wyłączył, kiedy wstał, kto i dlaczego go zrestartował), awarie BSOD i pliki zrzutów pamięci, kopie zapasowe (Windows Server Backup, Veeam), zajętość dysków (także punkty montowania i wolumeny CSV), zdrowie dysków fizycznych, pul i dysków wirtualnych Storage Spaces / S2D, błędy dyskowe, rozmiar dzienników i okres, który obejmują |
| **Bezpieczeństwo** | konfiguracja i utwardzenie (ok. 50 ustawień: SMB, NTLM/LM, LSA, RDP, WinRM, Point and Print, WSUS, AD CS, dostęp anonimowy, SChannel, Secure Boot, Credential Guard, Defender, zapora i inne – szczegóły w [osobnym rozdziale](#bezpieczeństwo-utwardzenie-active-directory)), zdarzenia bezpieczeństwa (nieudane logowania i password spray, blokady, zmiany kont i grup, czyszczenie dzienników, nowe usługi i zadania), polityka audytu, reguły zapory wpuszczające wrażliwe porty, subskrypcje WMI i wykluczenia Defendera, grupy uprzywilejowane (z rozpoznaniem grup „wszyscy” po SID), konta lokalne, certyfikaty (magazyn osobisty i WebHosting IIS), udziały (uprawnienia udziału i NTFS), autostart (także IFEO, SilentProcessExit, AppInit_DLLs, Session Manager, pakiety LSA, cele skrótów .lnk) |
| **Podatności (CVE)** | brakujące poprawki Windows: CVE, dla których Microsoft wydał poprawkę nowszą niż zainstalowana, z wyróżnieniem krytycznych i aktywnie wykorzystywanych (Microsoft, CISA KEV) – wylicza stacja z danych pobranych z internetu, [szczegóły](#podatności-cve) |
| **Usługi, sieć i pliki** | usługi (spoza Microsoft, zatrzymane automatyczne z kodem wyjścia, start wyzwalany zdarzeniem, działające na kontach użytkowników, z niecytowaną ścieżką), zadania harmonogramu spoza `\Microsoft\` z wynikiem ostatniego uruchomienia (z `\Microsoft\` tylko nietypowe: host skryptów albo program spoza katalogu Windows bez metadanych Microsoftu), karty sieciowe i adresacja (APIPA, serwery DNS, brama, prędkość łącza), porty nasłuchujące i aktywne połączenia (z procesem i usługą), sesje użytkowników, zawartość wskazanych folderów |
| **Oprogramowanie** | zainstalowane programy, ostatnie aktualizacje (KB) |
| **Kontroler domeny** | SYSVOL/DFSR i udostępnianie SYSVOL/NETLOGON (SysvolReady), replikacja AD wszystkich partycji (także Configuration, Schema i strefy DNS AD), podpisywanie LDAP i channel binding, wyjątki bezpiecznego kanału Netlogon, konta i usługi wymagające Kerberos RC4 (zdarzenia KDCSVC 201–209) |
| **Active Directory** | ocena raz na domenę: krbtgt, delegowanie, prawa replikacji (DCSync), AS-REP roasting i Kerberoasting kont uprzywilejowanych, grupy uprzywilejowane (także konta komputerów, gMSA/MSA i konta z innych domen), konta uprzywilejowane używane jako konta usług lub zadań na skanowanych serwerach, kopia zapasowa AD, LAPS, zaufania, hasła w SYSVOL (GPP cpassword, DefaultPassword i skrypty), zasady haseł, sIDHistory i inne |
| **Role aplikacyjne** | SQL Server (wersja i koniec wsparcia, usługi, bazy danych: stan, model odzyskiwania, ostatnia kopia danych i dziennika), IIS (witryny, pule aplikacji, certyfikaty powiązań HTTPS), DHCP (zajętość zakresów, przełączanie awaryjne), DNS (przekierowania, oczyszczanie rekordów, strefy z niezabezpieczoną aktualizacją dynamiczną) – [szczegóły](#role-aplikacyjne-sql-server-iis-dhcp-dns) |
| **Hyper-V** | pojemność hosta (vCPU na procesor logiczny, RAM przydzielony maszynom, wolna pamięć), maszyny wirtualne ze stanem, heartbeatem, systemem gościa i adresami IP (z usług integracji), checkpointy, dyski VM i zapas miejsca na ich wzrost, replikacja, ustawienia startu, klaster pracy awaryjnej (węzły, wolumeny CSV, role maszyn, kworum) |

Sekcje kontrolera domeny, Active Directory, ról aplikacyjnych i Hyper-V pokazują się tylko na serwerach z tą rolą. Hasła wpisane w linię poleceń usług, zadań, autostartu, subskrypcji WMI (także skryptów konsumentów ActiveScript) i zdarzeń instalacji usług 4697/7045 są maskowane już na serwerze i nie trafiają do migawek, raportów ani plików CSV. Rozpoznawane są m.in. `-P haslo`, `--password x`, `password=…`, wartości w apostrofach, `/rp` (schtasks), `-SqlPassword`, `--client-secret`, `-ApiKey`, hasło doklejone do `-p` w mysql/mysqldump, 7-Zip i RAR, hasło pozycyjne `net use`, `https://login:hasło@host`, `Password=…;` w ciągu połączenia i czwarty argument `ConnectServer`. Numery portów (np. `-p 8080`) zostają widoczne.

## Wymagania

**Stacja, z której uruchamiasz program**

- Windows z Windows PowerShell 5.1 (interfejs korzysta z WPF). Uruchomienie z PowerShell 7 też działa, bo skrypt sam przełącza się wtedy na `powershell.exe`.
- Ikony w oknach korzystają z fontu Segoe MDL2 Assets / Segoe Fluent Icons, czyli z Windows 10 / Windows Server 2016 lub nowszego. Na starszym systemie program działa, ale ikony są puste: przyciski dziennika dostają opis tekstowy, a w dzienniku operacji pojawia się ostrzeżenie.
- Dostęp do Active Directory, jeśli chcesz pobierać listę serwerów przyciskiem **AD** i sprawdzać konta komputerów w diagnozie niedostępności.
- Dostęp HTTPS do `api.msrc.microsoft.com` oraz `www.cisa.gov` albo `raw.githubusercontent.com` (bezpośrednio albo przez proxy), jeśli chcesz sprawdzać [brakujące poprawki (CVE)](#podatności-cve). Bez dostępu program działa normalnie, tylko bez tej oceny.

**Serwery**

- Windows Server 2012 R2 lub nowszy. Kolektor działa także w PowerShell 4.0 (2012 R2 bez WMF 5.1). Serwer z PowerShell 2.0 (np. 2008 R2 bez WMF) dostaje czytelny błąd kolektora: „PowerShell 2.0 na serwerze jest za stary – kolektor wymaga PowerShell 4.0 lub nowszego (WMF 5.1)”.
- Włączony WinRM (domyślnie włączony od Windows Server 2012), port TCP 5985.
- Konto z uprawnieniami administratora lokalnego. Bez nich nie da się m.in. odczytać dziennika Security – sekcja zdarzeń bezpieczeństwa kończy się wtedy błędem („Nie udało się zebrać: …”), a nie pustą listą.

## Uruchomienie

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\ServerReview.ps1
```

Opcjonalnie możesz wskazać własny plik z listą serwerów:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\ServerReview.ps1 -ServerListFile D:\listy\serwery.txt
```

Plik może być też w formacie CSV, np. z `Get-ADComputer … | Export-Csv` – format opisuje [Pierwsze kroki](#pierwsze-kroki).

**Uprawnienia administratora.** Uruchomiony bez uprawnień administratora program od razu pyta, czy uruchomić go ponownie jako administrator: **Uruchom jako administrator** (Windows poprosi o potwierdzenie UAC, a pierwsza kopia się zamyka) albo **Kontynuuj bez uprawnień**. Gdy UAC zostanie odrzucony, program działa dalej bez uprawnień. Przekazuje też dalej `-ServerListFile`, a skrypt i listę z dysku sieciowego zmapowanego literą uruchamia ze ścieżki UNC (proces po UAC nie widzi dysków zmapowanych w zwykłej sesji). Pytanie wyłączysz w **Ustawienia → Dane, dziennik i blokada**. Skan bez okna (`-Scan`) o nic nie pyta. Konto, którym program łączy się z serwerami, wybierasz osobno przyciskiem konta w nagłówku.

`-ExecutionPolicy Bypass` dotyczy tylko tego jednego uruchomienia. Jeśli zasady wykonywania skryptów na stacji już na to pozwalają (np. `RemoteSigned`), wystarczy odblokować pobrany plik poleceniem `Unblock-File .\ServerReview.ps1` i uruchomić go jak każdy skrypt.

Program działa w jednym egzemplarzu na folder danych. Drugie uruchomienie z tego samego folderu tylko o tym informuje.

### Skan bez okna (Harmonogram zadań)

Parametr `-Scan` skanuje wszystkie serwery z listy bez otwierania okna, zapisuje migawki, dziennik operacji i dziennik dostępności, a na koniec tworzy raport HTML. Nadaje się do zadania Harmonogramu zadań, np. codziennie rano:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Narzedzia\ServerReview\ServerReview.ps1 -Scan -ReportMode Summary
```

| Parametr | Znaczenie |
|---|---|
| `-Scan` | skan bez okna; PIN nie jest wymagany |
| `-ReportMode Summary` | raport podsumowujący: problemy, niedostępność, Hyper-V i wiersze wymagające uwagi (domyślnie) |
| `-ReportMode Full` | raport pełny ze wszystkimi sekcjami każdego serwera |
| `-NoReport` | bez raportu HTML |
| `-TestNotify` | tylko wysyła wiadomość testową na skonfigurowane kanały powiadomień i kończy pracę (kod 0 – wysłano, 1 – błąd, 2 – brak konfiguracji) |

Kod wyjścia: **0** – wszystkie serwery odpowiedziały, **1** – część serwerów bez połączenia, z przekroczonym limitem czasu (także całego skanu) albo z błędem programu w wątku skanu, **2** – skan się nie odbył (np. brak listy serwerów albo inny skan bez okna z tego folderu jeszcze trwa). Raport powstaje dopiero po [ponownej próbie](#niedostępne-serwery) dla serwerów z chwilowym błędem. Zadanie musi działać na koncie z uprawnieniami administratora na serwerach. Wyniki skanu bez okna widać po otwarciu programu.

### Powiadomienia (e-mail, webhook)

Po skanie bez okna program może wysłać powiadomienie e-mailem (SMTP) i/lub webhookiem – do Slacka, Mattermosta albo Microsoft Teams (przepływ Workflows „Post to a channel when a webhook request is received”). Konfiguracja jest w Ustawieniach, w grupie **Powiadomienia (skan bez okna)**.

- Domyślnie powiadomienie dotyczy tylko **nowych** problemów krytycznych, czyli takich, których nie było w poprzednim powiadomieniu. Ten sam problem nie przychodzi po każdym skanie, a gdy zniknie i wróci, przyjdzie ponownie. Wyciszone problemy są pomijane.
- Opcjonalnie powiadomienie obejmuje też ostrzeżenia albo wszystkie aktywne problemy przy każdym skanie (wyłącz „tylko o nowych”).
- Wiadomość zawiera listę problemów (do 100), liczbę wszystkich aktywnych problemów krytycznych i liczbę rozwiązanych od poprzedniego powiadomienia. Do e-maila można dołączyć raport HTML (do 10 MB).
- Stan ostatniego powiadomienia jest w pliku `Cache\notify_state.json`. Gdy wysyłka się nie uda, stan się nie zmienia i te same problemy zostaną wysłane przy następnym skanie.
- Powiadomienie obejmuje też problemy całej domeny i klastra (np. konta uprzywilejowane domeny używane jako konta usług). Treść z serwerów jest neutralizowana przed wysłaniem webhookiem (wzmianki `@channel`/`@here`, linki).
- Po aktualizacji programu pierwsze powiadomienie może jednorazowo powtórzyć problemy, których treść się zmieniła (np. nieudane logowania, zatrzymane usługi z kodem wyjścia); kolejne skany wysyłają już tylko nowe.
- Serwer SMTP musi przyjmować pocztę bez logowania (typowy wewnętrzny przekaźnik); szyfrowanie STARTTLS jest opcjonalne. Webhook korzysta z proxy ustawionego dla danych CVE albo z proxy systemowego.
- Adres webhooka zawiera klucz dostępu i jest zapisany w `settings.json` – chroń ten plik jak hasło.

Konfigurację sprawdzisz poleceniem:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\ServerReview.ps1 -TestNotify
```

## Pierwsze kroki

1. **Dodaj serwery**, na jeden z trzech sposobów:
   - **AD** dodaje (po potwierdzeniu) włączone konta komputerów z systemem Windows Server (także Hyper-V Server i Azure Stack HCI), które logowały się do domeny w ostatnich 60 dniach. Pomija komputery z Linuksem dołączone do domeny i nazwy wirtualne klastra. Zakres można zawęzić do jednostki organizacyjnej w Ustawieniach.
   - **Plik** wczytuje listę z pliku TXT lub CSV (ten sam format przyjmuje parametr `-ServerListFile`):
     - CSV z nagłówkiem (np. `Get-ADComputer … | Export-Csv`, eksport z Excela; separator `;`, `,` albo tabulator) – nazwa z kolumny `DNSHostName`, a gdy jest pusta: `FQDN`, `ComputerName`, `HostName`, `Host`, `Name`, `Nazwa`, `Serwer` albo `Server`;
     - zwykły plik tekstowy – pierwsza wartość z każdej linii; nagłówek (np. `Name`, `DNSHostName`) jest pomijany tylko w pierwszej linii, więc hosty o nazwach takich jak `SERVER` czy `HOSTNAME` w dalszych liniach też da się dodać;
     - puste linie i linie zaczynające się od `#` są pomijane.
   - Wpisz nazwy w polu pod listą serwerów. Kilka nazw możesz oddzielić przecinkiem, średnikiem lub spacją.

   Lista przyjmuje tylko poprawne nazwy: nazwę hosta, FQDN albo adres IPv4/IPv6. Nazwy ze spacją, cudzysłowem, `$`, `;`, `` ` ``, nawiasami itp. są pomijane z wpisem w dzienniku – dotyczy to wpisywania, pliku, AD i dodawania maszyn wirtualnych. Duplikaty (np. `SRV01` i `srv01.firma.local`) są pomijane. Lista zapisuje się w `servers.txt` obok skryptu i wczytuje się przy następnym uruchomieniu. Jeśli parametrem `-ServerListFile` wskazano plik w formacie innym niż `.txt` (np. CSV), nie jest on nadpisywany – zmiany trafiają do `servers_<nazwa pliku>.txt` w folderze programu. Usunięcie serwera z listy nie usuwa jego migawek, więc po ponownym dodaniu od razu widać jego wyniki. Maszyny wirtualne z hostów Hyper-V, których brakuje na liście, dodasz w widoku **Hyper-V** (przycisk „Dodaj do listy”).
2. **Wybierz konto** (opcjonalnie). Przycisk z nazwą konta otwiera menu: **Użyj innego konta…** (hasło jest raz sprawdzane w domenie, zanim trafi do serwerów) albo **Wróć do bieżącego konta**. Jeśli trzy kolejne serwery odrzucą podane hasło, a żaden go nie przyjmie, skan zatrzymuje się, żeby nie zablokować konta w domenie. Gdy hasła nie dało się sprawdzić w domenie, skan zaczyna od 2 serwerów naraz, a pełna równoległość wraca po pierwszym serwerze, który przyjmie poświadczenia.
3. **Ustaw zakres zdarzeń** w polu „Zdarzenia z ostatnich … dni” (1–180; większa wartość jest zmieniana na 180, a inny błędny wpis na liczbę dni z Ustawień, z komunikatem) i kliknij **Skanuj wszystkie** (F5). Trwający skan możesz przerwać tym samym przyciskiem albo przyciskiem „Przerwij” na pasku stanu.
4. **Przejrzyj wyniki.** Po starcie programu widoczne są wyniki ostatniego skanu zapisane na dysku – także te z [skanu bez okna](#skan-bez-okna-harmonogram-zadań).

## Interfejs

Okno ma cztery widoki, przełączane przyciskami na górze albo skrótami **Ctrl+1/2/3/4**: **Wszystkie serwery**, **Hyper-V**, **Szczegóły serwera** i **Weryfikacja stanu**. Na górze są też: pole zakresu zdarzeń, przycisk konta, menu **Raport**, ustawienia (⚙, z licznikiem pomijanych sekcji), kłódka blokady i **Skanuj wszystkie**. Na dole okna jest pasek stanu z postępem operacji (w trakcie skanu także najdłużej skanowany serwer, od 30 s, a po skanie odliczanie do ponownej próby), przyciskiem **Przerwij** i przyciskiem **Dziennik**. Komunikaty o zakończonych operacjach pojawiają się na chwilę w prawym dolnym rogu. Treść okien z komunikatami (np. błąd odpytania AD) można zaznaczyć i skopiować (Ctrl+A, Ctrl+C).

Okno mieści się także na mniejszym ekranie (np. laptop 1366 px albo 1920 px przy skalowaniu 150%): skracają się tytuł, opisy przy nagłówkach i podpisy przełącznika widoków (np. „Serwery”, „Szczegóły”, „Weryfikacja”), a przyciski **Skanuj wszystkie**, **CSV** i **Dodaj do listy** zostają widoczne.

### Wszystkie serwery

- **Kafelki:** serwery na liście, odpowiadające, bez połączenia, problemy krytyczne, ostrzeżenia oraz hosty Hyper-V i działające maszyny. Kliknięcie kafelka działa jak filtr (np. „Bez połączenia” pokazuje niedostępne serwery i ich problemy łączności, „Hyper-V” otwiera widok Hyper-V).
- **Wykryte problemy:** lista problemów ze wszystkich serwerów z filtrem poziomu i filtrem tekstowym (Ctrl+F). Zaznaczony wiersz pokazuje pełną treść pod tabelą, a dwuklik otwiera serwer w sekcji, której problem dotyczy. Prawy klik: wycisz problem na tym serwerze albo na wszystkich, kopiuj treść, otwórz serwer. Pole **Wyciszone** pokazuje wyciszone problemy. Pole **Grupuj** pokazuje jeden wiersz na rodzaj problemu z liczbą i listą serwerów (kolumna Serwer zaczyna się od liczby, więc sortuje się według liczby serwerów); prawy klik daje **Wycisz na wszystkich serwerach** i **Pokaż pojedyncze problemy**, a dwuklik pokazuje pojedyncze problemy z filtrem. Przycisk **CSV** zapisuje widoczne problemy.
- **Stan serwerów:** jedna linia na każdy serwer z listy (status, typ HV/VM, system – a dla niedostępnego przyczyna, host Hyper-V, uptime, CPU [%], RAM, najmniej wolnego miejsca na dysku, dni od aktualizacji, liczba problemów, dostępność z ostatnich 30 dni w postaci `97% (29/30)`, ostatni udany skan, czas skanu); serwery bez danych mają status „Nie skanowano”. Dwuklik albo Enter otwiera szczegóły serwera, a prawy klik daje te same akcje co na liście serwerów oraz **Otwórz serwer**. Przycisk **CSV** zapisuje tabelę.

### Hyper-V

Zbiorczy widok wszystkich hostów i maszyn wirtualnych z przeskanowanych hostów:

- **Hosty:** klaster, maszyny działające / wszystkie, vCPU na procesor logiczny (`vCPU : CPU`, np. `2.50 : 1 (40 / 16)`, sortowane według współczynnika), RAM przydzielony maszynom, stare checkpointy, liczba problemów i sprzęt hosta (np. `Dell PowerEdge R750 · 2×Xeon Gold 6338 (64 rdz.) · 512 GB`).
- **Maszyny:** host, stan, heartbeat, uptime, vCPU, pamięć (także dynamiczna), generacja i wersja konfiguracji, replikacja, checkpointy, dyski, system gościa, nazwa i adres IP gościa, czy maszyna jest na liście serwerów i jaki jest wynik jej skanu.
- **Filtry:** wszystkie, działające, wyłączone, do sprawdzenia, spoza listy, plus pole tekstowe.
- **Dodaj do listy** dodaje zaznaczone maszyny Windows spoza listy, a bez zaznaczenia wyraźnie pyta o dodanie wszystkich widocznych. Dodaje tylko poprawne nazwy hostów (pomija np. nazwy VM ze spacjami), a w potwierdzeniu pokazuje pełną listę, pominięte nazwy i nazwy spoza domeny stacji. Maszyny z Linuksem i repliki Hyper-V Replica są pomijane i wyszarzone.
- **Prawy klik i Enter:** w tabelach hostów i maszyn są te same akcje co na liście serwerów oraz **Otwórz serwer**; dla maszyn spoza listy – **Dodaj do listy serwerów** i **Przejdź do hosta**. Enter (jak dwuklik) otwiera serwer z wiersza.

### Szczegóły serwera

- **Nagłówek:** system i rola, znaczniki (uptime, ostatni start, IP, host Hyper-V albo klaster, aktualizacje, oczekujący restart, antywirus, różnica czasu, dostępność z 30 dni, czas skanu z najwolniejszymi sekcjami), obciążenie CPU i RAM, liczba problemów oraz przyciski **Skanuj ponownie** i **Diagnozuj połączenie** dla tego jednego serwera. Dla serwera bez połączenia znaczniki pokazują przyczynę, od kiedy serwer nie odpowiada i kiedy ostatnio się udało.
- **Lista sekcji:** plakietka przy każdej sekcji pokazuje liczbę pozycji, a jej kolor najpoważniejszy problem w sekcji. Oprócz danych z serwera są tu sekcje **Diagnoza połączenia**, **Historia skanów i dostępność**, **Zmiany od poprzedniego skanu**, **Przestoje** i **Czas zbierania sekcji** (które sekcje wydłużają skan).
- **Tabela sekcji:**
  - pole „Filtruj wiersze” (Ctrl+F) przeszukuje wszystkie kolumny; licznik sekcji uwzględnia filtr, a gdy filtr nic nie pokazuje, pojawia się komunikat „Brak wierszy pasujących do filtra”;
  - **CSV** zapisuje widoczne wiersze w kolejności z tabeli (separator `;`, UTF-8);
  - panel pod tabelą pokazuje pełną treść zaznaczonego wiersza i można ją stamtąd skopiować;
  - prawy klik na wierszu, który nie jest problemem (np. usługa, program), daje **Kopiuj wiersz** i **Kopiuj wartość: <kolumna>**.

Wiersze wymagające uwagi są kolorowane: czerwony oznacza problem krytyczny, żółty ostrzeżenie, a niebieski informację. Wyszarzone są pozycje celowo pomijane (np. maszyny z Linuksem).

### Weryfikacja stanu

Szybkie sprawdzenie, czy serwery działają poprawnie teraz – bez pełnego skanu: tabela z jednym wierszem na serwer, ustalenia i szczegóły zaznaczonego serwera, sprawdzanie automatyczne co N minut, eksport CSV i HTML. Opis: [Weryfikacja stanu serwerów](#weryfikacja-stanu-serwerów).

### Lista serwerów

- Pole „Szukaj serwera” filtruje listę po nazwie, systemie i hoście Hyper-V. Przyciski nad listą pokazują: wszystkie, z problemami, bez połączenia, hosty Hyper-V, maszyny wirtualne, nieskanowane. Przy aktywnym filtrze licznik pokazuje „X z Y”.
- Serwer bez połączenia ma pierścień zamiast kropki, a plakietki problemów krytycznych i ostrzeżeń mają ikonę. Długa nazwa skraca się wielokropkiem – pełna nazwa i podpis są w podpowiedzi.
- W trakcie skanu serwery w toku pokazują „skanowanie… N s”, a serwery czekające w kolejce są szaroniebieskie.
- Można zaznaczyć wiele serwerów (Ctrl/Shift + klik). **Shift+F5** skanuje zaznaczone, a klawisz **Delete** usuwa je z listy.
- Prawy klik otwiera menu: skanuj zaznaczone, diagnozuj połączenie, sprawdź stan (weryfikacja stanu zaznaczonych serwerów), kopiuj nazwy, połączenie RDP, PowerShell (`Enter-PSSession`), Zarządzanie komputerem, Podgląd zdarzeń, Usługi, udział `C$`, przejście do hosta Hyper-V albo do maszyn hosta, usuń z listy.

### Sortowanie tabel

Wszystkie tabele można sortować kliknięciem w nagłówek kolumny:

- kolejne kliknięcia przełączają sortowanie: **rosnąco → malejąco → kolejność oryginalna**; nagłówek posortowanej kolumny ma strzałkę (▲ rosnąco, ▼ malejąco);
- **Shift+klik** dodaje kolejną kolumnę do sortowania;
- liczby porównywane są jak liczby, a wersje i adresy IP naturalnie (`10.0.2` przed `10.0.10`); dostępność sortuje się według procentu, a `vCPU : CPU` według współczynnika;
- puste pola zawsze trafiają na koniec, a kolumny z poziomem ważności sortują się od najpoważniejszych; status w „Stan serwerów” i w historii skanów też: bez połączenia, limit czasu, błąd zbierania danych, OK, pominięty, nieskanowany;
- sortowanie jest zapamiętywane osobno dla każdej tabeli i sekcji, więc zostaje po przełączeniu serwera, przy odświeżaniu w trakcie skanu i po ponownym uruchomieniu programu;
- przy odświeżaniu w trakcie skanu i wczytywania migawek tabele „Stan serwerów”, hostów, maszyn i „Wykryte problemy” zachowują zaznaczenie, przewinięcie i ręcznie zmienione szerokości kolumn.

### Skróty klawiszowe

| Skrót | Działanie |
|---|---|
| F5 | skanuj wszystkie serwery |
| Shift+F5 | skanuj zaznaczone serwery |
| Ctrl+1 / Ctrl+2 / Ctrl+3 / Ctrl+4 | widok: wszystkie serwery / Hyper-V / szczegóły serwera / weryfikacja stanu |
| Ctrl+F | przejdź do pola filtra w bieżącym widoku |
| Enter | otwórz serwer z zaznaczonego wiersza (tabele problemów, „Stan serwerów”, hostów i maszyn Hyper-V, weryfikacji stanu) |
| Esc | wyczyść pole tekstowe, w którym jest kursor |
| Ctrl+L | pokaż lub ukryj dziennik operacji |
| Ctrl+Shift+L | zablokuj program (gdy ustawiono PIN) |
| Delete | usuń zaznaczone serwery z listy |

## Weryfikacja stanu serwerów

Widok **Weryfikacja stanu** (Ctrl+4) odpowiada na pytanie „czy serwer teraz działa poprawnie produkcyjnie” – jak kafelki Menedżera serwera (usługi, zdarzenia, wydajność), ale dla całej listy naraz i z oceną. To osobne, lekkie sprawdzenie: jedno połączenie WinRM i kilka sekund na serwer (kilkaset serwerów w kilka minut). Nie jest częścią pełnego skanu – ma własną pulę wątków, więc można je uruchomić także w trakcie skanu i nie zabiera mu miejsc w kolejce. Nie zapisuje migawek, nie trafia do dziennika dostępności i nie zmienia wyników ani porównań skanów. Łączy się tym samym kontem, z tymi samymi limitami połączenia, szybkim testem portu 5985 i diagnozą niedostępności co skan; na serwerach tylko odczytuje dane (działa także w PowerShell 4.0, bez treści, które PowerShell uznaje za podejrzane).

### Co jest sprawdzane

- **Usługi:** usługi automatyczne, które nie działają (z kodem wyjścia) – bez usług z listy „Usługi automatyczne, których zatrzymanie jest OK”, bez usług ze startem wyzwalanym zdarzeniem zakończonych kodem 0 albo 1077 i bez usług z opóźnionym startem w pierwszych 10 minutach po uruchomieniu (jak w analizie skanu; przed Windows Server 2016 opóźniony start jest odczytywany z klucza usługi w rejestrze). Osobno **kluczowe usługi ról** wykrytych na serwerze: kontroler domeny (NTDS, Netlogon, Kdc, DFSR albo NtFrs, W32Time, ADWS – NtFrs tylko przy SYSVOL na FRS, czyli gdy usługa NtFrs działa albo nie ma włączonej usługi DFSR; zatrzymana NtFrs po migracji do DFSR nie jest problemem), DNS, IIS (W3SVC; WAS tylko przy W3SVC uruchamianej automatycznie – zwykle startuje jako jej zależność), SQL Server (silnik i SQL Server Agent uruchamiane automatycznie), DHCP, Hyper-V (vmms), klaster (ClusSvc), AD CS (CertSvc), WSUS, bufor wydruku na serwerze z udostępnionymi drukarkami oraz WinRM. Usługa wyłączona (Disabled) nie jest oceniana.
- **Zdarzenia:** liczba zdarzeń krytycznych, błędów i ostrzeżeń w dziennikach System i Application z ostatniej godziny i doby – jedno zapytanie na dziennik od najnowszych zdarzeń, zakończone na pierwszym starszym niż doba (szybkie także przy powiększonych dziennikach kontrolerów domeny), do 5000 zdarzeń (po osiągnięciu limitu ustalenie podaje, jaki okres obejmują liczniki) – trzy najczęstsze źródła (i źródła zdarzeń krytycznych spoza nich) z przykładową treścią oraz **zdarzenia alarmowe** z doby: dysk (disk 7, 51, 153), NTFS (55, 98, 137), błędy sprzętowe (WHEA-Logger 17, 18, 19, 47), nieoczekiwane wyłączenie (Kernel-Power 41, EventLog 6008), BSOD (BugCheck 1001) i awarie usług (Service Control Manager 7031, 7034). Zdarzenia alarmowe są liczone z całej doby także wtedy, gdy zalew innych zdarzeń wyczerpał limit.
- **Obciążenie:** CPU (średnia z 3 pomiarów co ok. 1 s), RAM, pamięć wirtualna (commit) i po trzy procesy najbardziej obciążające CPU (w okresie pomiaru) i pamięć (zestaw roboczy).
- **Dyski:** wolne miejsce na wolumenach lokalnych (litery i punkty montowania) oraz na wolumenach CSV, których właścicielem jest serwer (każdy wolumen CSV jest oceniany raz w klastrze); dyski fizyczne w stanie Warning albo Unhealthy (stan Unknown jest tylko w szczegółach; na węźle S2D – tylko dyski podłączone do tego węzła).
- **System:** uptime i ostatni start, oczekujący restart (CBS, Windows Update, zmiana nazwy komputera – jak w skanie; oczekujące operacje na plikach `PendingFileRenameOperations` są tylko informacją, bo zostawia je wiele instalatorów), różnica czasu względem stacji, czas odpowiedzi WinRM, fizyczne karty sieciowe poza stanem Up, certyfikaty komputera (`LocalMachine\My` z kluczem prywatnym) wygasające w ciągu 14 dni albo wygasłe w ostatnich 30 dniach – bez tych, które mają już następcę (ten sam podmiot, ważny dłużej).
- **Role:** Hyper-V (maszyny w stanie krytycznym, wstrzymane, zapisane albo działające bez heartbeatu – Linux bez heartbeatu jest pomijany; maszyny działające i wszystkie, bez replik), klaster (węzły poza Up, wolumeny CSV poza Online, role Failed albo PartialOnline), kontroler domeny (błędy replikacji AD z `Get-ADReplicationFailure`, gdy jest moduł ActiveDirectory, udziały SYSVOL i NETLOGON, `SysvolReady`, błędy w dziennikach Directory Service i DFS Replication z doby), IIS (zatrzymane witryny i pule aplikacji uruchamiane automatycznie).

Sprawdzenie, którego nie udało się wykonać (np. brak modułu FailoverClusters na węźle albo brak dostępu do dziennika), jest ostrzeżeniem z nazwą sprawdzenia – pozostałe wykonują się dalej.

### Status serwera

Status to najpoważniejsze ustalenie, które nie jest wyciszone. Progi podane poniżej to wartości domyślne z [Ustawień](#ustawienia).

**Krytyczny**

- brak połączenia (z przyczyną z [diagnozy niedostępności](#niedostępne-serwery), jak przy skanie) albo sprawdzenie nie zakończyło się w limicie czasu;
- zatrzymana kluczowa usługa roli (zatrzymany SQL Server Agent, ADWS i WSUS to ostrzeżenie);
- nieoczekiwane wyłączenie albo BSOD w ciągu doby; zdarzenie krytyczne w ostatniej godzinie;
- wolumen z mniej niż 10% wolnego miejsca (przy ustawionym progu w GB dla dużych wolumenów – tylko gdy wolnego jest też mniej niż ten próg); dysk fizyczny w stanie Unhealthy;
- węzeł klastra w stanie Down, wolumen CSV nie Online, rola klastra Failed; maszyna wirtualna w stanie krytycznym albo wstrzymana;
- błędy replikacji AD; kontroler domeny bez udziału SYSVOL albo NETLOGON (także `SysvolReady` = 0);
- różnica czasu względem stacji co najmniej 300 s (limit Kerberos; gdy to zegar stacji odbiega od większości serwerów, różnice są liczone względem mediany – jak w skanie).

**Ostrzeżenie**

- usługa automatyczna nie działa (jedno ustalenie na usługę, z kodem wyjścia);
- co najmniej 10 błędów w ostatniej godzinie, 100 błędów albo 500 ostrzeżeń w ciągu doby (System i Application razem);
- CPU co najmniej 90%, RAM co najmniej 90% (na hoście Hyper-V zamiast tego mniej niż 8 GB wolnej pamięci), pamięć wirtualna co najmniej 90%;
- oczekujący restart; certyfikat komputera wygasający w ciągu 14 dni albo wygasły; wolumen z mniej niż 20% wolnego miejsca; dysk fizyczny w stanie Warning;
- karta sieciowa nie działa, a ma ręcznie ustawiony adres IP albo działała w którymś wcześniejszym sprawdzeniu (rozłączony port, który nigdy nie działał, to tylko informacja);
- różnica czasu co najmniej 60 s; zdarzenia alarmowe z doby: dysk, NTFS, WHEA, awarie usług;
- węzeł klastra w stanie innym niż Up i Down (np. Paused), rola klastra PartialOnline, maszyna wirtualna zapisana albo bez heartbeatu, błędy w dziennikach Directory Service albo DFS Replication, zatrzymana witryna lub pula aplikacji IIS;
- serwer odpowiada, ale skrypt weryfikacji się nie wykonał (np. PowerShell 2.0); nieudane pojedyncze sprawdzenie.

**Informacja** (bez wpływu na status): restart w ciągu ostatniej doby, oczekujące operacje na plikach, osiągnięty limit zdarzeń, rozłączony port sieciowy, który nigdy nie działał.

Ustalenia można **wyciszyć** tak samo jak problemy skanu (prawy klik na ustaleniu → **Wycisz na serwerze …** / **Wycisz na wszystkich serwerach**, reguły w **Ustawienia → Wyciszone problemy…**). Wyciszone ustalenie nie wpływa na status i jest pokazywane wyszarzone na końcu listy. Opisy ustaleń nie zawierają przykładowych treści zdarzeń, nazw procesów ani innych części zmiennych między sprawdzeniami (źródło zdarzenia krytycznego, kierunek różnicy czasu i korekta zegara stacji, stan usługi, karty, puli IIS i dysku, właściciel wolumenu CSV, kod heartbeatu, przyczyny oczekującego restartu) – te są w szczegółach – więc wyciszenie działa także przy kolejnych sprawdzeniach.

### Widok

- **Nagłówek:** czas ostatniego sprawdzenia i następnego automatycznego, przyciski **Sprawdź zaznaczone** (wiersze tabeli, a bez nich serwery zaznaczone na liście po lewej) i **Sprawdź wszystkie** (w trakcie sprawdzania – **Przerwij sprawdzanie**; przerywa też przycisk **Przerwij** na pasku stanu). Przerwane sprawdzenie nie zmienia poprzedniego wyniku serwera.
- **Kafelki:** sprawdzone, OK, ostrzeżenie, krytyczny, nie sprawdzono.
- **Pasek tabeli:** filtr **Wszystkie / Tylko problemy**, pole **Auto co … min** (sprawdzanie wszystkich serwerów co podaną liczbę minut od końca poprzedniego sprawdzenia – pierwsze po tym czasie od uruchomienia programu albo włączenia; tura jest pomijana, gdy sprawdzenie już trwa), filtr tekstowy (Ctrl+F), **CSV** i **HTML**.
- **Tabela:** jeden wiersz na każdy serwer z listy – serwer jeszcze niesprawdzany ma status „Nie sprawdzono”, maszyna z Linuksem „Pominięty”. Kolumny: Status (kolor i ikona), Serwer, WinRM [ms] (zestawienie sesji i przesył, bez czasu samego sprawdzenia), Uptime [dni], Usługi auto (liczba niedziałających), Kluczowe usługi (np. `NTDS, Netlogon, Kdc, DFSR, W32Time, ADWS, DNS: OK` albo `Nie działa: DNS`), Zdarzenia 1 h i 24 h (krytyczne/błędy/ostrzeżenia; `+` – osiągnięty limit), CPU [%], RAM [%], Min. wolne [%], Restart, Uwagi (najpoważniejsze ustalenie), Sprawdzono. Sortowanie jak w pozostałych tabelach (domyślnie od krytycznych), zaznaczenie i przewinięcie zostają przy odświeżaniu.
- **Pod tabelą:** ustalenia zaznaczonego serwera (poziom, obszar, opis; prawy klik – wycisz, kopiuj) i szczegóły do skopiowania: system, obciążenie z pomiarami, usługi automatyczne niedziałające (z nazwami wyświetlanymi i kodami wyjścia), kluczowe usługi, liczniki i najczęstsze zdarzenia z przykładową treścią, zdarzenia alarmowe, procesy, wolumeny, dyski fizyczne, karty sieciowe, certyfikaty, maszyny wirtualne, klaster, kontroler domeny, IIS i nieudane sprawdzenia.
- **Dwuklik albo Enter** otwiera szczegóły serwera (pełny skan), a prawy klik daje menu serwera jak na liście serwerów (także **Sprawdź stan**).

**Eksport.** **CSV** zapisuje widoczne wiersze tabeli (separator `;`, UTF-8 z BOM, ochrona przed formułami). **HTML** tworzy w folderze `Reports` raport `Weryfikacja_stanu_RRRRMMDD_GGMM.html` z widocznymi serwerami: kafelki, tabela stanu i dla każdego serwera ustalenia oraz szczegóły (problemy rozwinięte); treść z serwerów jest kodowana. Ostatni wynik każdego serwera zapisuje się w `Cache\health_last.json`, więc po ponownym uruchomieniu programu widać ostatnie sprawdzenie (z datą). Sprawdzenie automatyczne zapisuje w dzienniku operacji tylko zmiany statusu i podsumowanie, a komunikat w rogu okna pokazuje tylko wtedy, gdy któryś serwer przeszedł w stan krytyczny.

**Ochrona konta.** Jak przy skanie: z hasłem niesprawdzonym w domenie weryfikacja zaczyna od 2 serwerów naraz (pełna równoległość po pierwszym serwerze, który przyjmie poświadczenia), a trzy odmowy logowania z rzędu bez żadnego sukcesu przerywają sprawdzanie. Po takim przerwaniu (także skanu) sprawdzanie automatyczne jest wstrzymane – bez kolejnych nieudanych logowań i kolejnych okien – do zmiany konta lub hasła (przycisk konta) albo do sprawdzenia, w którym serwer przyjmie poświadczenia; nagłówek widoku pokazuje wstrzymanie. Okno z ostrzeżeniem pojawia się tylko po sprawdzeniu uruchomionym ręcznie, po turze automatycznej – komunikat w rogu okna, pasek stanu i wpis w dzienniku.

## Niedostępne serwery

Gdy serwer nie odpowiada, program nie poprzestaje na komunikacie WinRM. Od razu, ze stacji i w tle, sprawdza:

- **DNS:** czy nazwa się rozwiązuje, na jaki adres, oraz rekord odwrotny (PTR). PTR wskazujący inny komputer oznacza nieaktualny wpis DNS – częstą przyczynę błędów Kerberos. Gdy nazwa ma kilka adresów, port 5985 jest sprawdzany także pod kolejnymi (najwyżej 3). Jeśli WinRM odpowiada tylko pod innym adresem niż pierwszy, diagnoza pokazuje wiersz „DNS: kilka adresów (TCP 5985)” i przyczynę „nieaktualny rekord A albo zarejestrowana w DNS karta zaplecza” zamiast „Serwer nie odpowiada”.
- **Ping i porty TCP** (domyślnie 5985 WinRM, 5986, 135, 445, 3389), równolegle i z limitem czasu. Port „zamknięty” (host odrzuca połączenie) znaczy, że serwer działa, ale nic na tym porcie nie nasłuchuje. „Brak odpowiedzi” to zapora albo wyłączony serwer.
- **TrustedHosts** na stacji – dla serwerów dodanych po adresie IP oraz dla serwerów po nazwie, gdy błąd WinRM dotyczy TrustedHosts (serwer spoza domeny, konto lokalne/NTLM). Zalecenie podaje polecenie `Set-Item` z nazwą serwera.
- **Konto komputera w AD:** czy istnieje, czy jest włączone, kiedy ostatnio logowało się do domeny i kiedy zmieniło hasło (stare hasło konta komputera to typowy objaw zerwanego kanału zabezpieczeń, np. po przywróceniu maszyny z checkpointu), system według AD. Serwer o nazwie FQDN z innej domeny lasu jest szukany w tamtej domenie, nazwy dłuższe niż 15 znaków są rozpoznawane po nazwie NetBIOS, a konto o tej samej nazwie NetBIOS, ale z inną nazwą DNS, nie jest brane za ten serwer (diagnoza podaje, do jakiego komputera należy).
- **Zduplikowany SPN** `HTTP/<serwer>` na innym koncie – przy błędzie Kerberos 0x80090322.
- **Kod błędu WinRM** – rozpoznawany po kodach niezależnych od języka systemu (np. odmowa dostępu, błędne hasło, Kerberos, limit powłok WinRM, przekroczony limit pamięci powłoki).
- **Stan maszyny wirtualnej na hoście Hyper-V**, jeśli serwer jest maszyną z przeskanowanego hosta: wyłączona, zapisana, wstrzymana (zwykle brak miejsca na wolumenie z dyskami), w stanie krytycznym albo działająca, ale z systemem gościa, który nie odpowiada. Wyłączony host i maszyna w stanie krytycznym są wskazywane jako przyczyna tylko wtedy, gdy gość nie odpowiada w sieci – przy odmowie dostępu, błędzie Kerberos/WinRM, zaporze czy DNS zostaje właściwe zalecenie. Serwery fizyczne i maszyny na VMware nie są mylone z maszyną Hyper-V o tej samej nazwie.

Z tych wyników powstaje jedna przyczyna i zalecenie po polsku, np. „Serwer działa, ale WinRM (TCP 5985) jest blokowany – zapora na serwerze albo w sieci” z podpowiedzią, którą regułę zapory włączyć. Pełne wyniki prób są w sekcji **Diagnoza połączenia**, razem z ostatnimi udanymi danymi serwera (kiedy, jaki system, jaki adres). Diagnozę można powtórzyć przyciskiem **Diagnozuj połączenie** albo z menu listy serwerów, także dla wielu serwerów naraz. Diagnoza na żądanie ma osobną, małą pulę wątków, więc nie czeka w kolejce za trwającym skanem. Na liście serwerów podpis pod nazwą od razu mówi, co się stało: „nie odpowiada”, „zapora blokuje WinRM”, „WinRM nie działa”, „brak w DNS”, „odmowa dostępu”, „błąd Kerberos”, „VM wyłączona na HV01”, „host HV02 nie odpowiada” itp.

Poziom problemu zależy od przyczyny: maszyna wyłączona od ponad 30 dni to informacja (prawdopodobnie wycofana), błąd zbierania danych na działającym serwerze to ostrzeżenie, a serwer, który nie odpowiada, to problem krytyczny.

**Awarie zbiorcze.** Gdy nie odpowiada host Hyper-V, a razem z nim maszyny, które ostatnio na nim działały, program pokazuje jeden problem krytyczny na hoście, a problemy maszyn obniża do ostrzeżeń z dopiskiem „zacznij od hosta”. Gdy nie odpowiada co najmniej 3 i co najmniej 80% znanych serwerów z jednej podsieci /24, pojawia się jeden problem „Sieć” dla całej podsieci (działające serwery bez znanego adresu IPv4 są ostrożnie doliczane do każdej podsieci). Gdy w pełnym skanie nie odpowiedział żaden serwer, a przyczyny to sieć lub DNS, program podejrzewa problem stacji (VPN, DNS, karta sieciowa) i zgłasza to zamiast setek osobnych awarii.

**Szybki test portu i ponowna próba.** Przed połączeniem WinRM program sprawdza port 5985 (dwie próby po 3 s). Wyłączony serwer zostaje rozpoznany w kilka sekund i nie zajmuje wątku skanu przez pełny limit połączenia. Po skanie serwery z błędem, który może być chwilowy (serwer w trakcie restartu, WinRM jeszcze nie wystartował, chwilowy błąd sieci lub limitu powłok), są raz skanowane ponownie – najwcześniej 60 s po porażce serwera. Błędów DNS, zapory, uprawnień i Kerberos program nie ponawia, podobnie jak serwerów, które były niedostępne już przed skanem (np. wyłączonych od tygodni). Na pasku stanu widać odliczanie, a przycisk **Przerwij** anuluje ponowną próbę. Obie funkcje można wyłączyć w Ustawieniach.

**Przerwany skan to nie awaria.** Serwer, którego skan przerwano albo który nie zdążył w limicie czasu, zachowuje poprzednie dane. Przy przekroczeniu limitu pojawia się ostrzeżenie, że pokazane dane pochodzą z wcześniejszego skanu. „Limit czasu jednego serwera” dotyczy zbierania danych na serwerze – odczyt danych, zapis migawki i porównanie na stacji mają osobny limit (ta sama wartość), więc dane, które już dotarły, nie przepadają jako „Limit czasu”. Błąd programu w wątku skanu (np. wyjątek) też nie jest brakiem połączenia: trafia do dziennika operacji (ERROR, moduł Program) i do podsumowania skanu jako „błąd programu”, a dane serwera, dziennik dostępności i ponowna próba zostają bez zmian.

Niedostępność jest zapamiętywana: po ponownym uruchomieniu programu serwer nadal jest pokazany jako niedostępny, z przyczyną i datą. Każdy wynik skanu trafia do [dziennika dostępności](#dziennik-operacji-i-dziennik-dostępności), a sekcja **Historia skanów i dostępność** pokazuje historię serwera z ostatnich 3 miesięcy.

## Hyper-V i klastry

- **Powiązanie gościa z maszyną.** Program łączy serwer z listy z maszyną wirtualną na hoście po identyfikatorze maszyny i nazwie hosta odczytanych z usług integracji gościa, a gdy ich brak – po nazwie systemu gościa (KVP) albo nazwie maszyny. Dzięki temu wie, na którym hoście działa serwer, i potrafi wyjaśnić jego niedostępność stanem maszyny. Widok Hyper-V rozpoznaje maszynę serwera z listy także po identyfikatorze VM z danych gościa, więc wyłączona maszyna o nazwie innej niż nazwa systemu gościa nie trafia do „Spoza listy”.
- **Linux jest pomijany.** Maszyny, których system gościa według hosta nie jest Windows, nie są skanowane ani zgłaszane jako niedostępne. Nie ostrzegamy też o ich heartbeacie.
- **Pojemność hosta.** vCPU działających maszyn na procesor logiczny, RAM przydzielony maszynom i zapas wolnej pamięci hosta (na hoście Hyper-V wysokie zajęcie RAM to normalny stan – liczy się zapas na nowe maszyny i migracje).
- **Klaster.** Stan węzłów, wolumenów CSV, ról maszyn i kworum jest oceniany raz na klaster, a nie na każdym węźle. Gdy przeskanowano wszystkie węzły, program sprawdza, czy klaster przetrwa awarię największego węzła (N+1). Przyrost dysków dynamicznych na wolumenach CSV i udziałach SMB jest sumowany ze wszystkich hostów, które z nich korzystają. Wolumeny CSV są w sekcji **Dyski** na każdym węźle (także na Scale-Out File Server i węzłach SQL bez Hyper-V), a sekcja **Klaster** jest zbierana także przy odznaczonych sekcjach maszyn. Węzeł bez modułu FailoverClusters (`RSAT-Clustering-PowerShell`) albo z zatrzymaną usługą klastra jest zgłaszany w błędach skanu i nie reprezentuje klastra. Wyciszenia problemów klastra działają niezależnie od tego, który węzeł reprezentuje klaster w danym skanie.
- **Storage Spaces / S2D.** Pule i dyski wirtualne mają wiersze w sekcji **Zdrowie dysków** (np. dysk wirtualny Degraded po awarii dysku, choć dyski fizyczne są już OK). Pulę klastrową raportuje tylko węzeł będący właścicielem puli, a każdy węzeł – tylko swoje, fizycznie podłączone dyski, więc jeden uszkodzony dysk nie daje problemu na każdym węźle.
- **Maszyny.** Błąd odczytu pojedynczej maszyny (np. przeniesionej w trakcie skanu) jest zgłaszany w błędach skanu i nie kasuje dysków, checkpointów ani kart sieciowych pozostałych maszyn.
- **Kontrolery domeny.** Ostrzeżenie, gdy wszystkie skanowane kontrolery domeny działają na jednym hoście (w lesie wielodomenowym – osobno dla każdej domeny).
- **Duplikaty.** Ta sama maszyna dodana pod dwiema nazwami (alias DNS, adres IP, nazwa klastra) jest wykrywana.
- **Przydział zasobów gościa.** Sekcja **Sprzęt i konfiguracja** serwera, który jest maszyną z przeskanowanego hosta, pokazuje jej vCPU, pamięć i dyski wirtualne według hosta ([szczegóły](#sprzęt-i-inwentaryzacja)).
- **Zestawienie infrastruktury.** Hosty i klastry z przydziałem zasobów, maszyny z rolami i usługami gości oraz role wszystkich serwerów w jednym pliku HTML – [Raport infrastruktury Hyper-V](#raport-infrastruktury-hyper-v).

## Sprzęt i inwentaryzacja

Sekcja **Sprzęt i konfiguracja** (w szczegółach serwera zaraz po **System**) to obraz fizycznej konfiguracji serwera w kolumnach: grupa, pozycja, wartość (dane stałe) i „Bieżące” (wartości zmienne):

- **Komputer:** platforma (serwer fizyczny, host Hyper-V albo maszyna wirtualna z nazwą platformy), producent, model, numer produktu (SKU), numer seryjny (Dell: Service Tag), typ obudowy (rack, blade, tower…), płyta główna, wersja i data BIOS/UEFI, tryb rozruchu (UEFI/BIOS, Secure Boot) i TPM;
- **Procesor:** podsumowanie (gniazda, rdzenie fizyczne, wątki, wielowątkowość) i wiersz na każde gniazdo – model, rdzenie i wątki, maksymalne taktowanie; w „Bieżące” taktowanie i obciążenie;
- **Pamięć:** razem (GB, zajęte gniazda, maksymalna pojemność płyty), konfiguracja modułów (np. `16 × 32 GB DDR4 3200 MT/s (wolne gniazda: 16)`) i wiersz na każdy moduł – gniazdo, pojemność, typ, prędkość, producent, numer części i numer seryjny; w „Bieżące” użycie RAM;
- **Kontrolery dysków:** kontrolery RAID, HBA, NVMe i SATA AHCI z producentem i sterownikiem (bez kontrolerów programowych – Storage Spaces, inicjator iSCSI – i kontrolera USB Attached SCSI, który jest tylko przy podłączonym dysku USB; rozpoznawanych także po sterowniku, niezależnie od języka systemu);
- **Dyski:** podsumowanie (np. `2 × SSD 960 GB SAS; 4 × HDD 4 TB SAS`) i wiersz na każdy dysk – model, nośnik (SSD/HDD/SCM), magistrala (NVMe, SAS, SATA, RAID…), pojemność, numer seryjny i firmware; w „Bieżące” stan, zużycie SSD, temperatura i godziny pracy. Lista dysków jest wspólna z sekcją **Zdrowie dysków** (jeden odczyt, ten sam filtr S2D). Pojemność dysku fizycznego jest w jednostkach dziesiętnych, jak na etykiecie (960 GB, 1.92 TB), a dysku maszyny wirtualnej – w binarnych, jak w konfiguracji maszyny (127 GB). Dyski USB (także podłączone przez UAS), nośniki wymienne i zamontowane pliki VHD są pomijane. Za sprzętowym kontrolerem RAID Windows widzi wolumen logiczny kontrolera, a nie pojedyncze dyski – ich stan pokazuje narzędzie producenta (iDRAC, iLO, OpenManage). Bez modułu Storage dyski są odczytywane z WMI;
- **Karty sieciowe:** karty fizyczne z modelem i adresem MAC; w „Bieżące” stan i prędkość łącza;
- **System:** edycja (z oznaczeniem Server Core), wersja (np. 21H2, 1809), kompilacja (z numerem poprawki w „Bieżące”), data instalacji, aktywacja i język systemu.

**Maszyna wirtualna** pokazuje to, co widzi system gościa: platformę wirtualizacji (host w „Bieżące”), vCPU, pamięć i dyski wirtualne; model procesora i adres MAC zależą od hosta, więc są w „Bieżące”. Dla gościa Hyper-V, którego host jest na liście i ma dane, za grupą Komputer jest grupa **Przydział na hoście Hyper-V**: host (i klaster), nazwa i stan maszyny, generacja i wersja konfiguracji, vCPU, RAM (statyczna albo dynamiczna z zakresem min–maks, przydzielona, zapotrzebowanie), łączny rozmiar dysków (suma znanych rozmiarów maksymalnych; dysk na udziale SMB albo plik nieczytelny dla hosta to „rozmiar nieznany”) i wiersz na każdy dysk wirtualny (ścieżka, typ, rozmiar maksymalny i obecny). Dane pochodzą z ostatniego skanu hosta w pamięci programu, bez wczytywania migawek. Gdy hosta nie ma na liście, brak jego danych, w skanie hosta sekcja **Hyper-V: maszyny** była pominięta albo niezebrana lub dane hostów są jeszcze uzupełniane (wczytywanie wyników, skan w toku), wiersz podaje przyczynę. Dla VMware i innych platform wiersz informuje, że przydział jest widziany z systemu gościa.

**Zmiany sprzętu.** Sekcja jest porównywana z poprzednim skanem tylko według kolumny „Wartość”: wymiana dysku albo modułu pamięci, inny procesor, aktualizacja BIOS czy nowa karta sieciowa pojawia się w **Zmiany od poprzedniego skanu** jako informacja. Stan i zużycie dysku, temperatura, stan łącza i numer poprawki systemu nie są zmianą (stan dysku ocenia sekcja **Zdrowie dysków**), a podsumowania dysków i modułów nie są porównywane osobno (jedna wymiana to jedna zmiana). Dysk z numerem seryjnym jest rozpoznawany po opisie z numerem, bez numeru dysku – numery dysków zmieniają się po restarcie. Błąd jednej grupy (np. pamięci) trafia do błędów skanu, a sekcja nie jest wtedy porównywana; tak samo, gdy listy dysków nie dało się odczytać z modułu Storage (dyski z WMI) albo na węźle S2D nie udało się wybrać dysków tego węzła.

**Inwentaryzacja sprzętu.** **Raport → Inwentaryzacja sprzętu (CSV)** zapisuje jeden wiersz na każdy serwer z listy: serwer, rodzaj (fizyczny, maszyna Hyper-V, VMware, inna platforma, brak danych), producent, model, numer seryjny, procesor, gniazda, rdzenie, wątki, RAM, moduły RAM, dyski, kontroler, system, kompilacja, host Hyper-V, przydzielone vCPU i RAM oraz datę danych. Serwer bez połączenia ma ostatnie znane dane (z ostatniej udanej migawki), a nieskanowany – „brak danych”. Plik (domyślnie w folderze `Reports`) ma separator `;` i kodowanie UTF-8 z BOM, a wartości z serwerów są chronione przed wstrzyknięciem formuł. Inwentaryzacja powstaje od razu z danych w pamięci, bez wczytywania migawek.

## Kopie zapasowe

Sekcja **Kopie zapasowe** pokazuje się tylko na serwerach, na których program znalazł oprogramowanie do kopii:

- **Windows Server Backup** – stan z `Get-WBSummary`: ostatnia kopia i jej wynik, ostatnia udana kopia, następna zaplanowana, miejsce docelowe i liczba wersji;
- **Veeam Agent for Windows** i **Veeam Backup & Replication** – zadania z dziennika zdarzeń Veeam (zdarzenie 190, zakończenie sesji zadania) z ostatnich 31 dni (albo dłużej, jeśli zakres zdarzeń jest większy): ostatni wynik, ostatnia udana kopia, liczba uruchomień i nieudanych.

Wynik zadania Veeam program odczytuje z poziomu zdarzenia (informacja, ostrzeżenie, błąd), więc nie zależy od języka komunikatów. Na serwerze Veeam Backup & Replication każde zadanie ma osobny wiersz.

Maszyny wirtualne kopiowane na poziomie hosta (np. przez Veeam B&R albo kopię Hyper-V) nie mają w sobie śladu kopii i sekcji nie pokazują – brak sekcji nie jest problemem. Kopii migawkowych woluminów (VSS) program celowo nie odczytuje: takie zapytania są typowe dla złośliwego oprogramowania i bywają blokowane przez antywirusy.

## Role aplikacyjne: SQL Server, IIS, DHCP, DNS

Sekcja **Role: SQL Server, IIS, DHCP, DNS** zbiera dane tylko z ról zainstalowanych na serwerze.

**SQL Server.** Instancje i wersje program odczytuje z rejestru, a stan usług (silnik i SQL Server Agent) z WMI. Wersja po końcu wsparcia Microsoft to problem krytyczny, mniej niż rok do końca – ostrzeżenie. Listę baz i historię kopii (`msdb.dbo.backupset`) program pobiera zapytaniem tylko do odczytu, z uwierzytelnianiem Windows konta skanującego. Gdy to konto nie ma loginu w SQL Server, sekcja pokazuje tylko instancje i usługi z adnotacją „nie odczytano”. Wykrywane problemy:

- baza w stanie `SUSPECT`, `RECOVERY_PENDING` albo `EMERGENCY` – krytyczny;
- bazy bez kopii danych (pełnej albo różnicowej) od ponad 7 dni (próg kopii zapasowych z Ustawień) – jedno ostrzeżenie na instancję z listą baz;
- bazy w modelu `FULL`/`BULK_LOGGED` bez kopii dziennika od ponad 24 h – dziennik transakcji rośnie bez końca;
- zatrzymana usługa silnika (krytyczny) albo SQL Server Agent (ostrzeżenie) z uruchamianiem automatycznym.

Bazy `OFFLINE` i `RESTORING` (np. log shipping) są tylko oznaczane. Kopie robione narzędziami zgodnymi z VSS (np. Veeam) są zapisywane w `msdb`, więc się liczą. Na replikach pomocniczych grup dostępności kopie mogą być robione na innym węźle – takie ostrzeżenia można wyciszyć.

**IIS.** Witryny i pule aplikacji, które powinny startować automatycznie, a są zatrzymane – ostrzeżenie. Certyfikat powiązania HTTPS wygasły albo brakujący w magazynie – krytyczny, wygasający w ciągu 30 dni – ostrzeżenie. Sekcja **Certyfikaty** obejmuje też magazyn `LocalMachine\WebHosting` (powiązania SNI, centralny magazyn certyfikatów; kolumna „Magazyn”), a certyfikat bez podmiotu (tylko SAN, np. z ACME) jest opisany nazwami DNS.

**DHCP.** Zajętość każdego aktywnego zakresu IPv4: od 85% ostrzeżenie, od 95% krytyczny (progi w Ustawieniach). Relacja przełączania awaryjnego w stanie innym niż `Normal` – ostrzeżenie.

**DNS.** Strefa podstawowa przyjmująca niezabezpieczone aktualizacje dynamiczne (`NonsecureAndSecure`) – ostrzeżenie, bo każdy komputer w sieci może podmienić w niej rekordy. Wyłączone oczyszczanie przestarzałych rekordów jest oznaczane informacyjnie; przekierowania i starzenie rekordów w strefach są widoczne w tabeli.

## Bezpieczeństwo: utwardzenie, Active Directory

### Utwardzenie i status „Zalecenie”

Sekcja **Konfiguracja bezpieczeństwa** ocenia ustawienia w czterech stopniach: **Krytyczne** i **Uwaga** to realne ryzyko (np. Point and Print bez ostrzeżeń, `EDITF_ATTRIBUTESUBJECTALTNAME2` na urzędzie certyfikacji, WinRM z uwierzytelnianiem Basic, TrustedHosts `*`, przechowywane skróty LM, słabe szyfry SChannel włączone jawnie). **Zalecenie** to rzeczy, które warto poprawić, ale bez pilności, np. podpisywanie SMB, LLMNR i NetBIOS, WSUS po HTTP, zbędny bufor wydruku, ochrona LSA, rejestrowanie skryptów PowerShell, certyfikaty Secure Boot 2023. Zalecenia jednego serwera trafiają do jednej informacji „Do utwardzenia (N): …”, żeby przy kilkuset serwerach nie zalać listy ostrzeżeniami. **Info** to stan do wiadomości.

Brak wpisu w rejestrze program ocenia według domyślnego zachowania danej wersji systemu (np. Windows Server 2025 domyślnie wymaga podpisywania SMB). Ustawienia z zasad grupy mają pierwszeństwo przed lokalnymi.

### Active Directory

Każdy kontroler domeny zbiera sekcję **Active Directory: bezpieczeństwo domeny**, a problemy są zgłaszane raz na domenę (z PDC, a gdy go nie skanowano, z pierwszego kontrolera) z opisem „domena …”. Odczyt idzie przez LDAP, bez modułu ActiveDirectory. Warunki są zapisane filtrami LDAP i program odczytuje tylko nazwy obiektów, nie hasła ani atrybuty poufne. Cały blok ma limit 90 s.

Sprawdzane są m.in.: wiek hasła krbtgt, delegowanie nieograniczone, delegowanie do usług kontrolera domeny i RBCD na kontrolerach, prawa replikacji (DCSync) i pełna kontrola nad obiektem domeny poza grupami administracyjnymi (konto synchronizacji Entra Connect jest rozpoznawane jako oczekiwane), konta bez wstępnego uwierzytelniania Kerberos, konta uprzywilejowane z SPN, hasła zapisywane odwracalnie, konta z `PASSWD_NOTREQD`, konta bez AES, słowo „hasło” w opisie konta, liczność i nieużywane konta grup uprzywilejowanych, sIDHistory z SID-em uprzywilejowanym albo z tej samej domeny, `MachineAccountQuota`, zasady haseł i blokady kont, poziom funkcjonalny, Kosz AD, anonimowy dostęp do katalogu, zaufania bez filtrowania SID, pokrycie i rotacja LAPS, nieaktywne konta komputerów, konta niebędące osobami w grupach uprzywilejowanych (konta komputerów, gMSA/MSA i konta z innych domen), brak kopii zapasowej AD (zdarzenie 2089, z listą partycji), hasła w SYSVOL (GPP `cpassword`, hasło autologowania `DefaultPassword` w preferencjach rejestru `Registry.xml`, skrypty logowania i parametry w `scripts.ini`/`psscripts.ini`). SYSVOL jest przeglądany od skryptów NETLOGON, do 5000 plików – po osiągnięciu limitu wynik ma status Info, a nie OK.

**Konta uprzywilejowane jako konta usług.** Kontroler domeny zbiera listę kont uprzywilejowanych domeny (do 500), a stacja szuka ich wśród kont usług i zadań harmonogramu wszystkich skanowanych serwerów (poza kontrolerami domeny). Każde takie konto to jeden problem krytyczny z listą serwerów: hasło leży na tych serwerach (LSA Secrets), więc administrator każdego z nich przejmie domenę.

## Podatności (CVE)

Program wylicza, których poprawek bezpieczeństwa Windows brakuje na każdym serwerze. Nie instaluje niczego na serwerach i niczego dodatkowego na nich nie zbiera, poza pełną listą zainstalowanych KB. Dane o podatnościach pobiera stacja.

**Skąd dane.**
- Microsoft Security Update Guide (`api.msrc.microsoft.com`): dla każdej CVE kompilacja Windows, w której ją naprawiono, numer KB, ważność, skutek i CVSS. Program pobiera tylko wersje Windows Server obecne w flocie.
- Lista CVE, które Microsoft oznaczył jako wykorzystywane.
- Katalog CISA KEV, czyli podatności znane z rzeczywistych ataków. Pobierany z `www.cisa.gov`, a gdy ten adres jest niedostępny, z oficjalnej kopii CISA na GitHubie.

Dane są zapisywane w folderze `Cache`. Pierwsze pobranie dla kilku wersji systemu trwa kilkadziesiąt sekund. Kolejne są przyrostowe (nowe wpisy), gdy dane są starsze niż 24 godziny, a raz na 7 dni program pobiera cały okres, bo poprawione CVE zachowują datę wydania. Gdy któregoś źródła nie da się odświeżyć, używane są dane zapisane, a kolejna próba następuje najwcześniej po 30 minutach. Program pobiera je w tle przy starcie, po wczytaniu wyników i po skanie. Na żądanie służy przycisk **Odśwież dane CVE** w oknie ustawień.

**Jak ocenia serwer.**
- Windows Server 2016, 2019, 2022 i 2025: pełny numer kompilacji z kolektora (np. `10.0.20348.4171`) jest porównywany z kompilacją, w której Microsoft naprawił każdą CVE.
- 2012 i 2012 R2, gdy system nie podaje numeru poprawki: aktualizacje miesięczne są kumulatywne, więc najnowsza zainstalowana (lista KB) wyznacza numer poprawki serwera, porównywany jak wyżej.
- Serwery z aktualizacjami bez ponownego uruchomienia (Hotpatch) są oceniane według kompilacji aktualizacji Hotpatch, która jest niższa niż w zwykłej aktualizacji zbiorczej z tego samego miesiąca.
- Wersje Server Core mają te same poprawki co pełne.
- Komputery z Windows innym niż Server są pomijane.

**Wynik.**
- Sekcja **Brakujące poprawki Windows (CVE)** w szczegółach serwera, z poziomem, CVSS, skutkiem, biuletynem, numerem KB i kompilacją z poprawką. Wykorzystywane podatności są na czerwono, krytyczne na pomarańczowo.
- Znacznik w nagłówku serwera.
- Kolumny w tabeli „Wszystkie serwery” i w raporcie.
- Problemy:
  - **Krytyczny**: brak poprawek dla podatności aktywnie wykorzystywanych;
  - **Ostrzeżenie**: brak poprawek dla podatności krytycznych;
  - **Info**: pozostałe brakujące poprawki.
- Gdy danych nie udało się pobrać, problem pojawia się przy stacji.

**Ograniczenia.**
- Ocena dotyczy samego systemu Windows, nie zainstalowanych programów.
- Okres danych to domyślnie 12 miesięcy. Serwer aktualizowany jeszcze dawniej ma brakujące wszystkie poprawki z tego okresu, a komunikat to zaznacza.
- Serwery bez połączenia nie są oceniane.

## Wykrywane problemy

Każdy problem ma jeden z trzech poziomów. Progi podane poniżej to wartości domyślne, które można zmienić w [Ustawieniach](#ustawienia).

**Krytyczny**

- serwer nie odpowiada (z przyczyną z [diagnozy](#niedostępne-serwery)); maszyna wirtualna serwera wstrzymana (Paused) albo w stanie krytycznym na hoście;
- host Hyper-V nie odpowiada razem z co najmniej 2 maszynami z listy, które na nim działały; nie odpowiada większość serwerów jednej podsieci; żaden serwer nie odpowiedział z powodu sieci stacji;
- mniej niż 10% wolnego miejsca na dysku (także punkty montowania i wolumeny CSV; przy ustawionym progu w GB dla dużych wolumenów – tylko gdy wolnego jest też mniej niż ten próg); dysk zapełni się w ciągu 7 dni przy obecnym tempie ([prognoza](#prognoza-zapełnienia-dysków));
- nieudane logowania z adresów publicznych, czyli logowanie (RDP/SMB) jest prawdopodobnie dostępne z internetu;
- wyczyszczony dziennik zdarzeń (Security 1102, System 104) – zawsze, niezależnie od liczby zmian kont i grup oraz od limitu pobieranych zdarzeń;
- różnica czasu względem stacji co najmniej 300 s (limit Kerberos);
- system po końcu wsparcia Microsoft (także Windows Server 2008/2008 R2 – płatne ESU też się skończyło);
- Windows nieaktywowany z okresem prolongaty krótszym niż 7 dni; aktywacja KMS wygasa za mniej niż 30 dni;
- brak poprawek Windows dla podatności aktywnie wykorzystywanych (oznaczonych przez Microsoft albo w katalogu CISA KEV);
- dysk fizyczny, pula albo dysk wirtualny Storage Spaces w stanie awarii; co najmniej 2 awarie BSOD w analizowanym okresie;
- role: baza SQL niedostępna (SUSPECT, RECOVERY_PENDING), zatrzymany silnik SQL Server, SQL Server po końcu wsparcia, certyfikat HTTPS witryny IIS wygasły albo brakujący, zakres DHCP zajęty w co najmniej 95%;
- brak udanej kopii zapasowej (Windows Server Backup, zadanie Veeam) od co najmniej 7 dni albo w ogóle w dostępnej historii;
- krytyczne ustawienia bezpieczeństwa: wyłączona ochrona w czasie rzeczywistym, sygnatury antywirusa starsze niż 7 dni, włączony WDigest (na Windows Server 2012 i starszych także wtedy, gdy brak wartości `UseLogonCredential`), autologowanie z zapisanym hasłem, jawnie włączone SSL 2.0/3.0, Point and Print bez ostrzeżeń i uprawnień administratora, urząd certyfikacji z `EDITF_ATTRIBUTESUBJECTALTNAME2` (ESC6);
- Debugger w Image File Execution Options dla programów dostępnych z ekranu logowania (sethc, utilman, osk, narrator, magnify, displayswitch, atbroker) – znany backdoor z uprawnieniami SYSTEM;
- w grupie Administratorzy jest grupa obejmująca wszystkich (Wszyscy, Użytkownicy uwierzytelnieni, Użytkownicy domeny i podobne);
- Active Directory: delegowanie nieograniczone, delegowanie albo RBCD wobec kontrolerów domeny, prawa replikacji (DCSync) poza grupami administracyjnymi, uprzywilejowane konta z SPN albo bez wstępnego uwierzytelniania Kerberos, hasła w preferencjach zasad grupy (`cpassword`, `DefaultPassword` w `Registry.xml`), uprzywilejowany SID w sIDHistory, konto uprzywilejowane domeny używane jako konto usługi lub zadania na skanowanych serwerach (jeden problem na konto, z listą serwerów);
- kontroler domeny: błąd replikacji SYSVOL (DFSR) albo brak stanu replikacji SYSVOL przy niedziałającej usłudze DFSR, kontroler nie udostępnia SYSVOL ani NETLOGON (`SysvolReady` = 0), replikacja AD (którejkolwiek partycji) bez sukcesu od ponad doby, krytyczne zdarzenia replikacji;
- Hyper-V: maszyna wstrzymana (zwykle brak miejsca na wolumenie z dyskami) albo w stanie krytycznym (brak dostępu do plików maszyny);
- klaster: węzeł w stanie Down, wolumen CSV nie Online, rola maszyny w stanie Failed.

**Ostrzeżenie**

- skan serwera przekroczył limit czasu (pokazane są poprzednie dane); serwer odpowiada, ale kolektor zakończył się błędem; maszyna wirtualna serwera wyłączona (do 30 dni) lub zapisana; niedostępny gość niedostępnego hosta Hyper-V;
- mniej niż 20% wolnego miejsca na dysku (także poniżej 10%, gdy duży wolumen ma więcej wolnego niż próg w GB); dysk spadnie poniżej 10% wolnego w ciągu 30 dni przy obecnym tempie;
- uptime powyżej 45 dni, oczekujący restart, brak aktualizacji od ponad 45 dni;
- Windows nieaktywowany albo w okresie prolongaty; aktywacja KMS nie odnawia się (zostało mniej niż 150 ze 180 dni – serwer nie odnowił jej od ok. miesiąca);
- brak poprawek Windows dla podatności krytycznych;
- użycie RAM lub pamięci wirtualnej co najmniej 90%, zdarzenia wyczerpania pamięci (na hoście Hyper-V zamiast progu RAM liczy się zapas wolnej pamięci: mniej niż 8 GB);
- ostatnia udana kopia zapasowa starsza niż 2 dni, ostatnie uruchomienie zadania kopii zakończone błędem;
- zatrzymane usługi automatyczne, z kodem wyjścia w treści (np. 1067 = awaria procesu); usługi ze startem wyzwalanym zdarzeniem zatrzymane z kodem 0 albo 1077 nie są zgłaszane;
- niecytowane ścieżki usług poza `C:\Program Files` i `C:\Windows` (tam zwykły użytkownik nie podłoży pliku – takie ścieżki trafiają tylko do zbiorczego „Do utwardzenia”); nieudane zadania harmonogramu;
- usługi, zadania i wpisy autostartu, które uruchamiają program lub skrypt z folderu, w którym zwykli użytkownicy mogą tworzyć pliki (Temp, `Windows\Temp`, `Users\Public`, PerfLogs, `AppData\Local\Temp`);
- nieudane instalacje aktualizacji (zdarzenie 20 WindowsUpdateClient) z kodem błędu i nazwą poprawki – bez poprawek, które zainstalowały się później, i bez definicji Defendera;
- zdarzenia krytyczne w dziennikach, nieoczekiwane wyłączenia (z odesłaniem do sekcji Przestoje), pojedyncza awaria BSOD, pliki zrzutów pamięci;
- co najmniej 25 nieudanych logowań jednego konta z jednego źródła; możliwy atak na hasła (password spray) – jedno źródło z nieudanymi logowaniami na co najmniej 10 różnych kont;
- utworzenie lub usunięcie konta, zmiany w grupach uprzywilejowanych (rozpoznawanych po SID; do 10 osobno, pozostałe jednym zbiorczym ostrzeżeniem); włączone konto Gość;
- certyfikaty wygasające w ciągu 30 dni, dla których nie ma jeszcze nowszego następcy;
- role: bazy SQL bez kopii danych od tygodnia albo bez kopii dziennika od doby, zatrzymany SQL Server Agent, SQL Server z końcem wsparcia w ciągu roku, zatrzymana witryna lub pula aplikacji IIS, certyfikat HTTPS witryny wygasający w 30 dni, zakres DHCP zajęty w co najmniej 85%, przełączanie awaryjne DHCP poza stanem Normal, strefa DNS z niezabezpieczoną aktualizacją dynamiczną;
- pełny dziennik zdarzeń, dziennik Security obejmujący krótszy okres niż analiza, niepełna polityka audytu;
- dysk fizyczny, pula albo dysk wirtualny Storage Spaces w stanie ostrzeżenia (np. dysk wirtualny Degraded), zużycie SSD co najmniej 90%, nieskorygowane błędy dysków, błędy dysku i NTFS, co najmniej 10 ponowień lub resetów operacji dyskowych;
- porty wrażliwe otwarte z dowolnego adresu, gdy karta sieciowa jest w profilu Publicznym;
- karta sieciowa z adresem APIPA (169.254.x.x), publiczny serwer DNS na serwerze w domenie, łącze 10/100 Mb/s na serwerze fizycznym (karta z bramą domyślną);
- udział z zapisem dla wszystkich (Wszyscy, Użytkownicy uwierzytelnieni, Użytkownicy, Użytkownicy domeny) jednocześnie na poziomie udziału i w NTFS folderu głównego;
- subskrypcje WMI uruchamiające polecenia lub skrypty (możliwy mechanizm trwałości); zbyt szerokie wykluczenia Defendera (cały dysk, katalogi systemowe i tymczasowe – także zapisane zmiennymi środowiskowymi, np. `%SystemRoot%\System32`, i jako wykluczenie procesu z maską folderu, profil użytkownika, interpretery skryptów, rozszerzenia plików wykonywalnych);
- różnica czasu co najmniej 60 s; PDC domeny głównej lasu bez zewnętrznego źródła czasu albo dowolny PDC z `NoSync`; PDC biorący czas z hosta Hyper-V; ostrzeżenia usługi czasu (Time-Service 36/47/129/134) na PDC – od 3 zdarzeń albo przy zdarzeniu 36;
- ustawienia hardeningu oznaczone jako „Uwaga”, np. wyłączony profil zapory, włączony SMBv1, RDP bez NLA albo bez TLS, LM/NTLM poniżej poziomu 3, wyłączony UAC, Print Spooler na kontrolerze domeny, PowerShell 2.0, jawnie włączone TLS 1.0/1.1, WinRM bez szyfrowania lub z Basic, TrustedHosts `*`, dostęp anonimowy, `AlwaysInstallElevated`, wyłączona usługa Windows Update, błąd aktualizacji certyfikatów Secure Boot, szyfrowanie wniosków RPC urzędu certyfikacji niewymagane (ESC11);
- wbudowane konto administratora włączone z hasłem starszym niż rok; grupa „wszyscy” w Użytkownikach zarządzania zdalnego;
- Active Directory: hasło krbtgt starsze niż rok, zbyt liczne albo nieużywane konta uprzywilejowane, konta komputerów, gMSA/MSA i konta z innych domen w grupach uprzywilejowanych, brak kopii zapasowej AD (zdarzenie 2089), konta bez AES, z hasłem odwracalnym, `PASSWD_NOTREQD`, słowo „hasło” w opisie, anonimowe operacje LDAP, zaufanie bez filtrowania SID, niskie pokrycie LAPS albo hasła LAPS niezmieniane, minimalna długość hasła poniżej 8;
- kontroler domeny: SYSVOL jeszcze na FRS (gdy działa usługa NtFrs; w innym razie zgłaszany jest stan usługi DFSR), błędy replikacji z ostatniej doby, ostrzeżenia replikacji, wymuszanie podpisywania LDAP i channel binding wyłączone;
- Hyper-V na hoście: usługa vmms nie działa; vCPU działających maszyn powyżej 6 na procesor logiczny; RAM przydzielony maszynom co najmniej 90% RAM hosta;
- Hyper-V na maszynach: maszyna w stanie zapisanym, działająca maszyna bez odpowiedzi heartbeat (system gościa zawieszony), problemy replikacji, karta sieciowa niepodłączona do przełącznika, maszyna spoza klastra, która nie wystartuje sama po restarcie hosta, wyłączanie maszyny przez „TurnOff” przy zamykaniu hosta, pamięć dynamiczna na maksimum, łańcuch dysków różnicowych dłuższy niż 3, dysk maszyny na dysku systemowym hosta;
- checkpointy starsze niż 7 dni, checkpoint typu Recovery starszy niż doba (pozostałość po kopii zapasowej);
- dyski dynamiczne VM, które mogą urosnąć ponad wolne miejsce na wolumenie – na wolumenach CSV i udziałach SMB liczone łącznie dla wszystkich hostów;
- klaster: węzeł w innym stanie niż Up/Down (np. Paused), rola częściowo online, kworum nie Online, klaster nie przetrwa awarii największego węzła (N+1);
- wszystkie skanowane kontrolery domeny (jednej domeny) działają na jednym hoście;
- zegar stacji różni się od większości serwerów (wtedy różnice czasu serwerów są liczone względem mediany, zamiast ostrzeżenia na każdym serwerze);
- sprawdzenia, których nie udało się wykonać na danym serwerze (połączenie działa, padło jedno sprawdzenie – także brak uprawnień do dziennika Security/System, węzeł klastra bez modułu FailoverClusters albo sekcja Ekspozycja pominięta przy ponad 20 000 reguł zapory);
- nowe pozycje od poprzedniego skanu.

**Info**

- Windows Server Backup bez harmonogramu (tylko kopie ręczne), zadanie Veeam Backup & Replication nieuruchamiane od tygodnia (prawdopodobnie wyłączone);
- zalecenie naprawy dla niedostępnego serwera; maszyna wyłączona od ponad 30 dni (prawdopodobnie wycofana); serwer z Linuksem pominięty;
- podsumowanie błędów w dziennikach, zainstalowane usługi, nowe lub zaktualizowane oprogramowanie z ostatnich 14 dni;
- suma nieudanych logowań (stała treść, więc da się ją trwale wyciszyć); zmiany członkostwa w zwykłych grupach (jedna informacja zbiorcza);
- konta z hasłem bez wygasania, osierocone SID-y w grupach;
- wygasłe certyfikaty bez następcy (jedna informacja zbiorcza); stary egzemplarz odnowionego certyfikatu (ten sam podmiot i wystawca, nowszy ważny dłużej niż próg) – sprawdź, czy usługi używają nowego, i usuń stary;
- udziały, w których każdy może tylko tworzyć nowe pliki (jedna informacja); zapis dla wszystkich na poziomie udziału, gdy nie udało się odczytać uprawnień NTFS; pliki wykonywalne w sprawdzanych folderach;
- wpisy w rzadziej używanych miejscach autostartu (IFEO, SilentProcessExit, AppInit_DLLs, Session Manager, pakiety LSA) – jedna informacja na serwer;
- brama domyślna bez serwerów DNS, brama domyślna na kilku kartach, łącze 10/100 Mb/s na serwerze fizycznym (karta bez bramy); ostrzeżenia usługi czasu na serwerach innych niż PDC;
- wyłączone maszyny wirtualne, stara wersja konfiguracji maszyny (Windows Server 2022/2025 jej nie uruchomi), przestoje z ostatnich dni z inicjatorem ostatniego restartu;
- rozłączone sesje, połączenia przychodzące z adresów publicznych, wykluczenia Defendera;
- zbliżający się koniec wsparcia systemu (365 dni);
- pozostałe brakujące poprawki Windows (CVE); nie udało się pobrać danych CVE (problem stacji);
- skan serwera trwał co najmniej 70% limitu czasu (z trzema najwolniejszymi sekcjami);
- ta sama maszyna na liście pod dwiema nazwami (alias DNS, adres IP, nazwa klastra);
- zbiorcze zalecenia utwardzenia serwera („Do utwardzenia (N): …”) i domeny („Do utwardzenia w domenie (N): …”).

## Wyciszanie problemów

Przy kilkuset serwerach część problemów to świadome wyjątki (np. stara aplikacja wymagająca TLS 1.0). Takie problemy można wyciszyć:

- prawy klik na problemie → **Wycisz na serwerze …** albo **Wycisz na wszystkich serwerach**;
- wyciszony problem nie liczy się do kafelków, liczników na liście serwerów ani raportu podsumowującego, a w szczegółach serwera jest pokazany na końcu, wyszarzony;
- pole **Wyciszone** nad listą problemów pokazuje wyciszone problemy, a prawy klik → **Przywróć** usuwa wyciszenie;
- w widoku **Grupuj** prawy klik → **Wycisz na wszystkich serwerach** wycisza cały rodzaj problemu;
- pełna lista reguł (serwer, treść, kiedy i kto wyciszył) jest w **Ustawienia → Wyciszone problemy…**; kolumna „Ukrywa teraz” pokazuje, na ilu serwerach reguła wycisza problem w bieżących wynikach (0 = reguła nic nie ukrywa: problem zniknął albo zmieniła się jego treść).

Reguła działa także w kolejnych skanach, bo wartości zmienne w treści problemu (procenty, liczby dni, daty, liczniki – także ze znakiem minus, np. różnica czasu -42 s / +61 s) są przy dopasowaniu pomijane. Nazwy maszyn, numery zdarzeń, portów i aktualizacji KB oraz wersje (SSL 2.0/3.0, TLS 1.0/1.1, Windows Server 2012/2016, .NET 4) są brane pod uwagę, więc wyciszenie problemu jednej maszyny nie wycisza innych, a wyciszenie TLS 1.0 nie wycisza TLS 1.1. Reguły zapisane we wcześniejszych wersjach nadal działają w dawnym, szerszym zakresie – żeby zawęzić starą regułę, usuń ją i wycisz problem ponownie. Ostrzeżenia o zatrzymanych usługach zawierają kod wyjścia – ich wyciszenia z wersji bez kodu (dla kodu innego niż 0) trzeba ustawić ponownie. Reguły zapisują się w `settings.json`.

## Porównanie z poprzednim skanem

Każdy skan zapisuje migawkę danych serwera (skompresowany JSON). Kolejny skan porównuje się z poprzednim i w sekcji **Zmiany od poprzedniego skanu** pokazuje nowe oraz usunięte pozycje w obszarach:

- usługi spoza Microsoft;
- zadania harmonogramu;
- porty nasłuchujące (porty dynamiczne RPC 49152+ porównywane są po procesie i usłudze, bo zmieniają się po każdym restarcie);
- grupy uprzywilejowane i konta lokalne;
- udziały;
- autostart;
- oprogramowanie;
- subskrypcje WMI i wykluczenia AV;
- reguły zapory;
- sprzęt: dyski, moduły pamięci, procesory, BIOS, karty sieciowe (bez wartości zmiennych, [szczegóły](#sprzęt-i-inwentaryzacja)).

Nowe pozycje są zgłaszane jako ostrzeżenia, a w przypadku oprogramowania i sprzętu jako informacja.

**Sekcja pominięta w poprzednim skanie.** Jeśli sekcję odznaczono na jeden lub kilka skanów (albo jej zebranie się nie udało), po ponownym włączeniu program porównuje ją z ostatnim skanem, w którym była zebrana – zmiany z okresu, gdy była pominięta, nie giną. Takie zmiany są podpisane „od skanu z <data>”. Sekcja pominięta albo niezebrana w bieżącym skanie nie jest porównywana (inaczej cała jej zawartość wyglądałaby na „usuniętą”). Sekcji, której nie ma w poprzedniej migawce (np. **Sprzęt i konfiguracja** w pierwszym skanie po aktualizacji programu), też nie – jej zawartość nie pojawia się jako „nowa”.

Pierwszy skan po aktualizacji programu do nowej wersji kolektora nie jest porównywany: w sekcji **Zmiany od poprzedniego skanu** zamiast listy zmian jest wpis „Poprzedni skan wykonała inna wersja programu – zmiany będą pokazywane od następnego skanu”. Tak będzie też przy pierwszym skanie po aktualizacji do tej wersji.

### Prognoza zapełnienia dysków

Każda migawka przechowuje historię zajętości dysków z ostatnich 90 dni (jeden pomiar na dzień, a z dnia bieżącego wszystkie). Na jej podstawie program liczy tempo ubywania miejsca (regresja liniowa z ostatnich 30 dni) i w sekcji **Dyski** pokazuje kolumny „Ubywa [GB/dzień]” i „Pełny za [dni]”.

Prognoza powstaje, gdy są co najmniej 3 pomiary z okresu dłuższego niż 2 dni, a miejsca ubyło łącznie co najmniej 1 GB. Pomiary sprzed zmiany rozmiaru dysku są pomijane. Historia zaczyna się od pierwszego skanu po aktualizacji programu (pierwszym punktem jest poprzednia migawka), więc pierwsze prognozy pojawiają się po kilku dniach skanowania.

## Raport HTML

Menu **Raport** ma dwie wersje raportu:

- **Podsumowanie** – kafelki (kafelek „Serwery” liczy wszystkie serwery z listy, także jeszcze nieskanowane), wszystkie aktywne problemy, stan wszystkich serwerów z listy (bez danych – „Nie skanowano”), niedostępne serwery z przyczyną, hosty i maszyny Hyper-V wymagające uwagi oraz, dla każdego serwera, tylko wiersze oznaczone jako problem. Nadaje się do przesłania dalej.
- **Pełny** – dodatkowo wszystkie sekcje każdego serwera, wczytywane kolejno z migawek (do 500 wierszy na sekcję). Przy ponad 60 serwerach program pyta o potwierdzenie, bo plik może mieć kilkadziesiąt MB.

Menu ma też pozycje **Raport infrastruktury Hyper-V (HTML)** ([szczegóły](#raport-infrastruktury-hyper-v)), **Inwentaryzacja sprzętu (CSV)** ([szczegóły](#sprzęt-i-inwentaryzacja)) i **Otwórz folder raportów**. Raport zapisuje się w folderze `Reports` jako `Przeglad_serwerow_RRRRMMDD_GGMM.html` (wersja pełna z dopiskiem `_pelny`) i otwiera w przeglądarce. Wygląd dopasowuje się do jasnego lub ciemnego motywu systemu, a raport nadaje się do druku (wydruk zawsze w jasnych kolorach). Raport powstaje strumieniowo, bez wczytywania wszystkich danych do pamięci naraz.

### Raport infrastruktury Hyper-V

**Raport → Raport infrastruktury Hyper-V (HTML)** tworzy zestawienie „Infrastruktura Hyper-V – zestawienie ról i zasobów”. To inwentaryzacja, a nie lista problemów – raport nie ma poziomów ważności. Zawiera:

- **nagłówek** – datę utworzenia, okres, z którego pochodzą dane, liczbę serwerów (z aktualnymi danymi, bez połączenia, nieskanowanych) i uwagi o danych niedostępnych albo starszych;
- **kafelki** – hosty Hyper-V i klastry, maszyny działające i wszystkie, vCPU działających maszyn względem wątków procesorów hostów, RAM przydzielony względem RAM hostów (z RAM startowym i maksymalnym przy pamięci dynamicznej), łączny rozmiar dysków VM, serwery poza Hyper-V (fizyczne, VMware, inne);
- **Role i usługi** – wiersz na rolę albo usługę (np. AD DS, DNS, DHCP, AD CS, IIS, serwer plików, RDS, WSUS, SQL Server, Exchange, Veeam) z kategorią, liczbą serwerów i listą serwerów z miejscem działania (host Hyper-V, „fizyczny”, „VMware”) oraz szczegółami: wersje i liczba instancji SQL Server, liczba witryn IIS, zakresów DHCP, stref DNS i udziałów serwera plików. Tabela obejmuje wszystkie serwery z listy, nie tylko maszyny Hyper-V;
- **Hosty i maszyny wirtualne** – zestawienie hostów, a potem klastry (suma klastra i węzły) i hosty autonomiczne. Każdy host ma kartę (sprzęt, procesory, RAM, system, klaster, uptime, data danych), przydział zasobów (vCPU : wątki, RAM przydzielony, startowy i maksymalny, dyski VM, maszyny działające) i tabelę maszyn: stan, serwer z listy (albo „spoza listy”, Linux, replika), system gościa, role i usługi gościa, vCPU, pamięć (przydzielona, startowa, zakres pamięci dynamicznej), dyski (liczba, rozmiar maksymalny, zajęte miejsce), adresy IP, generacja i wersja, uwagi (replikacja, od kiedy w obecnym stanie, checkpointy, maszyna poza rolami klastra);
- **Serwery poza Hyper-V** – serwery fizyczne (sprzęt) i maszyny VMware oraz innych platform (zasoby widziane w systemie gościa) z systemem i rolami, a osobno maszyny Hyper-V, których hosta nie ma na liście albo nie ma jego danych;
- **Serwery bez danych lub bez połączenia** (stan, przyczyna, data ostatnich danych, ostatnio znane role) i **maszyny z Linuksem** (nie są skanowane).

Maszyna zgłoszona przez kilka węzłów klastra (skany węzłów z różnych chwil, migracja w trakcie skanu) jest liczona raz – z najświeższych danych. Tak samo maszyna z migawki hosta bez połączenia, która jest już w bieżących danych innego hosta (np. przeniesiona po awarii hosta) – raport podaje, dokąd została przeniesiona. Serwer wpisany na listę pod kilkoma nazwami (alias DNS, nazwa klastra, adres IP – ta sama nazwa komputera) jest w zestawieniu hostów, ról i serwerów raz, pod pierwszą nazwą z listy; raport podaje to w uwagach. Repliki Hyper-V Replica są w tabeli hosta, ale – jak w liczniku maszyn hosta – nie liczą się do liczby maszyn, vCPU i RAM; ich dyski liczą się do zajętego miejsca. Host bez połączenia ma maszyny z ostatniej udanej migawki (program odczytuje z niej tylko sekcje Hyper-V, bez parsowania całego pliku). Host, w którego skanie pominięto sekcję **Hyper-V: maszyny** albo nie udało się jej zebrać (także host bez połączenia, gdy tak było w jego ostatniej udanej migawce), nie ma listy maszyn i nie liczy się do sum – raport podaje to w uwagach. Gdy pominięto sekcję dysków maszyn, liczba dysków jest „nieznana”, a nie 0.

Role pochodzą z pola **RoleKeys** sekcji **System**: nazw technicznych wybranych ról, usług ról i funkcji Windows (np. `AD-Domain-Services`, `ADCS-Cert-Authority`, `Web-Server`, `FS-FileServer`, `RDS-RD-Server`, `Failover-Clustering`), niezależnych od języka systemu. Aplikacje pochodzą z pola **AppServices** (`klucz|instancja|stan`), rozpoznawanego po nazwach usług: SQL Server (silnik, Agent, Reporting, Analysis i Integration Services), Power BI Report Server, Exchange, SharePoint, Veeam Backup & Replication i Veeam Agent, Configuration Manager (serwer lokacji), Operations Manager (serwer zarządzania), Oracle, MySQL, MariaDB, PostgreSQL, MongoDB, Apache, Tomcat, nginx, Docker, Citrix (VDA, Delivery Controller), Zabbix Agent i Microsoft Entra Connect. Oprogramowanie antywirusowe i EDR nie jest rozpoznawane. Aplikacja z usługą wyłączoną (typ uruchomienia „Wyłączony”) to oprogramowanie zainstalowane, ale nieużywane – nie jest pokazywana ani liczona (także instancja SQL Server z wyłączoną usługą); usługa zatrzymana o innym typie uruchomienia ma dopisek „usługa zatrzymana”. Oba pola zbiera kolektor od tej wersji programu. Do najbliższego skanu serwera role są ustalane z nazw wyświetlanych ról (pole „Zainstalowane role”, angielskie i polskie nazwy Windows Server) i oznaczone w raporcie gwiazdką, a z aplikacji widać tylko SQL Server (z sekcji ról aplikacyjnych). Serwer plików jest pokazywany tylko przy udziałach innych niż systemowe, ukryte i drukarki (`NETLOGON`, `SYSVOL`, `CertEnroll`, udziały WSUS i Configuration Manager, udziały z `$`, udostępnione drukarki) – usługa roli Serwer plików instaluje się sama przy pierwszym udostępnieniu folderu. Serwer bez połączenia ma role z ostatniej udanej migawki, bez szczegółów.

Raport powstaje z danych w pamięci programu (bez wczytywania pełnych migawek), w kilka sekund także przy kilkuset serwerach. Zapisuje się w folderze `Reports` jako `Infrastruktura_HyperV_RRRRMMDD_GGMM.html` i otwiera w przeglądarce. Jest samodzielnym plikiem bez zasobów z sieci i nadaje się do druku.

## Dziennik operacji i dziennik dostępności

**Dziennik operacji** (przycisk **Dziennik** na pasku stanu albo **Ctrl+L**) to panel na dole okna z przebiegiem pracy programu: start i koniec skanów, wynik każdego serwera (z czasem skanu i najwolniejszymi sekcjami), przyczyny niedostępności, ponowne próby, zmiany ustawień, wyciszenia, błędy. Filtr pokazuje wszystko, tylko ostrzeżenia i błędy albo tylko błędy. Przy ukrytym panelu licznik na przycisku pokazuje liczbę nowych ostrzeżeń i błędów. Panel przewinięty wyżej (do starszych wpisów) nie przeskakuje na koniec przy nowych wpisach. Wpisy można skopiować, a przyciskami obok otworzyć plik dziennika albo folder `Logs`. Dziennik zapisuje się do pliku `Logs\ServerReview_RRRRMMDD.log` (jeden plik na dzień).

**Dziennik dostępności** to plik `Logs\Availability_RRRRMM.csv` (jeden na miesiąc, separator `;`, otwiera się w Excelu). Każdy wynik skanu każdego serwera to jeden wiersz:

| Kolumna | Zawartość |
|---|---|
| Czas | data i godzina wyniku |
| Serwer | nazwa z listy |
| Status | `OK`, `Brak połączenia`, `Błąd zbierania danych` albo `Limit czasu` |
| CzasSkanu | czas skanu serwera [s] |
| Krytyczne, Ostrzezenia | liczba problemów po udanym skanie |
| Rodzaj | rodzaj niedostępności, np. `Offline`, `Firewall`, `WinRM`, `Dns`, `Auth`, `Kerberos` |
| Szczegoly | przyczyna po polsku |

Na tej podstawie tabela stanu serwerów pokazuje dostępność z ostatnich 30 dni i datę ostatniego udanego skanu, a szczegóły serwera – historię skanów (na czerwono tylko bieżąca seria niepowodzeń; wcześniejsze, po których był udany skan, są informacją). Te widoki odświeżają się po każdym skanie i wczytaniu wyników, także w długo otwartym oknie. Plik dostępności można trzymać otwarty w Excelu – wpisy, których nie dało się zapisać, są dopisywane później (z jednym ostrzeżeniem w dzienniku operacji). Obydwa dzienniki są przechowywane przez 90 dni (ustawienie „Przechowuj dziennik operacji i dostępności”).

## Blokada programu (PIN)

Blokada chroni otwarty program przed osobą postronną przy odblokowanej stacji (np. gdy administrator odejdzie od biurka z otwartym programem i poświadczeniami do serwerów).

- **Ustawienie PIN-u:** **Ustawienia → Ustaw PIN…** (4–8 cyfr). Zmiana i usunięcie PIN-u wymagają podania obecnego. W `settings.json` zapisuje się tylko sól i skrót PBKDF2, nigdy sam PIN.
- **Blokowanie:** przycisk z kłódką na górze okna, **Ctrl+Shift+L** albo automatycznie po bezczynności (domyślnie 10 minut, `0` wyłącza). Przy uruchomieniu programu PIN jest wymagany, jeśli zaznaczono „Wymagaj PIN-u przy uruchomieniu programu”.
- **W czasie blokady** zawartość okien programu jest ukryta, ale skan w tle trwa dalej. PIN wpisuje się klawiaturą (także numeryczną) albo przyciskami na ekranie.
- **Błędny PIN:** na ekranie blokady po 5 nieudanych próbach wpisywanie jest wstrzymane na 30 sekund (bez limitu cykli). Przy uruchomieniu programu 5 błędnych prób kończy program bez otwierania okna.
- **Zamknięcie bez PIN-u:** przycisk **Zakończ awaryjnie** na ekranie blokady, potwierdzony drugim kliknięciem w ciągu 10 sekund. Program się wtedy zamyka, a dane zostają na dysku.

Bez ustawionego PIN-u blokada jest wyłączona, a przycisk z kłódką ukryty. Skan bez okna (`-Scan`) nie wymaga PIN-u. Blokada nie chroni przed administratorem komputera – skrypt i pliki danych to zwykłe pliki.

## Ustawienia

Przycisk ⚙ otwiera okno ustawień (mieści się w obszarze roboczym ekranu, więc „Zapisz” nie chowa się pod paskiem zadań). Zmiany zapisują się w pliku `settings.json` obok skryptu i nadpisują wartości domyślne z bloku `$Config` na początku skryptu. Przycisk „Przywróć domyślne” wraca do tych wartości, a „Folder danych” otwiera folder programu. Wartość spoza zakresu w `settings.json` (np. po ręcznej edycji) jest pomijana i obowiązuje wartość domyślna. Po zapisaniu zmienionych progów wyniki są analizowane ponownie, bez nowego skanu – od razu albo, jeśli trwa skan, zaraz po jego zakończeniu.

**Zakres skanu.** Odznaczone sekcje nie są zbierane ani porównywane, co skraca skan. Liczba pomijanych sekcji wyświetla się przy zębatce. Sekcja **Czas zbierania sekcji** w szczegółach serwera pokazuje, które sekcje trwają najdłużej.

**Skan**

| Ustawienie | Domyślnie |
|---|---|
| Zakres zdarzeń [dni] | 7 |
| Limit pobieranych zdarzeń (osobno dla każdego dziennika i rodzaju) | 3000 |
| Uwzględniaj ostrzeżenia z dzienników System/Application (dużo szumu) | nie |
| Ile serwerów skanować równolegle | 25 |
| Limit czasu jednego serwera [s] | 300 |
| Limit nawiązania połączenia WinRM [s] | 30 |
| Limit czasu całego skanu [s] | 3600 |
| Szybki test portu WinRM 5985 przed skanem (wyłączone serwery są rozpoznawane w kilka sekund) | tak |
| Po skanie ponów raz serwery z błędem, który może być chwilowy (restart, przeciążony WinRM) | tak |

Osiągnięcie limitu pobieranych zdarzeń (także dla zmian kont i grup, instalacji usług i zadań w dzienniku Security) jest zgłaszane w dzienniku operacji, a dopisek przy nieudanych logowaniach podaje datę, od której dane są pełne. Dopisek pochodzi z migawki, więc zmiana limitu nie zmienia oceny starszych skanów. Zdarzenia dyskowe (tylko błędy i ostrzeżenia) mają limit co najmniej 1000.

**Progi: system i dyski**

| Ustawienie | Domyślnie |
|---|---|
| Dysk: ostrzeżenie poniżej [% wolnego] | 20 |
| Dysk: krytyczne poniżej [% wolnego] | 10 |
| Prognoza dysku: ostrzeżenie, gdy spadnie poniżej progu krytycznego w ciągu [dni] | 30 |
| Prognoza dysku: krytyczne, gdy zapełni się w ciągu [dni] | 7 |
| Dysk: krytyczne tylko, gdy wolnego jest też mniej niż [GB] (duże wolumeny; 0 = bez warunku) | 0 |
| RAM: ostrzeżenie od [%] | 90 |
| Pamięć wirtualna (commit): ostrzeżenie od [%] | 90 |
| Uptime: ostrzeżenie powyżej [dni] | 45 |
| Aktualizacje: ostrzeżenie po [dniach] | 45 |
| Koniec wsparcia systemu: uprzedzaj [dni] wcześniej | 365 |
| Różnica czasu: ostrzeżenie od [s] | 60 |
| Różnica czasu: krytyczne od [s] | 300 |
| Zużycie SSD: ostrzeżenie od [%] | 90 |
| Ponowienia/resety I/O dysku: ostrzeżenie od [liczba] | 10 |
| BSOD: krytyczne od [liczba w okresie] | 2 |
| Kopia zapasowa: ostrzeżenie, gdy ostatnia udana starsza niż [dni] | 2 |
| Kopia zapasowa: krytyczne, gdy ostatnia udana starsza niż [dni] | 7 |

**Progi: role (SQL, DHCP)**

| Ustawienie | Domyślnie |
|---|---|
| SQL: baza w modelu FULL bez kopii dziennika – ostrzeżenie po [godzinach] | 24 |
| DHCP: zajętość zakresu – ostrzeżenie od [%] | 85 |
| DHCP: zajętość zakresu – krytyczne od [%] | 95 |

**Progi: bezpieczeństwo**

| Ustawienie | Domyślnie |
|---|---|
| Certyfikaty: ostrzeżenie na [dni] przed wygaśnięciem | 30 |
| Nieudane logowania: ostrzeżenie od [liczba] prób jednego konta z jednego źródła | 25 |
| Nowe oprogramowanie: z ostatnich [dni] | 14 |

**Hyper-V**

| Ustawienie | Domyślnie |
|---|---|
| Checkpoint: ostrzeżenie po [dniach] | 7 |
| Host: RAM przydzielony działającym maszynom – ostrzeżenie od [% RAM hosta] | 90 |
| Host: vCPU działających maszyn na procesor logiczny – ostrzeżenie powyżej | 6 |
| Host: ostrzeżenie, gdy wolnej pamięci zostaje mniej niż [GB] (zamiast progu RAM %) | 8 |
| Maszyna wyłączona dłużej niż [dni] = prawdopodobnie wycofana (informacja zamiast ostrzeżenia) | 30 |

**Weryfikacja stanu** (RAM, pamięć wirtualna, progi dysku, różnica czasu i wolna pamięć hosta Hyper-V – z grup powyżej, lista pomijanych usług – z grupy Listy)

| Ustawienie | Domyślnie |
|---|---|
| Błędy (System + Application) w ostatniej godzinie – ostrzeżenie od [liczba] | 10 |
| Błędy w ostatnich 24 h – ostrzeżenie od [liczba] | 100 |
| Ostrzeżenia w ostatnich 24 h – ostrzeżenie od [liczba] | 500 |
| CPU (średnia z 3 pomiarów) – ostrzeżenie od [%] | 90 |
| Certyfikaty komputera – ostrzeżenie na [dni] przed wygaśnięciem | 14 |
| Limit odczytywanych zdarzeń z 24 h (osobno System i Application) | 5000 |
| Limit czasu sprawdzenia jednego serwera [s] (co najmniej limit połączenia WinRM + 30 s) | 60 |
| Sprawdzaj wszystkie serwery automatycznie co [min] (0 = wyłączone; także pole „Auto co” w widoku) | 0 |

**Diagnostyka i Active Directory**

| Ustawienie | Domyślnie |
|---|---|
| Diagnoza niedostępności: limit próby DNS/ping/portu [ms] | 2000 |
| Diagnoza niedostępności: sprawdzane porty TCP (jeden na linię) | 5985, 5986, 135, 445, 3389 |
| „Pobierz z AD”: jednostka organizacyjna (DN), puste = cała domena | (puste – cała domena) |
| „Pobierz z AD”: pomijaj konta nieaktywne dłużej niż [dni] (min. 14 – AD odświeża datę logowania komputera co 9–14 dni) | 60 |

**Dane, dziennik i blokada**

| Ustawienie | Domyślnie |
|---|---|
| Ile migawek (skanów) każdego serwera przechowywać (min. 2 – poprzedni skan to podstawa sekcji Zmiany) | 30 |
| Kompresuj migawki (.json.gz – ok. 10x mniej miejsca) | tak |
| Przechowuj dziennik operacji i dostępności [dni] | 90 |
| Uruchomiony bez uprawnień administratora – proponuj ponowne uruchomienie jako administrator (potwierdzenie UAC) | tak |
| Blokada programu po bezczynności [min] (0 = wyłączona; wymaga PIN-u) | 10 |

**Podatności (CVE)**

| Ustawienie | Domyślnie |
|---|---|
| Sprawdzaj brakujące poprawki Windows (CVE) – stacja pobiera dane Microsoft i katalog CISA KEV | tak |
| Dane CVE z ostatnich [miesięcy] | 12 |
| Pobieraj dane CVE ponownie po [godzinach] | 24 |
| Serwer proxy dla pobierania danych CVE (puste = ustawienia systemowe) | (puste) |

**Powiadomienia (skan bez okna)**

| Ustawienie | Domyślnie |
|---|---|
| Powiadamiaj tylko o nowych problemach (bez powtarzania tych samych po każdym skanie) | tak |
| Powiadamiaj także o ostrzeżeniach (domyślnie tylko problemy krytyczne) | nie |
| Serwer SMTP | (puste – bez e-maila) |
| Port SMTP | 25 |
| SMTP: szyfrowanie (STARTTLS) | nie |
| Nadawca | (puste) |
| Odbiorcy (jeden adres na linię) | (puste) |
| Dołącz raport HTML do wiadomości | tak |
| Webhook | (puste – bez webhooka) |
| Webhook Microsoft Teams (Workflows – karta adaptacyjna) zamiast formatu Slack | nie |

**Listy**

| Ustawienie | Domyślnie |
|---|---|
| Foldery sprawdzane na serwerach (jeden na linię, zmienne środowiskowe dozwolone) | `C:\Temp`, `C:\Windows\Temp`, `C:\Users\Public\Downloads`, `C:\Install`, `C:\Scripts` |
| Usługi automatyczne, których zatrzymanie jest OK (jedna na linię, wildcardy `*`) | lista usług systemowych (obsługuje wildcardy `*`) |
| Porty wrażliwe dla sekcji Ekspozycja (jeden na linię) | 21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986 |
| Subskrypcje WMI traktowane jako systemowe (jedna na linię) | subskrypcje obecne w czystym systemie |

Pole „Zdarzenia z ostatnich … dni” w głównym oknie zmienia zakres tylko dla bieżącego skanu.

Wymagane podkategorie polityki audytu (`AuditRequired`) i daty końca wsparcia systemów (`OsSupportEnd`) nie mają pól w oknie ustawień. Zmienia się je bezpośrednio w bloku `$Config` w skrypcie.

## Pliki programu

Program trzyma wszystkie dane w folderze, w którym leży skrypt:

```text
ServerReview.ps1
servers.txt                                       lista serwerów
servers_<nazwa>.txt                               zmieniona lista z pliku -ServerListFile spoza .txt (np. CSV)
settings.json                                     ustawienia, wyciszenia, stan okna, skrót PIN-u
settings.json.bak                                 poprzednia wersja ustawień
Snapshots\RRRRMMDD_GGMMSS\<serwer>.json.gz        migawki skanów (skompresowane)
Snapshots\RRRRMMDD_GGMMSS\<serwer>.offline.json   nieudana próba: błąd i wynik diagnozy
Reports\Przeglad_serwerow_RRRRMMDD_GGMM.html      raporty HTML
Reports\Infrastruktura_HyperV_RRRRMMDD_GGMM.html  raport infrastruktury Hyper-V (role i zasoby)
Reports\Inwentaryzacja_sprzetu_RRRRMMDD_GGMM.csv  inwentaryzacja sprzętu (domyślny folder zapisu)
Reports\Weryfikacja_stanu_RRRRMMDD_GGMM.html      raport HTML weryfikacji stanu
Logs\ServerReview_RRRRMMDD.log                    dziennik operacji
Logs\Availability_RRRRMM.csv                      dziennik dostępności
Cache\cve_*.json.gz                               dane CVE pobrane przez stację (Microsoft, CISA KEV)
Cache\notify_state.json                           problemy z ostatniego powiadomienia (e-mail, webhook)
Cache\health_last.json                            ostatni wynik weryfikacji stanu każdego serwera
```

Jeśli skrypt uruchomiono bez pliku (np. wklejony do konsoli), zamiast folderu skryptu używany jest `%USERPROFILE%\Documents\ServerReview`. Jeśli folder skryptu jest tylko do odczytu (np. udział sieciowy), dane trafiają do `%LOCALAPPDATA%\ServerReview`, a lista serwerów i ustawienia są tam kopiowane przy pierwszym uruchomieniu.

Dla każdego serwera przechowywanych jest domyślnie 30 ostatnich migawek (znaczniki nieudanych prób też się liczą). Starsze są usuwane po skanie, ale ostatnia udana migawka zostaje zawsze – długo niedostępny serwer nie traci ostatnich znanych danych. Puste foldery starych skanów znikają. Migawkami są tylko foldery `RRRRMMDD_GGMMSS` (i `RRRRMMDD_GGMMSS_2`, `_3`…) – własne podfoldery w `Snapshots` (np. archiwum, kopie) są pomijane i nie podlegają porządkom. Migawki z poprzednich wersji programu (`.json`) są nadal odczytywane.

Migawki i ustawienia zapisują się przez plik tymczasowy, więc przerwany zapis nie psuje danych; po błędzie zapisu (np. pełny dysk) plik `.tmp` jest usuwany. Poprzednia wersja ustawień zostaje jako `settings.json.bak`. Gdy `settings.json` jest nieczytelny (np. błąd po ręcznej edycji), program zachowuje go jako `settings.json.bad_<data>`, wczytuje `settings.json.bak` i pokazuje komunikat przy starcie.

Migawki zawierają listy administratorów, udziały, otwarte porty i słabości konfiguracji serwerów. Gdy folder danych mogą czytać zwykli użytkownicy (np. Wszyscy, Użytkownicy uwierzytelnieni, Użytkownicy, Użytkownicy domeny), program ostrzega o tym w dzienniku operacji – ogranicz uprawnienia folderu do administratorów i konta zadania skanu bez okna.

## Duże środowiska

Program jest przygotowany na kilkaset serwerów i kilkadziesiąt hostów Hyper-V:

- każdy serwer to osobne zadanie w puli wątków, z własnym limitem czasu liczonym od chwili, gdy jego skan faktycznie ruszył – serwery z końca kolejki nie są oznaczane jako niedostępne tylko dlatego, że czekały;
- hosty Hyper-V i serwery, które ostatnio skanowały się najdłużej, idą na początek kolejki, żeby nie wydłużać końcówki skanu;
- odbiór wyników, zapis migawek, parsowanie i diagnoza niedostępności odbywają się w tle; okno odświeża się co ok. 1,5 s (przy dużej flocie rzadziej – odstęp rośnie z kosztem odświeżenia) i pozostaje responsywne;
- diagnoza połączenia na żądanie i pobieranie danych CVE mają osobną, małą pulę wątków (do 8), więc nie czekają w kolejce za trwającym skanem;
- weryfikacja stanu ma własną pulę wątków (tyle, ile skan równolegle, najwyżej 50) i kilka sekund na serwer – kilkaset serwerów sprawdza w kilka minut, także w trakcie skanu;
- kolektor czyta zdarzenia bez formatowania treści każdego rekordu i ogranicza liczbę zapytań o usługi, porty nasłuchujące i adresację kart sieciowych;
- pliki w sprawdzanych folderach są liczone strumieniowo, więc limit 20 000 plików chroni pamięć także przy płaskim katalogu z milionem plików (podsumowanie informuje o niepoliczonych podfolderach głębszych niż 3 poziomy); przy ponad 20 000 włączonych reguł przychodzących zapory (rozrost reguł na hostach RDS) sekcja Ekspozycja jest pomijana z komunikatem, zamiast przekraczać limit czasu skanu;
- migawki są kompresowane (ok. 10 razy mniej miejsca), a w pamięci trzymane są tylko dane potrzebne do list i raportu podsumowującego – pełne dane serwera wczytują się z dysku przy otwarciu jego szczegółów;
- wyniki z dysku wczytują się przy starcie równolegle, a indeks migawek powstaje w jednym przejściu po folderach;
- liczba równoległych połączeń, limity czasu i liczba przechowywanych migawek są w Ustawieniach.

Przy ok. 400 serwerach rozsądne wartości to 25–50 równoległych skanów i limit jednego serwera 300 s. Jeśli serwery z dużymi dziennikami zdarzeń skanują się długo, sekcja **Czas zbierania sekcji** pokaże, co warto wyłączyć albo ograniczyć.

## Rozwiązywanie problemów

- **Brak połączenia z serwerem.** Otwórz sekcję **Diagnoza połączenia** – przyczyna i zalecenie są tam wypisane. Najczęstsze przypadki:
  - *Serwer nie odpowiada w sieci* – wyłączony, odłączony albo całkowicie odfiltrowany; dla maszyny wirtualnej sprawdź stan na hoście.
  - *Port 5985 zamknięty* – usługa WinRM zatrzymana albo brak listenera: `Enable-PSRemoting -Force` na serwerze.
  - *Port 5985 blokowany* – reguła zapory „Windows Remote Management (HTTP-In)” wyłączona albo ograniczona do podsieci lokalnej (np. karta sieciowa w profilu Publicznym), albo zapora sieciowa między stacją a serwerem.
  - *Kerberos 0x80090322* – zduplikowany SPN `HTTP/<serwer>`, alias DNS albo nieaktualny rekord DNS; diagnoza pokazuje konto, na którym jest SPN.
  - *DNS: kilka adresów (TCP 5985)* – WinRM odpowiada pod innym adresem niż pierwszy z DNS: usuń nieaktualny rekord A albo wyłącz rejestrację w DNS na karcie zaplecza (kopie, iSCSI, migracja), potem `ipconfig /flushdns` na stacji.
  - *Odmowa dostępu* – konto nie jest administratorem lokalnym serwera.
- **Serwer dodany po adresie IP albo spoza domeny.** WinRM wymaga wtedy wpisu w TrustedHosts na stacji i podania konta przyciskiem z nazwą konta (diagnoza podaje gotowe polecenie z adresem albo nazwą serwera):

  ```powershell
  Set-Item WSMan:\localhost\Client\TrustedHosts -Value 10.0.0.5 -Concatenate
  ```

- **„Przekroczono limit czasu jednego serwera”.** Zwiększ limit w Ustawieniach albo odznacz najwolniejsze sekcje (sekcja **Czas zbierania sekcji** pokazuje, które to są). Do czasu następnego udanego skanu widoczne są poprzednie dane serwera.
- **„Kolektor przerwał pracę” / „kolektor nie kompiluje się”.** Serwer odpowiada, ale skrypt zbierający dane zakończył się błędem. Treść błędu (z numerem linii i wersją PowerShell serwera) jest w diagnozie i w dzienniku operacji. Na serwerze z PowerShell 2.0 błąd brzmi „PowerShell 2.0 na serwerze jest za stary…” – zainstaluj WMF 5.1.
- **„Proces WinRM przerwał pracę”.** Najczęściej limit pamięci powłoki WinRM na serwerze: `winrm set winrm/config/winrs @{MaxMemoryPerShellMB="2048"}` albo odznacz duże sekcje.
- **Brak zdarzeń bezpieczeństwa.** Konto musi mieć uprawnienia administratora na serwerze – bez dostępu do dziennika Security/System sekcja kończy się błędem „Nie udało się zebrać: …”. Gdy jest pusta bez błędu, zajrzyj do sekcji **Polityka audytu** – pokazuje, których zdarzeń system w ogóle nie rejestruje.
- **Brak danych klastra na węźle.** Błąd „brak modułu PowerShell FailoverClusters na węźle” oznacza, że trzeba doinstalować moduł: `Install-WindowsFeature RSAT-Clustering-PowerShell`. Węzeł z zatrzymaną usługą klastra (ClusSvc) też jest zgłaszany w błędach. Taki węzeł nie reprezentuje klastra – stan klastra pochodzi wtedy z innego przeskanowanego węzła.
- **Sekcja Ekspozycja pominięta („… włączonych reguł przychodzących zapory”).** Na serwerze jest ponad 20 000 reguł zapory – zwykle rozrost reguł na hostach RDS (wskazówka: `DeleteUserAppContainersOnLogoff`). Rozrost spowalnia też logowanie.
- **Puste ikony w oknach.** Stacja nie ma fontu Segoe MDL2 Assets / Segoe Fluent Icons (system starszy niż Windows 10 / Server 2016) – zobacz [Wymagania](#wymagania).
- **Ustawienia wróciły do poprzedniej wersji.** Plik `settings.json` był nieczytelny (np. błąd po ręcznej edycji); program zachował go jako `settings.json.bad_<data>` i wczytał `settings.json.bak`. Sprawdź ustawienia i wyciszenia.
- **Ostrzeżenie „Nie udało się zebrać: …”.** Jedno sprawdzenie nie zadziałało na danym serwerze, np. brak modułu w starszym systemie. Treść podaje nazwę sprawdzenia, komunikat i typ wyjątku, a pozostałe sprawdzenia wykonują się dalej. „Błąd połączenia” program zgłasza tylko wtedy, gdy WinRM nie zestawi sesji albo ją zerwie; błąd zgłoszony na serwerze (np. przez moduł PowerShell) nie oznacza serwera jako niedostępnego.
- **Brak pliku lokalizacji modułu na serwerze** (np. `Cannot find the Windows PowerShell data file 'SmbLocalization.psd1' in directory '…\pl-PL\'`). Dotyczy serwerów, na których moduł ma tylko tłumaczenie en-US. Udziały i konfigurację SMB program czyta przez CIM (`root\Microsoft\Windows\SMB`), bez modułu SmbShare, więc ten błąd nie wpływa na skan.
- **Coś poszło nie tak.** Zajrzyj do dziennika operacji (Ctrl+L) – błędy programu i serwerów są tam opisane, także w pliku `Logs\ServerReview_RRRRMMDD.log`.
- **Popsute polskie znaki po edycji skryptu.** Zapisuj plik jako UTF-8 z BOM, bo Windows PowerShell 5.1 bez BOM odczytuje go w złym kodowaniu.

### Czy program coś zmienia na serwerach?

Nie, tylko odczytuje dane (weryfikacja stanu niczego na serwerach nie zapisuje). Jedyne zapisy to pliki tymczasowe w folderze `%TEMP%` serwera, usuwane zaraz po odczytaniu: wynik `auditpol /backup` oraz – tylko na kontrolerach domeny – wynik `secedit /export` z obowiązującymi zasadami haseł. Kontrole Active Directory tylko czytają katalog i nie odczytują haseł ani atrybutów poufnych (LAPS, BitLocker).

Kolektor i skrypt weryfikacji stanu nie zawierają treści, które PowerShell uznaje za podejrzane, więc skan i weryfikacja nie zostawiają na serwerach ostrzeżeń 4104 ani alarmów SIEM.

## Licencja

Copyright (c) 2026 Borys Kaleta. **Wszelkie prawa zastrzeżone** - [licencja zastrzeżona](LICENSE).

Używanie, kopiowanie, modyfikowanie i rozpowszechnianie programu (w całości lub w części) wymaga uprzedniej zgody autora. Publiczna dostępność kodu nie oznacza zgody na korzystanie z niego.
