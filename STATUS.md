# NPS 0.1.0-1 · stan na 31 grudnia 2026

**Działa na fixture** — tak, z rzeczywistym CLI. Kandydat do prób laboratoryjnych przeszedł też testy kontenerowe. **Sprawdzone na VM** — brak prób na docelowych VM. **Gotowe do wydania** — nie. Kod jest udostępniany do przeglądu na [licencji Apache-2.0](LICENSE). Pakiety pozostają niepodpisane. [Lista kontrolna wydania](docs/RELEASE.md) wskazuje brakujące próby.

**Następny krok** — rozpocząć [odbiór NPS-005 i NPS-006](docs/VM.md) na jednorazowej AlmaLinux 8 x86_64 z systemd, SELinux enforcing i Plesk Obsidian 18.0.70 lub nowszym. Najpierw migawka i instalacja ZIP bez agenta. Następnie RPM, ACL użytkownika PHP, role, próbka i przejście N → N+1. Nie zmieniać ustawień zabezpieczeń, aby uzyskać wynik pozytywny.

## Środowisko testowe

- Linux amd64, Go 1.27.5, Python 3.11 i PHP CLI 8.2.37. Wersje modułów określają `go.mod` i `go.sum`. Obraz bazowy ma przypięty skrót.
- Dane syntetyczne, efemeryczne poświadczenia i lokalne transporty testowe. Uzupełniające próby wykonano w WSL Ubuntu 24.04 i Node 24.18.0. Zestaw referencyjny przed implementacją obejmował 8 testów, 13 scenariuszy i 2 kontrole makiety.
- Informacje o budowie i testach dotyczą wyłącznie określonej wersji laboratoryjnej. Zobacz [procedurę odbioru](docs/ACCEPTANCE.md).

## Etapy, zależności i dowody

| Zakres | Zależności i warunek odbioru | Co działa lokalnie | Co pozostaje |
|---|---|---|---|
| NPS-001 P0 | Zestaw narzędzi, build, demo, CI | Monorepo Go, Makefile, [kontener](buildenv.Dockerfile), [CI](.github/workflows/verify.yml), 4 binaria. [Procedura budowy](docs/RUN.md). | Wynik konkretnej rewizji sprawdź w [GitHub Actions](https://github.com/nerdrip/na-pohybel-skurwysynom/actions/workflows/verify.yml). |
| NPS-002 P0 | 001, replay v1 | 13/13 z prawdziwym npsctl. Ścisłe wejście, deduplikacja, czas i porządek, granice okien, PID reuse, IPv4/IPv6. | Sprawdzić rozjazd czasu i realny DST na hostach docelowych. |
| NPS-003 P0 | 002, trwały odbiór i sprawność | SSH, PAM, plik lub journal, [inotify i FIM](docs/INOTIFY.md), [audyt](docs/AUDIT.md), miejsce i inode, procfs, WAL, transakcja incydentu i kursora, migracja, retencja, limity, awaryjna projekcja. | Działające usługi journald, auditd i ACL na VM. Brak niezależnej atestacji pierwszego wzorca i kompletnego mapowania plików na pakiety. |
| NPS-004 P0 | 003, CLI i transport | Diagnoza, lista i szczegóły, ack i stany, eksport, outbox, ponowienie. Syslog w kontenerach. SMTP/TLS i podpisany HTTPS na loopback z próbami błędów. | Brak prób na rzeczywistych dostawcach. Rozbudowane kalendarze tras i zastępstwa pozostają do wdrożenia. |
| NPS-005 P0 | 004, panel administratora | [ZIP i widoki PL/EN](docs/PANEL-TESTS.md), spójna projekcja Go → PHP, kontrola sesji i czasu, odmowa metod zapisu. Brak kanału poleceń, brak danych demo bez agenta. | Instalacja i aktualizacja w prawdziwym Plesku, OK dla admina i odmowy dla innych ról w rzeczywistej sesji. Akcje pozostają w CLI. |
| NPS-006 P0 | 005, RPM EL8 i ACL | Pakiety, konto nps, jednostki, test cyklu RPM w kontenerze AlmaLinux 8.10, szablon ACL w osobnym tymczasowym drzewie. | Pełny odbiór P0 z SELinux i systemd jako PID 1 na VM. |
| NPS-007 P1 | 003, drugi odbiornik | [Hub](docs/HUB-RUN.md), parowanie poza panelem, mTLS z rotacją i unieważnieniem, trwały odbiór, kolejka i heartbeat. Testy 179/180 s, retransmisja, utrata ACK i restart. | Dwie niezależne VM, awaria sieci i stały nadzór nad Hubem. Odrębna instancja na klienta, ręczna retencja. Stan źródła w heartbeat dotyczy SSH. |
| NPS-008 P1 | 005, zaufany wydawca | [Tryby manual, catalog i private](docs/UPDATE-RUN.md), automatyczny timer stable po konfiguracji, domyślnie wyłączony, dwie weryfikacje TUF, lokalne klucze testowe, ochrona wersji, ZIP, awaria i wyższa poprawka, aktywacja danych reguł. | Akceptacja katalogowa lub podpisane repo, prawdziwa aktualizacja i usunięcie rozszerzenia, sprawdzenie wykluczenia równoległej operacji panelu. |
| NPS-009 P1 | 007, zgoda, izolacja, limit | AI domyślnie wyłączone. Podgląd, ograniczone pola, ścisły schemat, transakcyjna rezerwacja, błędy API, raport PL/EN, szkic Abuse tylko z potwierdzeń. | Wyłącznie atrapa API, bez kosztów. Analiza wywoływana z CLI, limity wspólne w ramach jednej chronionej księgi. Przed aktywacją próba wersji modelu, ceny, poświadczeń, praw i retencji. |
| NPS-010 P1 | 003, dodatkowe reguły | [CPU](docs/CPU.md), nasłuchy wildcard, aplikacje z pseudonimem zakresu, wyjątki z terminem dla CIDR i pliku, prywatny JSON, statyczny HTML i manifest. | Rejestr hostingu nie obejmuje wszystkich zdarzeń panelu i konfiguracji skutecznej. Eksport ma ograniczoną oś czasu. |
| NPS-011 P1 | 006, samodzielny Linux | RPM na AlmaLinux 9.9, DEB na Debianie 13 i Ubuntu 24.04, działanie bez Pleska i eBPF w kontenerach. | Natywne jądra, długie pomiary i próby na osobnych VM. |
| NPS-012 P1 | Wszystkie etapy, bramki wydania | Testy awarii, migracja, race, vet, skan sekretów, govulncheck, SBOM, pochodzenie, [bezpieczeństwo](SECURITY.md), [zmiany](CHANGELOG.md). | Niezależny audyt, przegląd licencji zależności, podpisy i odbiór infrastruktury. |
| NPS-013 P0 | 001, jeden katalog | 196/196 ID w CLI i panelu, 156 z możliwymi śladami, 40 ręcznych. Status, filtr i pokrycie oddzielone od obecności. Brak wywoływania znalezionych programów. | Potwierdzić dostęp do konkretnych źródeł na VM. |
| NPS-014 P1 | 013, źródła i kanały | 24 dekodery lub warianty metadanych. [Hosting](docs/HOSTING-IMPORT.md), WAF, kontenery, runtime, poczta, wyniki, kopie i SBOM. Prometheus jako textfile, ntfy i zewnętrzny puls na Hubie. Testy utraty, redakcji, błędów i deduplikacji. Porównano wszystkie 276 par wygenerowanych zdarzeń. | Nie wszystkie warianty mają natywny format. Backup Pleska wymaga eksportu operatora. Brak prób z licencjonowanymi usługami i pełnej macierzy konfliktów między dostawcami. |
| NPS-015 P2 | 014, importy i przekazywanie | [Wygenerowany backlog](docs/BACKLOG.md), 196 ID w 32 rodzinach, 60 z częściowym pokryciem, 136 planowanych. Importy specjalistyczne oraz [23 formaty wyjściowe](docs/EXPORTS.md). | Format pliku nie potwierdza dostawy ani zgodności z produktem. Dalsze pozycje według listy rodzin. |

**Pozostałe P2** — [sensor eBPF](sensors/ebpf/README.md) skompilowany z CO-RE i przetestowany na rekordach offline. Brak ładowania do jądra. Mapowanie cgroup i netns na alias operatora nie wymaga docker.sock. Hub porównuje godziny logowań, wspólne pseudonimy źródeł oraz zmiany obrazów w jednej organizacji. Opcjonalne aliasy wymagają odrębnego klucza. Dopasowanie obrazu nie potwierdza zmiany konkretnego pakietu. Eksport OTLP JSON jest lokalny. Walidator danych polityk nie uwierzytelnia recenzenta. Operator weryfikuje podpis i przeprowadza przegląd w swoim Git.

## Dodatkowe kontrole przed pierwszym wydaniem

- Na wszystkich czterech dystrybucjach wymuszono kolizję ze zwykłym kontem logowania `nps`. Instalator zatrzymał się przed rozpakowaniem. W osobnej próbie sprawdzono poprawną instalację, aktualizację i odinstalowanie.
- [Informacje licencyjne](THIRD_PARTY_NOTICES.txt) obejmują 50 oryginalnych dokumentów dla 20 modułów i środowiska Go. Generator porównuje dokładne bajty. Plik `copyright` w DEB zawiera całość także przy wykluczeniach dokumentacji w minimalnym Ubuntu.
- Cofnięcie zgody na Hub i pseudonimy floty oraz zmiana odbiorcy ntfy przeszły próby regresji. Przejściowa utrata łączności pozostawia kolejkę. Przy migracji próby ntfy bez tożsamości poprzedniego odbiorcy wymagają ręcznego przeglądu.
- [Narzędzie pomiarowe](docs/IDLE.md) przeszło autotest syntetyczny i krótki odczyt dwóch kontrolowanych procesów w kontenerze. Pełny pomiar agenta pozostaje do wykonania na VM.

## Wyniki scenariuszy odbioru

| Scenariusz | Wynik |
|---|---|
| 1. Instalacja i izolacja | Kontenery oraz stuby PHP przeszły. Sesje Pleska i brak dostępu klientów na realnej VM pozostają otwarte. |
| 2. Łańcuch zdarzeń | 0 s AUTH-01 high, potwierdzenie, +30 s FIM-01, +68 s PERSIST-01 i CORR-01 critical. Jedno ID sprawy i dwie dostawy. CLI i PHP widzą tę samą historię. |
| 3. Ponowienia | 1000 wpisów z dwóch źródeł, 999 duplikatów, dwie przesłanki pochodzenia. Utrata potwierdzenia po dostawie zachowuje ID. Granice AUTH-02 i rotacja sprawdzone syntetycznie. |
| 4. Źródła | Sprawdzono odmowę dostępu, niedostępność, zmianę procesu, zawieszenie, starą próbkę i powrót zapisu. Wnioskowanie o wznowieniu wykorzystuje mtime i stabilność pliku jako sygnały pośrednie. |
| 5. Rozłączenia | Zanik panelu nie blokuje samodzielnego agenta. Na loopback odtworzono kolejkę, brak kontaktu, ponowienie i unieważnienie. Fizyczne odcięcie hosta wymaga VM. |
| 6. Aktualizacja | Próby TUF i awarii z zastępczym CLI Pleska. Instalacja, zmiana rewizji 0 → 1 i usunięcie RPM i DEB przy zachowaniu historii. Obydwie rewizje służą do prób, brak wcześniejszego publicznego wydania. |
| 7. AI | Brak klucza i zgody, 429, błędy schematu, błędne dowody, treść wroga, jednoczesne rezerwacje i limit sprawdzone offline. Brak wykonania sugestii oraz wysyłki do Abuse. |

## Pomiary i granice

- Kontener z limitem 2 CPU i 4 GiB, dysk tymczasowy, zegar monotoniczny Go. `go run ./tests/load` zapisał 500 różnych syntetycznych alarmów high przy 100/s. Od planowanego czasu zdarzenia do zatwierdzenia p95 3,431 ms. Synchroniczna atrapa p95 4,302 ms i maksymalnie 5,819 ms. Pomiar omija czujnik, harmonogram asynchroniczny i rzeczywistą sieć.
- `go test -count=1 -v -run 'TestLoad|TestQuota' ./internal/store` zapisał 100 000 odmów w 100 transakcjach w 1,249 s w tym samym profilu. Osobna próba limitu 8 MiB zliczyła 512 pominiętych odmów i zachowała następną eskalację. Test wycofania wymusza błąd zapisu outbox. Fizyczna utrata zasilania i ENOSPC całego systemu plików nie były symulowane na VM.
- CPU i RSS przez 30 minut oraz koszty dla wielu subskrypcji nie zostały zmierzone. Widoczność NET-01 przy próbkowaniu obejmuje SYN_SENT i tylko potwierdzony proces w dostępnej przestrzeni. Przy braku uprawnień użytkownik może nie widzieć procesów innych kont. Szczegóły w [przewodniku](docs/RUN.md).
- Testy z generowaniem wejścia objęły SSH, ścieżki, replay, rekordy audytu, inotify, hosting, metadane ZIP, kopertę Huba i wynik AI. Sprawdzono odmowy i symlinki, przeterminowanie, błędne certyfikaty, CRLF, HTML i blokadę nieautoryzowanych tras. Nie daje to gwarancji kompletności audytu.
- Na realnych jądrach pozostają pełne próby DST i zegara, SELinux, bardzo szybkie rotacje, mapowanie procesów i netns, dysk, rzeczywiste ACL, limity zasobów oraz porównanie chronionych usług przed i po instalacji.

- Cofnięcie zegara w Warszawie sprawdzono na jawnych przesunięciach RFC 3339. Dwa poprawne logowania w powtórzonej godzinie mają odrębne ID. Stary syslog bez strefy otrzymuje adnotację o niejednoznaczności. Czas nieistniejący w dniu zmiany wiosennej został odrzucony.
- Test regresji WAF odtworzył utratę alarmu po wcześniejszej obserwacji o tym samym ID transakcji. Po poprawce obie kolejności zachowują oba wpisy, a powtórzenie zachowuje identyfikatory. Zgodne zgłoszenia obu czujników tej samej klasy nadal tworzą jedno zdarzenie. Sprawdzono także pojedynczy sygnał przerwy po utracie każdego przygotowanego eksportu.

## Polecenia i artefakty

Polecenia Linuksa uruchomiono w odizolowanym środowisku [opisanym w przewodniku](docs/RUN.md). Pobranie narzędzi i zależności poprzedza próbę bez sieci. Macierz uruchomiono z Windows przez Docker Desktop. Weryfikacja obejmuje bieżące źródła, a wynik Git dotyczy wyłącznie lokalnego repozytorium.

| Polecenie lub zestaw | Wynik |
|---|---|
| `make verify` | PASS. Obejmuje `make build`, `make test`, `make demo`, `make package-plesk`, `make test-plesk` i `make package-linux`. Druga kompilacja z tymi samymi opcjami dała 4/4 binaria identyczne bajtowo. Nie badano powtarzalności całego środowiska CI ani RPM. |
| `go test -count=1 -json ./...` | PASS. 14 pakietów z testami, 86 testów głównych, 9 funkcji fuzz uruchomionych z korpusem początkowym i 133 podtesty łącznie. Pięć pakietów bez własnych plików testowych. |
| `go test -race -count=1 ./...`, `go vet ./...`, `go mod verify` | PASS. Nie stwierdzono wyścigu w wykonanym zakresie. |
| `python3 -m unittest discover -s tests -v`, `python3 tools/check_replay.py --binary ./bin/npsctl` | PASS 11/11 i 13/13. `python3 tests/release_test.py` 5/5. `node tests/demo.mjs` 2 kontrole pierwotnej makiety. |
| `python3 tests/plesk.py --demo build/demo/summary.json`, `python3 tests/connector.py` | PASS. Sprawdzono ZIP, PHP, sesje zastępcze, strukturę, czas, odmowy, brak wycieku danych oraz 23 eksporty. [Oddzielne testy widoku](docs/PANEL-TESTS.md) w Chromium 151.0.7922.34 w PL/EN na 360 i 1280 px. PHP CLI 8.1.34, 8.2.37, 8.3.6 i 8.5.9 w różnych zakresach. Brak sw-engine. |
| `python tests/matrix.py --cached` | PASS 4/4 w odłączonych kontenerach amd64. Starsze domyślne ustawienia i lokalna zmiana, jawny wybór zachowania pliku przez dpkg (`--force-confold`), porównanie skrótu. W każdym obrazie agent jako nps z plikiem secure, zmiana FIM i jednostki, dwa alarmy do przechwytywacza syslog, ack w CLI i projekcja. Bez systemd jako PID 1. |
| `python3 tests/update_units.py`, `python3 tests/vm-acceptance.py --self-test`, `make -C sensors/ebpf test` | PASS. Parser systemd 255 w WSL, autotest kontrolera VM i rekordy TCP/22 offline. Trybu `--vm` nie uruchamiano. |
| `govulncheck -db file:///go/nps-vulndb ./...` | v1.11.0, lokalna baza z datą 2026-12-16. Pierwszy przebieg odnotował 3 ostrzeżenia dotyczące modułu x/crypto bez wykazanej osiągalności. Po zmianie z v0.55.0 na v0.59.0 brak znalezisk. Wynik ogranicza data bazy. |
| `python3 tools/scan.py`, `python3 tools/release.py --require-packages`, `sha256sum -c dist/SHA256SUMS` | PASS. Skan wzorców bez znalezisk, w tym zawartość pakietów i lokalna historia Git. 32 składniki w SBOM, 13/13 sum zgodnych. Ponownie przeliczono i porównano z manifestem wszystkie 120 plików wejściowych i 12 wyników. Kontrola wzorców nie zastępuje niezależnego audytu kodu, wszystkich pamięci podręcznych i historii przed wydaniem. |

### Wyniki lokalne w katalogu projektu

- `bin/nps-agent`, `bin/npsctl`, `bin/nps-hub`, `bin/nps-update` — Linux amd64.
- `build/demo/alerts.jsonl`, `build/demo/summary.json`, `build/demo/evidence/report.json`, `build/demo/evidence/report.html` i `build/demo/evidence/SHA256SUMS` — tylko scenariusz syntetyczny. Obie sumy raportów sprawdzone z katalogu dowodów.
- `dist/nps-plesk.zip` — 22 pliki, 161 000 B, SHA-256 `ecb92412534e218241e201d331cdf536e98fc0f0ea0538ae3b24f86dbc1fa38b`.
- `dist/nps-agent-0.1.0-1.x86_64.rpm`, `dist/nps-hub-0.1.0-1.x86_64.rpm`, `dist/nps-update-0.1.0-1.x86_64.rpm`.
- `dist/nps-agent_0.1.0-1_amd64.deb`, `dist/nps-hub_0.1.0-1_amd64.deb`, `dist/nps-update_0.1.0-1_amd64.deb`.
- `dist/SHA256SUMS`, `dist/sbom.cdx.json` i `dist/provenance.json` — spis lokalny po kompilacji, bez podpisu i bez niezależnego potwierdzenia procesu budowy. Sumy weryfikuj z katalogu głównego projektu. Katalogi wyników są wyłączone ze śledzenia Git.

### Warunki dalszego odbioru

Przed pierwszym wydaniem wymagane są [pełny odbiór](docs/ACCEPTANCE.md), weryfikacja minimalnych wersji i dostępności identyfikatora rozszerzenia, kontrola licencji zależności, czyste środowisko budowy i niezależne podpisy. Zgodność z Pleskiem, dostawcami i innymi produktami pozostaje do potwierdzenia. Nie wysłano danych do usług analizujących ani zgłoszeń do osób trzecich.
