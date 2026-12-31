# NPS 0.1.0 · przewodnik administratora

Wersja laboratoryjna Linux amd64. Status testów i ograniczenia zawiera [STATUS.md](../STATUS.md). Nie uruchamiaj prób na serwerze klienta. Do pierwszej instalacji przygotuj [jednorazową VM](VM.md). Bez niezależnego odbiornika po wyłączeniu hosta lokalne alarmy ustają.

## Budowanie

Wymagane są Go 1.27.5, Make, Python 3.10+, PHP CLI 8.1+ z POSIX, pakiety rpm, dpkg-dev, Clang i nagłówki libbpf oraz libelf dla testów opcjonalnego sensora. Testy z detektorem wyścigów używają także kompilatora C. Wersje modułów i sumy określają [go.mod](../go.mod) i [go.sum](../go.sum). Budowa binariów usług wyłącza CGO. Pakiety nie zawierają interpretera ani zależności wykonawczej od eBPF.

Polecenia dla powłoki Linux w katalogu projektu. Pierwsze dwa kroki pobierają narzędzia i moduły, bez kodu projektu w obrazie. Dalsza weryfikacja przebiega bez sieci zewnętrznej.

```sh
docker build -t nps-build:local -f buildenv.Dockerfile .
docker run --rm -v "$PWD:/src:ro" -v nps-go:/go nps-build:local go mod download
docker run --rm --network none -v "$PWD:/src" -v nps-go:/go -v nps-cache:/root/.cache/go-build nps-build:local make verify
docker run --rm --network none -v "$PWD:/src" -v nps-go:/go -v nps-cache:/root/.cache/go-build nps-build:local make matrix-inputs
python3 tests/matrix.py
```

Skrypt macierzy tworzy izolowane obrazy z pakietami bazowymi. Po ich przygotowaniu działa `python3 tests/matrix.py --cached`. Systemd nie jest tam procesem PID 1. Skrypty `tests/*-smoke.sh` są przeznaczone wyłącznie dla efemerycznych kontenerów tworzonych przez macierz. Nie uruchamiaj ich oddzielnie. Rewizja pakietu 0 jest lokalnym poprzednikiem testowym z tej samej bazy kodu. W teście pakietów poprzednia konfiguracja nie ma dwóch opcjonalnych flag, a skrypt dopisuje lokalną zmianę. Dla dpkg jawnie używa `--force-confold` i porównuje zawartość po aktualizacji. Na dodatkowym kontenerze dla każdego systemu instalacja przy istniejącym koncie logowania `nps` musi zakończyć się odmową przed rozpakowaniem. Przy ręcznej aktualizacji sprawdź różnice dostarczonych wartości domyślnych i zachowaj własną politykę. Migrację SQLite z pierwszego schematu sprawdza osobny test Go.

Przy lokalnym środowisku z zapełnioną pamięcią modułów wystarczą `make build`, `make test`, `make demo`, `make package-plesk` i `make verify`. Weryfikacja nie instaluje usług. Poza repozytorium i pamięcią narzędzi używa wyłącznie katalogów tymczasowych. Wyniki w `bin/`, `build/` i `dist/` nie są śledzone w Git. Plik `dist/SHA256SUMS` odczytuj z katalogu projektu. Kontrola sumy wykrywa różnicę bajtów. Wydanie wymaga niezależnego podpisu i przeglądu zależności. Pakiety zawierają licencję Apache-2.0 i informacje o dołączonych bibliotekach w `/usr/share/doc/nps-agent`, `/usr/share/doc/nps-hub` lub `/usr/share/doc/nps-update`. W DEB pełna treść obu dokumentów jest w pliku `copyright`.

## Próbka bez roota

```sh
make demo
bin/npsctl --state build/demo incidents list
bin/npsctl --state build/demo doctor --json
bin/npsctl --state build/demo outbox --json
bin/npsctl --state build/demo export --redacted
bin/npsctl tools list --json --root fixtures --group linux
bin/npsctl policy check <fixtures/reviewed.json
(cd build/demo/evidence && sha256sum -c SHA256SUMS)
```

Demo tworzy nowy, prywatny katalog i używa stałej epoki 1700000000 UTC. Oznaczenie STALE przy porównaniu z bieżącym zegarem jest oczekiwane. W `alerts.jsonl` są pierwsza dostawa i eskalacja. Projektowane dane w `summary.json` odczytują testy PHP. Katalogu demo nie kopiuj do `/run/nps`. W przypadku ponowienia `make demo` zachowuje jedną poprzednią generację. Samo `nps-agent demo NOWY_KATALOG` wymaga nieistniejącej ścieżki.

## Agent, stan i uprawnienia

1. Zweryfikowany testowy pakiet `nps-agent` instaluj menedżerem pakietów na czystej VM. Zawiera `npsctl`. Wymaga systemd i lokalnego użytkownika `nps`. Instalator przygotowuje konto systemowe, prywatny katalog i jednostkę. Przed rozpakowaniem instalator sprawdza istniejące konta NPS. Akceptuje dedykowane konta systemowe z UID i GID od 1 do 999, zgodną prywatną grupą, bez dodatkowych grup, z właściwym katalogiem domowym i powłoką nologin. Odmowa wymaga sprawdzenia właściciela, wcześniejszej instalacji i zakresu uprawnień. Zachowaj istniejące dane. Dodawanie dostępu do dziennika realizuj w profilu jednostki bez trwałych zmian członkostwa konta. Hub na osobnej maszynie i aktualizator mają własne pakiety. Obecność Pleska jest opcjonalna.
2. Przejrzyj [domyślną konfigurację](../packaging/agent.json) pod `/etc/nps/agent.json`, właściciel root, grupa nps, 0640. Zastępuj atomowo pod kontrolą administratora. Nieznane pola i niepoprawne wyjątki zatrzymują wczytywanie. Po zmianie zrestartuj wyłącznie agenta NPS w zatwierdzonym oknie. Usługa startuje przez `systemctl enable --now nps-agent.service` po decyzji operatora. Sprawdź `systemctl status nps-agent.service`. Pakiet nie konfiguruje globalnych aktualizacji, zapory, logowania ani zdalnych integracji. Po aktualizacji pakietu zaplanuj restart usługi. Usunięcie zatrzymuje usługę na systemd i zachowuje katalog historii. Nie usuwa rejestracji hosta z Huba.
3. Uruchamiaj CLI jako `nps` przez uprawnionego administratora, np. `runuser -u nps -- npsctl doctor`. Nie udostępniaj bazy użytkownikowi PHP. `identity` zwraca lokalny losowy identyfikator wymagany do wyjątków. `status` i `doctor` czytają ostatnią migawkę i kanały z SQLite. Do odczytu awaryjnego użyj `status --emergency` i sprawdź wiek pliku. Zatrzymanie procesu, błędy WAL i brak aktualnej migawki nie dają dowodu bezpieczeństwa.
4. `incidents list --limit 100 --offset 0`, `incidents show ID`, `incidents ack ID`, `incidents investigate ID` i `incidents resolve ID --reason POWÓD` obsługują sprawy. Użyj `--json` do odczytu maszynowego. W uzasadnieniach nie podawaj danych klientów. Decyzja zawiera czas i UID wykonującego CLI. Wspólne konto `nps` nie identyfikuje człowieka. Odbiór nie wycisza eskalacji. `outbox --json` pokazuje oczekujące i odłożone dostawy. Po usunięciu przyczyny `retry ID_DOSTAWY` wznawia próbę z tym samym identyfikatorem.
5. `export --redacted --dir NOWY_KATALOG` tworzy prywatny JSON, statyczny HTML i manifest. Raport zawiera migawkę, stan spraw, aliasy, czas UTC i obserwacje z nazwą źródła. Nie pakuje logów, próbek, konfiguracji ani całej bazy. Widok obejmuje stronę do 100 spraw i do 32 przesłanek na sprawę. Kolejne strony wyeksportuj do nowych katalogów przez `--offset`. Przy zmianach w czasie eksportu kolejność stron może się przesunąć. Pełny materiał źródłowy pozostaje lokalny. Inne formaty opisuje [eksport offline](EXPORTS.md).
6. Bazę WAL trzymaj na lokalnym systemie plików. Nie kopiuj samego pliku `nps.db` podczas pracy. Zatrzymaj agenta w uzgodnionym oknie i zachowaj prywatny komplet plików z katalogu stanu lub użyj mechanizmu kopii SQLite. Przy odtwarzaniu przeprowadź najpierw próbę w izolacji. Skopiowana tożsamość hosta i kolejka dostaw nie mogą równocześnie pracować na dwóch maszynach. [SQLite WAL](https://www.sqlite.org/wal.html) wymaga obsługi pamięci współdzielonej.

## Widoczność

Celem testów jest Linux x86_64 od jądra 4.18 i systemd 239 dla profilu EL8. To dolna granica projektowa. Wspólne jądro kontenerów nie potwierdza zgodności z historycznym jądrem. NPS obserwuje przestrzeń procesów i sieci widoczną dla usługi. Kontener nie zastępuje dostępu do hosta. Brak grupy Docker, gniazda runtime i odczytu środowisk.

- `sensors.ssh` przyjmuje `auto`, `journal`, `secure` lub `auth.log`. W trybie automatycznym agent próbuje jednostek SSH przez stałe `/usr/bin/journalctl` i [kursor](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html), potem ograniczonego odczytu pliku. Własność logu i autentyczność źródła syslogu są założeniami wdrożenia. Sprawdź rotację i ponawianie ACL. Członkostwo procesu w systemd-journal może dać dostęp do szerszego dziennika. W profilu plikowym można usunąć SupplementaryGroups przez drop-in administratora i nadać selektywny ACL tylko źródłu. Brak TTY nie jest przeszkodą. Obsługiwane są komunikaty Accepted i Failed z adresem i portem oraz odmowy pam_unix. Syslog bez roku ma oznaczenie `inferred-year`. W strefie lokalnej godzina powtórzona przy zmianie czasu ma adnotację `ambiguous-offset`. Bez jawnego przesunięcia UTC nie da się ustalić, w którym z dwóch okresów nastąpiło zdarzenie. Godzina nieistniejąca przy przesunięciu zegara do przodu jest odrzucana. Wybieraj RFC 3339 z przesunięciem lub dziennik z czasem Unix.
- [FIM i inotify](INOTIFY.md) obejmują stałe pliki i wybrane definicje jednostek, cron, SSH, sudoers oraz konfigurację. Kontrola czyta wyłącznie zwykłe pliki przez deskryptory, do 32 MiB na plik i 64 MiB na rundę. Pierwszy odczyt jest obserwacją zastaną. Porównanie poprzedniej obserwacji nie potwierdza zgodności z podpisanym pakietem. W profilu podstawowym `ProtectHome` ogranicza widoczność kluczy roota. Gdy nie ma dostępu, odnotuj lukę i wybierz odrębny ograniczony eksport. Nie poszerzaj praw usługi do całych katalogów użytkowników.
- [Tablice TCP](https://docs.kernel.org/networking/proc_net_tcp.html) IPv4 i IPv6 są próbkowane co około 5 sekund. NET-01 wykorzystuje lokalne SYN_SENT dla TCP/22, tylko przy dostępnym powiązaniu inode z PID i dwukrotnym potwierdzeniu czasu startu. Samo ESTABLISHED nie rozstrzyga kierunku. Ograniczony dostęp do obcych procesów może pozostawić liczbę przypisanych połączeń równą zero. Monitorowane nasłuchy wildcard nie potwierdzają dostępności z internetu. Przy opcjonalnym [eBPF](../sensors/ebpf/README.md) producent działa osobno. [CPU i cgroup](CPU.md) są próbkowane niezależnie.
- [Zawieszenie zapisu](AUDIT.md) wymaga aktualnego [raportu auditd](https://man7.org/linux/man-pages/man8/auditd.8.html), identyfikacji procesu i kontroli czasu. Tryb podstawowy niczego nie sygnalizuje demonowi. Cisza, wolne miejsce i sam brak strat nie potwierdzają wznowienia. Kontrola dotyczy również miejsca i inode na ścieżkach logów oraz stanu. Brak auditd nie zatrzymuje agenta.
- Baza ma domyślny budżet 1024 MiB dla stron SQLite. Pliki WAL, SHM i wolne miejsce wymagają osobnego zapasu. Od 70% widać ostrzeżenie, przy 85% ograniczenie rejestracji kolejnych odmów, przy 95% również drobnych obserwacji. Pominięcia zwiększają licznik. Gdy transakcja nie może się zakończyć, nie potwierdza kursora. Niektóre krótkie obserwacje nie nadają się do odtworzenia. Po przywróceniu zapisu powstaje sygnał HEALTH-03. Automatyczna retencja dotyczy obserwacji starszych niż 14 dni i rozwiązanych spraw oraz przyjętych dostaw starszych niż 90 dni. Otwarte sprawy, dziennik decyzji, anulowane i niedostarczone pozycje wymagają nadzoru operatora.

## Kanały i prywatność

Domyślnie działa lokalny syslog, bez nasłuchu TCP. `language` wybiera `pl` albo `en` dla komunikatów. Opcjonalne flagi `smtp` i `webhook` uruchamiają osobne kolejki. Proces czyta wtedy odpowiednio `/etc/nps/smtp.json` i `/etc/nps/webhook.json`, właściciel nps, 0600, bez dowiązań. Przechowuj poświadczenia poza repozytorium.

| Kanał | Dozwolone ustawienia |
|---|---|
| HTTPS | Target jako zatwierdzony URL HTTPS, KeyID jako identyfikator klucza, Secret jako Base64 przynajmniej 32 losowych bajtów, opcjonalny Pin |
| SMTP | Target jako host i port dla TLS od początku, From i To jako pojedyncze skrzynki, opcjonalna para User i Password, opcjonalny Pin |

Pin jest dokładnym IP przypisanym do celu lokalną decyzją. Host i port pozostają stałe. Po zmianie celu najpierw wyłącz poprzednią trasę i sprawdź anulowanie oczekujących zleceń. Brak przekierowań. Semantyka co najmniej raz z tym samym ID. Nieznany wynik wysyłki SMTP może oznaczać duplikat. Przyjęcie przez serwer nie świadczy o przeczytaniu. Po 8 próbach lub błędzie trwałym sprawdź odłożoną kolejkę.

[Hub](HUB-RUN.md) i [aktualizator](UPDATE-RUN.md) są niezależne. `signed_rules` dopuszcza odczyt aktywnego profilu po weryfikacji przez oddzielny instalator. `fleet_aliases` pozostaje wyłączone. Po świadomej aktywacji z Hubem administrator umieszcza 32 losowe bajty w `/etc/nps/fleet.key`, 0600 nps, wspólne tylko w jednej organizacji. HMAC rozdziela aliasy źródeł i obrazów. Zbieżność zmiany obrazu nie stanowi dowodu wdrożenia konkretnego pakietu. Brak klucza pomija aliasy.

## Polityka i eksporty operatora

Wyjątki w `sensors.exceptions` zawierają właściciela, powód, lokalny identyfikator hosta, rodzaj i zamknięty zakres zdarzenia. Początek w sekundach UTC jest włączony, koniec wyłączony. Dla logowania wymagane są konto, metoda i CIDR, dla pliku dokładna ścieżka w Object i oczekiwany skrót SHA-256 w Image. Błędne dopasowanie nie wycisza alertu. [Przykładowy dokument](../fixtures/reviewed.json) jest fikcyjny i wygasły.

Opcjonalny proces przeglądu zmian w prywatnym Git wymaga ochrony gałęzi, osobnego zatwierdzającego, kontroli podpisanego commitu przez administratora oraz testu `npsctl policy check` na stdin. Sprawdzana jest struktura danych. Sama deklaracja autora i recenzenta nie uwierzytelnia podpisu. Po niezależnej akceptacji umieść kopię jako `/etc/nps/reviewed.json`, root:nps 0640, i ustaw `reviewed_policy`. Agent nie wywołuje Git ani poleceń z dokumentu.

`sensors.exports` to wybrane identyfikatory skompilowanych parserów. Dla każdego udostępnij wyłącznie wydzielony, zatwierdzony plik `/var/lib/nps-input/ID.jsonl` bez dostępu do oryginałów i zapisów, np. root:nps 0640 w katalogu root:nps 0750. Eksporter musi dopisywać kompletne wiersze z LF, do 64 KiB, bez danych klientów. Import rotacji odczytuje końcówkę do 2 MiB i sygnalizuje luki. Po godzinie od ostatniej zmiany pliku widać stan stale. Oznaczenie partial sygnalizuje zależność od zakresu eksportera.

- Fail2Ban Ban/Unban, ClamAV FOUND, wynik YARA, JSON Falco, Wazuh, Suricata, Docker i Podman, ograniczone zdarzenia osquery oraz podsumowania restic są wejściami pasywnymi. Nie uruchamiaj skanerów z poziomu NPS.
- Syft oczekuje pojedynczego dokumentu CycloneDX 1.5 lub 1.6 w wierszu, Trivy schematu 2, Grype listy matches, Gitleaks zredagowanej listy wyników. Importuje się podsumowania mieszczące się w limicie.
- [Parsery hostingu](HOSTING-IMPORT.md) obsługują także ograniczone formaty Postfix, Imunify360, ModSecurity, PHP-FPM i nginx. Dla usług hostingu akceptowane są metadane przygotowane przez operatora, np. `{"v":1,"id":"E1","scope":"app-a","result":"detected","count":1}`. W panelu zakres ma lokalny skrót. Przy wspólnym wiarygodnym ID i zakresie dane WAF podlegają deduplikacji. [Backlog](BACKLOG.md) oznacza częściowe implementacje i formaty wymagające dalszych prób. Nie podawaj pełnych logów HTTP, poczty, kluczy lub kopii baz.
