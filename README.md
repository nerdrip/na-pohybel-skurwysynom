![NPS](plesk/_meta/icons/64x64.png)

# NPS

[![Weryfikacja](https://github.com/nerdrip/na-pohybel-skurwysynom/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/nerdrip/na-pohybel-skurwysynom/actions/workflows/verify.yml) · [Apache-2.0](LICENSE) · [Stan wydania](STATUS.md) · [Jak współtworzyć NPS](CONTRIBUTING.md)

**Polski** · [English](README.en.md) &nbsp; | &nbsp; [Przewodnik administratora](docs/RUN.md) · [Bezpieczeństwo](SECURITY.md)

NPS monitoruje bezpieczeństwo serwerów Linux. Gdy po logowaniu roota zmienia się program, a chwilę później usługa uruchamiana przy starcie, NPS łączy te zdarzenia na jednej osi czasu. Pokazuje też, kiedy stracił dostęp do źródła i co mogło umknąć obserwacji.

Agent działa samodzielnie. Administrator obsługuje incydenty w CLI, a opcjonalny panel Plesk Obsidian udostępnia widok po polsku i angielsku. NPS pozostawia decyzję o interwencji administratorowi.

> **Wersja laboratoryjna 0.1.0** · Linux x86_64 z systemd. Testy lokalne i kontenerowe obejmują dane syntetyczne. Pakiety są niepodpisane. [Odbiór na VM z Pleskiem i SELinux w trybie enforcing](docs/VM.md) pozostaje do wykonania.

## Jeden incydent w 68 sekund czasu symulowanego

Uruchom demo z katalogu projektu w odizolowanym środowisku Linux jako zwykły użytkownik. Potrzebujesz Go 1.27.5, Make, Pythona 3.10+, `sha256sum` i lokalnej pamięci podręcznej [modułów Go](go.mod). [Instrukcja budowania](docs/RUN.md) opisuje przygotowanie środowiska. Poniższe polecenia wyłączają pobieranie modułów i narzędzi Go.

```sh
export GOTOOLCHAIN=local GOPROXY=off
make demo
bin/npsctl --state build/demo incidents list --json
(cd build/demo/evidence && sha256sum -c SHA256SUMS)
```

Demo używa rzeczywistego agenta i CLI, fikcyjnego zegara i lokalnego pliku do przechwytywania alertów. Nie instaluje usług, nie czyta dzienników hosta i nie wysyła powiadomień na zewnątrz.

| Czas | Zdarzenie | Co zobaczysz |
|---|---|---|
| 0 s | Root loguje się przez SSH hasłem poza polityką | `AUTH-01` otwiera incydent o priorytecie `high` |
| +1 s | Operator potwierdza odbiór | Stan zmienia się na `acknowledged` |
| +30 s | Zmienia się plik wykonywalny | Kolejna obserwacja trafia do tej samej sprawy |
| +68 s | Zmienia się autostart usługi | `CORR-01` podnosi priorytet do `critical` mimo potwierdzenia |

**Sprawdź wynik.** Otwórz lokalnie `build/demo/evidence/report.html`. W `build/demo/alerts.jsonl` powinny być dwa powiadomienia z tym samym identyfikatorem incydentu. Oba pliki raportu, HTML i JSON, powinny przejść kontrolę sum. Przy porównaniu z bieżącym zegarem dane demo mogą mieć status `STALE`.

## Przepływ danych

```mermaid
flowchart LR
    S["SSH · pliki · procesy · sieć"] --> A["nps-agent"]
    A --> D[("SQLite · WAL")]
    C["npsctl"] --> D
    A --> L["Lokalny syslog"]
    A -.->|summary.json| P["Plesk · tylko odczyt"]
    A -.->|mTLS| H["nps-hub"]
```

- **Na serwerze** agent zapisuje obserwacje, incydenty i kolejkę powiadomień w SQLite. Domyślnie nie otwiera portu TCP. Dodatkowe kanały to SMTP przez TLS i podpisany webhook HTTPS.
- **W panelu** administrator widzi ograniczoną migawkę bez surowych logów i kluczy. Ma ona do 100 incydentów i po 32 wpisy osi czasu. Panel ukrywa dane spraw po 60 sekundach od utworzenia migawki.
- **Na osobnej maszynie** opcjonalny Hub zgłasza utratę kontaktu po 180 sekundach bez poprawnego sygnału życia. Gdy działa tylko agent, wyłączenie hosta zatrzymuje lokalne alarmy. Analiza AI jest domyślnie wyłączona.

## Testy

W tym samym środowisku uruchom wybrany cel. Testy transportów korzystają z lokalnego interfejsu sieciowego i atrap usług.

| Polecenie | Zakres |
|---|---|
| `make test` | Testy Go i Pythona, odtworzenie 13 scenariuszy przez `npsctl` i kontrola przykładowej polityki |
| `make test-plesk` | ZIP rozszerzenia, demo, widoki z symulowaną sesją Pleska i eksporty. Wymaga PHP CLI 8.1+ z POSIX |
| `make race` | Wykrywanie wyścigów w kodzie Go. Wymaga kompilatora C i włączonego CGO |
| `make verify` | Powyższe testy, pakiety RPM i DEB, czujnik eBPF w trybie offline, kontrola źródeł, SBOM i sumy plików. Wymaga [pełnego środowiska budowania](buildenv.Dockerfile) |

## Jak interpretować wyniki

Bliskość zdarzeń w czasie pomaga wybrać sprawy do analizy. Sama nie wskazuje sprawcy. Pierwszy odczyt pliku ustala punkt odniesienia, a próbkowanie TCP może pominąć krótkie połączenia. Sprawdź dostęp do źródeł i luki w obserwacji przed oceną incydentu.

Katalog obejmuje 196 narzędzi, usług i protokołów. [Zakres integracji](docs/BACKLOG.md) rozróżnia częściową obsługę i pozycje planowane. Wykrycie programu na dysku nie potwierdza, że adapter odbiera jego zdarzenia.

## Dokumentacja

| Temat | Przewodniki |
|---|---|
| Agent i CLI | [Uruchomienie](docs/RUN.md) · [Integralność plików](docs/INOTIFY.md) · [auditd](docs/AUDIT.md) · [CPU i cgroup](docs/CPU.md) |
| Hosting | [Panel i testy PHP](docs/PANEL-TESTS.md) · [Import metadanych](docs/HOSTING-IMPORT.md) |
| Integracje | [Odbiornik Hub](docs/HUB-RUN.md) · [Formaty eksportu offline](docs/EXPORTS.md) · [Katalog](contracts/tools.json) |
| Utrzymanie | [Aktualizacje](docs/UPDATE-RUN.md) · [Próby na VM](docs/VM.md) · [Zgłaszanie problemów bezpieczeństwa](SECURITY.md) |

## Licencja

NPS jest dostępny na [licencji Apache-2.0](LICENSE). Wykaz [informacji licencyjnych zależności](THIRD_PARTY_NOTICES.txt) dotyczy modułów wbudowanych w programy dla Linuksa. Szczegóły procesu publikacji opisuje [przewodnik wydania](docs/RELEASE.md).
