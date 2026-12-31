# Narzędzia i integracje

## Od śladu instalacji do działającego czujnika

[Rejestr](../contracts/tools.json) obejmuje programy, rodziny pakietów, protokoły i usługi zewnętrzne. Każdy identyfikator to kandydat do integracji. Niektóre pozycje dostarczają te same dane. Nie instaluj wszystkich narzędzi. Wybierz najlepsze dostępne źródło dla funkcji. Etap wskazuje, kiedy zaczynamy pracę nad źródłem. Aktualny zakres opisują [kolejka integracji](BACKLOG.md) i [wyniki testów](../STATUS.md). Nie raportuj obsługi, dopóki adapter nie przejdzie testu z właściwą wersją.

Przykładowy inspektor działa na Linuksie bez roota. Uruchom z katalogu repozytorium lub na czystej stacji z obrazem systemu zamontowanym lokalnie tylko do odczytu. Argument root wskazuje zaufany katalog bazowy. Nie analizuj w ten sposób niezaufanych systemów plików poza odizolowaną VM.

```sh
python3 -I tools/inventory.py
python3 -I tools/inventory.py --json --all
python3 -I tools/inventory.py --root /mnt/readonly --json
```

Skrypt odczytuje własny katalog narzędzi z repo i sprawdza metadane stałych ścieżek. Nie czyta treści badanych plików, nie przeszukuje katalogów klientów, nie uruchamia badanych programów i nie kontaktuje się z usługami. Brak danych nie jest błędem serwera. Na EL8 użyj dostępnego środowiska Python 3.10+ na stacji roboczej, nie podmieniaj systemowego Pythona. Skrypt jest narzędziem projektowym. Agent Go ma działać bez Pythona.

| Wynik | Znaczenie |
|---|---|
| hint | Jest zwykły plik lub katalog we wskazanej lokalizacji. Może być pusty lub podszywać się pod program. |
| not_observed | Nie znaleziono śladu w wybranych lokalizacjach. Inna instalacja, kontener lub repozytorium mogą pozostać niewidoczne. |
| unverified | Brak dostępu, dowiązanie, plik specjalny lub inny błąd kontroli. Nie podążaj za symlinkiem. |
| manual | Integracja zewnętrzna albo brak wiarygodnej ścieżki. Konfiguracja pozostaje po stronie administratora. |

Wynik może ujawniać stos technologiczny. Zapisuj jedynie w prywatnym katalogu poza repo. Nie wysyłaj automatycznie do Huba, dostawców ani AI. Usługi w chmurze zawsze wymagają jawnej konfiguracji. Nie szukaj tokenów w katalogach domowych ani plikach środowiskowych.

## Kontrakt adaptera produkcyjnego

1. Rejestr w kodzie z obsługiwaną wersją formatu, identyfikatorem, źródłem, klasą danych, rodzajem uprawnienia, kosztem CPU/I/O, zależnościami i konfliktem. Stały zestaw skompilowanych adapterów. Dodatkowy JSON nie wprowadza poleceń, bibliotek ani adresów. Uprawnienia i zgody lokalne nie mogą być rozszerzane zdalnie.
2. `Discover` tylko wykrywa wskazówki. `Validate` potwierdza dostęp do właściwego źródła, zgodność i wiek. `Read` daje zdarzenia, metrykę jakości i kursor. `Health` odróżnia niedostępność, nieświeże dane, brak możliwości, konflikt, wstrzymanie i brak konfiguracji. `Explain` podaje, co uzupełni brak. UI pokazuje rolę, źródło i ostatni potwierdzony odczyt. Brak adaptera w wersji produktu oznacz „Planowane”.
3. Wybierz jedno źródło główne i opcjonalne niezależne potwierdzenie. Zbieżność raportów z jednego logu nie wzmacnia pewności. Preferuj istniejące raporty i odczyt lokalny. Jeżeli narzędzia dublują pracę, użyj jednego dla konkretnej funkcji. Brak automatycznej instalacji lub modyfikacji cudzych agentów. Ogranicz pamięć, CPU, rozmiary, timeout i uprawnienia per integracja. Uszkodzenie jednej nie zatrzymuje innych.
4. Przepływ w panelu „Narzędzia” zawiera wyszukiwanie, filtr grup, stan, dostępne dane, koszt, metodę konfiguracji i konflikt. Zaproponuj brakujące funkcje, nie listę programów do obowiązkowego zainstalowania. Wyświetl różnicę między sygnałem a potwierdzonym działaniem i zakres przestrzeni sieciowej.
5. Każdy adapter ma fikcyjny poprawny rekord, uszkodzony, przeterminowany, z nieobsługiwaną wersją i próbą wstrzyknięcia. Sprawdź odmowę uprawnień, brak programu i zerwanie źródła. Testy z produktem dostawcy oznaczaj osobno. Katalog nie dołącza cudzych binariów, licencji, sygnatur ani baz danych.

## Profile, od których warto zacząć

| Profil | Źródła i wybory |
|---|---|
| Podstawowy | journald albo auth.log/secure, procfs, mechanizm pakietów, systemd/cron, FIM, miejsce, inode, kolejka, stan auditd jeśli obecny. Bez chmury. |
| Plesk | Podstawowy plus obsługa panelu, konfiguracja zadań, Postfix albo Qmail, PHP-FPM, istniejący WAF, stan backupów, SMTP i webhook administratora. |
| Hosting rozbudowany | Jeden silnik obserwacji runtime, jeden raport FIM, jeden system wykrywania zdarzeń sieciowych, Hub i niezależny dead man's switch. Dostęp do zanonimizowanych zdarzeń per aplikacja. |
| Fleet | Hub, Prometheus lub OTLP, centralny SIEM, kontrolowane zgłoszenia i SSO przy dalszej rozbudowie. Odseparowane organizacje. |
| Odłączony | Tylko lokalne źródła, import zatwierdzonych paczek danych offline, CLI, brak zapytań reputacyjnych, żadnej automatycznej telemetrii. |

## Ocena poprawek, integralność, bezpieczeństwo artefaktów

* EL, Debian i Ubuntu. Stosuj metadane pakietów i poprawki wydawcy dystrybucji. Weryfikuj pełne wydanie i architekturę, uwzględnij backporty, pakiety dostawców panelu i czas aktualności informacji. Odsyłaj do informacji o poprawkach. Zgodność nazwy pliku z pakietem nie potwierdza zgodności bajtów. Weryfikację wykonaj względem niezależnie zaufanych artefaktów. Dane [AlmaLinux](https://errata.almalinux.org/), [Red Hat](https://access.redhat.com/security/data), [Debian](https://security-tracker.debian.org/tracker/), [Ubuntu](https://ubuntu.com/security/notices).
* Odbieraj gotowe raporty stanu [OpenSCAP](https://www.open-scap.org/tools/openscap-base/) i [Lynis](https://cisofy.com/lynis/). Zachowaj ID kontroli, profil, datę, wersję, status i wyjątek. Wynik konfiguracji nie dowodzi włamania. Nie uruchamiaj automatycznych zmian systemu ani aktywnych skanów.
* Ochrona plików. [ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html), freshclam, [YARA](https://yara.readthedocs.io/en/stable/) lub YARA-X, Linux Malware Detect, rkhunter i chkrootkit jako opcjonalny import istniejących wyników. Ogranicz do identyfikatora, czasu, źródła, digestu i wieku sygnatur. Trafienie wymaga potwierdzenia. Żadnego automatycznego usuwania, odzyskiwania, wysyłki próbki lub uruchamiania obcego kodu. Reguły tylko z zatwierdzonych źródeł z licencją.
* Integruj gotowe SBOM CycloneDX/SPDX z CI, np. Syft lub [Trivy](https://trivy.dev/docs/latest/target/sbom/), wyniki [Grype](https://oss.anchore.com/docs/guides/vulnerability/scan-targets/), Dependency-Track, [OSV](https://osv.dev/) oraz raporty zależności. Importuj podsumowania dotyczące własnych artefaktów wraz z digestem obrazu i poprawioną wersją. Grupuj komponent, obraz i poradę aktualizacji. Nie przesyłaj inwentarza do publicznych usług.
* CI projektu. Weryfikacja pochodzenia i podpisu [Cosign](https://docs.sigstore.dev/cosign/verifying/verify/), govulncheck, kontrola licencji, skan sekretów Gitleaks z redakcją, analiza statyczna kodu własnego, izolowane testy. Do NPS trafiają tylko wyniki i statusy, bez wartości sekretu, fragmentu kodu czy prywatnego URL. Nie weryfikuj ujawnionych haseł przez logowanie.
* Wzbogacanie informacji o poprawkach w Hubie. Lokalne kopie publicznych źródeł CISA KEV, [EPSS](https://www.first.org/epss/data.html) i NVD z walidacją i czasem pobrania. Wyjaśniaj priorytet aktualizacji w kontekście potwierdzonego zainstalowanego pakietu. Brak danych oznacza „nie wiadomo”. Nie zmieniaj decyzji o incydencie na podstawie samego wskaźnika. Bez generowania testów ataku i prób potwierdzania na usługach.
* Dane o zagrożeniach. Preferuj lokalny import zatwierdzonych STIX/TAXII, MISP, OpenCTI, ASN i opcjonalnej bazy geolokalizacji. Zastosuj termin ważności i ograniczenia dystrybucji. Sprawdzanie adresu lub samego skrótu w VirusTotal lub AbuseIPDB poza hostem wyłącznie po świadomym włączeniu, sprawdzeniu warunków i zgodzie na konkretny rodzaj danych. Brak publicznego trafienia nie oznacza bezpieczeństwa. Bez automatycznych zgłoszeń. [Ograniczenia VirusTotal](https://docs.virustotal.com/docs/difference-public-private).
* Stan kopii. Czytaj statusy i czas ostatniej udanej operacji z zatwierdzonego raportu restic, Borg, borgmatic, Kopia, rclone, Duplicity, Proxmox Backup lub własnego zadania. Oddziel ostatni udany backup od ostatniej próby odtworzenia. Żadnych haseł do repo backupów, nazw plików ani dostępu kasującego. Sprawdź niedokończone zadanie i brak nowego raportu.
* Dostępność. Odbieraj stan RAID, SMART, NVMe, LVM, ZFS/Btrfs, OOM, synchronizację czasu, stan SSSD/PAM i harmonogramów, obciążenie oraz ilość wolnych inode. Nie wywołuj testów dysków ani nie zmieniaj usług. Ustal oddzielne progi dla zapełnienia, prognozy i nieświeżości.
