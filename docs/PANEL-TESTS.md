# NPS w Plesku — stan implementacji i odbiór

## Co jest w paczce

Archiwum zawiera [licencję Apache-2.0](../LICENSE) projektu NPS. PHP i SDK zapewnia platforma Plesk. Biblioteki Go agenta, Huba i aktualizatora są dostarczane osobno w pakietach systemowych.

`make package-plesk` tworzy `dist/nps-plesk.zip` bez nadrzędnego katalogu. Zawartość wyznacza lista plików w [generatorze](../tools/package_plesk.py). Generator wstawia też minimalny katalog z [rejestru](../contracts/tools.json) bez ścieżek do sondowania. Instaluj ZIP z tego generatora. Katalog źródeł `plesk/` nie zawiera wygenerowanego pliku `catalog.json`.

Minimalny cel do testów to Plesk Obsidian 18.0.70 na Linuksie. Producent podaje dla tego wydania [sw-engine PHP 8.4.6](https://docs.plesk.com/en/release-notes/). Kontrola instalacji wymaga PHP co najmniej 8.1 i funkcji POSIX. Wersja PHP obsługująca witryny klientów nie określa wersji panelu. Granicę zgodności SDK i realny dostęp do POSIX trzeba potwierdzić na pierwszej VM.

- Jedyny punkt HTTP z danymi to `htdocs/index.php`, kontroler `IndexController` i metoda `indexAction`. Ochrona w `init()` wymaga [sesji administratora bez impersonacji](https://docs.plesk.com/en/developer-guide/developing-extensions-for-plesk/plesk-features-available-for-extensions/retrieve-data-from-plesk/session/). Odpowiedzi używają `no-store`. Klient bez uprawnień jest odrzucany przed odczytem projekcji.
- Obsługiwany jest tylko GET bez operacji zapisu. Nie ma ścieżki do potwierdzeń, testowych wysyłek ani zmian konfiguracji z przeglądarki. POST, także z tokenem CSRF, kończy się odmową. Filtry działają lokalnie. Eksport sprawy powstaje w pamięci przeglądarki bez opisu dowodów, ich ID i danych celu.
- Język wybiera [kod lokalizacji Pleska](https://plesk.github.io/pm-api-stubs/docs/classes/pm_Locale.html). Polski ma własny wariant, pozostałe języki używają angielskiego. Techniczne identyfikatory i opisy źródłowe zachowują brzmienie z projekcji. Raportowanie obejmuje czas UTC, alarmy, sygnały, opóźnienie projekcji, stan źródeł, ostatni sukces dostawy i długość kolejki. Tryb aktualizacji to informacja przekazana przez agenta. Wiek heartbeat po stronie Huba należy potwierdzić na odbiorniku.
- Stan narzędzi pochodzi z bieżącej projekcji. Jeżeli agent nie działa, dostępny jest wyłącznie statyczny spis funkcji i etapów, bez pomiarów. Pełny zakres każdej integracji opisuje [kolejka prac](BACKLOG.md). Sygnały usługi filtruj za pomocą identyfikatora źródła w zakładce incydentów.
- Skrypty instalacyjne obsługują wyłącznie własny klucz `schema` poprzez [pm_Settings](https://plesk.github.io/pm-api-stubs/docs/classes/pm_Settings.html). [Kontrola CLI](https://docs.plesk.com/en/for-hosters-and-providers/cli-linux/using-command-line-utilities/extension-extensions/) przez `plesk bin extension --exec nps nps-health.php` korzysta z [metadanych SDK](https://plesk.github.io/pm-api-stubs/docs/classes/pm_Extension.html). Zwraca wersję, release, aktywność, schemat ustawień, wersje PHP i panelu oraz wynik walidacji projekcji. Nie zwraca żadnych incydentów. Odczyt jako użytkownik CLI nie potwierdza jeszcze ACL dla procesu panelu.
- W ZIP są trzy lokalne ikony PNG oraz zrzut samego katalogu bez agenta zgodny z [wymaganiami struktury](https://docs.plesk.com/en/developer-guide/developing-extensions-for-plesk/plesk-extensions-basics/extension-structure/). Zrzut powstał w Chromium ze skryptu PHP rozszerzenia z podstawioną sesją widoku. Nie przedstawia działającego Pleska. Żadne dane spraw, rekordy testowe ani stuby SDK nie wchodzą do ZIP.

## Odczyt pliku

Stała ścieżka `/run/nps/plesk/summary.json` musi prowadzić do zwykłego pliku z jednym dowiązaniem, UID dedykowanego użytkownika `nps` i trybem 0640. Dopuszczone katalogi nadrzędne należą do roota lub wydawcy bez zapisu grupowego i publicznego. Panel powinien mieć odrębny UID. Linux musi udostępniać procesowi PHP przejście ścieżki i wyłącznie odczyt tego pliku. Zobacz [szablon ACL](../packaging/nps-plesk.conf). Administrator na VM ustala faktyczny UID przed zastosowaniem szablonu. Nie dodawaj konta PHP do grupy czytającej bazę agenta. Sprawdź ACL domyślną po utworzeniu kolejnego pliku i odtworzeniu katalogu runtime.

Adapter porównuje metadane ścieżki i deskryptora przed i po ograniczonym odczycie. Brak lub błąd dostępu, podmiana, zmiana właściciela, nieznana wersja, nadmiarowe pola, wiek powyżej 60 s albo wyprzedzenie zegara o więcej niż 30 s wyłączają prezentację danych spraw. Błąd wyszukiwania konta lub ścieżki może dawać ten sam komunikat co brak agenta. Ta granica wymaga zaufanego wydawcy pliku. PHP nie zapewnia tu pełnej semantyki linuksowego openat2. Nie należy nadawać możliwości zapisu do katalogu publikacji innym procesom. Panel pokazuje migawkę, po wygaśnięciu prosi o ręczne odświeżenie. Bez JavaScript wymagane jest ręczne sprawdzanie wieku według daty odczytu.

Walidacja schematu v1 obejmuje maksymalnie 2 MiB, 100 spraw, po 32 wpisy osi czasu, 256 narzędzi, 128 źródeł i 16 kanałów. Rekordy przyjmuje wyłącznie adapter. Identyfikatory mają do 64 znaków ASCII, opisy do 256 znaków bez znaków sterujących, metadane narzędzi do 128. Pojedynczy rekord wejściowy może wygenerować sygnał własny i regułę korelacji.

## Wyniki offline

| Środowisko | Próba | Wynik |
|---|---|---|
| Kontener Linux, PHP CLI 8.2.37 | `python3 tests/plesk.py --demo build/demo/summary.json` po `make demo` | PASS. ZIP, lint, stub sesji, ochrona metod, pliki, render i rzeczywista projekcja scenariusza Go |
| Ubuntu 24.04 w WSL, PHP CLI 8.3.6 | `python3 tests/plesk.py --ui` | PASS. Testy izolowanego pliku oraz przygotowanie stron syntetycznych |
| Windows, PHP CLI 8.5.9 | `python tests/plesk.py --demo build/demo/summary.json` | PASS. Bez testów uprawnień Linuksa |
| Kontener Linux, PHP CLI 8.1.34 | `php tests/plesk.php` | PASS. Walidacja, widok i uprawnienia na plikach tymczasowych |
| Chromium Headless 151.0.7922.34 w kontenerze bez sieci | 360 i 1280 px, PL i EN | PASS. Nawigacja, filtry, brak poziomego przewijania, tekst HTML z pułapką i wygaśnięcie danych |
| Plesk Obsidian, sw-engine, EL8 z SELinux enforcing | Instalacja, N→N+1 i usunięcie | Nie wykonano. Wymaga jednorazowej VM z Pleskiem |

`make test-plesk` łączy pakowanie, demo i testy backendu. Oddzielny test komponentu bez osadzenia w motywie Pleska można powtórzyć na stacji z już dostępnym obrazem. Katalog testowy zawiera wyłącznie fikcyjne dane.

```sh
python3 tests/plesk.py --ui
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  -e NPS_CONTAINER=1 \
  -e CHROMIUM=/ms-playwright/chromium_headless_shell-1234/chrome-headless-shell-linux64/chrome-headless-shell \
  -v "$PWD/build/plesk-ui:/test" \
  mcr.microsoft.com/playwright@sha256:dcc5531e97840b9b5e794f2814476b21571c5124a3fca2267d73041f56e7580e \
  node /test/plesk.browser.mjs /test
```

Skrypt pozostawia pliki kontrolne w `build/plesk-ui`. Ustawienie kontenerowe uruchamia Chromium bez wewnętrznej piaskownicy. Używaj go jedynie z tymi lokalnymi stronami w jednorazowym kontenerze bez sieci. Po zmianie wyglądu wybierz do paczki wyłącznie obraz `1.png` przedstawiający brak agenta oraz ikony 32, 64 i 128 px.

## Pierwsza próba na jednorazowej VM

1. Zweryfikuj archiwum i pakiet z zaufanego źródła. Zapisz wersje systemu, Pleska, PHP panelu i SELinux. Wykonaj migawkę VM. Zainstaluj lokalny ZIP według [procedury](PLESK.md) przed agentem. Sprawdź diagnostykę w obu językach.
2. W odrębnych sesjach sprawdź administratora, resellera i klienta, impersonację i użytkownika niezalogowanego. Zbadaj także bezpośrednią trasę `/modules/nps/index.php/index/index`, POST bez tokenu oraz GET z nieznanymi parametrami. Zweryfikuj brak danych i kod odmowy kontrolera. Zanotuj ewentualne wcześniejsze przekierowanie do logowania przez sam Plesk.
3. Po instalacji RPM sprawdź przejście przez katalogi i ograniczony odczyt jako właściwy użytkownik PHP. Potwierdź odmowę dla kont hostingowych i brak dostępu panelu do bazy. Zweryfikuj po dwóch publikacjach i restarcie.
4. Użyj wyłącznie fikcyjnego scenariusza w izolacji. Porównaj stan i kolejność eskalacji z CLI. Sprawdź brak ACL, czas powyżej 60 s, zegar w przyszłości i brak świeżego audytu. Zweryfikuj brak danych incydentów w HTML po odmowie. Sprawdź filtrowanie i układ w rzeczywistym motywie.
5. Zatrzymaj panel testowy i sprawdź ciągłość alarmów agenta. Uruchom panel, przetestuj aktualizację zweryfikowaną paczką N+1, odczyt ustawień i usunięcie rozszerzenia. Upewnij się, że automat nie przywrócił rozszerzenia, a historia pozostała w agencie. Zapisz tylko zredagowane wyniki.
