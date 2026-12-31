# NPS-008 · Obsługa aktualizacji na Linuksie

Status eksperymentalny. W repozytorium są klient, testowy wydawca w testach Go i pliki systemd. Wydanie produkcyjne wymaga akceptacji Pleska albo wdrożenia własnego zaufanego repozytorium, testów N → N+1 na VM i decyzji właściciela. W paczce nie ma klucza produkcyjnego. Aktualizator pozostaje wyłączony po instalacji.

## Jeden właściciel zmian

- **Ręcznie.** Brak pliku polityki oznacza tryb ręczny. Brak lub błąd kotwicy w skonfigurowanym kanale prywatnym zatrzymuje automat i powoduje alarm. Wyłącznie lokalny, uwierzytelniony ZIP można przekazać administratorowi do weryfikacji.
- **Katalog.** Po przyjęciu rozszerzenia do katalogu wyłącz timer prywatny dla Pleska, ustaw `{"v":1,"component":"plesk","mode":"catalog"}` w `/etc/nps-update/plesk.json` i sprawdź ustawienia administratora w Extensions → Updates. Plesk domyślnie sprawdza aktualizacje raz w tygodniu. NPS pozostawia ustawienia pozostałych rozszerzeń bez zmian. [Katalog Pleska](https://docs.plesk.com/en/administrator-documentation/account-administration/plesk-extensions/extensions-catalog/)
- **Kanał prywatny.** Tylko dla ZIP spoza katalogu, po udanej próbie konkretnej wersji na VM. Brak udokumentowanego, atomowego potwierdzenia pochodzenia i blokady operacji panelu wymaga decyzji operatora. Jeżeli nie da się wykluczyć drugiego instalatora lub równoległego usuwania, pozostaw tryb ręczny. Ponowne odczytanie stanu przed zmianą ogranicza ryzyko wyścigu. [CLI rozszerzeń](https://docs.plesk.com/en/for-hosters-and-providers/cli-linux/using-command-line-utilities/extension-extensions/) może także instalować brakujące rozszerzenie przy `--upgrade`.
- **Agent i Hub** pozostają w gestii administratora RPM/DEB. Aktualizator akceptuje tylko nazwy `plesk` i `rules`. Reguły mają odrębne repozytorium, politykę, kotwicę, stan i czasomierz.

## Próba offline

```sh
make package-plesk
go test -count=1 -race -v ./internal/update
go vet ./internal/update ./cmd/nps-update
go test ./internal/update -run '^$' -fuzz FuzzPackage -fuzztime 15s -parallel 2
python3 tests/update_units.py
```

Testy Go tworzą nowe klucze w pamięci, lokalny katalog TUF w katalogu tymczasowym i sztuczny zegar. Testy obejmują autentyczność obu przebiegów, wymianę kluczy, cofnięcie i zamrożenie metadanych, różne pliki z tym samym numerem, błędne ZIP, redirekty, zmianę stanu Pleska, przerwę dostawy, blokadę, ponowny start i wyższe wydanie naprawcze. TestBuiltZIP sprawdza zgodność z bieżącym ZIP 0.1.0-1. Przed zmianą wydania zaktualizuj próbkę wzorcową. Testy używają podstawionego Pleska i transportu. Próba jednostek obejmuje tylko parser systemd na tymczasowym drzewie.

## Pliki i profil wydawcy

[go-tuf v2.6.0](https://github.com/theupdateframework/go-tuf/releases/tag/v2.6.0) wymaga Go 1.27. Projekt testowano z Go 1.27.5. Role i okresy ważności opisuje [The Update Framework](https://theupdateframework.io/docs/metadata/). Administrator pobiera kotwicę z zaufanego, niezależnie uwierzytelnionego pakietu. W katalogu `/etc/nps-update` (root:root 0755) umieszcza wyłącznie publiczne dane root:root 0644. Pliki `plesk.root.json` i `rules.root.json` to odrębne kotwice. Dla każdej utwórz oddzielne klucze Ed25519 ról root, timestamp, snapshot, targets. Przechowuj trzy klucze root offline, wymagaj dwóch podpisów. Utrzymuj dostępność całego łańcucha rotacji z podpisami starego i nowego progu. Na jedną kotwicę przypada maksymalnie 16 rotacji. Przed wyczerpaniem dostarcz następną zaufaną kotwicę w pakiecie i pozostaw historię klienta.

Prywatny wydawca serwuje HTTPS na porcie 443. Ścieżki pod `/nps/plesk/stable/` i `/nps/rules/stable/` obejmują `N.root.json`, `timestamp.json`, `N.snapshot.json`, `N.targets.json` i `targets/<sha256>.nps.zip` albo `targets/<sha256>.rules.json`. Włącz consistent snapshots. Użyj dodatnich numerów wersji, długości i SHA-256 dla powiązań oraz celów. Brak delegacji. Zmieniaj numer przy każdej zmianie bajtów, także ponownym podpisaniu. Najpierw udostępnij cel, na końcu timestamp. Czas ważności timestamp dobierz do okien dystrybucji. Przy pozostałej ważności poniżej doby program wypisuje termin ponownego sprawdzenia.

Przykład pola `custom` podpisanego celu `nps.zip` z syntetycznym numerem kolejnego wydania.

```json
{"component":"plesk","version":"0.1.1","release":1,"channel":"stable","arch":"amd64","min_plesk":"18.0.70","min_php":"8.1.0","protocol_min":1,"protocol_max":1,"migration":1,"min_safe":{"version":"0.1.0","release":1}}
```

Dla `rules.json` wybierz `component=rules` i puste `min_plesk` oraz `min_php`. Cel zawiera wyłącznie zamknięty profil `{"v":1,"net_window_seconds":60,"net_threshold":20}`. Weryfikacja obejmuje granice kosztu i replay w silniku. Aktywacja przez atomową zmianę nazwy `/var/lib/nps-updater/rules/active.json` następuje dopiero po zaliczeniu kontroli. Błąd walidacji zachowuje ostatni zestaw. Mechanizm nie interpretuje skryptów.

## Polityka i uruchomienie na jednorazowej VM

Poniższe wartości są fikcyjne. Wartość `tested_on` wymaga rzeczywistego odbioru na docelowej wersji. Przed aktywacją skonfiguruj wyłącznie wybrany kanał. `initial` musi odpowiadać wersji zastanej w chwili włączenia. Nie kopiuj danych testowych do produkcji.

```json
{"v":1,"component":"plesk","mode":"private","host":"repo.example","ip":"192.0.2.25","private_only":true,"tested_on":"18.0.70","initial":{"version":"0.1.0","release":1},"window_utc":[0,6]}
```

```json
{"v":1,"component":"rules","mode":"private","host":"repo.example","ip":"192.0.2.25","window_utc":[6]}
```

Polityki noszą nazwy `plesk.json` i `rules.json`. Pobieranie odbywa się co 6 godzin od 00 UTC z losowym opóźnieniem do 30 minut. Okno na wdrożenie to wskazane pełne godziny UTC. Wybierz godzinę obejmującą timer. DNS musi zwrócić przypięty publiczny adres, TLS musi potwierdzić nazwę hosta. Brak przekierowań i proxy. Zegar wymaga potwierdzenia synchronizacji jądra przez [odczyt adjtimex](https://www.man7.org/linux/man-pages/man2/adjtimex.2.html).

1. Na czystej VM utwórz snapshot. Sprawdź SELinux, dostępne wydanie Pleska i PHP panelu, konto `nps-fetch`, katalogi z `packaging/update/nps-update-tmpfiles.conf`, zainstalowany ZIP N oraz odczyt przez administratora. Potwierdź odmowę dla klienta i resellera. Zweryfikuj `/usr/sbin/plesk bin extension --exec nps nps-health.php`. Oczekiwany jest jeden dokument JSON z aktywną wersją, ustawieniami schematu oraz projekcją `ok`. Nieprawidłowy wynik blokuje automat.
2. Przygotuj na izolowanym stanowisku N+1, obie projekcje i syntetyczne zdarzenia agenta. Dla wybranego komponentu uruchom `systemctl start nps-update@plesk.service` albo `systemctl start nps-update@rules.service`. Jednostka wymaga wcześniejszego sukcesu usługi pobierającej. Po testach włącz wybrany timer przez `systemctl enable --now nps-update@plesk.timer` albo `systemctl enable --now nps-update@rules.timer`.
3. Sprawdź `nps-update status plesk`, `nps-update status rules` i dziennik jednostek. Instalator czyta odizolowaną kopię z nieufnego spoolu przez deskryptory, weryfikuje pełną wymianę TUF drugi raz, zachowuje najwyższe wersje metadanych, utrwala zamiar instalacji i kopię jedynego ustawienia `schema`. Do `--upgrade` przekazuje wyłącznie własny plik `/var/lib/nps-updater/plesk/nps.zip`. Zweryfikuj wzrost wersji, działający widok, zachowane ustawienia i ACL, ciągłość osi czasu agenta oraz dziennik zmian. Wykonaj ponowną próbę z wyłączoną wtyczką i po usunięciu. Plesk nie powinien dostać żądania instalacji.
4. Sprawdź awarie komunikacji, wygaśnięcie timestamp, zmianę IP i przerwanie instalacji na snapshotach. Alarm `NPS_UPDATE_FAILED` trafia do dziennika systemowego. Instalator publikuje ograniczony wynik dla projekcji w `/var/lib/nps-updater/plesk-status.json`. Brak aktualnego wyniku wymaga sprawdzenia jednostek. Nie dołączaj prywatnych danych do protokołu.
5. Przy awarii zatrzymaj odpowiedni timer i sprawdź etap, bieżącą wersję oraz stan agenta. `applying` i `failed` blokują powtórzenie. Jeśli wgrana wersja działa i zgadza się z podpisaną paczką, `nps-update recover plesk` potwierdza wynik bez ponownego wywołania instalatora. Jeżeli nadal działa poprzednia wersja, najpierw pobierz podpisaną wyższą poprawkę przez `systemctl start nps-fetch@plesk.service`. Użyj `nps-update recover plesk`, następnie zwykłej jednostki instalacyjnej. Uszkodzony panel wymaga ręcznego odzyskania ze sprawdzonego snapshotu lub wspieranej poprawki. Nie wymuszaj downgrade. Dostęp do CLI agenta jest niezależny.
6. Przy podejrzeniu kompromitacji klucza zamroź kanał i powiadom administratorów niezależną drogą. Wymień klucze ról poprzez kolejne podpisane root, wydaj poprawione cele i pełny zestaw nowych metadanych. Jeżeli utracono zaufanie do progu root, dostarcz nową kotwicę spoza uszkodzonego kanału po niezależnej weryfikacji. Nie usuwaj dziennika ani stanu antyrollback w celu wznowienia.

Wyniki należy rejestrować oddzielnie dla Pleska, PHP, systemd i systemu bazowego. Do potwierdzenia na VM pozostają m.in. sposób dostępu Pleska do prywatnego ZIP, działanie CLI przy odizolowanej sieci i zachowanie ACL po aktualizacji. W razie konfliktu zachowaj zamkniętą konfigurację instalatora i ręczny tryb obsługi.
