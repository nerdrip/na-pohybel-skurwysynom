# Import wyników usług hostingowych

Pięć opisanych tu czytników przyjmuje wybrane formaty producentów obok istniejącego eksportu operatora v1. Wszystkie próby wykonano na fikcyjnych rekordach. Dokładne wersje produktów i ich ustawienia wymagają odrębnego potwierdzenia na VM. NPS nie uruchamia programów producenta, nie otwiera punktów HTTP i nie pobiera baz panelu.

## Granice odczytu

Włączaj pojedyncze źródła po zatwierdzeniu zakresu danych przez operatora. Wpis na liście `exports` wskazuje stały plik `/var/lib/nps-input/ID.jsonl`, gdzie ID pochodzi z rejestru skompilowanych adapterów. Producent eksportu ma prawo zapisu, agent tylko przejście ścieżki i odczyt wybranych plików. Plik nie powinien zawierać nazw klientów, treści wiadomości, ciastek ani surowych żądań. Do prób używaj wyłącznie danych z [testów parserów](../internal/source/hosting_test.go).

Każdy wiersz zakończ LF. Limit wynosi 65 536 bajtów na rekord, a dla dwóch formatów tekstowych 4096 bajtów. Mimo wspólnego rozszerzenia plików Postfix i Imunify360 dopuszczają także pojedyncze wiersze tekstowe. Przy nieznanej wersji lub błędzie struktury wiersz podlega odrzuceniu. Panel pokazuje ograniczone pokrycie. Czas przyjęcia zależy od cyklu kolektora. Wiek pliku służy wyłącznie do wykrywania nieświeżego eksportu. Nie gwarantuje aktualności każdej obserwacji. Ogranicz okno i eliminuj powtórki u producenta.

## Zakres obsługi

| ID | Wymagany fragment i pochodzenie pól | Interpretacja i granice |
|---|---|---|
| `postfix` | Jeden zredagowany wiersz wyniku dostarczenia od nazwy procesu, bez nagłówka syslog. Obsługiwane smtp, lmtp, local i virtual. Układ pól opisuje [kod formatu Postfix](https://raw.githubusercontent.com/vdukhovni/postfix/master/postfix/src/global/log_adhoc.c). | Klasa DSN musi odpowiadać wynikowi sent, deferred lub bounced. Zwracany licznik oznacza wynik jednej próby. Kolejna próba tej samej przesyłki nie dowodzi nowej wysyłki. Adresy, węzeł pośredni oraz odpowiedź zdalna nie przechodzą do opisu. |
| `imunify360` | Pojedynczy wiersz tabeli incydentów z [udokumentowanego widoku CLI](https://docs.imunify360.com/command_line_interface/) bez nagłówka. Wymagany czas Unix, adres zastępczy, dwuliterowy kod, licznik, nazwa i poziom 1–5. | NPS zachowuje poziom i licznik. Poziom 5 daje sygnał alarmowy. Wynik nie potwierdza blokady ani kwarantanny. Tabela nie ma wspólnego ID transakcji z WAF. Do wiązania źródeł użyj jawnych metadanych v1. |
| `modsecurity` | Wyłącznie zredukowany [JSON libmodsecurity v3](https://raw.githubusercontent.com/owasp-modsecurity/ModSecurity/v3/master/src/transaction.cc), jeden wpis reguły na transakcję. Rozpoznawane [tryby silnika](https://raw.githubusercontent.com/owasp-modsecurity/ModSecurity/v3/master/headers/modsecurity/rules_set_properties.h) to DetectionOnly i Enabled. | Osobno obserwacja i wykrycie, z identyfikatorem reguły, rodziną CRS lub other oraz łącznikiem nginx lub Apache. Brak wnioskowania o blokadzie. Pełny zapis HTTP i transakcje wieloregułowe są odrzucane. |
| `php-fpm` | Krótki [status FPM w JSON](https://www.php.net/fpm.status.php), według [zestawu pól PHP 8.3](https://raw.githubusercontent.com/php/php-src/PHP-8.3/sapi/fpm/fpm/fpm_status.c), z nazwą puli zastąpioną aliasem. Pełne listy procesów odrzucane. | Zachowana liczba aktualnie oczekujących żądań. Brak wolnych procesów przy dodatniej kolejce oznaczany oddzielnie. Historyczne osiągnięcie limitu procesów nie wyzwala samodzielnie alarmu. Najwyżej jedna próbka na pulę w danej sekundzie działania. |
| `nginx` | Minimalny [JSON log_format](https://nginx.org/en/docs/http/ngx_http_log_module.html) z nadanym przez serwer [request_id](https://nginx.org/en/docs/http/ngx_http_core_module.html#var_request_id), statusem i msec. Wszystkie trzy pola jako tekst. | Jedna odpowiedź podzielona według klasy HTTP. Bez trasy i adresu klienta. Pojedyncze 5xx to obserwacja. W konfiguracji proxy wybierz warstwę główną, aby uniknąć dublowania liczników. |

Przykłady zredukowanych rekordów dla trzech oddzielnych plików

```text
postfix/smtp[123]: A1B2C3D4: to=<recipient>, relay=none, delay=1.1, delays=0/0.1/0.8/0.2, dsn=4.2.0, status=deferred (redacted)
```

```json
{"request_id":"0123456789abcdef0123456789abcdef","status":"503","msec":"1700000068.015"}
```

```json
{"transaction":{"server_id":"S1","unique_id":"A1","producer":{"connector":"ModSecurity-nginx v1.0.3","secrules_engine":"DetectionOnly"},"messages":[{"details":{"ruleId":"10001","ver":"OWASP_CRS/4.0.0"}}]}}
```

Dla identycznego zaufanego zdarzenia WAF można podać w eksporcie v1 Imunify360 `scope` równe `server_id` oraz `id` równe `unique_id`. W obrębie jednej transakcji agent rozróżnia obserwację i alarm. Zachowa oba bez względu na kolejność. Powtórzenia tej samej klasy łączy, zachowując pochodzenie z obu źródeł i treść pierwszego zapisu. Ten sam czas lub poziom nie wystarcza do połączenia. Rozbieżne opisy w ramach jednej klasy wymagają wyjaśnienia u producentów danych.

Dane o kopiach Pleska pozostają w formacie operatora v1. Brakuje potwierdzonego, stabilnego kontraktu eksportu wyniku zadania dla docelowej wersji. Osobno potwierdź powodzenie kopii i test przywracania.

## Testy

```sh
go test -race -count=1 ./internal/source
go test -run '^$' -fuzz=FuzzHosting -fuzztime=2s -parallel=2 ./internal/source
```

Sprawdź walidację, uszkodzone rekordy, różne serwery z tym samym identyfikatorem, zgodny sygnał WAF oraz brak wartości pułapek w opisie, błędzie i wyniku JSON. Przed przyjęciem każdego wydania producenta wykonaj oddzielnie test rotacji, utraty dostępu, zaniku eksportu, powrotu źródła i zgodności pól.
