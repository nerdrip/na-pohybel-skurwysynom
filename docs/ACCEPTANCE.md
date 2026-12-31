# Odbiór i cele jakościowe

Cele poniżej są kryteriami do zmierzenia. Każdy pomiar wymaga wersji, zasobów VM, liczby zdarzeń i źródła czasu. Nie publikuj deklaracji zgodności na podstawie samych testów jednostkowych.

## Scenariusz odbioru z punktu widzenia administratora

1. Nowy host na czystej VM. Instalacja RPM daje usługę, CLI i stan czujników bez Pleska. Instalacja ZIP udostępnia ten sam obraz administratorowi. Żadna inna rola ani niezalogowany klient nie widzą danych. Przy braku Huba pokazuj niezależny nadzór jako nieskonfigurowany.
2. Odtwórz syntetyczny scenariusz na testowej instancji z kontrolowanym zegarem, atrapa dostawy na loopback. Sukces logowania o t=0 tworzy sprawę high. Zmiana binarki t=30 i autostartu t=68 daje critical w tej samej sprawie. Potwierdzenie pomiędzy nimi nie gubi eskalacji. Wiadomość zawiera datę, źródło, typ dostępu, przyczynę, zakres i bezpieczną kontrolę. Brak twierdzeń o pochodzeniu sprawcy.
3. Zasymuluj 1000 identycznych wpisów przez dwa źródła, rotację i utratę odpowiedzi dostawcy. Oczekuj jednego zdarzenia logicznego, liczników odrzuconych duplikatów i udokumentowanej semantyki powtórzeń transportu. Sprawdź trzy poprawne logowania bez TTY oddalone o godzinę oraz późniejszą nieudaną próbę. Historycznego incydentu nie zamykaj samoczynnie.
4. Wyłącz dostęp do dziennika w adapterze testowym. W panelu ma być widoczny brak danych. Gdy auditd działa i ma lost=0, lecz świeży raport wskazuje suspend, wyślij HEALTH-01 nawet przy dużej ilości wolnego miejsca. Sprawdź fałszywy spokój po przywróceniu miejsca. Przy świeżym zdrowym raporcie i potwierdzonym zapisie pokaż odzyskanie sprawności z przedziałem luki.
5. Zatrzymaj tylko panel, potem utracony transport, potem agenta w izolowanej VM. Agent bez panelu nadal ostrzega. Hub emituje jeden krytyczny alarm przy trzecim brakującym sygnale. Wznów, rozładuj kolejkę i sprawdź brak podwójnego incydentu. Zasymuluj replay heartbeat oraz ponowne użycie certyfikatu po unieważnieniu.
6. Zasymuluj update podczas normalnej pracy i błędne paczki według UPDATES.md. Usuń rozszerzenie i potwierdź brak ponownej instalacji oraz ciągłość agenta. Odinstalowanie agenta domyślnie zachowuje historię. Odinstalowanie nie wyłącza zdalnego alarmu o utracie hosta bez jawnego wyrejestrowania.
7. Zasymuluj brak klucza, 429, błąd schematu, przekroczenie limitu i wrogą treść. Deterministyczna część alertu oraz liczba decyzji operacyjnych zawsze identyczne. W raporcie PL i EN rozdziel co zaobserwowano, co potwierdził człowiek i czego jeszcze nie wiadomo.

## Testy techniczne i budżet

| Obszar | Kryterium |
|---|---|
| Opóźnienie | Dla 100 zdarzeń/s na VM 2 vCPU/4 GiB p95 od odbioru zdarzenia do kolejki high <2 s. Pierwsza próba wysłania w 5 s przy sprawnym transporcie. Opóźnienie czujnika raportuj osobno. |
| Zasoby | Cel bezczynnego agenta i czytników łącznie poniżej 128 MiB RSS, średnio poniżej 2% jednego rdzenia przez 30 minut po inwentaryzacji. Budżet skanowania i baza konfigurowalne. Porównaj z hostem zawierającym wiele subskrypcji. |
| Przeciążenie | 100 tys. fikcyjnych rekordów w 60 s, zapełnienie dysku, timeouty webhooków i restart po zatwierdzeniu transakcji. Brak nieograniczonych buforów. Każda utrata z licznikiem i zakresem. Priorytet krytycznej kolejki. |
| Bezpieczeństwo parserów | Fuzzing rekordów, ścieżek i metadanych ZIP. Unicode, CRLF, HTML, ogromne linie, nieprawidłowy czas, PID reuse, symlinki, rotacja, podmiana podczas odczytu. Żadnego wykonania tekstu, odczytu spoza zakresu ani wycieku sekretu pułapki. |
| Uprawnienia i prywatność | Testuj zakaz dostępu klientów, impersonacji, CSRF, SSRF, złośliwe odpowiedzi API, podmianę celu przy DNS, brak ufności dla lokalnego UID panelu. Porównaj stan SSH, sudo, firewalla, innych usług, auditd i plików klienta przed i po. |
| Zegar i granice | UTC, zmiana roku w syslogu, DST, cofnięcie zegara, zmiana boot_id i ponowne dostarczenie po awarii. Nie mieszaj incydentów z różnych hostów. |
| Wydanie | Testy Go z wyścigami i vet, parsery, lint PHP, testy UI PL/EN na wąskim i szerokim ekranie, analiza zależności i sprawdzenie uprawnień archiwów. Realny status każdego scenariusza w STATUS.md. |

## Zanim repo stanie się publiczne

- Sprawdź całą historię Git, również stare commity, artefakty i cache. Prywatne dane i logi nie mogą pojawić się nawet w zgłoszeniach. Jeżeli sekret trafił do historii, wycofaj go. Samo usunięcie pliku nie wystarcza.
- Zweryfikuj licencję wybraną przez właściciela, licencje dołączonych bibliotek, zakres wspieranych wersji oraz prywatny sposób zgłaszania podatności. Publiczny opis i ikona używają etykiety NPS. Przed rezerwacją ID sprawdź jego dostępność.
- Użyj czystej maszyny i niezależnej infrastruktury podpisywania. Nie traktuj maszyny, na której doszło do incydentu, jako źródła zaufanych kluczy, obrazu bazowego ani środowiska CI.
