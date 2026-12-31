# NPS Hub · obsługa lokalna wersji 0.1.0

Hub to osobny odbiornik dla maszyn jednej administracji. Przy braku Huba agent nadal wysyła własne powiadomienia. Pierwsze uruchomienie trzeba przeprowadzić w odizolowanym środowisku testowym. Wydanie publiczne wymaga jeszcze prób na VM i audytu.

## Co obejmują testy

W kontenerze bez dostępu do sieci zewnętrznej testy Go uruchamiają odbiornik na loopback z fikcyjnym zegarem i generują jednorazowe certyfikaty. Obejmują wygaśnięcie parowania, utratę odpowiedzi po zapisie, wznowienie kolejki, odwołanie i wymianę certyfikatu, 179 i 180 sekund ciszy, ponowienie starego sygnału, odzyskanie kontaktu oraz przerwę w odczycie źródeł. Testy ntfy, zewnętrznego nadzoru i OpenAI korzystają z atrap HTTP.

```sh
go test -count=1 -race ./internal/hub/... ./internal/ai ./cmd/nps-hub
go vet ./internal/hub/... ./internal/ai ./cmd/nps-hub
go test -fuzz FuzzEnvelope -fuzztime=2s -parallel 2 ./internal/hub
go test -fuzz FuzzComment -fuzztime=2s -parallel 2 ./internal/ai
```

## Parowanie poza panelem

1. Na oddzielnej VM użyj pakietu Hub. Zarezerwuj osobne konto systemowe `nps-hub`, prywatny katalog stanu `/var/lib/nps-hub` z trybem 0700 i katalog konfiguracji `/etc/nps-hub` zarządzany przez administratora. Konfiguracja ma być tylko do odczytu dla usługi, np. 0640 root z grupą usługi. Wszelkie klucze i pliki z tajnymi adresami mają należeć do używającego ich konta i mieć tryb 0600. Bez dowiązań. Oddzielny port powyżej 1024 wymaga świadomej decyzji administratora.
2. Użyj dedykowanego urzędu certyfikacji. Klucz urzędu pozostaje poza Hubem i agentami. Dla usługi wystaw certyfikat serwerowy z adresem IP w SAN. Dla każdej maszyny wystaw odrębny certyfikat kliencki bezpośrednio podpisany przez zaufany urząd, z losowym identyfikatorem w polu CN zapisanym jako 32 małe cyfry szesnastkowe. Wygeneruj klucz na właściwym urządzeniu. Przekaż administratorowi odbiornika wyłącznie publiczny certyfikat klienta w PEM, sprawdzając jego odcisk niezależnym kanałem.
3. Na Hubie ustaw `/etc/nps-hub/hub.json`. Poniższe wartości są fikcyjne. Włącz usługę dopiero po przygotowaniu uprawnień, niezależnej kontroli dostępności i osobnego kanału alertów. Program odrzuca uruchomienie odbiornika jako root.

```json
{
  "version": 1,
  "listen": "192.0.2.10:8443",
  "ca": "/etc/nps-hub/clients.crt",
  "cert": "/etc/nps-hub/server.crt",
  "key": "/etc/nps-hub/server.key"
}
```

4. W profilu agenta ustaw `hub` na `true` i przygotuj `/etc/nps/hub.json` według przykładu. Adres jest przypięty lokalnie, a TLS sprawdza jeszcze certyfikat serwera. Brak DNS, przekierowań i poleceń zwrotnych.

```json
{
  "version": 1,
  "address": "192.0.2.10:8443",
  "ca": "/etc/nps/servers.crt",
  "cert": "/etc/nps/agent.crt",
  "key": "/etc/nps/agent.key"
}
```

5. Jako lokalny administrator stanu Huba, z UID właściciela bazy, dodaj publiczny certyfikat klienta. Pierwszy prawidłowy heartbeat musi dotrzeć przed upływem 600 s. Kontrola kontaktu liczy się od chwili udzielenia zgody. Jeżeli agent nie potwierdzi kontaktu w ciągu 180 s, Hub zgłosi problem. Włącz klienta po dodaniu certyfikatu.

```sh
nps-hub pair -org lab -cert /etc/nps-hub/enrollment/client.crt
nps-hub alerts -org lab
nps-hub history -org lab
nps-hub metrics -org lab
```

6. Odwołanie poleceniem `nps-hub revoke -host "$HOST_ID"` od razu zablokuje następne żądania. Pozostawi historię oraz nadzór braku kontaktu. Przy rotacji zarejestruj nowy certyfikat klienta z tym samym CN i organizacją, wymień lokalną parę klucza i certyfikatu oraz uruchom klienta ponownie. Nie usuwaj katalogu `/var/lib/nps/relay`. Ponowne użycie odwołanego odcisku jest zabronione.

## Znaczenie stanu

- Odbiornik akceptuje tylko `POST /v1/append` poprzez mTLS 1.3, do 4096 B na ramkę. Sukces daje HTTP 204. To potwierdzenie trwałego odbioru. Odpowiedź nie zawiera zadań dla agenta.
- Heartbeat co 60 s ma osobną sekwencję od zdarzeń. Wymaga rosnącego czasu i numeru oraz odchylenia od czasu Huba do 30 s. Stare heartbeat nie są kolejkowane. Czas odbioru wyznacza początek przerwy. Po 180 s bez poprawnego sygnału powstaje jeden krytyczny HEALTH-02. Powrót dostaje osobny wpis z początkiem luki. Zły stan źródeł zgłoszony przez agenta lub brak odświeżenia próbki przez ponad 90 s daje `sources_unavailable` przy czynnym połączeniu. Bieżące podłączenie monitoruje dostęp do źródła SSH.
- Agent przekazuje zredagowane powiadomienia o sprawach. Kolejka SQLite w katalogu relay mieści 100 tys. pozycji. Przy jej pełnym stanie wpis pozostaje do obsługi w lokalnym outboxie. Hub uznaje identyczną powtórkę tego samego ID hosta i zdarzenia. Inną treść dla tego ID odrzuca. Przechowuje czas odbioru i odcisk certyfikatu. Limit wynosi 6000 przyjętych ramek zdarzeń na certyfikat w minucie. Nieudana dostawa w FIFO czeka na ponowienie z opóźnieniem od 5 s do 30 min. Trwały błąd blokuje kolejne zdarzenia, podczas gdy heartbeat działa osobno.
- `history` pokazuje do 10 tys. najnowszych wpisów z jednej organizacji oraz flagę ograniczenia zakresu. Pierwsza obserwacja logowania AUTH-01 w danej godzinie UTC po co najmniej 10 wcześniejszych alertach z okresu co najmniej 7 dni jest wskazówką do sprawdzenia. Porównanie źródeł i zmian obrazu z FIM działa w oknie 600 s. Wymaga opcji `fleet_aliases` i odrębnego [klucza organizacji](RUN.md) na agentach. Domyślnie agenci nie przekazują aliasów. Zbieżność obrazu nie potwierdza zmiany konkretnego pakietu. Testy używają syntetycznych aliasów. Brak wzbogacania o globalną reputację.
- Jedna instancja ma wspólną lokalną administrację bazy. Identyfikator organizacji ogranicza wyniki poleceń i trasę powiadomień. Do izolacji różnych klientów użyj osobnych instancji, kont i katalogów. Lokalnego CLI nie udostępniaj klientom. Nie ma zdalnego odczytu, zdalnej administracji ani automatycznego usuwania historii. Przed osiągnięciem limitu 262144 stron SQLite konieczna jest archiwizacja oraz uzgodniona retencja przez operatora. Monitoruj miejsce także na WAL.

## Kanały Huba

Po zmianie konfiguracji uruchom ponownie zmienioną usługę. Wyłączenie `hub` anuluje oczekujące wysyłki do Huba w lokalnej bazie oraz w kolejce `relay`. W relay pozostają numery i identyfikatory anulowanych pozycji oraz liczniki sekwencji. Włączenie kanału nie wznawia tych wysyłek. Przy wyłączeniu wyłącznie `fleet_aliases` albo braku poprawnego klucza agent usuwa z obu kolejek opcjonalne aliasy przed wysyłką, zachowując same zdarzenia. Ponowienie po utracie potwierdzenia może pominąć oba aliasy. Hub potwierdza wówczas odbiór bez zmiany wcześniejszego zapisu. Nie można w ten sposób wycofać danych już przekazanych.

Wyłączenie ntfy lub zmiana organizacji, przypiętego adresu albo tematu anuluje wcześniejsze ponowienia. Alarm pozostaje dostępny w lokalnej historii. Po aktualizacji ze starszej wersji istniejące próby ntfy bez potwierdzonego przypisania do odbiorcy nie są wznawiane. Sprawdź je przez `nps-hub alerts -org lab`. Przejściowa utrata łączności, brak dostępu do pliku tematu i rotacja tokenu dla tego samego odbiorcy nie wycofują zgody.

Każdy alarm trafia do trwałej tabeli i na standardowe wyjście procesu dla dziennika usługi. `nps-hub alerts -org lab` pokazuje ostatnie 1000 alarmów. `metrics` generuje format tekstowy Prometheus bez nazw klientów i adresów. Włącz odczyt wyłącznie przez chroniony mechanizm administracyjny. Długość kolejki i wiek najstarszej oczekującej dostawy, awarie ntfy, brak hostów, luki źródeł i maksymalny wiek heartbeat są oddzielnymi miarami.

Opcjonalne fragmenty konfiguracji `hub.json` po włączeniu prywatnych usług przez właściciela mogą wyglądać tak.

```json
{
  "ntfy": {
    "org": "lab",
    "address": "192.0.2.11:443",
    "url_file": "/etc/nps-hub/topic.url",
    "token_file": "/etc/nps-hub/ntfy.token",
    "ca": "/etc/nps-hub/notify.crt"
  },
  "ping": {
    "address": "192.0.2.12:443",
    "url_file": "/etc/nps-hub/pulse.url"
  }
}
```

Temat ntfy musi być prywatny, z wymaganą autoryzacją. Plik URL zawiera pełny adres HTTPS z pojedynczym segmentem tematu. Port musi odpowiadać przypiętemu IP. Odbiorca dostaje wyłącznie numer alarmu, typ i wagę, bez adresów, załączników i akcji. Po 12 niepowodzeniach sprawdź konfigurację i użyj `nps-hub retry -id "$ALERT_NUMBER"`. Po utracie odpowiedzi może wystąpić duplikat. Jedna instancja obsługuje jedną trasę ntfy.

Ping z pustym ciałem wychodzi co minutę do osobnego, skonfigurowanego przez administratora odbiornika zgodnego z Healthchecks. Adres HTTPS w pliku może zawierać ścieżkę, bez parametrów zapytania. Wymagany jest niedawny poprawny heartbeat, postęp zapisu i obsługi dostaw oraz brak nieskutecznych powiadomień na wybranej trasie. Alarm braku pingów generuje niezależny odbiornik. Skonfiguruj go i wykonaj próbę zatrzymania Huba na VM. Brak pomiaru u rzeczywistego dostawcy.

## Raport i odpowiedź do Abuse

```sh
nps-hub report -org lab -host "$HOST_ID" -incident "$CASE_ID" -lang pl
nps-hub report -org lab -host "$HOST_ID" -incident "$CASE_ID" -lang en
```

Raport rozdziela obserwacje, luki oraz potwierdzenia. Po rzeczywistym sprawdzeniu historii dostępu operator może zarejestrować ten fakt.

```sh
nps-hub confirm -org lab -host "$HOST_ID" -incident "$CASE_ID" -action access_reviewed
```

Pozostałe dozwolone identyfikatory to `keys_rotated`, `host_isolated`, `package_verified` i `egress_reviewed`. Polecenie jedynie odnotowuje fakt zgłoszony przez operatora. Szkic do Abuse wymaga ręcznej oceny i wysyłki. NPS nie kontaktuje się z podmiotami trzecimi na podstawie zdarzeń.

## Analiza na wyraźne żądanie

Wywołanie `analyze` jest oddzielnym procesem CLI Huba, bez zadań uruchamianych przez samo odświeżenie. Dostęp należy przyznać zatwierdzonemu administratorowi i ograniczyć w systemie operacyjnym. Na koncie `nps-ai` udostępnij wyłącznie odczyt bazy zdarzeń Huba z jej WAL i SHM, prywatny katalog księgi `/var/lib/nps-ai` oraz poświadczenie dedykowanego projektu OpenAI pod `/run/credentials/nps-ai/openai`. Nie udostępniaj klucza odbiornika, konta agenta, danych klientów ani klucza urzędu. Sprawdź ACL i profile SELinux na konkretnej VM. Katalog stanu musi być niedostępny do zapisu dla grupy i pozostałych użytkowników. Proces otwiera bazę odbiornika tylko do odczytu. Nie uruchamiaj go jako root.

Przykład `/etc/nps-ai/policy.json` jest wyłączony i celowo ma nieważne terminy oraz stawki. Domyślna instalacja nie potrzebuje tego pliku. Przed aktywacją administrator sprawdza zgodność wersji, zasady retencji i aktualny cennik z uwzględnieniem ewentualnych dopłat. Brak wiarygodnego limitu kosztu wymaga pozostawienia funkcji wyłączonej.

```json
{
  "enabled": false,
  "org": "lab",
  "host": "11111111111111111111111111111111",
  "locale": "pl",
  "model": "gpt-5.4-mini-2026-03-17",
  "input_micro_per_million": 0,
  "output_micro_per_million": 0,
  "daily_micro": 1000000,
  "monthly_micro": 20000000,
  "expires_utc": 0,
  "approval": ""
}
```

1. Wskaż jedną parę organizacji i hosta. Podaj cenę za milion tokenów w mikro-USD oraz termin jako Unix UTC do 31 dni naprzód. Wersja modelu jest przypięta w kodzie i wymaga testu zgodności przed wykorzystaniem. Przygotuj propozycję z `enabled` ustawionym na `true` i pustym polem `approval`. Takie ustawienie nadal blokuje żądania.
2. Użyj `nps-hub preview -org lab -host "$HOST_ID" -incident "$CASE_ID"`. Wynik zawiera proponowaną politykę, informację o retencji, skrót do zatwierdzenia oraz kompletną projekcję danych incydentu w polu `projection`. Tylko ta projekcja jest wkładem sprawy do stałego żądania. Przekazywane są lokalne aliasy, zatwierdzone reguły, liczniki i odstępy. Nie przekazuj identyfikatorów spraw przez metadane API.
3. Po sprawdzeniu danych wpisz skrót do `approval` w chronionym pliku. Służy do wykrycia zmiany konfiguracji. Uprawnienie administratora wynika z dostępu do pliku i konta procesu. Zmiana zakresu, stawki lub terminu wymaga nowej akceptacji. Wyłączanie polega na atomowej podmianie polityki na wyłączoną. Aktywne żądanie jest wtedy anulowane w miarę możliwości. Nie można wycofać wysłanych danych.
4. Jedynie na zatwierdzonym wdrożeniu i po akceptacji kosztów wykonaj `nps-hub analyze -org lab -host "$HOST_ID" -incident "$CASE_ID"`. Żądanie kierowane jest wyłącznie do Responses API. Po akceptacji wyniku odczytaj raport z `-comment` i językiem zgodnym z polityką. Brak komentarza nie wpływa na alert. Do statystyk służy `nps-hub stats`.

Rezerwacja w osobnej księdze SQLite obejmuje 272000 tokenów wejścia, czyli pełną granicę wejścia przypiętego modelu, oraz 1200 wyjścia. Koszt w mikro-USD zaokrąglany jest w górę osobno dla wejścia i wyjścia. Oba limity według UTC są sprawdzane we wspólnej transakcji dla wszystkich hostów używających tej księgi. Utrzymuj jedną księgę i jedną konfigurację limitów na wdrożenie. Przy nieznanym koszcie pełna rezerwacja pozostaje w księdze, a przy wiarygodnym zużyciu rozliczane są raportowane tokeny. W ostatnich 20 sekundach doby analiza jest wstrzymana. Limit czasu żądania wynosi 15 s. Po terminalnym błędzie `nps-hub permit-retry -org lab -host "$HOST_ID" -incident "$CASE_ID"` zezwala na kolejną jawną analizę i nową rezerwację. Nie zwalnia poprzedniej kwoty. Udanych analiz i nierozliczonych prób nie można tak ponowić.

Brak automatycznej kolejki AI i historycznych wysyłek. Nieznana reguła, ponad 32 rekordy lub przekroczenie 8 KiB projekcji powodują pominięcie analizy. Komentarz jest dostępny tylko dla zarejestrowanej wersji materiału. Ewentualna sugestia jest zwykłym tekstem bez funkcji wykonawczych. Uzgodnij czas przechowywania wyników i księgi z czasem przechowywania spraw. Obecna wersja wymaga ręcznego nadzoru retencji. `store: false` ogranicza stan odpowiedzi. Domyślne logi monitorowania nadużyć dostawcy mogą przechowywać treść do 30 dni, a wyjątkowo dłużej.

Dokumentacja interfejsów obejmuje [TLS w Go](https://pkg.go.dev/crypto/tls), [ntfy](https://docs.ntfy.sh/publish/), [Healthchecks](https://healthchecks.io/docs/), [format Prometheus](https://prometheus.io/docs/instrumenting/exposition_formats/), [Structured Outputs](https://developers.openai.com/api/docs/guides/structured-outputs), [wersję modelu i ograniczenia wejścia](https://developers.openai.com/api/docs/models/gpt-5.4-mini) oraz [retencję](https://developers.openai.com/api/docs/guides/your-data).
