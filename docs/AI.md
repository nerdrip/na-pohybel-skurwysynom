# Opcjonalny komentarz do incydentu

Hub w Go może dodać do sprawy krótkie podsumowanie, hipotezy i listę pytań do sprawdzenia. Silnik reguł sam ocenia zagrożenie i wysyła alert. Awaria modelu, brak budżetu lub usunięcie integracji nie mogą zmienić stanu sprawy, priorytetu, czasu powiadomienia ani dostępności dowodów.

## Granica zaufania

1. **Domyślnie wyłączone.** W trybie lokalnym i przy wyłączonej funkcji komponent AI nie otwiera połączeń, nie rozwiązuje DNS, nie odczytuje klucza ani nie tworzy kolejki zaległych wysyłek. Agent i rozszerzenie Pleska nie wywołują API.
2. **Zgoda w Hubie.** Administrator z osobnym uprawnieniem wybiera zakres hostów, język PL lub EN, zatwierdzony model i limity. Przed aktywacją widzi dokładny przykład wysyłanych pól i informację o retencji. Zmiana zakresu wymaga ponownego potwierdzenia. Wyłączenie zatrzymuje oczekujące zadania i anuluje aktywne żądania w miarę możliwości. Nie można cofnąć danych już przekazanych.
3. **Izolacja.** Osobny proces roboczy na zaufanym Hubie poza monitorowanym hostem, bez roota, dostępu do plików hosta, poświadczeń Pleska ani narzędzi wykonawczych. Użyj dedykowanego projektu OpenAI i konta usługi z uprawnieniami ograniczonymi do potrzebnych wywołań. Klucz dostarcz w czasie pracy z magazynu sekretów. Nigdy przez repozytorium, formularz rozszerzenia, argumenty procesu ani logi. Zezwól tylko na HTTPS do ustalonego punktu API z weryfikacją TLS, bez przekierowań i adresów wybieranych przez zdarzenia.
4. **Kolejność.** Po utrwaleniu incydentu i zleceniu powiadomienia osobny proces odczytuje sprawę. Przed wysyłką ponownie sprawdza uprawnienia, zakres i budżet. Uruchom go najwyżej raz na istotną zmianę dowodów po deduplikacji. Duplikaty, sam wzrost licznika i kliknięcia odświeżenia nie generują nowych zleceń. Po wznowieniu funkcji nie wysyłaj automatycznie starych zdarzeń.

## Dane wysyłane do modelu

Zbuduj od podstaw nową strukturę Go z jawną listą pól. Żadne surowe mapy, metadane organizacji ani swobodne ciągi z czujników nie mogą przejść do serializacji. Nie przesyłaj logów, nazw kont i domen, IP, nazw klientów, kluczy, ścieżek, argumentów procesów, kodu, treści plików, komentarzy operatora ani próbek. Reguły i znaczenie ich identyfikatorów pochodzą z zaufanego katalogu w kodzie Huba. Nieznany identyfikator lub błędny format blokuje wysyłkę.

Przykład syntetyczny pokazuje kompletną projekcję sprawy. Wszystkie aliasy tworzy Hub na potrzeby jednej analizy. Zachowaj lokalnie mapowanie do rzeczywistych dowodów z uwzględnieniem organizacji, hosta i wersji sprawy. Nie umieszczaj identyfikatorów rzeczywistych w metadanych API.

```json
{
  "version": 1,
  "locale": "pl",
  "events": [
    {"id":"E1","host":"H1","source":"S1","rule":"AUTH-01","offset_s":0,"count":1},
    {"id":"E2","host":"H1","source":null,"rule":"FIM-01","offset_s":22,"count":1},
    {"id":"E3","host":"H1","source":null,"rule":"PERSIST-01","offset_s":41,"count":1},
    {"id":"E4","host":"H1","source":null,"rule":"CORR-01","offset_s":41,"count":1},
    {"id":"E5","host":"H1","source":null,"rule":"NET-01","offset_s":65,"count":80}
  ]
}
```

Wersja 1 obejmuje pierwsze niezatwierdzone logowanie roota hasłem, zmianę pliku wykonywalnego, wykrycie mechanizmu trwałości, korelację tych sygnałów i masowy ruch wychodzący na TCP/22. `CORR-01` jest wnioskiem silnika z wcześniejszych zdarzeń. Nie licz go jako niezależnego źródła. `offset_s` oznacza liczbę sekund od początku sprawy. `count` oznacza liczbę obserwacji po grupowaniu danego rodzaju sygnału. Każdy element ma własne ID. Akceptuj wyłącznie aliasy nadane lokalnie i dodatnie liczniki. Ogranicz do 32 zdarzeń i 8 KiB projekcji. Przy przekroczeniu limitu pokaż lokalny opis bez AI.

## Wywołanie i wynik

Użyj pojedynczego żądania `POST https://api.openai.com/v1/responses`. Ustaw `store: false`, `background: false`, `max_output_tokens: 1200` i pomiń narzędzia, pliki, konwersacje oraz poprzednie odpowiedzi. Pole `text.format` ma zawierać `type: "json_schema"`, `name: "nps_incident_v1"`, `strict: true` i `schema` z [kontraktu](../contracts/ai-result.schema.json). Użyj modelu pozwalającego na ten format. Zmiana wersji modelu wymaga ponownego testu zgodności. Nie przełączaj na swobodny tekst przy błędzie schematu.

Stała instrukcja systemowa wymaga opisu obserwacji, oddzielnych hipotez oraz ograniczeń dowodowych. Zabrania zgadywania tożsamości sprawcy, treści poleceń, przejęcia danych lub przyczyny włamania. Tekst wejściowy traktuj jako dane. Model nie może generować poleceń, odnośników, decyzji o izolacji ani zmian ustawień. Przykład poprawnej odpowiedzi dla danych wyżej pokazuje dopuszczalny stopień pewności.

```json
{
  "summary": "Po logowaniu roota wykryto zmianę programu, mechanizm trwałości i masowy ruch wychodzący na port 22.",
  "evidence_ids": ["E1","E2","E3","E5"],
  "hypotheses": [
    {"claim":"Zmiana programu mogła mieć związek z wcześniejszym logowaniem.","evidence_ids":["E1","E2"]}
  ],
  "gaps": ["session_attribution","data_impact"],
  "next_checks": ["review_auth_timeline","compare_trusted_package","review_egress"]
}
```

**Walidacja w Hubie.** Akceptuj tylko ukończoną odpowiedź zawierającą jeden wynik tekstowy JSON zgodny ze schematem. Odrzuć zduplikowane klucze, dodatkowe pola, nieznane ID, dane innej sprawy, powtórzone wartości w listach i puste odwołania do dowodów. Limituj podsumowanie do 600 znaków, każdą z maksymalnie trzech hipotez do 300 znaków i listę kontroli do trzech pozycji. Sprawdź każdy identyfikator w obrębie pierwotnego zestawu. Po zmianie wersji sprawy odrzuć spóźniony wynik. Sam schemat nie potwierdza prawdziwości wniosków.

Pokaż wynik w sekcji „Komentarz AI” jako zwykły tekst po escapowaniu, bez HTML, Markdown i aktywnych linków. Dowody i nazwy czynności rysuje Hub z własnego, lokalizowanego katalogu. Pozycje `next_checks` tylko opisują czynność operatora. Nigdy nie służą do wywoływania funkcji. Komentarz nie może wyciszać alertów, zmieniać polityk, zarządzać aktualizacjami ani uruchamiać skryptów.

## Limity i prywatność

- Proponowane limity po włączeniu wynoszą 1 USD dziennie i 20 USD miesięcznie dla całego wdrożenia. Doba i miesiąc według UTC. Nie zakładaj dostępności środków na koncie. W panelu dostawcy skonfiguruj dodatkowo egzekwowany limit projektu, jeśli jest dostępny. Może zadziałać z opóźnieniem.
- Przed żądaniem atomowo zarezerwuj w bazie Huba górną granicę kosztu wejścia wraz z instrukcjami i schematem oraz pełnego limitu wyjścia według cennika zatwierdzonego dla danej wersji modelu. Kwoty w całkowitych jednostkach rozliczeniowych z zaokrągleniem w górę. Bez wiarygodnego cennika lub bezpiecznego ograniczenia kosztu pomiń AI. Uwzględnij równoległość i przetrwanie rezerwacji po restarcie.
- Przy wiarygodnym `usage` rozlicz rzeczywiste zużycie. Przy nieznanym wyniku zachowaj pełną rezerwację w danym okresie. Wyłącz automatyczne ponowienia klienta. Limit czasu 15 s. Odmowa, HTTP 429, błąd transportu i niekompletna odpowiedź dają lokalny opis oraz krótki kod przyczyny. Ponowienie wymaga nowej rezerwacji. Nie zapisuj treści błędów dostawcy.
- Bez rejestrowania promptów, treści odpowiedzi, nagłówków i surowych żądań w telemetrii. Akceptowany komentarz przechowuj tylko w obrębie sprawy, z jej kontrolą dostępu i retencją. Statystyki obejmują sumy kosztów, liczbę wywołań i kody wyników, bez nazw hostów. `store: false` ogranicza przechowywanie stanu odpowiedzi. Domyślne logi monitorowania nadużyć dostawcy mogą zawierać treści do 30 dni, z możliwymi wyjątkami prawnymi. Wymóg zerowej retencji wymaga osobnego potwierdzenia zgodności konta i modelu przed włączeniem.

## Odbiór w CI bez klucza i dostępu do sieci

Użyj podstawionego transportu HTTP w testach Go. Nie dodawaj testowego adresu dostawcy do konfiguracji produkcyjnej.

| Próba | Oczekiwany wynik |
|---|---|
| Wyłączona funkcja, utrata zgody w kolejce lub uruchomienie samego agenta | Zero odczytów klucza, zero żądań, zwykły alert |
| Syntetyczne logi z instrukcją dla modelu, tokenem pułapką i prywatną nazwą | Żadna wartość testowa nie trafia do treści żądania, nagłówków ani diagnostyki |
| Dwa równoległe zadania na ostatnią rezerwację oraz restart Huba | Najwyżej jedno wywołanie, księga spójna po restarcie |
| 1000 duplikatów tej samej wersji incydentu | Jeden komentarz i najwyżej jedno żądanie |
| Odmowa, przekroczenie czasu, 429, 5xx lub niekompletny JSON | Alert dostarczony niezależnie, brak automatycznej pętli ponowień |
| Obce ID, nieznana czynność, próba zmiany priorytetu, stara wersja | Wynik odrzucony bez skutków ubocznych |
| HTML i treść sugerująca wykonanie polecenia | Żadnego wykonania, aktywnego elementu, zewnętrznego połączenia ani zmiany w systemie |
| Odpowiedź zgodna z przykładem | Widoczna oddzielna adnotacja, odsyłacze do uprawnionych dowodów i niezmieniony stan sprawy |

## Dokumentacja dostawcy

[Format odpowiedzi](https://developers.openai.com/api/docs/guides/structured-outputs) · [Retencja danych](https://developers.openai.com/api/docs/guides/your-data) · [Projekty, uprawnienia i limity](https://help.openai.com/en/articles/9186755-managing-projects-in-the-api-platform) · [Tokeny rozumowania i limity wyjścia](https://developers.openai.com/api/docs/guides/reasoning?api-mode=responses) · [Testy bezpieczeństwa](https://developers.openai.com/api/docs/guides/safety-best-practices)
