# Powiadomienia, dyżury i telemetria

**Pierwszy działający przekrój** obejmuje lokalny syslog, panel i CLI oraz dwa jawnie włączane kanały, SMTP z TLS i podpisany webhook HTTPS. Pierwsze wydanie Huba dodaje prywatny ntfy, pomiar dostępności z osobnej maszyny i metryki Prometheusa. Pozostałe adaptery można włączać osobno po testach zgodności. Każdy zachowuje model sprawy i [zasady dostawy](ARCHITECTURE.md).

## Zachowanie po instalacji

- Brak wysyłek do stron trzecich. Integracje nie dziedziczą adresów z Pleska, zdarzeń ani źródeł audytu. Administrator konfiguruje trasy poza danymi monitorowanego hosta. Panel pokazuje alias celu, zakres, ostatnią próbę, wynik i opóźnienie. Podgląd nie wywołuje transportu. Wybranie testu syntetycznego wymaga osobnego świadomego działania i nie uruchamia alarmu produkcyjnego.
- Trasa określa właściciela, dozwolone hosty, kategorie, minimalną wagę, tryb natychmiastowy lub zestawienie, język, godziny ciszy, strefę IANA, odbiorcę zapasowego i bezpieczny zakres pól. Pierwszy alarm high lub critical oraz wzrost wagi omijają ciszę. Niezatwierdzony cel pozostaje wyłączony. Jeśli Hub przejął trasę, agent nie nadaje na nią ponownie. Osobną trasę awaryjną oznacz wprost.
- Pierwsze wykrycie, eskalacja, brak potwierdzenia po 15 minutach i rozwiązanie mają oddzielne wpisy. Aktualizacje bez wzrostu wagi łącz w okna 15 minut. Eskalację dostarcz natychmiast mimo wcześniejszego potwierdzenia. Awaria kanału trafia do panelu i innego, wcześniej wybranego celu. Nigdy nie alarmuj o awarii kanału przez ten sam kanał. Wznowienie źródła kończy wyłącznie powiązany alarm dostępności.

## Jeden kontrakt dostawy

Przykład syntetycznego komunikatu wychodzącego. Nie zastępuje kontraktu obserwacji agenta. Teksty pochodzą ze słownika reguł. Skrócona wersja na ekran blokady zawiera jedynie wagę, alias sprawy i nazwę reguły.

```json
{
  "v": 1,
  "delivery_id": "D3",
  "incident_id": "I7",
  "revision": 3,
  "reason": "escalated",
  "at": "2030-01-02T03:04:05Z",
  "host": "H2",
  "severity": "critical",
  "rule": "CORR-01",
  "observed": "Po logowaniu administratora zmienił się program i pojawił się autostart.",
  "limitation": "Brak potwierdzenia związku między sesją a zmianami.",
  "next_check": "Porównaj oś czasu z zatwierdzonymi pracami."
}
```

1. W tej samej transakcji co zmiana sprawy utwórz rekord outbox z unikalnością po celu, sprawie, rewizji i powodzie. W obrębie organizacji nadaj losowy identyfikator dostawy i zachowaj niezmienne bajty treści. Nowy cykl przypomnienia otrzymuje własną rewizję. Blokada z terminem wygaśnięcia pozwala przejąć niedokończoną wysyłkę po awarii. Przed wysyłką ponownie sprawdź aktywność trasy i uprawnienia. Po wyłączeniu anuluj oczekujące wysyłki.
2. Dla webhooka wyślij JSON z nagłówkami `Idempotency-Key` równym ID dostawy, `X-NPS-Timestamp` w sekundach UTC, `X-NPS-Key-Id` i `X-NPS-Signature` w formacie `v1=<hex>`. Użyj HMAC-SHA256 z osobnym losowym sekretem celu. Wejście stanowią znacznik czasu, kropka, identyfikator dostawy, kropka i dokładne bajty JSON. Odbiornik sprawdza podpis w stałym czasie przed interpretacją danych, dopuszcza odchylenie 5 minut i utrwala ID przez co najmniej 7 dni. Ponowienie podpisuj na nowo z tym samym ID. Prawidłowy duplikat zwraca sukces bez powtarzania skutku.
3. Wynik przyjęcia przez transport nie potwierdza przeczytania. Przetwarzaj odpowiedzi według kontraktu konkretnego API. Ogranicz czas próby do 10 s i treść odpowiedzi do 64 KiB. Błędy przejściowe, HTTP 408, 429 i 5xx ponawiaj z losowym opóźnieniem od 5 s do 30 min, respektując dłuższe `Retry-After`. Dla SMTP rozróżnij klasy 4xx i 5xx. Po 8 próbach odłóż wiadomość do kolejki błędów. Błąd uwierzytelnienia lub polityki wymaga poprawienia konfiguracji. Przy nieznanym wyniku utworzenia biletu najpierw sprawdź jego istnienie. Starsza rewizja nie może cofnąć rozwiązania sprawy.
4. Izoluj kolejki i limity przepustowości według celu i organizacji. Zarezerwuj osobną przepustowość na alarmy krytyczne. Po przepełnieniu agreguj powtórki, pokaż liczbę utraconych aktualizacji i zachowaj historię spraw w lokalnym magazynie. Nie obiecuj dokładnie jednej dostawy przez SMTP lub komunikator.

## Katalog adapterów

| Kanał i dokumentacja | Sposób działania i kryterium odbioru |
|---|---|
| [SMTP](https://www.rfc-editor.org/rfc/rfc8314) | TLS z weryfikacją hosta od początku albo wymagany STARTTLS przed uwierzytelnieniem. Stały nadawca, dozwoleni odbiorcy, blokada CR/LF w nagłówkach. Jedno stabilne Message-ID na dostawę. Bez załączników. |
| Webhook HTTPS | POST na jeden zatwierdzony adres. Przyjęcie oznacza 2xx. Test odbiornika weryfikuje podpis, czas i powtórzenia. |
| [ntfy](https://docs.ntfy.sh/publish/) i [Gotify](https://gotify.net/docs/pushmsg) | Na Hubie prywatny temat ntfy z wymaganą autoryzacją lub osobna aplikacja Gotify. Token w nagłówku. Ogranicz priorytet do skali dostawcy. Bez załączników, akcji i automatycznego otwierania adresów. |
| [Apprise API](https://github.com/caronc/apprise-api) | Własna instancja z wcześniej skonfigurowanym zestawem celów. Wysyłka wyłącznie po aliasie konfiguracji. Wyłącz dynamiczne adresy i tryb przekazywania konfiguracji w żądaniu. |
| [Telegram](https://core.telegram.org/bots/api#sendmessage) | `sendMessage` do zatwierdzonego czatu. Bez formatowania i podglądu linków. Sprawdź również pole `ok`. Ukryj całą ścieżkę żądania z tokenem. |
| [Discord](https://docs.discord.com/developers/resources/webhook) i [Slack](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) | Sekretny webhook przypisany do kanału. Discord z `allowed_mentions.parse=[]`, Slack z blokami `plain_text`. Blokuj wzmianki grupowe. Nie zakładaj możliwości edycji wysłanej wiadomości. |
| [Microsoft Teams Workflows](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook) | Szablon przepływu dla webhooka i karta Adaptive Card bez przycisków wykonawczych. Ustal współwłaściciela przepływu i test po zmianie właściciela. |
| [Matrix](https://spec.matrix.org/latest/client-server-api/) | Jedna zatwierdzona sala, `m.room.message`, typ `m.notice`. Ponowienia używają tego samego identyfikatora transakcji. Pokój szyfrowany wymaga klienta ze sprawdzoną obsługą szyfrowania. W przeciwnym razie odmów wysyłki. |
| [PagerDuty Events API v2](https://docs.pagerduty.com/incident-management/incidents/event-management) | Jeden `dedup_key` na cykl sprawy w danej integracji, odrębny od ID dostawy. Wyzwolenie i eskalacja używają tego samego klucza. Rozwiązanie z NPS kończy odpowiadający mu alarm. |
| [Jira Cloud](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/) i [GitLab Issues](https://docs.gitlab.com/api/issues/) | Tylko jawnie wskazany prywatny projekt. GitLab dodatkowo z flagą poufności. Jedna sprawa tworzy jedno zgłoszenie. Zachowaj identyfikator zewnętrzny oraz znacznik korelacji w zgłoszeniu. Przy kolejnych rewizjach dodaj komentarz. W razie niepewnej widoczności lub niejednoznacznego dopasowania wstrzymaj operację. |

Nowe wdrożenia kieruj do wspieranych narzędzi dyżurowych. [Atlassian kończy obsługę Opsgenie 15 grudnia 2027](https://www.atlassian.com/software/opsgenie/migration). Migracja istniejącego mostu wymaga testu deduplikacji, odtworzenia eskalacji i wyłączenia starej trasy. Wersja pierwsza nie wymaga natywnego adaptera Opsgenie.

## Telemetria i niezależny nadzór

- [Prometheus](https://prometheus.io/docs/instrumenting/exposition_formats/) i [Grafana](https://grafana.com/docs/grafana/latest/datasources/prometheus/). Udostępnij metryki dopiero po aktywacji na chronionym interfejsie administracyjnym. Panel pokazuje liczbę otwartych spraw według wagi, wiek ostatniego heartbeat, długość kolejki i czas najstarszego oczekującego alarmu. Dozwolone etykiety pochodzą z ograniczonych słowników kategorii, wyniku i adaptera. Bez IP, domen, identyfikatorów spraw i swobodnych nazw użytkowników.
- [Loki](https://grafana.com/docs/loki/latest/reference/loki-http-api/) i [OTLP](https://opentelemetry.io/docs/specs/otlp/). Wysyłaj wersjonowane, zredagowane komunikaty partiami. Dla Loki użyj `/loki/api/v1/push` z czasem nanosekundowym jako ciągiem cyfr. Dla OTLP/HTTP użyj `/v1/logs` z oficjalnym eksporterem. Odróżniaj odrzucenie części partii od pełnego sukcesu. Nie ponawiaj całej przyjętej częściowo partii.
- SIEM przez [syslog TLS](https://www.rfc-editor.org/rfc/rfc5425) albo JSON zgodny z [ECS](https://www.elastic.co/docs/reference/ecs). Mapuj czas zdarzenia, kod reguły, pseudonim hosta i ID obserwacji. Oznacz źródło NPS i odfiltruj własne komunikaty z ponownej detekcji. Nie eksportuj surowych dzienników.
- **Nadzór nad Hubem.** Host wysyła co 60 s uwierzytelniony sygnał do niezależnego Huba. Po 180 s bez świeżego sygnału Hub alarmuje o utracie kontaktu. Hub wysyła osobny, pusty sygnał dopiero po kontroli postępu odbiornika, zapisu i procesu dostaw. Drugi niezależny odbiornik, np. [Healthchecks](https://healthchecks.io/docs/), alarmuje własną drogą po zaniku sygnałów Huba. Osobne konta, zasilanie i kanał powiadomień. Nie przekazuj zewnętrznemu odbiornikowi danych incydentu. Zaplanowaną przerwę ogranicz czasowo i zapisz w audycie.

## Zabezpieczenia i testy

Sekrety każdego celu trzymaj w magazynie poświadczeń. URL webhooka, token bota, adres pingu i dane dostępowe są sekretami. Wyłącz śledzenie treści HTTP i oczyszczaj błędy transportu przed logowaniem. Używaj TLS z weryfikacją nazwy. Wyłącz przekierowania i niejawne proxy. Sprawdzaj adresy IPv4 i IPv6 po każdym rozwiązaniu DNS, również przy ponowieniach, i łącz się wyłącznie ze zweryfikowanym adresem. Blokuj dostęp do metadanych chmury, adresów lokalnych i prywatnych. Dla własnego odbiornika wewnętrznego wymagaj jawnego przypięcia nazwy, adresu i portu w zaufanej konfiguracji. Żadne pole alertu nie wskazuje nowego odbiorcy. Wyklucz komendy, odpowiedzi zwrotne sterujące agentem i automatyczne wiadomości na adresy znalezione w logach.

CI używa atrap protokołów i sterowanego zegara, bez prawdziwych tokenów i zewnętrznych usług. Testuj brak ruchu po instalacji, rozdzielenie klientów, 1000 duplikatów, eskalację w ciszy nocnej, timeout po przyjęciu, 429, częściowy sukces, restart kolejki, wygasły certyfikat, zmianę DNS, odwołanie zgody i próbę wstrzyknięcia nagłówka. Symulacja utraty Huba ma zakończyć się alarmem z niezależnego odbiornika nawet przy zatrzymanym procesie NPS.
