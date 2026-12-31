# Pliki do przeglądu przed integracją

`npsctl export --redacted --format NAZWA` wypisuje wynik na standardowe wyjście. Pracuje na bieżącej projekcji obejmującej maksymalnie 100 spraw. Polecenie nie nawiązuje połączeń, nie wyznacza odbiorców i nie zapisuje potwierdzenia dostawy. Poniższe formaty przeszły testy lokalne na syntetycznych rekordach. Transporty i dostępność usług dostawców wymagają odrębnych prób.

Przykład na danych wygenerowanych przez `make demo` w odizolowanym środowisku

```sh
umask 077
bin/npsctl --state build/demo export --redacted --format matrix >build/matrix.jsonl
bin/npsctl --state build/demo export --redacted --format alertmanager >build/alerts.json
bin/npsctl --state build/demo export --redacted --format influx >build/metrics.line
```

Dla każdego z 20 formatów poniżej odmowa następuje przed wypisaniem pierwszego rekordu przy nieznanym identyfikatorze reguły, stanie, wadze, duplikacie ID lub przekroczeniu rozmiaru listy. Po błędzie zapisu odrzuć plik częściowy. Każdy rekord korzysta z kontrolowanych słowników. Alias sprawy jest stały w obrębie formatu i pozwala powiązać rewizje, dlatego wynik traktuj jako prywatny. Wyliczenie aliasu zakłada, że NPS wygenerował losowy identyfikator sprawy. Treść zdarzeń, źródła, adresy i argumenty procesów pozostają poza eksportem.

Domyślnie jedna linia zawiera pojedynczy obiekt JSON. Przy więcej niż jednej linii nie wysyłaj całego pliku jako jednej wiadomości. Wyjątki opisano poniżej. Każde przekazanie wymaga zgody, kontroli odbiorcy i przeglądu danych poza NPS. Weryfikuj uprawnienia, terminy i aktualność sprawy zgodnie z [procedurą dostawy](CONNECTORS.md). Gdy bilet już istnieje, przygotuj komentarz do niego. Po niejednoznacznym potwierdzeniu najpierw sprawdź jego istnienie.

| Format CLI | Specyfikacja dostawcy | Zawartość i warunki użycia |
|---|---|---|
| `gotify` | [Gotify](https://gotify.net/docs/more-pushmsg) | Tytuł, komunikat i priorytet 5. Prywatną aplikację i uwierzytelnianie w nagłówku ustala administrator. |
| `apprise` | [Apprise](https://github.com/caronc/apprise-api) | Tytuł i treść. Wybierz wcześniej zatwierdzony alias własnej konfiguracji. Nie dołączaj adresów ani konfiguracji do treści. |
| `telegram` | [Telegram](https://core.telegram.org/bots/api#sendmessage) | Zwykły tekst bez podglądu stron. Oddzielnie wybierz zatwierdzony prywatny czat i po dostawie sprawdź pole potwierdzenia. |
| `discord` | [Discord](https://docs.discord.com/developers/resources/webhook) | Pusta lista dozwolonych wzmianek. Ustal prywatny kanał w konfiguracji webhooka. |
| `slack` | [Slack](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) | Blok zwykłego tekstu z tekstem zastępczym. Sprawdź widoczność kanału. |
| `teams-workflows` | [Teams](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook) | Karta Adaptive Card 1.0, pojedynczy blok tekstu. Zweryfikuj szablon i współwłaściciela przepływu. |
| `matrix` | [Matrix](https://spec.matrix.org/latest/client-server-api/) | Treść zdarzenia m.room.message o typie m.notice. Wymaga klienta, sali i stałego ID transakcji przy ponowieniu. W sali szyfrowanej użyj wyłącznie zgodnego klienta. |
| `pushover` | [Pushover](https://pushover.net/api) | Zwykły priorytet. Poza plikiem wybierz aplikację i odbiorcę. |
| `mattermost` | [Mattermost](https://developers.mattermost.com/integrate/webhooks/incoming/) | Pole tekstowe. Docelowy kanał prywatny wyznacza konfiguracja webhooka. |
| `pagerduty` | [PagerDuty Events v2](https://developer.pagerduty.com/api-reference/368ae3d938c9e-send-an-event-to-pager-duty) | Stały dedup_key dla jednej sprawy. Otwarta sprawa ma typ trigger, rozwiązana resolve. Weryfikuj bieżącą rewizję i przypisz osobno właściwą usługę. |
| `jira` | [Jira Cloud v3](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/) | Opis ADF v1. Dobierz prywatny projekt, typ oraz wymagane pola po weryfikacji metadanych projektu. |
| `gitlab` | [GitLab Issues](https://docs.gitlab.com/api/issues/) | Zgłoszenie poufne. Konieczny wybrany projekt prywatny. |
| `github` | [GitHub Issues](https://docs.github.com/en/rest/issues/issues#create-an-issue) | Tytuł i treść. Użyj wyłącznie zweryfikowanego prywatnego repozytorium i sprawdź reguły automatyzacji. |
| `splunk` | [Splunk HEC](https://help.splunk.com/en/splunk-enterprise/get-data-in/get-started-with-getting-data-in/10.0/get-data-with-http-event-collector/format-events-for-http-event-collector) | Obiekt zdarzenia z czasem uniksowym w sekundach. Odrębnie zatwierdź wejście i indeks. |
| `elastic` | [Elasticsearch Bulk](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-bulk) | NDJSON z dwiema liniami na rewizję. Operacja create wymaga docelowego indeksu. Zachowaj końcowy LF i sprawdź wynik każdej pozycji. |
| `opensearch` | [OpenSearch Bulk](https://docs.opensearch.org/latest/api-reference/document-apis/bulk/) | NDJSON z dwiema liniami na rewizję. Operacja create używa stabilnego klucza dokumentu. Przy konflikcie zweryfikuj poprzedni zapis. |
| `graylog` | [Graylog GELF](https://go2docs.graylog.org/current/getting_in_log_data/gelf_format.html) | GELF 1.1. Każdy obiekt jest osobnym komunikatem z syntetycznym oznaczeniem źródła nps. |
| `alertmanager` | [Alertmanager v2](https://prometheus.io/docs/alerting/latest/alerts_api/) | Jedna tablica JSON. Stabilny alias sprawy rozróżnia alarmy, a waga i status są adnotacjami. Ręczny zrzut nie odświeża czasu życia alertu. |
| `grafana` | [Grafana](https://grafana.com/docs/grafana/latest/developers/http_api/annotations/) | Adnotacja na poziomie organizacji, czas w milisekundach. Wymaga prywatnej organizacji i zgody na widoczność adnotacji. |
| `influx` | [InfluxDB](https://docs.influxdata.com/influxdb/v2/reference/syntax/line-protocol/) | Protokół liniowy, czas w nanosekundach. Pięć serii liczby otwartych spraw w bieżącym widoku według wagi, bez identyfikatorów w etykietach. |

Dodatkowe formaty `ecs`, `loki` oraz `otlp` przygotowuje CLI. To odrębne widoki JSON dla [ECS](https://www.elastic.co/docs/reference/ecs), [Loki](https://grafana.com/docs/loki/latest/reference/loki-http-api/) i [OTLP](https://opentelemetry.io/docs/specs/otlp/). Użycie eksportera, kontrolę częściowej akceptacji i separację odbiorców trzeba sprawdzić w izolowanym środowisku integracyjnym.

## Testy

`go test -count=1 -race ./internal/connector` sprawdza listę formatów, strukturę i powtarzalność rekordów, wspólny klucz kolejnych rewizji, odrzucanie niepoprawnych danych i zachowanie przy przerwanym zapisie. Fikcyjne dowody zawierają pułapkę tekstową, adres i wzmiankę grupową. Test wymaga ich nieobecności w każdym formacie.
