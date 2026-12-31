# NPS v1 · granice formatów

[Replay](README.md) jest osobnym protokołem wejściowym dostępnym tylko w CLI. Produkcja nie udostępnia metody importu tego formatu. Obserwacje tworzą skompilowane czytniki w procesie agenta. Schemat SQLite jest oznaczony przez `PRAGMA user_version`, obecnie 2. Zmiana struktury lokalnej wymaga migracji i testu odtworzenia.

| Dane | Źródło i walidacja | Konsument |
|---|---|---|
| Konfiguracja v1 | [agent.json](../packaging/agent.json), [walidacja](../cmd/nps-agent/main.go) | Użytkownik nps, odczyt przy starcie |
| Lokalne zdarzenie | [Event](../internal/normalize/event.go), [czytniki](../internal/source/poll.go) | Reguły i SQLite, bez endpointu |
| Metadane narzędzi | [rejestr](tools.json), [parser](../internal/source/adapters.go), [hosting](../docs/HOSTING-IMPORT.md) | Jawnie wybrany eksport |
| Projekcja v1 | [wydawca](../internal/projection/summary.go), [walidator PHP](../plesk/plib/library/Summary.php) | Panel administratora, CLI awaryjne |
| Dostawa v1 | [Message](../internal/notify/message.go) | Syslog, HTTPS i SMTP |
| Hub v1 | [koperta i pola](../internal/hub/client.go), [odbiornik](../internal/hub/receiver.go) | Jednokierunkowe mTLS, tylko potwierdzenie |
| AI v1 | [lista dopuszczonych pól](../internal/ai/projection.go), [schemat wyniku](ai-result.schema.json) | Osobny proces Huba po aktywacji |

W projekcji wszystkie pola z typów View, Incident, Evidence, Channel, Health i Tool są obowiązkowe. Tablice puste mają postać `[]`. Daty w projekcji są całkowitymi sekundami Unix UTC, zero dla nieznanego ostatniego sukcesu. W dostawie pole at używa RFC3339. Techniczne identyfikatory źródeł i reguł są stabilne. Wiersz diagnostyczny jest tekstem. Pole detail nie może wybierać ścieżki, operacji ani adresu. Brak podmiotu przypisanego do próby sieciowej wyklucza NET-01. Dane historyczne nie służą do przedłużania heartbeat.

Panel odrzuca inną wersję, nadmiarowe pola i niepełny odczyt. Wersja 0.1.0 to pierwsza implementacja projekcji. Testy sąsiednich wydań korzystają z dwóch rewizji tego samego protokołu. Dane spraw nie przechodzą do katalogu aktualizacji.
