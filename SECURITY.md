# Bezpieczeństwo NPS

Wersja 0.1.0 służy wyłącznie do odizolowanych prób. Do czasu odbioru na docelowych VM, niezależnej kontroli bezpieczeństwa, przeglądu licencji zależności i przygotowania infrastruktury podpisywania nie ma wspieranych publicznych wydań.

## Zgłaszanie problemów

Użyj **[prywatnego formularza GitHub Security Advisories](https://github.com/nerdrip/na-pohybel-skurwysynom/security/advisories/new)**. Formularz wymaga zalogowania. Wybierz kategorię, wersje i opisz skutki. Nie dodawaj szczegółów podatności do publicznych zgłoszeń, dyskusji, pull requestów ani logów CI. Jeśli formularz jest niedostępny, w publicznym wątku poproś wyłącznie o kontakt prywatny.

**English** · [Report a vulnerability privately](https://github.com/nerdrip/na-pohybel-skurwysynom/security/advisories/new). Include the affected component, version, impact and a minimal reproduction with synthetic data. Keep credentials, logs, customer identifiers and security details out of public issues and pull requests.

Podaj wersję, komponent, spodziewane i faktyczne zachowanie, zakres skutków oraz minimalny scenariusz na danych fikcyjnych. Nie dołączaj logów usług, poświadczeń, adresów klientów, oryginalnych próbek ani eksportów produkcyjnych.

## Ograniczenia zaufania

- Separuj agenta, panel, usługę aktualizacji, odbiornik i analizator. Przyznaj każdemu minimalny dostęp. Zapewnij odrębne katalogi, tożsamości i cele dostawy. Agent ma działać bez AI, Huba i rozszerzenia.
- Prawa do odczytu logów i procesów mogą ujawnić informacje o klientach. Sprawdź ACL, SELinux i widoczność źródeł na konkretnej maszynie. Zachowaj aktywne zabezpieczenia hosta. Brak danych, nieaktualność i ciszę odnotowuj oddzielnie.
- Administrator z pełną kontrolą systemu może zmienić historię lokalną, przyszłe obserwacje i zegar. Kontroluj zbiór niezależny na Hubie oraz sygnał życia samego Huba. Historia dostaw ma semantykę co najmniej raz. Sam skrót nie dowodzi autentyczności.
- Treść odczytana z hosta lub modelu jest niezaufana. Weryfikuj dowody poza badaną maszyną. Nie uruchamiaj próbek ani porad wynikających z tekstu zdarzeń. Incydenty obsługuj ręcznie zgodnie z procedurą organizacji.
- Przed instalacją publiczną wymagane są sprawdzone podpisy i odrębne źródło zaufania. Niniejsze pakiety lokalne są niepodpisane. Instrukcje prób odbioru znajdują się w [planie testów](docs/ACCEPTANCE.md), a faktyczne wyniki w [STATUS.md](STATUS.md).

## Kontrola przed wydaniem

W czystym środowisku roboczym z przygotowanym cache Go i narzędziami pakietowymi wykonaj `make verify`. Po zbudowaniu kompletnego zestawu można ponowić niezależne kontrole.

```sh
python3 tests/release_test.py
python3 tools/scan.py
python3 tools/release.py --require-packages
sha256sum -c dist/SHA256SUMS
```

Skaner obejmuje pliki lokalne w katalogu projektu, również pomijane przez Git, lokalny magazyn obiektów Git, jeżeli istnieje, oraz zawartość ZIP, RPM i DEB w `dist`. Przeszukuje wykrywalne formaty kluczy, tokenów i poświadczeń. Pliki tekstowe przechodzą ponadto kontrole wzorców takich jak prywatne IP i ścieżki użytkowników. Skrypt nie uruchamia plików z paczek. Zgłasza tylko kategorię i pierwszych 12 cyfr SHA-256 względnej nazwy pliku. Kod 1 wymaga sprawdzenia trafień. Kod 2 oznacza niepełną kontrolę. Brak katalogu Git zgłasza jako brak historii. Zadbaj o osobną weryfikację pełnej historii, cache poza projektem, obrazów, załączników i kopii. Skan wzorców może pominąć sekret, nietypowe kodowanie oraz informacje widoczne na obrazie. Wymaga uzupełnienia inspekcją ręczną. Ujawnione poświadczenia wycofaj u wystawcy.

`dist/sbom.cdx.json` zawiera [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) z komponentami z metadanych aktualnych plików ELF. Narzędzie porównuje zależności z `go list`, `go.sum` i wynikiem `go mod verify`, podaje wersję biblioteki standardowej oraz skróty plików licencyjnych modułów. Rozpoznanie popularnych licencji na podstawie treści wymaga ręcznego potwierdzenia, w tym przeglądu dodatkowych licencji kodu włączonego do bibliotek. Zakres nie obejmuje pełnej listy składników systemu operacyjnego, środowiska PHP dostarczanego przez panel ani całego obrazu narzędzi. Przed wydaniem sprawdź zależności względem aktualnej, zaufanej bazy komunikatów bezpieczeństwa i dołącz wymagane informacje licencyjne.

`dist/provenance.json` jest lokalnym rejestrem sporządzonym po kompilacji, w strukturze [in-toto z predykatem provenance v1](https://slsa.dev/spec/v1.2/provenance). Zawiera skróty wybranych źródeł, wersje narzędzi, ustawienia kompilacji i skróty artefaktów. Rejestr jest niepodpisany, bez deklaracji poziomu SLSA. Wymagany jest odtwarzalny build na zaufanym, odseparowanym środowisku, ponowne porównanie wyników i podpisana atestacja od niezależnego wykonawcy. Nie przechowuj kluczy wydawcy ani danych usługi w repozytorium lub CI.
