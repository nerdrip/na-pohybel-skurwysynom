# Weryfikacja w GitHub Actions

[Workflow offline-verification](../.github/workflows/verify.yml) sprawdza kod i odtwarzalność NPS 0.1.0 przed pierwszym wydaniem. Nie podpisuje plików, nie tworzy GitHub Release, nie publikuje pakietów lub obrazów i nie wdraża usług.

## Kiedy i gdzie działa

| Zdarzenie | Weryfikacja | Tymczasowe archiwum |
|---|---|---|
| `pull_request`, również z forka | Tak | Nigdy |
| Push na `main` | Tak | Tylko chroniona gałąź poza forkiem |
| Push na `develop`, `feature/**`, `release/**` lub `hotfix/**` | Tak | Nigdy |
| Push tagu `vX.Y.Z` z opcjonalnym sufiksem po `-` lub `+` | Tak | Tylko chroniony tag poza forkiem |

Filtry nazw GitHuba nie walidują pełnego SemVer. Tag nie ustawia wersji binariów. Nowszy przebieg tego samego PR anuluje starszy. Na własnych gałęziach z otwartym PR możliwe są osobne przebiegi dla push i dla wyniku scalania.

Potrzebny jest jednorazowy runner GitHub-hosted `ubuntu-24.04`, Linux amd64 z Dockerem i BuildKit. Limit zadania wynosi 45 minut. Nie są wymagane klucze operatora. Uprawnienie tokenu repozytorium ograniczono do `contents: read`, a checkout pobiera pełną historię bez zachowywania poświadczeń. Do obsługi obcych zmian służy wyłącznie zwykłe zdarzenie `pull_request`. Nie uruchamiać niezaufanego PR na współdzielonym runnerze z dostępem do infrastruktury. Wymagać akceptacji zewnętrznych współtwórców i przeglądu zmian workflow. CI nie przekazuje kontenerom poświadczeń, gniazda Dockera ani katalogu domowego runnera.

## Przebieg i zależności

1. Node 24.24.0 sprawdza logikę statycznej demonstracji i katalogu przez `node tests/demo.mjs` bez sieci. Testy interfejsu korzystają z syntetycznych danych.
2. Docker buduje środowisko narzędziowe bez kontekstu repozytorium. Obrazy bazowe i obie akcje są wskazane skrótami. Zestaw narzędzi odpowiada [lokalnemu kontenerowi](../buildenv.Dockerfile). CI dodatkowo ustala migawkę Debiana z 30 grudnia 2026 i sprawdza oba skróty SHA-256 plików `InRelease` przed instalacją. Dla archiwalnego indeksu `bookworm-security` pomija termin `Valid-Until`. Weryfikacja podpisów APT pozostaje włączona. Zmiana migawki wymaga ponownego sprawdzenia podpisów i aktualizacji obu skrótów.
3. Jedyny sieciowy kontener uruchomiony na danych projektu dostaje do odczytu `go.mod` i `go.sum`. Go 1.27.5 pobiera moduły przez `proxy.golang.org` z weryfikacją sum. Narzędzia, obrazy i akcje wymagają podczas przygotowania dostępu do publicznych źródeł. Katalog domowy Go powstaje wewnątrz katalogu tymczasowego zadania, bez cache między przebiegami.
4. `make verify` działa z `GOPROXY=off` i `--network none`. Kontener działa z UID użytkownika runnera, bez capabilities i bez eskalacji uprawnień. Główne drzewo plików i źródła są tylko do odczytu. Do zapisu służą wyłącznie katalogi wynikowe, roboczy HOME i dwa tymczasowe systemy plików. `rpmbuild` potrzebuje `/var/tmp`. Zakres obejmuje m.in. replay, Go z detektorem wyścigów, testy PHP na atrapach, kompilację eBPF bez ładowania, kontrolę licencji, skan lokalnej historii i zawartości pakietów, SBOM i pochodzenie.
5. Druga kompilacja korzysta z pustych katalogów wyjściowych i oddzielnego cache kompilatora. CI porównuje oba manifesty bajt po bajcie, sprawdza wszystkie sumy i kompletność listy plików. To kontrola dwóch budów w jednym środowisku. Nie potwierdza zgodności z inną dystrybucją ani autentyczności pochodzenia.

## Wyniki i utrzymanie

Archiwum `nps-unsigned-<SHA>-<próba>` ma retencję 7 dni. Zawiera dokładnie 16 plików. Są to `LICENSE`, `THIRD_PARTY_NOTICES.txt`, cztery programy w `bin/` i dziesięć pozycji w `dist/` obejmujących ZIP Pleska, trzy RPM, trzy DEB, SBOM, pochodzenie oraz `SHA256SUMS`. Brak pliku, pusta zawartość, dowiązanie lub niezgodność listy z manifestem przerywa zadanie. Wyniki demonstracji, baza, surowe logi, konfiguracja lokalna i cały katalog `build/` pozostają poza archiwum. W publicznym repozytorium osoby z dostępem do odczytu mogą pobrać artefakty GitHub Actions. Przed włączeniem archiwizacji należy uwzględnić tę widoczność w zasadach projektu.

Po rozpakowaniu uruchomić `sha256sum -c dist/SHA256SUMS` z katalogu zawierającego `bin/` i `dist/`. Manifest obejmuje 13 plików. Licencje i sam manifest są osobnymi pozycjami. ZIP artefaktu może nie zachować bitów wykonywalności. Przy zmianie wersji pakietów aktualizować `VERIFIED_PATHS` i przeglądać zawartość archiwum. Zmiany narzędzi rozpatrywać razem z wersją Go, skrótami obrazów, migawką APT i kontrolą licencji.

Odniesienia do [składni i filtrów workflow](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax), [zasad izolowania PR](https://docs.github.com/en/actions/reference/security/secure-use), [checkout](https://github.com/actions/checkout), [archiwizacji](https://github.com/actions/upload-artifact) i [migawek Debiana](https://snapshot.debian.org/).
