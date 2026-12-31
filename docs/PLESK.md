# NPS w Plesku na Linuksie

Status dokumentu — specyfikacja wdrożenia i prób odbiorczych. Użyj Plesk Obsidian na izolowanej maszynie testowej. Publiczny ZIP, akceptacja katalogowa oraz działanie na konkretnym wydaniu Pleska wymagają osobnego potwierdzenia.

## Granice odpowiedzialności

Agent Go i jego kanały powiadomień działają również po zatrzymaniu panelu. Rozszerzenie PHP wyświetla przygotowany, ograniczony widok danych. Po usunięciu rozszerzenia agent, jego polityki i dowody zostają na hoście. Plesk nie jest wymagany do uruchomienia agenta, testów reguł ani obsługi incydentu przez CLI.

W pierwszej iteracji zbuduj działający przepływ od zdarzenia syntetycznego przez agenta do widoku administratora. Zapewnij pakowanie, instalację i aktualizację ZIP w tym samym etapie. Obsługę zdarzeń panelu i akcje administracyjne dostarczaj jako osobne, testowalne funkcje.

## Kontrakt lokalny

1. Agent publikuje oczyszczony dokument JSON przez plik tymczasowy i atomowe przemianowanie na tym samym systemie plików. Proponowana ścieżka to `/run/nps/plesk/summary.json`. Uzgodnij ją ze wspólnym kontraktem agenta. Osobny katalog ma prawo zapisu wyłącznie dla publikującego. Konto PHP panelu otrzymuje przez ograniczony ACL tylko odczyt pliku i przejście ścieżki. Sprawdź ACL także po rotacji i restarcie. Zakaz dostępu dla kont hostingowych. Przy braku dostępu pokaż diagnostykę administratorowi bez poszerzania uprawnień.
2. Widok zawiera wersję schematu i agenta, czas utworzenia w UTC, stan i czas ostatniego zdarzenia każdego źródła, liczniki, identyfikatory incydentów, ich powagę, opis i zredagowane przesłanki. Pełne logi, surowe argumenty procesów, klucze, tokeny, pliki dowodowe i URL webhooków pozostają poza panelem. Inne rozszerzenia działające na tym samym UID mogą odczytać ten plik, więc nie umieszczaj w nim sekretów.
3. Czytaj stałą ścieżkę, odrzucaj symlinki, wpisy specjalne, pliki o niewłaściwym właścicielu, nadmiarowym rozmiarze i niezgodnym schemacie. Ogranicz liczbę rekordów i długość pól. Stosuj wspólne progi świeżości. Brak pliku, wiek powyżej progu, czas w przyszłości poza tolerancją i błędy odczytu dają stan „Brak aktualnych danych” z czasem ostatniego odczytu. Nigdy nie pokazuj wtedy zielonego wyniku ani zera incydentów jako pewnego wyniku.
4. Opcjonalne akcje obsługuje oddzielny, nieuprzywilejowany odbiornik na gnieździe Unix. Dopuść tylko potwierdzenie odczytu incydentu i wysłanie kontrolnego powiadomienia na wcześniej skonfigurowany kanał. Wymagaj walidacji tożsamości procesu przez `SO_PEERCRED`, restrykcyjnego ACL, limitów, identyfikatora żądania, idempotencji i wpisu w dzienniku. UI weryfikuje tożsamość administratora osobno. Współdzielony UID panelu nie uwierzytelnia człowieka. Akcje pozostają wyłączone, jeśli brakuje wymaganej izolacji. Potwierdzenie odczytu nie zatrzymuje detekcji ani przekazywania zdarzeń.
5. Panel nie dostaje powłoki, sudo, gniazda Dockera, bezpośredniego odczytu bazy agenta ani dowolnego dostępu do plików. Nie przyjmuje argumentów CLI, ścieżek, adresów aktualizacji ani komend od modelu. Żadne żądanie HTTP nie inicjuje operacji roota.

## Rozszerzenie i ekran administratora

- Zbuduj ZIP bez zewnętrznego katalogu nadrzędnego. W katalogu głównym umieść `meta.xml` z trwałym ID `nps`, `version`, `release`, `os=unix` oraz sprawdzonym `plesk_min_version`, angielski `DESCRIPTION.md`, `CHANGES.md` i katalog `_meta/icons/`. Użyj `htdocs/index.php`, kontrolerów w `plib/controllers/`, widoków w `plib/views/scripts/`, kodu wspólnego w `plib/library/` i lokalnych zasobów. Bez sekretów, prawdziwych logów, plików agenta i danych testowych w ZIP.
- Użyj natywnego SDK Pleska, widoków i sesji PHP. Przed każdą odpowiedzią, także JSON i AJAX, wymagaj zalogowanego administratora przez `pm_Session::getClient()->isAdmin()` i odrzuć sesje z `pm_Session::isImpersonated()`. Zwróć 403 bez fragmentów danych przy odmowie. Nie korzystaj z `htdocs/public` do obsługi API. Wymagaj POST i ochrony CSRF panelu przy zmianach stanu. Ustaw `Cache-Control: no-store`, koduj treść stosownie do kontekstu HTML i JSON, prezentuj teksty z logów i modelu jako tekst. Nie ładuj zdalnych skryptów.
- Zapewnij PL i EN. Na pierwszym ekranie pokaż wiarygodność danych, ostatni sygnał życia, niedostępne źródła i otwarte incydenty posortowane według powagi i czasu. Kliknięcie incydentu otwiera oś czasu, dowody z ich pochodzeniem, hipotezy oznaczone oddzielnie i bezpieczne kroki weryfikacji. Dodaj filtrowanie, krótki widok aktualizacji i diagnostykę kanałów. Na ekranie startowym administratora można użyć `pm_Promo_AdminHome`. Testuj również bez tego elementu.
- Opcjonalny `plib/library/EventListener.php` z klasą `Modules_Nps_EventListener` i `filterActions()` przekazuje tylko wybrane udane zmiany panelu, np. zmiany kont i konfiguracji hostingu. Zweryfikuj identyfikatory akcji w SDK najstarszej obsługiwanej wersji. Przekazuj wyłącznie dozwolone pola, bez tablic ze starymi i nowymi wartościami. Handler wykonuje ograniczony czasowo zapis lokalny, nie czeka na sieć i nie blokuje operacji Pleska. Kolejność zdarzeń może się różnić. Do wykrywania błędnych logowań użyj innych źródeł, ponieważ ten mechanizm reaguje po udanej akcji.
- `pre-install.php` tylko sprawdza zgodność. `post-install.php` idempotentnie migruje ustawienia UI. `pre-uninstall.php` sprząta wyłącznie zasoby rozszerzenia. Nie zmieniaj globalnych ustawień panelu. Niedostępny agent skutkuje widokiem diagnostycznym z instrukcją instalacji.

## Dostarczanie aktualizacji

| Kanał | Kto instaluje | Warunek dostępności |
|---|---|---|
| Katalog Pleska, docelowy stabilny | Mechanizm Pleska | Akceptacja i publikacja rozszerzenia, ustawienia administratora zezwalają na aktualizacje |
| Własny kanał z podpisaną paczką | Oddzielna usługa serwisowa NPS | Jawnie wybrany kanał, działające repozytorium TUF i zaliczony test aktualizacji na docelowej wersji |
| Lokalny ZIP | Administrator przez CLI | Zweryfikowany plik z zaufanego wydania |

Domyślnie Plesk sprawdza aktualizacje rozszerzeń co tydzień, o ile administrator pozostawił tę opcję włączoną. Publikacja ZIP w publicznym repozytorium sama nie dodaje go do katalogu. Zanim katalog zaakceptuje rozszerzenie, zaoferuj podpisany kanał własny, a przy braku zaufanych metadanych wyświetl „Aktualizacja ręczna”. Jeden właściciel aktualizacji na instalację. Jeśli nie można wykluczyć konfliktu z aktualizacjami Pleska, wyłącz automatyczną ścieżkę własną. Nie zmieniaj globalnej polityki innych rozszerzeń.

Oficjalne polecenia dla lokalnej paczki na testowej VM po jej weryfikacji:

```sh
plesk bin extension --install /var/lib/nps-updater/verified/nps.zip
plesk bin extension --upgrade /var/lib/nps-updater/verified/nps.zip
```

Pierwsze polecenie służy do instalacji, drugie do aktualizacji. Ponieważ `--upgrade` potrafi także zainstalować rozszerzenie, przed każdą automatyczną aktualizacją sprawdź obecność i aktywność instalacji oraz zgodę administratora. Nie odtwarzaj odinstalowanego rozszerzenia.

Dla własnego kanału zastosuj utrzymywaną bibliotekę TUF, lokalny zaufany punkt startowy, zachowanie ostatnich wersji metadanych, kontrolę terminów ważności, długości, sumy, ID pakietu i zgodności panelu oraz agenta. Przed instalacją odrzuć ZIP z wyjściem poza katalog, duplikatami nazw, symlinkami, nadmierną objętością po rozpakowaniu lub błędnym `meta.xml`. Weryfikuj ponownie w katalogu kontrolowanym przez usługę serwisową, bez dostępu do zapisu dla PHP. Nigdy nie wykonuj `--upgrade-url` dla niezweryfikowanego pliku. Zablokuj równoległe instalacje, wykonaj kopię ustawień, sprawdź wersję i odczyt po instalacji. Przy awarii zatrzymaj serię, zapisz błąd i powiadom administratora przez agenta. Odzyskanie na VM przetestuj ze snapshotu lub wspieranego wydania naprawczego. Nie zakładaj, że CLI pozwala wgrać starszą wersję.

Własny automat pozostaje eksperymentalny do czasu zaliczenia prób na żywym Plesku. Agent aktualizuje się niezależnie. Utrzymaj zgodność między sąsiednimi wydaniami i wyświetl czytelny błąd przy nieznanym schemacie.

## Odbiór

1. CI buduje i kontroluje strukturę ZIP, sprawdza PHP zgodne z panelem i testuje adapter na syntetycznych dokumentach. Stuby SDK są zależnością deweloperską. Nie pakuj ich do rozszerzenia.
2. Czysta VM z Pleskiem i testowe konta administratora, resellera i klienta. Potwierdź dostęp administratora oraz odmowę dla pozostałych, impersonacji, bezpośredniego wywołania i żądań bez poprawnego CSRF.
3. Zasymuluj zanik agenta, brak ACL, nieaktualny plik, złośliwy tekst HTML i niedostępne gniazdo. Sprawdź czas odpowiedzi oraz brak wycieku do logów i źródła strony.
4. Zainstaluj wersję N, dodaj ustawienia UI i syntetyczny incydent, wykonaj aktualizację do N+1, sprawdź zachowanie ustawień i działanie agenta. Przetestuj odmowę dla nieważnych metadanych, podmienionego ZIP, niezgodności wersji i wyłączonego kanału. Po odinstalowaniu potwierdź brak samoczynnej reinstalacji.
5. Zapisz wersje systemu, panelu i PHP, wynik oraz oczyszczony log testu. Brak środowiska Pleska oznacz jako test niewykonany. Nadal dostarcz ZIP i instrukcję testu.

## Dokumentacja producenta

- [Struktura rozszerzenia i cykl instalacji](https://docs.plesk.com/en/developer-guide/developing-extensions-for-plesk/plesk-extensions-basics/extension-structure/)
- [Sesja i role](https://docs.plesk.com/en/developer-guide/developing-extensions-for-plesk/plesk-features-available-for-extensions/retrieve-data-from-plesk/session/)
- [Blok na stronie startowej administratora](https://docs.plesk.com/en/developer-guide/developing-extensions-for-plesk/plesk-features-available-for-extensions/implement-ui/integrate-to-plesk-ui/integrate-to-home-page/)
- [Zdarzenia Pleska](https://docs.plesk.com/en/developer-guide/developing-extensions-for-plesk/plesk-features-available-for-extensions/subscribe-to-plesk-events/about-subscribe-to-plesk-events/)
- [Stuby API](https://docs.plesk.com/en/developer-guide/developing-extensions-for-plesk/plesk-extensions-basics/extensions-reference/api-stubs/)
- [Kanały dystrybucji](https://docs.plesk.com/en/developer-guide/developing-extensions-for-plesk/plesk-extensions-basics/distributing-extensions/)
- [Ustawienia automatycznych aktualizacji](https://docs.plesk.com/en/administrator-documentation/account-administration/plesk-extensions/extensions-catalog/)
- [CLI rozszerzeń dla Linuksa](https://docs.plesk.com/en/for-hosters-and-providers/cli-linux/using-command-line-utilities/extension-extensions/)
- [The Update Framework](https://theupdateframework.io/)
