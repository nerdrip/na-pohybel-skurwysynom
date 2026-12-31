# Aktualizacje i wydania

## Trzy niezależne strumienie

| Artefakt | Domyślny mechanizm | Ograniczenia |
|---|---|---|
| Rozszerzenie Plesk | Automatyczny katalog po dopuszczeniu. Przed dopuszczeniem własny podpisany stable po wyborze administratora. | Dokładnie jeden właściciel zmian, zgodnie z PLESK.md. Brak zgody lub kluczy oznacza tryb ręczny. |
| Agent Linux i Hub | RPM i DEB przez uwierzytelnione repo i menedżer OS. Opcjonalne aktualizacje w oknie serwisowym. | Nie modyfikuj zasad aktualizacji całego systemu. Instalacja Huba poza hostem. |
| Reguły i profile | Podpisana paczka danych zgodna z wersją silnika, stable automatycznie po włączeniu kanału. | Zamknięty schemat. Bez skryptów, pobierania zależności i dowolnych operacji I/O. Polityka lokalna ma pierwszeństwo. |

Kanały stable i preview rozłączne. Nie przekazuj identyfikatora hosta w zapytaniu o aktualizacje. Publiczny Git może dostarczać artefakty, nigdy samodzielnie nie ustanawia ich autentyczności. Nie pobieraj i nie uruchamiaj kodu z ruchomego tagu latest.

## Kanał prywatny dla wtyczki przed publikacją w katalogu

1. Dostarcz razem z zaufanym instalatorem kotwicę [TUF](https://theupdateframework.io/docs/metadata/). Użyj utrzymywanej implementacji klienta i udokumentuj zgodność z minimalną wersją Go. Role root, targets, snapshot i timestamp, separacja kluczy, root offline z progiem 2 z 3, rotacja z udziałem dotychczasowych i nowych kluczy. Tylko publiczny materiał zaufania w paczkach produkcyjnych. Brak kluczy oznacza brak autoaktualizacji. Testy tworzą całe prywatne repozytorium i klucze w tymczasowej izolacji.
2. Pobieranie jako osobny użytkownik przez HTTPS z hostów ustalonych przez administratora. Harmonogram co 6 godzin z losowym przesunięciem do 30 minut oraz okno konserwacyjne dla instalacji. Brak DNS lub zaufanego czasu daje ostrzeżenie i zachowanie dotychczasowej wersji. Brak przekierowań. Limity długości, timeouty, kontrola ścieżek i symlinków.
3. Metadane celu obejmują wersję, release, kanał, długość, digest, architekturę, typ składnika, minimalny Plesk i PHP, zakres protokołu, wersję migracji oraz minimalną bezpieczną wersję. Weryfikuj podpisy, ważność, ciągłość wersji i skróty. Utrwalaj ostatnią zaakceptowaną wersję poza stagingiem. Odrzuć rollback, freeze, mix-and-match, inny kanał, pomieszane wersje, nieznane klucze i niespójny zegar. Przy błędzie pozostaw działający komponent.
4. Instalator ma oddzielny profil uprawnień, wąską operację i własny prywatny staging. Kopiuje plik przez bezpieczny deskryptor, samodzielnie sprawdza dowody TUF oraz identyczność bajtów. Weryfikuje ID nps w meta.xml bez zewnętrznych encji. Odrzuca symlinki, duplikaty nazw, pliki specjalne, ścieżki bezwzględne, przejścia do rodzica i bomby kompresji. Nie instaluje z publicznego URL.
5. Jeden lock i trwały dziennik etapów. Przed wywołaniem CLI sprawdź, czy rozszerzenie nadal jest zainstalowane i ma tę samą oczekiwaną wersję. Przy deinstalacji lub niejednoznaczności zatrzymaj mechanizm. Wersja z katalogu wyłącza prywatny harmonogram. Plesk CLI wyłącznie przez stałą ścieżkę i listę argumentów. Nie buduj komendy shell. Kopia ustawień ograniczona do własnego komponentu, bez sekretów.
6. Sprawdź odczyt widoku, wersję, ACL, zgodność wstecz oraz brak przerwy w rejestrowaniu. Obsłuż przerwanie między dowolnymi etapami bez instalacji w pętli. Jeżeli Plesk nie wspiera bezpiecznego downgrade, nie wymuszaj go. Wstrzymaj kolejne instalacje, nadal obsługuj CLI i dostarcz poprawkę z wyższą wersją. Przywracanie danych wyłącznie przetestowaną procedurą. Testuj poprzednią i bieżącą wersję projekcji po obu stronach.
7. Reguły aktywuj atomowo po walidacji, ograniczeniu kosztu i replay. Nieaktywna nowa paczka nie usuwa ostatniej poprawnej. Przy nieudanej aktywacji zachowaj działający zestaw i zgłoś błąd. Odróżnij bezpieczny powrót do już aktywnego zestawu od pobrania starego wydania.

## Rurociąg CI

PR z forka nie ma dostępu do podpisów, publikacji, tokenów piszących ani środowisk zaufanych. Skany sekretów, zależności i licencji, testy, powtarzalny ZIP, SBOM SPDX lub CycloneDX i lista skrótów. Osobny etap wypuszczania przypięty do sprawdzonego commitu i chronionej tożsamości. Publikacja po testach czystej instalacji, aktualizacji N→N+1 i awarii. Najpierw kanał testowy, potem mała grupa dobrowolna, dopiero potem stable. Bez zbierania danych o instalacjach. Dokumentuj procedurę unieważnienia, awaryjne zamrożenie i powiadomienia o wygasaniu metadanych.
