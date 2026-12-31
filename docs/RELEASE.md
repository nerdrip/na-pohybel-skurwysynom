# Wydanie NPS 0.1.0

**Stan** · przygotowanie do odbioru. Kod na `main` można zbudować do testów. Pierwsze stabilne wydanie wymaga ukończenia poniższych prób. Numer wersji w RPM, DEB lub ZIP identyfikuje kompilację i samodzielnie nie potwierdza dopuszczenia.

## 1. Kandydat

- [ ] Utwórz `release/X.Y.Z` z zaakceptowanego `develop` według [zasad współpracy](../CONTRIBUTING.md). Na gałęzi stabilizacyjnej przyjmuj poprawki, aktualizacje dokumentacji i wyniki odbioru.
- [ ] Porównaj wersje agenta, Huba, CLI, mechanizmu aktualizacji, schematów, `plesk/meta.xml` oraz specyfikacji pakietów. Zmiana zawartości raz udostępnionego pakietu wymaga zwiększenia numeru wydania.
- [ ] Sprawdź uprawnienia gałęzi i tagów. Ogranicz tworzenie tagów wydań, wymagaj przeglądu i aktualnego wyniku CI dla proponowanego commitu. Nie zakładaj, że zapis w dokumentacji włącza ochronę w GitHubie.
- [ ] Zweryfikuj licencję Apache-2.0, materiały graficzne, informację o bibliotekach i oznaczenia praw w dołączonym kodzie. Sprawdź identyfikator rozszerzenia w Plesku i działanie [kanału prywatnego](../SECURITY.md).

## 2. Czysta kompilacja

Na niezależnym środowisku roboczym zacznij od świeżej pełnej kopii repozytorium i identyfikatora zatwierdzonego commitu. Sprawdź brak zmian lokalnych. Przygotuj narzędzia i zależności zgodnie z [procedurą odtworzenia](RUN.md). Następne kroki wykonuj w izolacji.

```sh
git status --porcelain
git rev-parse HEAD
make verify
python3 tools/notices.py --check
sha256sum -c dist/SHA256SUMS
(cd build/demo/evidence && sha256sum -c SHA256SUMS)
```

- [ ] Porównaj dwie kompilacje wykonane w niezależnych katalogach. Sprawdź pliki binarne, pakiety, ZIP i ich zawartość. Zanotuj datę bazy podatności oraz wersje kompilatorów, interpretera i narzędzi pakietowych.
- [ ] Potwierdź zgodność SBOM i manifestu pochodzenia ze źródłami oraz aktualnym commitem. Skan sekretów obejmuje pełną historię Git i gotowe pakiety. Osobno oceń obrazy, pamięci podręczne i artefakty CI.
- [ ] Przeprowadź przegląd bezpieczeństwa i aktualności zależności. Sprawdź odmowy dostępu, odwołanie zgody na przekazywanie i zmianę miejsca dostawy. Utrata łączności ma zachować kolejkę.

## 3. Odbiór wdrożenia

- [ ] Wykonaj [siedem scenariuszy](ACCEPTANCE.md) z wynikami dla tego samego commitu. Użyj [jednorazowej VM](VM.md) z SELinux enforcing, właściwym systemd, Pleskiem i sw-engine. Sprawdź role, ACL po ponownym rozruchu oraz zmianę wersji i usunięcie rozszerzenia.
- [ ] Powtórz cykl RPM i DEB na natywnych systemach. Sprawdź, czy ustawienia SSH, zapory, audytu, sudo i usług klientów pozostały bez zmian. Potwierdź widoczność źródeł i limity próbkowania.
- [ ] Wykonaj [30-minutowe pomiary CPU i RSS](IDLE.md), testy opóźnienia czujnika i rzeczywistej kolejki, przeciążenia i braku miejsca na oddzielnym dysku testowym.
- [ ] Rozdziel [Hub i agenta](HUB-RUN.md) pomiędzy dwie maszyny. Zmierz przerwę w łączności, rotację certyfikatów i odzyskanie kolejki. Potwierdź nadzór nad samym Hubem.
- [ ] Przejdź [próby aktualizacji](UPDATE-RUN.md), w tym zablokowanie wadliwej paczki, utratę zaufanego czasu i przerwanie instalacji. Sprawdź brak ponownej instalacji po usunięciu rozszerzenia.

Dla każdego punktu zapisz wynik, środowisko, wersje i zakres. W razie braku dowodu wpisz „niewykonane”. Zachowaj tylko zredagowane wyniki. Zmiana kodu po odbiorze wymaga ponownego sprawdzenia zmienionego zakresu.

## 4. Podpisy i publikacja

1. Po zaakceptowaniu wyników włącz poprawki do `main` i `develop`. Sprawdź ostateczny commit i wynik [GitHub Actions](CI.md). Zaktualizuj [historię zmian](../CHANGELOG.md) i macierz wspieranych wersji.
2. Na odseparowanym stanowisku utwórz podpisany tag `vX.Y.Z`. Niezależnie zweryfikuj podpis i tożsamość podpisującego. Sprawdź, czy pakiety odpowiadają ostatecznemu drzewu źródeł.
3. Podpisz RPM i metadane repozytoriów dystrybucyjnych, przygotuj zaufane metadane TUF dla wtyczki i reguł. Po każdej zmianie bajtów odtwórz sumy i SBOM z finalnych plików. Podpisz manifest i pochodzenie. Sprawdź je z osobnej maszyny.
4. Zatwierdź treść wydania, przykłady weryfikacji podpisów, ograniczenia i procedurę awaryjną. Opublikuj najpierw dla kontrolowanej grupy testowej. Kanał stable uruchom po udanym wdrożeniu próbnym.
5. W razie błędu wstrzymaj publikację i instalacje danego składnika. Wycofaj zaufanie do zagrożonych kluczy według procedury wydawcy. Dostarcz naprawioną wersję z wyższym numerem. Nie przesuwaj opublikowanych tagów i nie wyłączaj weryfikacji aktualizacji.

Pliki z zadania CI są niepodpisane. Repozytorium nie zawiera kluczy wydawcy. Utworzenie gałęzi, tagu ani przejście CI nie uruchamia publikacji.
