# Odbiór NPS na jednorazowej VM z AlmaLinux 8 i Pleskiem

**Stan** — wykonano autotest kontrolera na fikcyjnych danych i osobną próbę szablonu ACL w kontenerze. Wynik pełnej próby z Pleskiem i SELinux enforcing pozostaje otwarty. Każdy punkt ręczny wymaga własnego wyniku. Udany test kontenera lub samego pliku ZIP nie potwierdza instalacji na VM.

## 1. Przygotowanie

- [ ] Przygotuj jednorazową, odizolowaną AlmaLinux 8 x86_64 z systemd, SELinux enforcing, pakietem acl, Pythonem 3 oraz Pleskiem Obsidian co najmniej 18.0.70. Potwierdź zgodność wydania panelu i obrazu testowego przed instalacją. Dla próby wydajności użyj 2 vCPU i 4 GiB RAM. Zapisz wersje systemu, jądra, Pleska i PHP panelu.
- [ ] Użyj wyłącznie kont i domen testowych. Odłącz ruch wychodzący do usług zewnętrznych. Pozostaw Hub, AI, SMTP, webhook, prywatny kanał aktualizacji i automatyczne zgłoszenia wyłączone. Zapewnij dostęp przez konsolę VM. Zrób migawkę S0.
- [ ] Poza VM zweryfikuj pochodzenie artefaktów i sumy z niezależnym źródłem. Kompilacja testowa RPM i ZIP nie ma podpisu wydania. Nie wyłączaj polityki podpisów na istniejącym serwerze. Użyj wyłącznie zatwierdzonej maszyny laboratoryjnej.
- [ ] Przenieś na VM wyłącznie sprawdzony RPM agenta, ZIP rozszerzenia i [skrypt kontrolny](../tests/vm-acceptance.py). Umieść je w katalogu pod kontrolą roota. Nie używaj skryptów przeznaczonych do kontenerów, które tworzą zastępcze źródła systemowe.
- [ ] Porównaj stan SSH, sudo, zapory, auditd i usług Pleska przed i po próbie. W protokole pozostaw jedynie ocenę zgodności, bez nazw kont, hashy konfiguracji, domen czy zrzutów treści.

## 2. Instalacja operatora i dostęp

1. Zweryfikowany ZIP zainstaluj lokalnie według [instrukcji rozszerzenia](PLESK.md). Zalogowany administrator przed instalacją RPM ma zobaczyć instrukcję instalacji agenta i katalog bez pomiarów. Brak zielonych wskaźników lub informacji o zerowej liczbie incydentów.
2. Zainstaluj RPM `nps-agent` przez menedżer pakietów na tej VM. Sprawdź konto systemowe `nps` z zablokowaną powłoką. Odczyty wykonuje użytkownik usługi. Kontroler nie zmienia usług ani konfiguracji.
3. Ustal faktyczny UID procesu PHP panelu. Ustal też UID lokalnego konta hostingowego z pustą subskrypcją oraz osobnego, nieuprzywilejowanego użytkownika do scenariusza syntetycznego. Wszystkie trzy konta mają być różne od roota i od usługi. Sprawdź członkostwo w grupach, nie dodawaj ich do grupy `nps`. Używaj wyłącznie lokalnych kont testowych bez zewnętrznego katalogu tożsamości.
4. Przejrzyj [szablon tmpfiles](../packaging/nps-plesk.conf) instalowany jako `/usr/share/nps/nps-plesk.conf`. W **kopii** dla tej VM podstaw zweryfikowany UID panelu w obu wystąpieniach `PANEL_UID`. Katalog nadrzędny powinien mieć 0711, a podkatalog początkowo 0700. Jego [ACL](https://man7.org/linux/man-pages/man1/getfacl.1.html) ma dopuszczać przejście dla panelu, a domyślna ACL ma zapewniać wyłącznie odczyt kolejnych projekcji. Wpis `a+` dodaje ACL. Zastane nieprzewidziane wpisy wymagają wyjaśnienia.
5. Na czystej VM zatwierdzoną kopię umieść jako `/etc/tmpfiles.d/nps-plesk.conf`, z kontrolą zapisu tylko przez roota. Zastosuj wyłącznie ten [profil tmpfiles](https://man7.org/linux/man-pages/man5/tmpfiles.d.5.html). Uruchom usługę agenta i odczekaj do utworzenia świeżej projekcji. Bez zweryfikowanego UID pozostaw panel bez dostępu.

```sh
systemd-tmpfiles --create nps-plesk.conf
systemctl start nps-agent.service
```

Skrypt oczekuje po zastosowaniu ACL katalogu `/run/nps/plesk` z efektywnym trybem 0710 oraz `summary.json` z 0640, użytkownikiem `nps` i odczytem tylko dla wydawcy i wskazanego UID. Baza ma pozostać pod `/var/lib/nps` z katalogiem 0700 i plikiem 0600. Przy odmowie sprawdź **lokalnie** etykiety, kontekst procesów i reguły SELinux. Odnotuj brak zgodności, bez wyłączenia ochrony lub poszerzenia praw całego panelu.

## 3. Kontroler odczytowy

Autotest używa tylko plików tymczasowych. Sprawdza scenariusz, negatywne warianty, metadane XML, prawa, dowiązania i przykładowe ACL. Nie wykonuje komend systemd, RPM, Pleska ani NPS.

```sh
python3 -I tests/vm-acceptance.py --self-test
```

W odrębnej próbie na obrazie EL8 bez sieci, z głównym systemem plików tylko do odczytu, zastosowano szablon przez `systemd-tmpfiles --root=/tmp/lab` na tmpfs. Syntetyczny właściciel i UID panelu zastąpiły właściwe konta. Po utworzeniu pliku tymczasowego z umask 0077, zmianie trybu na 0640 i atomowym przemianowaniu uzyskano 0710 dla katalogu, 0640 dla pliku oraz oczekiwane ACL. Autotest przeszedł także w tym obrazie. Rzeczywiste konto wydawcy, obsługa przez systemd przy rozruchu i domena SELinux panelu wymagają próby na VM.

Pełny tryb tylko po przygotowaniu jednorazowej VM z kroków 1 i 2. Uruchom z konsoli administratora w katalogu zawierającym sprawdzony plik. Trzy zmienne poniżej oznaczają ustalone wcześniej numery UID lokalnych kont. Kontroler odrzuca brakujące lub powtarzające się wartości.

```sh
python3 -I vm-acceptance.py --vm \
  --panel-uid "$PANEL_UID" --hosting-uid "$HOSTING_UID" --tester-uid "$TESTER_UID"
```

Uprawnienia roota są potrzebne do odczytu metadanych i uruchomienia krótkich procesów kontrolnych, które trwale przechodzą na wskazane nieuprzywilejowane UID i ich grupy. Skrypt nie instaluje pakietów, nie zmienia ACL, nie wykonuje HTTP, nie pobiera dzienników i nie otwiera zawartości działającej bazy ani projekcji. Sprawdza prawa dostępu do plików i czas modyfikacji. Jedyny scenariusz zapisujący dane uruchamia jako tester w nowym prywatnym katalogu tymczasowym. Wynik zawiera wyłącznie stałe nazwy kontroli i oceny. Kod 0 dotyczy wykonanych kontroli automatycznych. Kod 1 wymaga sprawdzenia niezaliczonej pozycji, a 2 oznacza niepoprawne argumenty.

| Kontrola | Oczekiwany wynik |
|---|---|
| `el8-x86_64-selinux-enforcing` | AlmaLinux 8, x86_64, aktywne wymuszanie SELinux |
| `rpm-service-and-extension-files` | Wersjonowany RPM, uprawnienia binariów, aktywna ograniczona usługa, stałe ID rozszerzenia i obecność plików PHP |
| `ownership-acl-context-freshness` | Bez dodatkowych ACL, oczekiwane prawa i właściciele, obecność etykiet, wiek modyfikacji projekcji od −30 do 60 s |
| `panel-read-only` | Przejście ścieżki i odczyt projekcji, bez listowania katalogu publikacji, zapisu i odczytu bazy lub konfiguracji |
| `hosting-denied` | Konto testowej subskrypcji nie przechodzi do katalogu i nie odczytuje projekcji, bazy ani konfiguracji |
| `isolated-scenario` | Zainstalowany agent i CLI uruchomione jako tester. Fikcyjna oś 0/30/68 s, jedna sprawa po potwierdzeniu, AUTH-01 → FIM-01 → PERSIST-01 → CORR-01, dwa wpisy przechwytywacza high i critical |

Osobna próba UID nie odtwarza domeny SELinux procesu sw-engine ani izolacji sesji HTTP. Próba syntetyczna używa własnej bazy i zegara. Nie kopiuje dokumentu demonstracyjnego do katalogu publikacji. Potwierdzenie zgodności CLI i projekcji w tej próbie wymaga uzupełnienia o test działającego panelu.

## 4. Ocena panelu i odporności

- [ ] Sprawdź w panelu języki PL/EN oraz widoki mobilny i szeroki. Na każdej trasie sprawdź `Cache-Control: no-store`, brak wyników w sesji po wylogowaniu i brak danych w źródle odpowiedzi po odmowie. Sprawdź ręcznie bezpośrednią trasę `/modules/nps/index.php/index/index`. Oczekiwane rozstrzygnięcia zawiera tabela.
- [ ] Zweryfikuj wersje PHP i panelu, status aktywności, odczyt i schemat ustawień poleceniem `plesk bin extension --exec nps nps-health.php`. Wynik obserwuj lokalnie. Sprawdź również rzeczywisty render w sw-engine.
- [ ] Na odrębnej migawce laboratoryjnej przeprowadź kontrolowany scenariusz testowego źródła i lokalnego odbiornika zgodnie z [odbiorem](ACCEPTANCE.md). Porównaj na miejscu oś czasu, liczbę spraw i eskalację w CLI oraz panelu. Nie podstawiaj pliku demo jako aktywnej projekcji, nie inicjuj logowań SSH i nie dopisuj danych do dzienników systemu. Bez odpowiedniego izolowanego źródła oznacz próbę jako niewykonaną.
- [ ] Odczekaj dwie publikacje i powtórz skrypt. Zatrzymaj tylko panel, potwierdź lokalnie ciągłość agenta, uruchom panel. Na osobnej migawce sprawdź brak uprawnień, zatrzymanie agenta na ponad 60 s i widok sprzed instalacji bez danych. Po restarcie i ponownym rozruchu VM powtórz sprawdzenie ACL, stanu czujników oraz sesji. [Zachowanie katalogu runtime](https://man7.org/linux/man-pages/man5/systemd.exec.5.html) nie zastępuje odtworzenia ACL po rozruchu.

| Sesja lub żądanie | Wynik w rozszerzeniu |
|---|---|
| Administrator, GET | Widok danych lub diagnostyka braku dostępu |
| Reseller, klient, impersonacja | Odmowa 403 bez fragmentów danych |
| Brak sesji | Odmowa. Jeśli Plesk wcześniej przekieruje do logowania, zapisz osobno wynik bramy |
| Administrator, POST z tokenem i bez tokenu, PUT, DELETE | Odmowa bez zmiany stanu. Kontroler zwraca 405, wcześniejsze odrzucenie przez Pleska zapisz oddzielnie |
| GET z parametrami zmiany ścieżki, odbiorcy lub akcji | Brak skutku, stała ścieżka projekcji |

## 5. Cykl pakietów i raport

1. Na klonie S0 powtórz instalację RPM przed ZIP. Zweryfikuj pracę autonomiczną. Obraz N zapisz jako S1. W kontrolowanym środowisku testowym przygotuj wyłącznie fikcyjną historię oraz znany schemat ustawień rozszerzenia.
2. Przejdź do podpisanego lub niezależnie zweryfikowanego N+1 w laboratorium. Sprawdź ponownie konfigurację, historię, prawa, stan usługi, zgodność rozszerzenia i odbiór powiadomień. Starszy numer release z tego samego kodu sprawdza cykl pakietu, a migracja schematu wymaga odrębnej próby.
3. Na osobnym klonie przeprowadź [testy aktualizacji](UPDATE-RUN.md) i przerwania instalacji. W razie niezgodności wróć do S1. Nie wymuszaj downgrade. Usuń wyłącznie rozszerzenie i potwierdź brak ponownej instalacji po pełnym cyklu aktualizatora. Agent ma nadal działać.
4. Po zamknięciu pomiarów z punktu 5 usuń RPM agenta na jednorazowej VM. Sprawdź wyłączenie usługi i zachowanie historii. Ponowna instalacja powinna odczytać istniejące dane. Rejestrację na Hubie rozpatrz osobno. Po próbie zniszcz wyłącznie jednorazową VM zgodnie z procedurą laboratorium.
5. Po inwentaryzacji wykonaj [30-minutowy pomiar CPU i RSS](IDLE.md) na czystej instalacji i powtórz go dla testowych subskrypcji. Odczyt po przywróceniu S1 wymaga ponownego potwierdzenia tożsamości usługi przed rozpoczęciem pomiaru.
6. W protokole zachowaj datę UTC, parametry VM, wersje systemu, PHP i pakietów, scenariusz, wynik każdej pozycji oraz zwięzły opis ograniczenia. Rozróżnij PASS, FAIL i niewykonane. Nie załączaj logów, identyfikatorów spraw, UID, nazw serwerów, danych dostępowych ani treści żądań. Brak prób ręcznych, audytu lub testów wydajności nadal blokuje wydanie.
