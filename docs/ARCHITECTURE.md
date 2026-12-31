# Projekt techniczny NPS

## Decyzja produktowa

Ten sam agent pracuje na serwerze z panelem i na zwykłym Linuksie. Pierwsze wdrożenie obejmuje AlmaLinux 8 x86_64 z systemd, SELinux enforcing i Plesk Obsidian. Obsługę konkretnej wersji ogłaszaj dopiero po teście. Profil samodzielny korzysta z CLI i tych samych alertów. Przy rozbudowie o wiele serwerów Hub przejmuje odbiór zdarzeń i nadzór nad dostępnością.

Operator w ciągu minuty powinien odpowiedzieć na cztery pytania. Co się zmieniło? Skąd to wiemy? Czego nie widzimy? Jak bezpiecznie to sprawdzić? Najważniejszą jednostką UI jest sprawa z osią czasu i źródłami, a nie licznik prób logowania.

## Przepływ danych

```mermaid
flowchart TD
    S["Źródła Linux i Plesk"] --> C["Czytniki z ograniczonym dostępem"]
    C --> A["Agent Go i reguły lokalne"]
    A --> D["SQLite i kolejka"]
    D --> V["Widok JSON dla Pleska i CLI"]
    D --> N["Alerty lokalne i kanały administratora"]
    D --> H["Oddzielny Hub z mTLS"]
    H --> R["Zdalny rejestr i kontrola łączności"]
    H --> W["Opcjonalny proces OpenAI"]
    R --> P["Niezależne powiadomienia"]
```

Mechanizm aktualizacji ma osobny proces, klucze zaufania i harmonogram. Nie przyjmuje zadań od UI, modelu ani połączeń z Huba.

## Granice i uprawnienia

| Składnik | Przyznaj | Wyklucz |
|---|---|---|
| Czytniki | Osobne, minimalne profile do dziennika, metadanych plików i procesów. Źródła tylko do odczytu. | Sieć zewnętrzna, zapis do źródeł, przekazywanie całych logów, dowolne ścieżki z IPC |
| Agent | UID nps, zapis do własnego stanu i katalogu runtime, odbiór walidowanych rekordów, dostawa do jawnie wybranych odbiorców | Root, shell, Docker socket, panel admina, zapis do katalogów systemowych |
| Plesk | Stała, zredagowana projekcja oraz opcjonalny lokalny kanał dwóch akcji | Klucz OpenAI, konto roota, dane plików klientów i bezpośredni zapis polityki |
| Hub | Oddzielna maszyna i konto administracyjne, uwierzytelniony odbiór, przechowywanie i kolejka | Zdalne zarządzanie hostem, instalacja paczek, przyjmowanie adresów webhooków z wydarzeń |
| Analiza AI | Wydzielony proces przy Hubie, zredagowane fakty i aktualny budżet | Dostęp do maszyn, powłoki, logów, działań zaradczych i magazynu dowodów |
| Instalator | Ograniczony, stały zestaw operacji na paczkach NPS | Dowolny URL, własne dodatki lub polecenia z reguł, automatyczna naprawa Linuksa |

### Uruchomienie

1. Właściciel na czystej maszynie pobiera podpisany pakiet. Instalacja przygotowuje użytkowników, systemd oraz małe katalogi z restrykcyjnymi prawami. Agent generuje losowy identyfikator hosta. Nie wykorzystuje numeru seryjnego ani nazwy domeny. Rejestracja i telemetria produktowa są domyślnie wyłączone.
2. `npsctl doctor` czyta możliwości jądra, grupy, ACL, SELinux, dostępne źródła, wiek próbki i stan transportów. Dla każdej luki podaje zakres i sposób weryfikacji. Nie wyłącza SELinux. Dobieraj dyrektywy systemd do minimalnej wersji EL8, sprawdź je na VM. Preferuj NoNewPrivileges, ograniczone rodziny gniazd, limity pamięci i twarde prawa systemu plików tam, gdzie wspierane.
3. Konfiguracja w `/etc/nps/` jest własnością roota. Wersjonowany schemat z odrzucaniem nieznanych kluczy i atomowym wczytaniem. Sekrety dostarcza magazyn poświadczeń bądź pliki 0600 czytane przez docelowy proces. W konfiguracji przechowuj odwołania. Nie wypisuj wartości ani w diagnozie, ani w błędach.
4. Najpierw tylko obserwacja. Pierwsza inwentaryzacja pokazuje stan zastany, status zaufania i pokrycie. Korzystaj z niezależnego wzorca, podpisanych pakietów lub wzorca zatwierdzonego z czystej maszyny. Nie ucz wyjątków automatycznie. Logowania uprzywilejowane, zmiany autostartu i utrata widoczności nie mają okresu karencji.
5. Oddzielny instalator ZIP doda widok Pleska. Kolejny krok opcjonalnie paruje Hub. Wybrany kanał testuj jawnie przyciskiem, nie wysyłaj nic przy samej instalacji. W trybie lokalnym pokazuj komunikat „Po zatrzymaniu serwera alarmy lokalne przestaną działać”.

### Pozyskiwanie danych

Czytnik uprzywilejowany dopuszczaj tylko gdy nie wystarczą ACL i ograniczone konto. Komunikacja lokalna przez AF_UNIX, weryfikacja peer credentials, schemat i ramka do 64 KiB, twardy limit kolejki. Preferuj jednokierunkowe publikowanie obserwacji. Pomocnik nie ma metody otwarcia ścieżki podanej przez panel lub agenta. Do sondowania stanu auditd dopuszczaj jedynie jawnie wybraną operację na zweryfikowanym procesie usługi. Bez sygnałów w profilu tylko do odczytu.

| Źródło | Proponowany rytm | Co pokazuje NPS po utracie |
|---|---|---|
| Journald, secure, auth.log, zmiany Pleska | Zdarzeniowo i kursor trwały | Luka czasu, niedostępność, ewentualne przełączenie źródła |
| Integralność i autostart | inotify, sprawdzenie katalogów po podmianie, przyrostowa kontrola co 15 min i po przepełnieniu | Zakres wymagający ponownego odczytu i liczba błędów |
| Sieć | Co 5 s w profilu podstawowym, event-driven opcjonalnie | Próba częściowa, możliwy brak krótkich sesji i innych netns |
| Auditd, miejsce, inode, kolejki | Co 30 s, częściej przy zmianie | Nieznany stan przy braku świeżego raportu |
| Projekcja Pleska | Zdarzeniowo i odświeżenie co 15 s | Stara po 60 s lub zegar ponad 30 s w przyszłości |
| Heartbeat | Co 60 s do niezależnego Huba | Po 180 s alarm po stronie odbiornika |

Procesy łącz po tożsamości z docs/DETECTION.md. Dla plików używaj bezpiecznego przejścia ścieżki po deskryptorach, bez podążania za dowiązaniami. Porównuj stan przed i po czytaniu. Na starszych jądrach stosuj deskryptory katalogów + openat/O_NOFOLLOW dla każdego składnika. Hashuj jedynie zwykłe pliki w zdefiniowanym zakresie z limitem bajtów i CPU. Zmiana w trakcie odczytu daje ponowienie i status niepewny. Nie wykonuj pliku. Zamiast pełnego skanowania dysku obserwuj chronione binaria, sudoers, uprawnienia kont, sshd_config i drop-iny, odciski kluczy administratorów, jednostki i timery, cron, konfigurację audytu, wybrane lokalizacje Pleska i własną konfigurację NPS. Surowe argumenty procesów i środowisko są poza zakresem.

### Dalsze reguły produktu

* Widoczność usług. Zmiany nasłuchu publicznego IPv4 i IPv6, wystawione bazy, zmiany portów kontenerów, nowe uprzywilejowane jednostki, nieoczekiwane członkostwo w grupach administracyjnych. Wykrywaj lokalnie. Brak aktywnego skanowania innych hostów. Rozdziel „nasłuch na wszystkich interfejsach” od potwierdzonej dostępności z internetu.
* Poczta. Tempo wzrostu kolejki Postfix, nietypowa liczba różnych odbiorców w agregacie i aktywność wychodząca SMTP spoza zatwierdzonego MTA. Żadnej treści wiadomości ani list adresowych. Pokaż awarię dostarczania oddzielnie od hipotezy o nadużyciu.
* Hosting. Obserwacja zmian kont administratora, zadań, rozszerzeń, harmonogramów i konfiguracji PHP-FPM. Opcjonalne FIM katalogów witryn ograniczone do metadanych i digestów. Zmiany po deployu i po autoryzowanym patchu mają węższy zakres wyjątku niż ogólna przerwa serwisowa.
* Zaufanie. Zmiana konfiguracji SSH dopuszczająca hasło roota, wyłączenie ochrony, zmiana polityki firewalla, dodanie nieznanego repozytorium lub klucza pakietów. Raportuj skuteczny stan i różnice źródeł, bez samodzielnego cofania.
* Opcjonalne znaczniki kontrolne w prywatnym katalogu administratora. Tylko pliki syntetyczne bez prawdziwych danych uwierzytelniających. Zdarzenie odczytu tylko przy sensorze, który faktycznie to potwierdza. Wyklucz własny odczyt i zatwierdzone kopie zapasowe. Osobny wybór administratora.

## Dane i odporność na awarie

SQLite z WAL, transakcją obejmującą event, kursor, stan reguły, wersję sprawy i outbox. Osobny zapisujący, paginacja, limit oczekiwania, kontrola migracji oraz test utraty zasilania. Przykładowe tabele:

| Tabela | Klucz i najważniejsze właściwości |
|---|---|
| sources | host + source, boot, cursor, last_read, last_event, lag, dropped, quality |
| events | host + id, observed_at, occurred_at, seq, kind, normalized_json, evidence_ref, provenance |
| entities | host + typ + stabilny klucz, first_seen, last_seen, trust, baseline_revision |
| incidents / incident_events | id i revision, rule_version, severity, confidence, state, evidence ids, unique link |
| outbox | unikalne destination + incident + revision + reason, attempts, next_try, ack_time |
| decisions | operator, działanie, czas, powód, stary i nowy stan, zakres, termin |
| heartbeat i ledger AI | Oddzielny magazyn na Hubie, rezerwacje i limity atomowe |

Cel początkowy na host to 1 GiB magazynu, surowe logi pozostają w źródłach. Obserwacje znormalizowane do 14 dni, sprawy i decyzje do 90 dni w granicach limitu, wyraźnie pokazuj faktyczny horyzont. Ostrzeż przy 70%, przy 85% ogranicz powtarzalne obserwacje i zachowaj liczniki, przy 95% awaryjna rezerwa dla krytycznych wpisów i niezależny sygnał przeciążenia. Nie usuwaj po cichu niewysłanych alertów. Podczas ENOSPC utrzymuj ograniczoną kolejkę RAM, zapisuj zakres utraty i wyślij awaryjną informację, gdy możliwe. Retencja nie dotyczy logów systemu.

### Życie sprawy i powiadomienia

* Stan `open → acknowledged → investigating → resolved`. Fałszywy alarm wymaga uzasadnienia. Nowy dowód po zamknięciu tworzy powiązaną sprawę lub ponownie otwiera tę samą, zachowując historię. Potwierdzenie nie wycisza eskalacji. Powrót czujnika nie rozwiązuje incydentu bezpieczeństwa.
* Grupuj po hoście i wspólnej encji, sesji lub obrazie. Dopuszczaj oznaczoną korelację czasową według reguł. Nigdy nie łącz różnych organizacji. Zachowuj licznik prób, datę pierwszą i ostatnią, rozkład wyników i odnośniki do dowodów. Pokaż tylko potwierdzone działania. Nie zamieniaj hipotez na fakty przy eksporcie ani w szkicu do operatora sieci.
* Pierwszy high lub critical natychmiast. Kolejny alert przy eskalacji, utracie czujnika lub braku potwierdzenia po 15 minutach zgodnie z polityką. Bez nowego materiału powtórki agreguj co 15 minut, medium w zestawieniu. Jeden alert zawiera czas UTC, alias, wagę, obserwację, ograniczenie, następny krok i ID. Admin wybiera język i strefę. Dla telefonu opcjonalnie krótka wiadomość bez danych wrażliwych. Szablony e-mail PL/EN, podpisany webhook i opcjonalnie ntfy lub komunikator na Hubie. Żadnego automatycznego kontaktu z adresami wyciągniętymi z logów.
* Dostawa co najmniej raz z kluczem idempotencji. Wycofywanie z losowym opóźnieniem od 5 s do 30 min, limit prób, odrębna kolejka błędów i ręczne ponowienie. Utrata odpowiedzi po dostawie może zdublować e-mail. Pokaż czas ostatniej dostawy i rozróżnij przyjęcie przez transport od przeczytania. HTTPS ze ścisłą weryfikacją, bez redirectów. Blokuj adresy lokalne, prywatne, link-local i metadane także po DNS, sprawdzaj rzeczywisty cel połączenia. Wyjątki dla prywatnego Huba i wewnętrznych kanałów wymagają jawnego, dokładnego przypięcia w lokalnej konfiguracji. SMTP nigdy bez TLS.

### Hub i granice wiarygodności

Hub działa na innym koncie i serwerze. Agent otwiera wyłącznie wychodzące mTLS. Jednorazowe krótkotrwałe parowanie, identyfikator hosta z certyfikatu, limity per host, kolejność i ochrona przed replay. Zdarzenia wysyłaj po redakcji na bieżąco, heartbeat osobnym torem. Serwer odbiera zdarzenia idempotentnie, dopisuje czas odbioru i zwraca jedynie potwierdzenie. Stare heartbeat nie resetują licznika. Oddzielny alarm utraty łączności oraz bezczynności źródeł przy żywym agencie. Hub również wymaga zewnętrznego testu dostępności.

Dostęp klienta kończy się na dopisaniu własnych zdarzeń. Osobna tożsamość czytelnika, administratora oraz procesu retencji. Opcjonalnie składowanie obiektowe z blokadą zmian. Przejęty root może oszukać lokalny sensor, podrobić przyszłe zdarzenia i wyłączyć agenta. Nie obiecuj nieusuwalności lokalnych dowodów ani wykrycia każdej infekcji. Odseparowany Hub utrudnia zmianę już otrzymanej historii. Raport podaje czas urwania ciągłości i tożsamość wystawcy.

### Eksport

Domyślnie zredagowany JSON oraz statyczny raport HTML bez aktywnego kodu. Chronologia, dowody z ID, hipotezy, działania faktycznie potwierdzone, luki, zakres czasowy, wersje polityk i źródła. Opcjonalny manifest SHA-256 liczony po zapisie. Sam skrót nie dowodzi autentyczności po przejęciu roota. Eksport lokalny do prywatnego nowego katalogu, bez dowiązań i nadpisania, z kontrolą zakresu. Nigdy nie przenoś oryginałów i nie pakuj binariów ani konfiguracji z sekretami. Treść do Abuse wymaga ręcznego sprawdzenia i wysłania przez administratora.
