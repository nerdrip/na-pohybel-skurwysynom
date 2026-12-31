# NPS | Reguły wykrywania i jakość obserwacji

Silnik działa lokalnie przy wyłączonym API, odłączonym panelu i braku sieci. Każdy alarm wskazuje regułę, jej wersję, dowody, czas, zakres obserwacji, zastosowane wyjątki i następny krok weryfikacji. NPS domyślnie obserwuje. Reguła nie blokuje IP, nie zmienia firewalla, nie wykonuje zawartości logu i nie zatrzymuje procesu.

## Kontrakt przetwarzania

Identyfikatory reguł są stabilne. Priorytety rosną w kolejności `info`, `low`, `medium`, `high`, `critical`. Pewność wniosku jest odrębną cechą. Udane uwierzytelnienie to obserwacja. Związek z późniejszą zmianą pliku może być hipotezą. Sam adres źródłowy nie wskazuje osoby.

1. Zapisuj identyfikator hosta, rozruchu, źródła i zdarzenia, czas zdarzenia i odbioru w UTC oraz jakość danych. Do lokalnych terminów użyj zegara monotonicznego. Zachowaj oryginalną strefę, gdy jest znana. Oznacz niepewny rok w syslogu i rozjazd zegarów.
2. Dla każdej kategorii wybierz źródło podstawowe. Dla SSH użyj dziennika systemowego albo pliku `secure` lub `auth.log`. Duplikaty z drugiego źródła łącz po zgodnych polach sesji, czasie, PID, porcie i adresie. Nie scalaj dwóch osobnych prób tylko dlatego, że wystąpiły w tej samej sekundzie. Zachowaj kursor dziennika lub urządzenie, inode i offset pliku. Zdarzenie, kursor i wpis kolejki powiadomień zatwierdzaj w jednej transakcji.
3. Tożsamość procesu tworzą host, rozruch, PID widziany na hoście i czas rozpoczęcia z pola 22 w `/proc/PID/stat`. Po odczycie metadanych zweryfikuj czas rozpoczęcia ponownie. Zapisz dostępne dane o obrazie wykonywalnym, jednostce, cgroup i przestrzeni sieciowej. Przy niepewnym dopasowaniu nie przypisuj połączenia do procesu. Brak danych nie jest zerem.
4. Okna czasowe obejmują obie granice. Oceniaj alert natychmiast po osiągnięciu progu. Uwzględnij zdarzenia poza kolejnością przez ponowną ocenę dotkniętego okna. Spóźnione dane historyczne oznacz w osi czasu. Odtworzenie tej samej sekwencji nie może powtórzyć powiadomienia.
5. Oddziel ślad źródłowy od danych do wysyłki. Do alertu dodaj identyfikatory dowodów, liczniki i zredagowane pola. Pomiń surowe polecenia, środowisko procesów, treść kluczy, tokeny i dane klientów Pleska.

## Reguły bazowe

| ID | Warunek domyślny | Reakcja |
|---|---|---|
| AUTH-01 | Pierwsze `auth.success` przez SSH na konto root metodą hasłową spoza zatwierdzonego zakresu | `high` od razu, także przy sesji bez terminala. Pusta lista oznacza brak wyjątków. |
| AUTH-02 | Co najmniej trzy różne udane logowania z tego samego adresu na ten sam host i konto przy użyciu tej samej metody. Dwa kolejne odstępy po 3600 ± 120 s. | `medium` jako sygnał regularności. Dopisz do istniejącego incydentu bez obniżania jego priorytetu. |
| FIM-01 | `binary.changed` dla chronionego programu z różnicą skrótu SHA-256 wobec zaufanego wzorca lub poprzedniej obserwacji, również przy niezmienionym mtime | `high`. Pokaż źródło wzorca, poprzedni i bieżący skrót, właściciela pakietu i zgodność z zatwierdzoną aktualizacją. |
| PERSIST-01 | `persistence.changed` dodaje lub zmienia uruchamianie programu przez systemd, nadpisanie jednostki, timer, cron uprzywilejowanego konta albo dodaje klucz administratora | `high`. Wyodrębnij typ, zakres, cel i dostępne powiązania z obrazem programu. Klucze pokazuj jako odciski. |
| NET-01 | `net.connect` z co najmniej 20 różnymi docelowymi adresami IP na TCP/22 dla jednego stabilnie zidentyfikowanego procesu w ciągu 60 s | `high` przy dwudziestym adresie. Uwzględnij próby, rozdziel wynik połączenia i nie wyciągaj wniosków o uwierzytelnieniu. |
| CORR-01 | AUTH-01, FIM-01 i PERSIST-01 na tym samym hoście w ciągu 10 minut od najwcześniejszego do najpóźniejszego zdarzenia | `critical`. Podaj odstępy, zgodność sesji lub obrazu i luki. Sama bliskość czasowa nie dowodzi sprawstwa. |
| CORR-02 | FIM-01 oraz NET-01 na tym samym hoście dla zmienionego obrazu wykonywalnego | `critical`. Wymagaj zgodności skrótu obrazu procesu ze zmienionym plikiem. Zachowaj ten związek do potwierdzonej zmiany obrazu lub zamknięcia incydentu. Sama nazwa procesu nie wystarcza. |
| CPU-01 | Nieznany program uruchamiany trwale przez co najmniej 5 min zużywa średnio ponad dwa rdzenie albo 80% przyznanego limitu CPU | `medium`. Zestaw z jednostką, cgroup i historią obciążenia. Nie oznaczaj rodziny malware na tej podstawie. |

Dla NET-01 ustal kierunek na podstawie lokalnego inicjatora. Pomiń gniazda nasłuchujące i odpowiedzi serwera SSH. Normalizuj IPv4 osadzone w IPv6. Wielokrotne próby połączenia z tym samym IP powiększają licznik prób, ale tylko raz zwiększają liczbę celów. Pomiar gniazd przez okresowe odczyty daje dolne ograniczenie liczby celów, bo może pomijać krótkie sesje. W UI pokaż metody pomiaru oraz zakres widocznych przestrzeni sieciowych.

## Kontrola sprawności

| ID | Warunek | Wynik |
|---|---|---|
| HEALTH-01 | Świeży `audit.state` wskazuje zawieszenie zapisu | `high` od razu. Pokaż ostatni potwierdzony zapis, flagi progów miejsca, błędy dysku i stan kolejki. |
| HEALTH-02 | Niezależny odbiornik przestał dostawać sygnał życia wysyłany co 60 s przez trzy kolejne okresy | `critical` po 180 s od ostatniego poprawnego odbioru. Odrzuć powtórzone i stare sygnały. Odzyskanie łączności dopisz do incydentu. |
| HEALTH-03 | Przepełnienie kolejki obserwacji, utrata kursora, przerwa w numeracji lub przyrost licznika strat | `high` z zakresem luki. Wykonaj ograniczony ponowny odczyt stanu. Nie oznaczaj utraconej historii jako odzyskanej. |
| HEALTH-04 | System plików z dziennikiem lub kolejką zbliża się do progu miejsca albo wyczerpania inode | `medium` z wyprzedzeniem. `high` po przekroczeniu progu administracyjnego. Pokaż czas do wyczerpania wyłącznie przy wystarczającej historii. |

Dla każdego źródła wystaw czas ostatniej poprawnej próbki, opóźnienie, liczbę strat i stan dostępności. Brak uprawnień, brak obsługi i starą próbkę pokazuj osobno. Bez zewnętrznego odbiornika oznacz HEALTH-02 jako niedostępne. Awaria odbiornika wymaga niezależnego monitorowania. Sygnał życia potwierdza łączność, nie integralność systemu po przejęciu roota.

### Specyfika auditd

- Rozpoznaj rzeczywistą lokalizację dziennika, `write_logs`, progi w MiB lub procentach, działania administracyjne i ich bieżące flagi. Działający proces z `lost=0` może mieć zawieszony zapis. Przywrócenie wolnego miejsca samo nie potwierdza wznowienia.
- Odczytuj raport stanu zgodny z wersją demona. Sprawdź jego wiek i zgodność z bieżącą instancją. Raport starszy niż dwa okresy próbkowania jest nieaktualny. W trybie tylko do odczytu nie wysyłaj sygnałów. Opcjonalny pomocnik po włączeniu przez administratora może zażądać raportu przez SIGCONT i sprawdzić, czy powstał nowy raport.
- Sama cisza dziennika nie spełnia HEALTH-01. Pokaż ograniczoną widoczność przy braku aktualnego raportu. Przy alarmie rozdziel sygnał zawieszenia, potencjalną przyczynę i potwierdzony powrót zapisu. Nie zmieniaj reguł audytu, nie restartuj usługi ani nie wznawiaj zapisu automatycznie.

## Plesk i zwykły Linux

Wspólne reguły działają bez panelu. Adapter Pleska wzbogaca zdarzenia o zaplanowaną aktualizację, zadanie i pseudonim subskrypcji. Pierwsza obserwacja na istniejącym hoście pozostaje niezweryfikowana. Do ustalenia zaufania użyj podpisanego pakietu z zaufanego źródła albo niezależnego zatwierdzonego wzorca. Sam fakt przypisania ścieżki do pakietu nie potwierdza integralności.

Wyjątek serwisowy ogranicz do konkretnego hosta, operacji, obrazu lub klucza, celów i terminu. Wymagaj uzasadnienia i właściciela. Zatwierdzona wymiana programu o oczekiwanym skrócie może otrzymać `info`. Nie wyciszaj całego Pleska, katalogu ani jednostek o pasującej nazwie. Alert zbiorczy zachowuje wszystkie dowody i podnosi priorytet natychmiast. Potwierdzenie odbioru nie zamyka incydentu.

## Testy akceptacyjne w CI

Dane syntetyczne, zegar kontrolowany, bez kont klientów, rzeczywistych połączeń i uruchamiania podejrzanych programów. Przykładowy host to `node-a.example`.

| Scenariusz | Warunek zaliczenia |
|---|---|
| Logowanie z `192.0.2.9`, zmiana obrazu po 30 s i jednostka po 68 s | Natychmiastowy AUTH-01, następnie jeden incydent CORR-01 z trzema wskazaniami dowodów. |
| Ten sam adres co godzinę, duplikat z dwóch źródeł, potem odmowa dostępu | AUTH-02 przy trzecim sukcesie. Odmowa nie jest sukcesem i nie zamyka incydentu. |
| 19, potem 20 unikalnych celów z puli `198.51.100.0/24` i `2001:db8::/32` | Alarm dopiero przy 20. Próba ponowiona, inny PID, ponownie użyty PID oraz ruch przychodzący nie zmieniają właściwego wyniku. |
| Podmieniony obraz wykonuje powyższe połączenia, drugi program nosi tę samą nazwę | CORR-02 tylko dla zgodnego skrótu. |
| Zawieszony audyt, działający demon, wolne miejsce, brak strat w jądrze | HEALTH-01. Stary raport i cichy, zdrowy host nie dają fałszywego potwierdzenia zawieszenia. |
| Cisza odbiornika 179 s, potem 180 s, retransmisja starego komunikatu | Jeden HEALTH-02 po 180 s. Dopiero nowy poprawny sygnał potwierdza powrót. |
| Rotacja logu, przepełnienie inotify, restart, odtworzenie i brak eBPF | Jawna luka, ponowny odczyt i brak duplikatów. Widoczna obniżona dokładność. |
| Prawidłowa aktualizacja Pleska i równoległa obca zmiana jednostki | Wyjątek obejmuje tylko zatwierdzone pliki. Obca zmiana generuje PERSIST-01. |
| Wyłączone API i panel. Treść logu przypomina polecenie administratora | Te same reguły i alerty. Brak wykonywania tekstu i wysyłki danych do modelu. |

## Dokumentacja techniczna

- [auditd i raport stanu](https://man7.org/linux/man-pages/man8/auditd.8.html), [progi i działania](https://man7.org/linux/man-pages/man5/auditd.conf.5.html), [stan podsystemu w jądrze](https://man7.org/linux/man-pages/man8/auditctl.8.html)
- [Przepełnienie kolejki inotify](https://man7.org/linux/man-pages/man7/inotify.7.html), [czas rozpoczęcia procesu](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)
