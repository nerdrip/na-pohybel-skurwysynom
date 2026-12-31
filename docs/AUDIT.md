# HEALTH-01 i odczyt stanu auditd

Agent sprawdza istniejący raport co 30 s. Nie generuje raportów, nie wysyła sygnałów, nie uruchamia `auditctl`, nie zajmuje gniazda audytu i nie zmienia ustawień. Jeżeli administrator nie dostarcza aktualnych raportów, źródło pozostaje niepotwierdzone. Agent może pracować bez auditd.

## Kryteria sygnału i zakończenia luki

1. Agent czyta `/run/audit/auditd.pid`, `/proc/<pid>/comm`, `/proc/<pid>/stat`, `/run/audit/auditd.state` i `/proc/uptime`. Dla każdej nieistniejącej ścieżki pod `/run/audit` osobno próbuje starszej lokalizacji bezpośrednio pod `/run`. Odmowa dostępu kończy próbę. Agent nie podąża za dowiązaniami, także za `/var/run`.
2. Przed próbką i po niej musi wystąpić identyczna para PID i czas startu procesu `auditd`. Agent sprawdza PID także w statystyce procesu i wyklucza zombie. Na obsługiwanym Linuksie przyjmuje USER_HZ 100. Wiek raportu z mtime musi wynosić od 0 do 60 s i mieścić się w czasie działania bieżącego procesu. Pola czasu w języku lokalnym i PID dyspozytora nie służą do identyfikacji demona.
3. Jednoznaczne `logging suspended = yes` w świeżym raporcie otwiera lukę i daje HEALTH-01 high. Wolne miejsce, brak utraconych zdarzeń ani brak odczytu konfiguracji czy dziennika nie kasują alarmu. Nieaktualny raport, niezgodność instancji, odmowa ACL raportu lub PID oraz brak plików ograniczają widoczność. Sama cisza dziennika nie wyzwala alarmu.
4. Zamknięcie luki wymaga późniejszego, świeżego raportu z `logging suspended = no`, jawnego `write_logs = yes` oraz niepustego aktywnego pliku o mtime od czasu tego raportu do chwili pomiaru. Zgłoszony błąd dysku, brak miejsca lub zawieszona kolejka wtyczek blokują potwierdzenie. Agent sprawdza tożsamość pliku po ponownym otwarciu, odrzuca rotację w trakcie odczytu, spadek rozmiaru i cofnięcie mtime. Pokazuje przedział luki od pierwszego raportu zawieszenia do raportu potwierdzonego zapisem. To przedział obserwacji, a nie dokładne chwile przejścia demona między stanami.
5. Metadane pliku są pośrednim potwierdzeniem zapisu. Nie ustalają autora ani liczby utraconych rekordów. Zmiana zegara systemowego lub ręczna zmiana mtime może zaburzyć pomiar. Proces o tej samej nazwie nie stanowi dowodu integralności pliku wykonywalnego. Ochrona dostępu do plików stanu i konfiguracji jest zadaniem operatora.

## Diagnostyka

Agent odczytuje do 64 KiB raportu i do 64 KiB `/etc/audit/auditd.conf`. Używa wyłącznie określonych pól. Domyślna ścieżka to `/var/log/audit/audit.log`. Własny `log_file` musi odpowiadać istniejącym wpisom do trzech podkatalogów pod `/var/log`, z limitem 512 wpisów na katalog. Dla takich lokalizacji konto wymaga też możliwości listowania katalogów. Agent nie otwiera dowolnej ścieżki wskazanej treścią raportu. Przy braku uprawnień lub przekroczeniu zakresu pozostawia lukę otwartą. Dziennik otwiera tylko do odczytu i korzysta wyłącznie z metadanych. Uprawnienia do odczytu pliku są wymagane. Agent nigdy nie wyświetla zawartości dziennika ani argumentów działań `exec`.

| Pole | Interpretacja |
|---|---|
| `suspended`, `age` | Stan zapisu i wiek raportu w sekundach. `stale` wyklucza potwierdzenie. |
| `write_logs`, `log` | Deklaracja z konfiguracji i alias lokalizacji z ostatnim widocznym mtime w sekundach Unix lub powodem braku pomiaru. `default` oznacza ścieżkę standardową, inne lokalizacje dostają skrót. |
| `cfg`, `set` | Progi `space_left` i `admin_space_left` w konfiguracji, następnie wartości efektywne w MiB podane przez demona. Procentów nie przeliczamy według rozmiaru innego systemu plików. |
| `free` | Miejsce na partycji dziennika według raportu. Starsze wersje nazywały jednostkę 1024² bajtów `MB`. |
| `flags` | Kolejno dostępność miejsca, akcja lub ostrzeżenie progu podstawowego, akcja lub ostrzeżenie progu administracyjnego, wykryty błąd dysku. `Y` oznacza tak, `N` nie, `?` brak odczytu. |
| `act` | W kolejności `space_left_action`, `admin_space_left_action`, `disk_full_action` i `disk_error_action` z konfiguracji. |
| `q` | Zajętość i rozmiar kolejki wtyczek oraz dwie flagi przepełnienia i wstrzymania kolejki. Nie wyrażają strat w kolejce jądra. |

## Zgodność i sprawdzenie

Formaty porównano z [auditd(8)](https://man7.org/linux/man-pages/man8/auditd.8.html), [auditd.conf(5)](https://man7.org/linux/man-pages/man5/auditd.conf.5.html), kodem raportów [2.8.5](https://github.com/linux-audit/audit-userspace/blob/v2.8.5/src/auditd-event.c), [3.1.2](https://github.com/linux-audit/audit-userspace/blob/v3.1.2/src/auditd-event.c), [bieżącej gałęzi](https://github.com/linux-audit/audit-userspace/blob/master/src/auditd-event.c), [lokalizacjami plików](https://github.com/linux-audit/audit-userspace/blob/master/src/auditd.c) i [stanem kolejki](https://github.com/linux-audit/audit-userspace/blob/master/audisp/queue.c).

Testy `go test -race ./internal/source` korzystają z katalogów tymczasowych, kontrolowanego zegara i symulowanych odmów ACL. Obejmują m.in. oba warianty jednostek, limity, zmianę instancji, rotację w trakcie pomiaru i przedział luki. `FuzzAuditReport` sprawdza parser. Testy z rzeczywistym demonem, uprawnieniami konta usługi i polityką SELinux pozostają próbami na odizolowanej maszynie wirtualnej.
