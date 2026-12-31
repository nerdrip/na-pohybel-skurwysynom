# NPS | Źródła telemetryczne i integracje

To kontrakt wdrożeniowy. Status obsługi konkretnego formatu i wersji wynika z testów adaptera. Integracje przekazują obserwacje regułom z [DETECTION.md](DETECTION.md). Bez aktywnego skanowania, przechwytywania treści pakietów, samodzielnego ładowania modułów jądra i instalowania obcych agentów.

| Priorytet realizacji | Domyślna polityka |
|---|---|
| P0 | Lokalne czytniki podstawowe. Korzystaj z uprawnień nadanych przy instalacji. Brak dostępu pokaż w diagnostyce. |
| P1 | Istniejące narzędzia administratora. Adapter wyłączony do wskazania konkretnego eksportu i formatu. |
| P2 | Integracja specjalistyczna. Wymaga deklaracji źródła, jego zasięgu i zasad filtrowania danych. |

## Host

| Źródło | Dane i granica odczytu | Tryb zastępczy i test |
|---|---|---|
| P0 [systemd journal](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html), syslog | Czytaj dziennik z kursorem i identyfikatorem rozruchu. Używaj zaufanych pól jednostki i nadawcy, obserwuj start, restart, błąd oraz zmianę definicji, drop-in i harmonogramów. | Syslog i kontrolowane katalogi jednostek. Test rotacji, powtórki oraz fałszywej nazwy usługi w treści. |
| P0 [Linux Audit](https://man7.org/linux/man-pages/man8/ausearch.8.html), SELinux | Połącz rekordy jednego zdarzenia po hoście, rozruchu, znaczniku i numerze audytu. Z AVC zachowaj domenę, typ obiektu, klasę, operację, wynik i tryb. Zapis odmowy w trybie permissive nie dowodzi blokady. | Journal jako częściowe źródło. Test niekompletnego zdarzenia, trybów enforcing i permissive oraz zawieszenia zapisu. Nie zmieniaj polityki. |
| P0 procfs, cgroup, systemd | Obserwuj początek procesu, zmianę obrazu, UID, jednostkę, limit CPU i gniazda w dostępnych przestrzeniach nazw. Bez zmiennych środowiska. | Przy hidepid lub braku dostępu zgłoś ograniczenie. Test powtórnego PID, różnicy cgroup v1/v2 i procesu kończącego się podczas odczytu. |
| P1 [AIDE](https://manpages.debian.org/bookworm/aide/aide.1.en.html) | Odczyt raportu istniejącej kontroli. Zachowaj wersję wzorca i czas kontroli. Status uruchomienia oddziel od wykrytych zmian. Bez aktualizacji bazy AIDE. | Własny FIM. Test nieaktualnego raportu i tej samej zmiany z dwóch źródeł. |
| P1 [osquery](https://osquery.readthedocs.io/en/stable/deployment/logging/) | Wyniki zaplanowanych zapytań w JSON. Dopuszczone nazwy zapytań i kolumn. Rozdziel pełną migawkę od przyrostu added/removed. | Lokalna inwentaryzacja. Test powtórzonej migawki, braku kolumn i utraty poprzedniego stanu. |
| P1 [Wazuh](https://documentation.wazuh.com/current/user-manual/manager/index.html), [Auditbeat](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-auditd) | Odczyt wybranych alertów JSON z Wazuh manager albo przefiltrowanego eksportu ECS. Zachowaj ID reguły, wynik, oryginalny host i identyfikator zdarzenia. Nie przejmuj gniazda audytu. | Lokalny Audit i FIM. Test kilku hostów za jednym managerem, duplikatu i nieznanego poziomu. Brak alertów po filtracji nie potwierdza pełnego pokrycia. |

## Procesy, kontenery i klastry

| Źródło | Dane i granica odczytu | Tryb zastępczy i test |
|---|---|---|
| P1 [Falco](https://falco.org/docs/concepts/outputs/channels/) | Oddzielny strumień JSON z regułą, priorytetem i dozwolonymi polami procesu. Pomijaj swobodny tekst output i argumenty. | procfs i Audit. Test brakujących pól, utraty zdarzeń i zgodnego alarmu z dwóch silników. |
| P2 [Tetragon](https://tetragon.io/docs/concepts/events/) | Czytaj istniejący eksport JSON wykonania i wyjścia procesów. Wiąż exec_id i parent_exec_id w obrębie węzła. Nie steruj politykami. | Ograniczony wycinek procfs. Test wyjścia przed zdarzeniem startu, utraty rodzica i zmiany obrazu w tym samym PID. |
| P1 [Docker](https://docs.docker.com/reference/cli/docker/system/events/), [Podman](https://docs.podman.io/en/latest/markdown/podman-events.1.html) | Czytaj zredagowany eksport zdarzeń lub istniejący dziennik. Łącz pełne ID kontenera, silnik, węzeł i UID właściciela dla trybu rootless. Dane etykiet tylko z listy dozwolonej. | cgroup i journal. Test restartu, ponownego użycia nazwy, utraty fragmentu historii i dwóch użytkowników rootless. |
| P2 [Kubernetes Audit](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/), containerd, CRI-O | Tylko istniejący eksport Kubernetes na poziomie Metadata oraz wybrane zdarzenia runtime z dziennika. Grupuj etapy po klastrze i auditID. Oddziel żądanie, wynik API i faktyczne wykonanie. | Widok węzła bez twierdzeń o całym klastrze. Test odmowy API, dwóch etapów jednego żądania i brakującego UID poda. |

Agent nie dostaje gniazd Docker, Podman, CRI, danych kubeconfig ani członkostwa w grupie docker. Montaż gniazda z flagą tylko do odczytu nie gwarantuje ograniczenia metod API. Eksporter działa poza NPS, a administrator przekazuje ograniczony strumień. Agregacja dla klastra wymaga jawnego przypisania tożsamości do źródła.

## Sieć

| Źródło | Dane i granica odczytu | Tryb zastępczy i test |
|---|---|---|
| P1 DNS, [Zeek](https://docs.zeek.org/en/current/reference/logs/) | Dziennik resolvera lub JSON z dns.log i conn.log. Łącz UID w zakresie danego sensora. Zachowaj klasę odpowiedzi, typ, kierunek, liczniki i pseudonim domeny. Bez surowych nazw i treści zapytań w eksporcie. | Brak widoczności DNS oznacz jawnie. Test wielu NXDOMAIN, legalnej rotacji CDN i zapytań współdzielonego resolvera. Sama losowość nazw nie potwierdza DGA. |
| P1 [Suricata EVE](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html) | Z JSON pobierz alert, flow, dns i stats. Zachowaj sensor, przepływ, sygnaturę, wersję, kierunek, akcję i straty. Odrzuć payload, packet, nagłówki i treści aplikacyjne. | Lokalne gniazda. Test alertu bez blokady, IPv6 i duplikatu po rotacji. |
| P2 NetFlow i [IPFIX](https://www.rfc-editor.org/rfc/rfc7011) | Czytaj znormalizowane rekordy z istniejącego kolektora. Zachowaj eksportera, domenę obserwacji, okres, próbkowanie, kierunek i dostępne informacje NAT. Bez nasłuchu UDP w agencie. | Obserwacja agregatów. Test powtórki przepływu, zmiany szablonu i współdzielonego NAT. Bez wiarygodnej tożsamości procesu nie wyzwalaj NET-01. |
| P1 [CrowdSec](https://docs.crowdsec.net/docs/cscli/cscli_alerts_list/), [Fail2Ban](https://manpages.debian.org/bookworm/fail2ban/fail2ban-client.1.en.html) | Przyjmuj eksport alertów i decyzji albo wpisy dziennika o ban/unban. Rozróżniaj detekcję, decyzję, zastosowanie i wygaśnięcie. Bez dostępu do interfejsów zarządzania. | Lokalne zdarzenia SSH. Test decyzji bez potwierdzenia wykonania, wygaśnięcia i późniejszego sukcesu z tego samego IP. |

## Bramka jakości adaptera

- Każde źródło deklaruje nazwę, wersję formatu, rozpoznane możliwości, metodę próbkowania, zakres hostów i utratę danych. NPS odróżnia brak aktywności od przerwy dostawy. Wskaźniki widoczności i wieku próbki trafiają do `npsctl doctor`.
- Wejście ogranicz rozmiarem rekordu, głębokością JSON, długością pól i kolejką na źródło. Odrzucony rekord zwiększa licznik z kodem przyczyny. Nie zapisuj surowej treści do diagnostyki. Po zmianie schematu raportuj niedostępne pola, bez domyślnych wartości sugerujących sukces.
- Przyjmuj wyłącznie jawnie skonfigurowane pliki lub lokalny kanał z kontrolą tożsamości producenta. Ścieżki z treści zdarzenia nigdy nie wyznaczają miejsca odczytu. Osobno testuj symlink, zmianę właściciela, rotację, podmianę hosta i presję kolejki.
- Przed oznaczeniem wersji jako obsługiwanej uruchom offline testy odtworzenia na fikcyjnych danych, równoległy import dwóch źródeł tej samej obserwacji i restart czytnika w połowie rekordu. Wymagaj jednego alarmu, zachowania pochodzenia i jawnego raportu utraconych danych.
