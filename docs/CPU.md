# CPU-01 i identyfikacja procesu

Agent Linuksa co ok. 30 sekund odczytuje sumę czasu użytkownika i jądra procesu (pola 14 i 15 [proc_pid_stat](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)) i zestawia ją z upływem czasu z `/proc/uptime`. Profil x86_64 zakłada USER_HZ=100. Po co najmniej 300 sekundach oblicza średnią liczbę zajętych rdzeni. Sygnał `cpu.high` odpowiada obciążeniu ponad 2 rdzeni lub ponad 80% obserwowanego limitu dla programu spoza listy znanych skrótów. Średnia odnosi się do procesu, bez zużycia jego zakończonych potomków. Alarm nie rozpoznaje rodziny złośliwego oprogramowania. Powtarzanie alarmu ustaje do spadku średniej lub zmiany tożsamości.

Widoczny limit to najmniejszy dodatni stosunek przydziału do okresu na obserwowanych poziomach [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) albo [cgroup v1](https://docs.kernel.org/scheduler/sched-bwc.html). Wersja v1 obsługuje zwykłe katalogi kontrolera cpu i obu standardowych kolejności cpu z cpuacct. Brak danych, alias symlinkowy bez fizycznego katalogu, nieznany montaż lub przekroczenie limitu odczytu pozostawiają próg dwóch rdzeni. Limit grupy może być współdzielony. Nie jest gwarancją zasobów procesu. Grupy mogą się zmieniać pomiędzy próbkami.

Klucz obserwacji obejmuje host agenta, rozruch, PID, start w taktach z pola 22, dostępne metadane pliku wykonywalnego, cgroup, limit oraz przestrzeń sieciową. Do kursora trafiają liczniki, identyfikator skrótu i ewentualny zatwierdzony digest. Niespójność próbki, zmiana tożsamości, cofnięcie zegara lub licznika i przerwa ponad 60 s unieważniają okno. Nie są odczytywane argumenty ani środowisko procesu. Ograniczony dostęp do inode pliku wykonywalnego lub przestrzeni nazw pogarsza jakość źródła i ogranicza wykrywanie exec w tym samym PID. Przetwarzanie trwa bez podnoszenia uprawnień.

## Konfiguracja

Poniższy fragment należy do obiektu `sensors` pliku agenta.

```json
{"cpu_known":[],"container_aliases":{"7001:9001":"app-1"},"ebpf":false}
```

`cpu_known` zawiera wyłącznie małe litery i cyfry pełnych skrótów SHA-256 z niezależnie zweryfikowanego wzorca. Pusta lista traktuje wszystkie obrazy jako nierozpoznane. Przekroczenie budżetu sprawdzania obrazu, niedostępny digest lub brak ścisłego dopasowania nie wyciszają zdarzenia. Nigdy nie zatwierdzaj skrótu na podstawie samego pierwszego odczytu.

Klucz aliasu to liczby dziesiętne `cgroup:netns`. Pierwszą jest numer inode katalogu kontrolera CPU dla CPU-01, a dla [obserwatora TCP/22](../sensors/ebpf/README.md) identyfikator domyślnej hierarchii jądra. Na hoście z hierarchią v1 mogą się różnić. Druga liczba to inode przestrzeni sieciowej procesu lub wątku przy odczycie. Administrator utrzymuje mapowanie z lokalnej inwentaryzacji i odświeża je po zmianie rozruchu, kontenera lub grupy. Zastosuj pseudonim ASCII do 64 znaków z liter, cyfr, kropek, myślników i podkreśleń, zaczynający się literą lub cyfrą. Nieprawidłowy alias albo brak pełnej pary daje `unknown`. Brak zależności od Docker API. Identyfikatory cgroup i przestrzeni mogą być użyte ponownie. Alias pozostaje wskazówką operatora.

## Koszt i odbiór

W jednej rundzie odczyt obejmuje do 4096 nazw w procfs, 256 procesów i maksymalnie 16 par liczników na proces. Na większym hoście zmiana grupy próbkowania następuje co 10 minut. Nowe lub krótkie procesy i procesy poza limitem mogą zostać pominięte. Odczyty stat i cgroup mają limit po 4096 bajtów. Katalog cgroup obejmuje najwyżej 4096 nazw łącznie, 512 nazw na katalog, 128 grup i 6 poziomów. Po przekroczeniu progu i tylko przy skonfigurowanym wzorcu weryfikowany jest co najwyżej jeden obraz o rozmiarze do 16 MiB w rundzie. Wskaźniki `sampled`, `unavailable`, `quota-unknown`, `digest-unknown` i `limited` opisują pokrycie. Limity pracy nie zastępują pomiaru czasu CPU, opóźnień i RSS na VM.

```sh
go test -count=1 -race -v -run 'TestCPU|TestEBPF' ./internal/source
go vet ./internal/source
```

Testy na sztucznym drzewie przechodzą dla obu granic, dziedziczenia limitów v1/v2, odtworzenia kursora, zmiany PID, utraty źródła, ograniczenia liczby procesów, braku wrażliwych nazw i aliasów kontenera w odczycie eBPF. Do weryfikacji na czystej VM pozostają odczyty procfs z docelowymi ACL, SELinux i hidepid, skrót rzeczywistego procesu wzorcowego oraz widoczność źródeł w różnych przestrzeniach.
