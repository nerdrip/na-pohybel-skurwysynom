# Opcjonalny czujnik prób TCP/22

Czujnik P2 działa poza procesem agenta. Wymaga osobnego uruchomienia przez operatora. Brak usługi, uprawnień, BTF lub właściwego tracepointu pozostawia działający pomiar okresowy agenta. W repozytorium i paczkach Linux opcja pozostaje domyślnie wyłączona.

## Budowanie i próba bez jądra

```sh
make -C sensors/ebpf test
```

Na Linux x86_64 powstają `build/ebpf/nps-tcp22` oraz `build/ebpf/connect.bpf.o`. Wykonano kompilację w izolowanym kontenerze bez sieci i bez capabilities, Debian bookworm, Clang 14.0.6 z backendem BPF, libbpf-dev 1.1.2, libelf-dev 0.188, GCC, binutils i Python 3. Test potwierdza sekcje ELF i BTF.ext oraz filtr, rekordy IPv4/IPv6, utratę, ograniczenia zegara, niejednoznaczny PID i ochronę przed przejściem po dowiązaniach na sztucznym drzewie. Nie załadowano programu do jądra. Brak wyniku testu weryfikatora i pomiaru kosztu na VM.

## Zakres odczytu

[Tracepoint jądra](https://github.com/torvalds/linux/blob/v6.6/include/trace/events/sock.h) `sock/inet_sock_set_state` filtruje przejścia TCP do `SYN_SENT` z docelowym portem 22. Przejście oznacza próbę. Nie dowodzi wysłania pakietu, ustanowienia sesji ani uwierzytelnienia. Operacje odrzucone przed zmianą stanu nie pojawiają się w tym źródle. Czujnik nie zapisuje treści pakietów, poleceń, ścieżek programów ani nazw użytkowników.

Jądro przekazuje czas od startu, TGID, TID, ID cgroup bieżącego zadania i cel. Czytnik sprawdza [pole 22 procfs](https://github.com/torvalds/linux/blob/v6.6/fs/proc/array.c) dla lidera procesu przez ten sam deskryptor katalogu przed odczytem i po odczycie numeru przestrzeni sieciowej wątku. Wymagana przestrzeń PID i czasu hosta. `netns` opisuje wątek przy odczycie. Gniazdo przekazane między procesami lub zmiana przestrzeni mogą spowodować różnice. `cgroup` odpowiada domyślnej hierarchii jądra. Powiązanie z konkretnym kontenerem wymaga autoryzowanej mapy operatora z identyfikatorem cgroup. Brak klienta Docker i dostępu do jego gniazda.

[Bufor pierścieniowy](https://docs.kernel.org/bpf/ringbuf.html) zajmuje 1 MiB. Odrzucone wpisy z liczników per CPU i pominięcia w czytniku trafiają do przyrostowej wartości `lost`. Obejmuje ona także proces kończący się przed odczytem, start w tym samym takcie co zdarzenie, brak czytelnego procfs i opóźnienie powyżej pięciu sekund. Zatrzymanie procesu, błąd zapisu lub nagła awaria mogą przerwać pomiar przed przekazaniem straty. Czas UTC jest oszacowany na podstawie CLOCK_BOOTTIME i CLOCK_REALTIME przy odbiorze. Długie przerwy wymagają kontroli stanu usługi przez operatora.

## Próba na odizolowanej VM

1. Użyj profilu Linux x86_64 z BTF, tracefs, cgroup v2, obsługą ring buffer i libbpf 1.x. Cel testowy to Linux 6.6. Sprawdź najpierw obsługę [libbpf CO-RE](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html), dostęp do odczytu śladów i procfs. Profil do walidacji obejmuje CAP_BPF i CAP_PERFMON tylko dla osobnego obserwatora. Zależnie od polityk jądra odczyt `ns/net` innych kont może zostać odrzucony. Zachowaj restrykcje systemu. Nie przyznawaj capabilities agentowi ani panelowi.
2. Przygotuj osobny nadzór procesu i prywatny plik `/var/lib/nps-input/ebpf.jsonl`. Dopuść zapis tylko z zaufanego obserwatora, agentowi przyznaj jedynie odczyt. W ramach testu uruchom obserwator z flagą `--observe`, z przekierowaniem stdout do tego pliku. Obiekt BPF jest wbudowany w binarkę. Błędy na stderr, kod wyjścia 1 przy niedostępności źródła. Nie ustawiaj ścieżki z danych zdarzenia. Włącz `ebpf` w konfiguracji źródeł agenta. Kontroluj rotację i ponowne otwarcie miejsca docelowego przez usługę.
3. Porównaj znaczniki kontrolowanego scenariusza syntetycznego ze strumieniem. Raportuj pokrycie krótkich prób, utracone rekordy, różne netns, CPU i opóźnienie osobno. Po zatrzymaniu czujnika potwierdź kontynuację zwykłego próbkowania. Nie oznaczaj braku danych jako zera połączeń.
4. Metadane obiektu nie deklarują licencji zgodnej z GPL. Użyto zwykłego tracepointu i kontekstu zdarzenia bez pomocników odczytujących dowolną pamięć jądra. Decyzja o licencji pozostaje u właściciela. Zweryfikuj [warunki programu BPF](https://docs.kernel.org/bpf/bpf_licensing.html) przed wydaniem.

Przykład JSONL z fikcyjnym zegarem.

```json
{"v":1,"at":1700000000,"pid":42,"start_ticks":101,"dst":"192.0.2.1","port":22,"cgroup":7001,"netns":9001,"lost":0}
{"v":1,"at":1700000003,"lost":7}
```
