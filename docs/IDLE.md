# Budżet zasobów agenta w bezczynności

[Cel odbioru](ACCEPTANCE.md) obejmuje agenta i jego czytniki po zakończeniu inwentaryzacji. Przez 30 minut średnie zużycie CPU ma wynosić **poniżej 2% jednego rdzenia**, a suma RSS **poniżej 128 MiB**. Równość z progiem oznacza przekroczenie. [Pomiar](../tests/idle-budget.py) sprawdza maksimum z próbek RSS.

## Pomiar na odizolowanej VM

Użyj wyłącznie zatwierdzonej, jednorazowej [VM testowej](VM.md) z Linuksem, systemd i Pythonem 3.10+. Agent musi już pracować w osobnej grupie `system.slice/nps-agent.service`. Uruchom obserwatora poza tą grupą, z dostępem do jej liczników i `smaps_rollup` wszystkich jej procesów. Nie wyłączaj SELinux ani ograniczeń procfs dla uzyskania wyniku.

1. Przygotuj najpierw czystą maszynę, następnie drugą z wieloma fikcyjnymi subskrypcjami. Zachowaj te same zasoby, wersję, konfigurację i zestaw dostępnych źródeł. Zapisz liczbę subskrypcji.
2. Poczekaj na ukończenie inwentaryzacji i sprawdź stan źródeł. Nie wstrzykuj zdarzeń, nie aktualizuj agenta i nie usypiaj VM. Oznacz oddzielnie nieplanowaną aktywność. Porównaj stan źródeł przed i po próbie.
3. Uruchom polecenie z katalogu projektu. Wersję pakietu, liczbę vCPU i MiB RAM dostosuj do rzeczywistej konfiguracji. Flagi potwierdzają warunki zapewnione przez operatora. Skrypt nie ustala ich automatycznie.

```sh
python3 -I -B tests/idle-budget.py --isolated-vm --after-inventory \
  --agent-version 0.1.0-1 --vcpus 2 --memory-mib 4096 --injected-events 0
```

Zachowaj jeden wiersz JSON i kod wyjścia dla każdej próby. Do protokołu dopisz profil VM, liczbę subskrypcji i faktyczną liczbę zaobserwowanych zdarzeń, jeśli była niezależnie mierzona. Pole `injected_events` dotyczy tylko danych wprowadzonych przez operatora. Nieznaną liczbę zdarzeń oznacz jako brak pomiaru. Próbę zaburzoną obciążeniem powtórz.

| Status | Kod | Znaczenie |
|---|---|---|
| `pass` | 0 | Pełne okno, obie wartości zmierzone poniżej progów |
| `over_budget` | 1 | Pełne okno, przynajmniej jeden próg osiągnięty lub przekroczony |
| `incomplete` | 2 | Brak wiarygodnego wyniku. Sprawdź kategorię `reason` i powtórz całe okno |
| `self_test_ok`, `smoke` | 0 | Sprawdzono tylko przyrząd pomiarowy |

## Metoda i granice

- Zegar `time.monotonic_ns()` i 1801 próbek w odstępach jednej sekundy. Każda próbka musi zakończyć się najpóźniej 250 ms po swoim terminie. Próg CPU porównywany jest na liczbach całkowitych przed zaokrągleniem procentu. Wzór to `100 × cpu_ns / elapsed_ns`, bez dzielenia przez liczbę vCPU.
- [Liczniki cgroup](CPU.md) obejmują całą grupę usługi, także czas krótkotrwałych potomków. Odczyt dotyczy `usage_usec` w `cpu.stat` dla v2 lub `cpuacct.usage` w nanosekundach dla v1. Obsługiwane są standardowe katalogi `cpuacct`, `cpu,cpuacct` i `cpuacct,cpu`. Wymagana jest grupa bez podgrup, z jednym agentem uruchomionym przez systemd i najwyżej 64 procesami.
- `peak_sampled_rss_kib` to największa suma pól `Rss` z `/proc/PID/smaps_rollup` procesów należących do grupy. Pamięć współdzielona może być liczona wielokrotnie. Odczyty są sekwencyjne. Pomiędzy próbkami może umknąć krótki wzrost RSS lub cały proces czytnika. Pomiar nie obejmuje usług spoza grupy.
- Zmiana PID lub czasu startu agenta, zanik usługi, wymiana grupy, cofnięcie licznika, niedostępny odczyt, obcy proces, zmiana składu grupy podczas odczytu albo luka czasowa unieważniają pomiar. Niekompletne próbki nie są zastępowane zerami.
- Skrypt nie steruje usługą. Nie otwiera dzienników, bazy, argumentów ani środowiska procesów. Wynik pomija nazwy maszyn, PID, nazwy procesów i ścieżki.

## Kontrola przyrządu bez agenta

Wymagany jest przygotowany wcześniej [lokalny obraz](../buildenv.Dockerfile) `nps-build:local`. Wykonaj z katalogu projektu w powłoce Linux. Kontenery nie mają sieci zewnętrznej ani podmontowanych katalogów hosta.

```sh
docker run --pull=never --rm --network none --read-only --cgroupns=private \
  --cap-drop ALL --security-opt=no-new-privileges --pids-limit 12 --user 65534:65534 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=8m -i nps-build:local \
  python3 -I -B - --self-test <tests/idle-budget.py

docker run --pull=never --rm --network none --read-only --cgroupns=private \
  --cap-drop ALL --security-opt=no-new-privileges --pids-limit 12 --user 65534:65534 \
  -i nps-build:local python3 -I -B - --container-smoke <tests/idle-budget.py
```

Test jednostkowy tworzy tymczasowe odpowiedniki procfs i cgroup oraz używa sztucznego zegara. Sprawdza m.in. oba progi, potomka drugiego pokolenia, restart, lukę, reset licznika i brak RSS. Krótka próba wymaga osobnych przestrzeni PID i cgroup. Mierzy sam skrypt jako PID 1 oraz jego proces potomny przez trzy sekundy. Jej wynik służy wyłącznie do potwierdzenia odczytu liczników jądra.
