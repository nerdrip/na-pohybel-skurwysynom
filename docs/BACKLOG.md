# Kolejka integracji NPS

W [rejestrze](../contracts/tools.json) jest 196 pozycji. 136 czeka na adapter. Dla 60 istnieje wskazany fragment obsługi. Każda pozycja wymaga próby z produktem i właściwą wersją przed deklaracją zgodności.

Wygenerowano przez `python3 tools/backlog.py`. Kontrolę kompletności i zgodności z kodem uruchamia `python3 tools/backlog.py --check`.

## Jak czytać plan

- Etap pochodzi z rejestru. Wskazówka oznacza możliwość pasywnej kontroli metadanych. Odczyt lub transport wymaga osobnego włączenia. Bez instalowania produktów z listy.
- Opis rodziny określa minimalny dostęp, przykład po redakcji i test odbiorczy każdego wiersza. Przykłady to dane do zaprojektowania testu, bez gwarancji zgodności z formatem dostawcy.
- Wersja produktu pozostaje niepotwierdzona. Dla każdego systemu zapisz wydanie, wersję formatu, wersję eksportera i datę testu. Dla adapterów planowanych przygotuj najpierw minimalny, wersjonowany eksport.
- Koszt CPU i I/O jest szacunkiem do pomiaru. L oznacza sporadyczny mały rekord, M strumień lub partię, H duże raporty lub intensywną telemetrię. Koszt licencji i usług ustala operator przed włączeniem.
- Każda pozycja wymaga odtworzenia poprawnego i uszkodzonego rekordu, niezgodnej wersji, odmowy dostępu, zaniku źródła, konfliktu dwóch źródeł, ponowienia po restarcie i próby wycieku sekretu. Dla usług użyj najpierw lokalnej atrapy i sprawdź brak ruchu bez zgody.
- Szczegóły zawierają [narzędzia](TOOLS.md), [sensory](SENSORS.md), [hosting](HOSTING.md), [kanały](CONNECTORS.md), [szkice eksportu](EXPORTS.md) oraz [analiza](AI.md).

## Uwierzytelnienie i dzienniki

JSON journal lub syslog. Minimalny dostęp obejmuje odczyt wybranych zdarzeń i kursora. Szacowany koszt wynosi M.

Przykład po redakcji — `method=password tty=false`.

Rotacja i kopia z drugiego źródła mają zachować jeden sukces bez TTY.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `journald` | linux | P0 | 4 | agent · zakres podstawowy |
| `rsyslog` | linux | P0 | 4 | plan · ustalić wersję |
| `sshd` | linux | P0 | 4 | agent · zakres podstawowy |
| `syslog-ng` | linux | P0 | 4 | plan · ustalić wersję |
| `logrotate` | linux | P1 | 4 | plan · ustalić wersję |
| `sudo` | linux | P1 | 4 | plan · ustalić wersję |
| `pam` | linux | P2 | 1 | plan · ustalić wersję |
| `sssd` | linux | P2 | 4 | plan · ustalić wersję |

## Audyt i kontrola dostępu

Raport audytu lub AVC. Minimalny dostęp obejmuje odczyt raportu bez sterowania usługą. Szacowany koszt wynosi M.

Przykład po redakcji — `suspended=true lost=0`.

Rozdziel stan zapisu, lukę, odmowę i tryb raportowania. Odrzuć stary raport.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `auditctl` | linux | P0 | 4 | plan · ustalić wersję |
| `auditd` | linux | P0 | 4 | agent · zakres podstawowy |
| `selinux` | linux | P0 | 1 | agent · zakres podstawowy |
| `apparmor` | linux | P1 | 1 | plan · ustalić wersję |
| `fapolicyd` | linux | P2 | 4 | plan · ustalić wersję |
| `usbguard` | linux | P2 | 4 | plan · ustalić wersję |

## Uruchomienia i zadania

Metadane plików i procesów. Minimalny dostęp obejmuje odczyt wybranych wpisów bez środowiska. Szacowany koszt wynosi M.

Przykład po redakcji — `boot=B1 pid=5 start=23`.

Powtórne użycie PID oraz drop-in podmieniony w czasie odczytu.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `procfs` | linux | P0 | 2 | agent · zakres podstawowy |
| `systemd` | linux | P0 | 4 | agent · zakres podstawowy |
| `atd` | linux | P2 | 4 | plan · ustalić wersję |
| `cron` | linux | P2 | 8 | agent · zakres podstawowy |

## Pakiety systemowe

Inwentarz pakietów lub raport aktualizacji. Minimalny dostęp obejmuje odczyt eksportu bez blokady bazy. Szacowany koszt wynosi M.

Przykład po redakcji — `package=P1 release=2 arch=x86_64`.

Poprawka przeniesiona do starszej wersji i niepełny skan.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `apt` | linux | P0 | 4 | plan · ustalić wersję |
| `dnf` | linux | P0 | 4 | plan · ustalić wersję |
| `dpkg` | linux | P0 | 4 | plan · ustalić wersję |
| `rpm` | linux | P0 | 4 | plan · ustalić wersję |
| `debsecan` | posture | P2 | 4 | plan · ustalić wersję |
| `debsums` | posture | P2 | 4 | plan · ustalić wersję |
| `needrestart` | posture | P2 | 4 | plan · ustalić wersję |

## Reguły sieci i gniazda

Wynik zdarzenia lub migawka reguł. Minimalny dostęp obejmuje odczyt raportu bez NET_ADMIN. Szacowany koszt wynosi M.

Przykład po redakcji — `direction=outbound port=22 netns=N1`.

Sprawdź NAT, IPv6, duplikaty warstw zapory i nieustalony kierunek.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `iproute2` | linux | P0 | 4 | plan · ustalić wersję |
| `conntrack` | linux | P1 | 4 | plan · ustalić wersję |
| `firewalld` | linux | P1 | 4 | plan · ustalić wersję |
| `ip6tables` | linux | P1 | 4 | plan · ustalić wersję |
| `iptables` | linux | P1 | 4 | plan · ustalić wersję |
| `nftables` | linux | P1 | 4 | plan · ustalić wersję |
| `ufw` | linux | P1 | 4 | plan · ustalić wersję |
| `ulogd` | metrics | P2 | 8 | plan · ustalić wersję |

## Ochrona przed nadużyciami

Dziennik decyzji lub JSON. Minimalny dostęp obejmuje odczyt eksportu decyzji. Szacowany koszt wynosi L.

Przykład po redakcji — `action=ban applied=unknown`.

Wygaśnięcie decyzji oraz kolejne logowanie, bez założenia blokady.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `crowdsec` | linux | P1 | 4 | plan · ustalić wersję |
| `fail2ban` | linux | P1 | 4 | parser · Ban / Unban |

## Stan hosta

Szereg pomiarów lub status. Minimalny dostęp obejmuje odczyt ograniczonej próbki lokalnej. Szacowany koszt wynosi L.

Przykład po redakcji — `metric=clock_offset unit=ms value=8`.

Zmiana jednostki, cofnięcie czasu i luka między próbkami.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `chrony` | linux | P1 | 4 | plan · ustalić wersję |
| `acpid` | linux | P2 | 4 | plan · ustalić wersję |
| `oomd` | linux | P2 | 1 | plan · ustalić wersję |
| `sensors` | linux | P2 | 4 | plan · ustalić wersję |
| `snmpd` | linux | P2 | 4 | plan · ustalić wersję |
| `sysstat` | linux | P2 | 4 | plan · ustalić wersję |

## Dyski i macierze

Raport stanu woluminu. Minimalny dostęp obejmuje wyłącznie odczyt raportu bez urządzeń blokowych. Szacowany koszt wynosi L.

Przykład po redakcji — `volume=V1 health=degraded`.

Brak dysku i powrót macierzy. Oddziel ostrzeżenie od awarii.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `btrfs` | linux | P1 | 4 | plan · ustalić wersję |
| `lvm` | linux | P1 | 4 | plan · ustalić wersję |
| `mdraid` | linux | P1 | 4 | plan · ustalić wersję |
| `nvme` | linux | P1 | 4 | plan · ustalić wersję |
| `smartmontools` | linux | P1 | 4 | plan · ustalić wersję |
| `zfs` | linux | P1 | 4 | plan · ustalić wersję |

## Panel i aplikacje

Wersjonowany eksport zdarzeń. Minimalny dostęp obejmuje odczyt raportu bez sesji administratora. Szacowany koszt wynosi L.

Przykład po redakcji — `scope=A1 result=changed count=1`.

Brak licencji, dwie subskrypcje, zmiana praw i nieudany odczyt.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `plesk` | hosting | P0 | 2 | eksport operatora v1 |
| `agent360` | hosting | P1 | 5 | plan · ustalić wersję |
| `wp-toolkit` | hosting | P1 | 1 | plan · ustalić wersję |
| `gitlab-runner` | hosting | P2 | 4 | plan · ustalić wersję |
| `gitlab-self-managed` | hosting | P2 | 1 | plan · ustalić wersję |
| `roundcube` | hosting | P2 | 1 | plan · ustalić wersję |
| `sogo` | hosting | P2 | 4 | plan · ustalić wersję |

## WAF i ochrona hostingu

Metadane WAF v1. Minimalny dostęp obejmuje odczyt zredagowanego eksportu. Szacowany koszt wynosi M.

Przykład po redakcji — `scope=W1 result=detected count=1`.

Tryb obserwacji i powielony wpis nie oznaczają blokady.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `imunify360` | hosting | P1 | 4 | eksport operatora v1 |
| `modsecurity` | hosting | P1 | 2 | eksport operatora v1 |

## Usługi HTTP i FTP

Agregat usługi. Minimalny dostęp obejmuje odczyt liczników bez treści żądań. Szacowany koszt wynosi L.

Przykład po redakcji — `scope=A2 result=overloaded count=15`.

Testuj wspólną transakcję proxy i serwera oraz restart podczas wdrożenia.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `apache` | hosting | P1 | 8 | eksport operatora v1 |
| `nginx` | hosting | P1 | 4 | eksport operatora v1 |
| `php-fpm` | hosting | P1 | 5 | eksport operatora v1 |
| `caddy` | hosting | P2 | 4 | plan · ustalić wersję |
| `haproxy` | hosting | P2 | 4 | plan · ustalić wersję |
| `proftpd` | hosting | P2 | 4 | plan · ustalić wersję |
| `pure-ftpd` | hosting | P2 | 4 | plan · ustalić wersję |
| `varnish` | hosting | P2 | 4 | plan · ustalić wersję |
| `vsftpd` | hosting | P2 | 4 | plan · ustalić wersję |

## Poczta

Agregat poczty. Minimalny dostęp obejmuje odczyt statusów bez adresów i treści. Szacowany koszt wynosi L.

Przykład po redakcji — `scope=M1 result=deferred count=9`.

Ponowienie dostawy nie zwiększa liczby nowych wiadomości. Sprawdź zmianę MTA.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `dovecot` | hosting | P1 | 4 | eksport operatora v1 |
| `postfix` | hosting | P1 | 4 | eksport operatora v1 |
| `qmail` | hosting | P1 | 1 | eksport operatora v1 |
| `rspamd` | hosting | P1 | 4 | plan · ustalić wersję |
| `spamassassin` | hosting | P1 | 4 | plan · ustalić wersję |
| `opendkim` | hosting | P2 | 4 | plan · ustalić wersję |
| `opendmarc` | hosting | P2 | 4 | plan · ustalić wersję |

## Bazy i kolejki

Raport kondycji. Minimalny dostęp obejmuje odczyt eksportu bez logowania do bazy. Szacowany koszt wynosi L.

Przykład po redakcji — `pool=D1 saturated=true`.

Zewnętrzna baza bez lokalnej jednostki i utrata raportu.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `mariadb` | hosting | P1 | 8 | plan · ustalić wersję |
| `mongo` | hosting | P1 | 4 | plan · ustalić wersję |
| `postgresql` | hosting | P1 | 8 | plan · ustalić wersję |
| `redis` | hosting | P1 | 4 | plan · ustalić wersję |
| `minio` | hosting | P2 | 4 | plan · ustalić wersję |
| `qdrant` | hosting | P2 | 4 | plan · ustalić wersję |
| `rabbitmq` | hosting | P2 | 4 | plan · ustalić wersję |

## Certyfikaty

Termin ważności i wynik odnowienia. Minimalny dostęp obejmuje odczyt metadanych bez PEM. Szacowany koszt wynosi L.

Przykład po redakcji — `certificate=C1 expires_in_days=14`.

Odnowiony certyfikat w magazynie, poprzedni we wdrożeniu.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `acme-sh` | hosting | P1 | 0 | plan · ustalić wersję |
| `certbot` | hosting | P1 | 4 | plan · ustalić wersję |

## Kontenery

Eksport zdarzeń runtime. Minimalny dostęp obejmuje odczyt strumienia bez gniazd zarządzania. Szacowany koszt wynosi M.

Przykład po redakcji — `container=C1 action=oom owner=U1`.

Powtórna nazwa po restarcie i identyczny tag u dwóch użytkowników.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `containerd` | runtime | P1 | 4 | plan · ustalić wersję |
| `cri-o` | runtime | P1 | 4 | plan · ustalić wersję |
| `docker` | runtime | P1 | 8 | parser · JSON container |
| `podman` | runtime | P1 | 4 | parser · JSON container |
| `crictl` | runtime | P2 | 4 | plan · ustalić wersję |

## Klaster

Metadane audytu i przepływów. Minimalny dostęp obejmuje wybrany eksport bez kubeconfig. Szacowany koszt wynosi H.

Przykład po redakcji — `cluster=K1 audit=A1 stage=response`.

Połącz etapy żądania, odróżnij przyjęcie przez API od wykonania.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `cilium` | runtime | P2 | 4 | plan · ustalić wersję |
| `k3s` | runtime | P2 | 4 | plan · ustalić wersję |
| `kube-audit` | runtime | P2 | 0 | plan · ustalić wersję |
| `kubernetes` | runtime | P2 | 4 | plan · ustalić wersję |

## Integralność i host IDS

Raport zmian, JSON lub ECS. Minimalny dostęp obejmuje odczyt ograniczonego raportu. Szacowany koszt wynosi M.

Przykład po redakcji — `baseline=B1 changes=2`.

Stary wzorzec, różne hosty za managerem i przyrost bez migawki.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `aide` | sensors | P1 | 4 | plan · ustalić wersję |
| `osquery` | sensors | P1 | 4 | parser · JSON added / removed |
| `wazuh` | sensors | P1 | 1 | parser · JSON rule.level |
| `auditbeat` | sensors | P2 | 4 | plan · ustalić wersję |
| `filebeat` | sensors | P2 | 4 | plan · ustalić wersję |
| `ossec` | sensors | P2 | 1 | plan · ustalić wersję |
| `samhain` | sensors | P2 | 4 | plan · ustalić wersję |

## Runtime i eBPF

JSON istniejącego sensora. Minimalny dostęp obejmuje odczyt eksportu bez ładowania programu. Szacowany koszt wynosi H.

Przykład po redakcji — `exec=E1 parent=E0 lost=1`.

Zakończenie przed startem i utrata rodzica. Raportuj brak zasięgu.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `falco` | sensors | P1 | 4 | parser · JSON priority |
| `bpftool` | sensors | P2 | 4 | plan · ustalić wersję |
| `bpftrace` | sensors | P2 | 4 | plan · ustalić wersję |
| `tetragon` | sensors | P2 | 4 | plan · ustalić wersję |
| `tracee` | sensors | P2 | 4 | plan · ustalić wersję |

## DNS i przepływy

EVE, JSON lub eksport IPFIX. Minimalny dostęp obejmuje odczyt agregatów kolektora bez pakietów. Szacowany koszt wynosi H.

Przykład po redakcji — `observer=O1 flow=F1 count=3`.

Rotacja szablonu i współdzielony resolver. Usuń nazwy oraz payload.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `suricata` | sensors | P1 | 4 | parser · EVE alert |
| `zeek` | sensors | P1 | 5 | plan · ustalić wersję |
| `bind-utils` | hosting | P2 | 4 | plan · ustalić wersję |
| `dns-logs` | sensors | P2 | 0 | plan · ustalić wersję |
| `dnsmasq` | sensors | P2 | 4 | plan · ustalić wersję |
| `named` | sensors | P2 | 4 | plan · ustalić wersję |
| `netflow` | sensors | P2 | 0 | plan · ustalić wersję |
| `unbound` | sensors | P2 | 4 | plan · ustalić wersję |

## Wyniki analizy plików

Istniejący raport wyników i wieku sygnatur. Minimalny dostęp obejmuje odczyt raportu bez próbek. Szacowany koszt wynosi M.

Przykład po redakcji — `rule=R1 matches=2 signature_age_h=8`.

Stare sygnatury i duplikat trafienia. Brak automatycznej kwarantanny.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `clamav` | posture | P1 | 12 | parser · wiersz FOUND |
| `freshclam` | posture | P1 | 4 | plan · ustalić wersję |
| `yara` | posture | P1 | 4 | parser · wiersz trafienia |
| `yara-x` | posture | P1 | 4 | plan · ustalić wersję |
| `chkrootkit` | posture | P2 | 4 | plan · ustalić wersję |
| `clamav-unofficial-sigs` | posture | P2 | 4 | plan · ustalić wersję |
| `maldet` | posture | P2 | 1 | plan · ustalić wersję |
| `rkhunter` | posture | P2 | 4 | plan · ustalić wersję |

## Konfiguracja

Wynik kontroli profilu. Minimalny dostęp obejmuje odczyt gotowego raportu bez uruchamiania testów. Szacowany koszt wynosi M.

Przykład po redakcji — `profile=P1 control=C1 result=fail`.

Wyjątek polityki i kontrola pominięta przez narzędzie.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `lynis` | posture | P1 | 4 | plan · ustalić wersję |
| `openscap` | posture | P1 | 4 | plan · ustalić wersję |
| `scap-guide` | posture | P2 | 1 | plan · ustalić wersję |

## Zależności i SBOM

SBOM lub raport zależności. Minimalny dostęp obejmuje odczyt wskazanego wyniku CI. Szacowany koszt wynosi H.

Przykład po redakcji — `artifact=A1 component=P1 fixed=2`.

Różne obrazy z tym samym pakietem oraz niepełny raport.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `grype` | posture | P1 | 4 | parser · JSON matches |
| `syft` | posture | P1 | 4 | parser · CycloneDX 1.5 / 1.6 |
| `trivy` | posture | P1 | 4 | parser · SchemaVersion 2 |
| `composer` | posture | P2 | 4 | plan · ustalić wersję |
| `dependency-track` | posture | P2 | 0 | plan · ustalić wersję |
| `govulncheck` | posture | P2 | 4 | plan · ustalić wersję |
| `npm` | posture | P2 | 4 | plan · ustalić wersję |
| `osv-scanner` | posture | P2 | 4 | plan · ustalić wersję |
| `pip-audit` | posture | P2 | 4 | plan · ustalić wersję |

## Bezpieczeństwo CI

JSON lub zredagowany SARIF. Minimalny dostęp obejmuje odczyt wyniku bez kodu i poświadczeń. Szacowany koszt wynosi M.

Przykład po redakcji — `artifact=A2 rule=R3 findings=1`.

Pułapka w dowodzie i błąd narzędzia. Nie utrwalaj znalezionego tekstu.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `checkov` | posture | P2 | 4 | plan · ustalić wersję |
| `cosign` | posture | P2 | 4 | plan · ustalić wersję |
| `gitleaks` | posture | P2 | 4 | parser · JSON RuleID |
| `gosec` | posture | P2 | 4 | plan · ustalić wersję |
| `hadolint` | posture | P2 | 4 | plan · ustalić wersję |
| `semgrep` | posture | P2 | 4 | plan · ustalić wersję |
| `trufflehog` | posture | P2 | 4 | plan · ustalić wersję |

## Kopie zapasowe

Podsumowanie zadania. Minimalny dostęp obejmuje odczyt statusu bez dostępu do repozytorium kopii. Szacowany koszt wynosi L.

Przykład po redakcji — `job=J1 backup=ok restore=unknown`.

Niedokończona kopia i brak testu odtworzenia.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `plesk-backup` | hosting | P1 | 1 | eksport operatora v1 |
| `borg` | backup | P2 | 4 | plan · ustalić wersję |
| `borgmatic` | backup | P2 | 4 | plan · ustalić wersję |
| `duplicity` | backup | P2 | 4 | plan · ustalić wersję |
| `kopia` | backup | P2 | 4 | plan · ustalić wersję |
| `proxmox-backup-client` | backup | P2 | 4 | plan · ustalić wersję |
| `rclone` | backup | P2 | 4 | plan · ustalić wersję |
| `restic` | backup | P2 | 4 | parser · JSON summary |

## Metryki

Ekspozycja tekstowa lub ograniczone serie. Minimalny dostęp obejmuje odczyt lub zapis dedykowanych metryk. Szacowany koszt wynosi M.

Przykład po redakcji — `nps_ntfy_pending 1`.

Granica liczby etykiet, brak próbek i zakaz ID hostów w etykietach.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `alertmanager` | metrics | P1 | 4 | szkic offline · alertmanager |
| `grafana` | metrics | P1 | 8 | szkic offline · grafana |
| `node-exporter` | metrics | P1 | 8 | plan · ustalić wersję |
| `prometheus` | metrics | P1 | 4 | Hub · plik z metrykami |
| `influx` | metrics | P2 | 4 | szkic offline · influx |
| `nagios` | metrics | P2 | 4 | plan · ustalić wersję |
| `netdata` | metrics | P2 | 4 | plan · ustalić wersję |
| `telegraf` | metrics | P2 | 4 | plan · ustalić wersję |
| `zabbix` | metrics | P2 | 8 | plan · ustalić wersję |

## Logi i SIEM

Syslog, JSON, ECS lub OTLP. Minimalny dostęp obejmuje zapis do zatwierdzonego strumienia. Szacowany koszt wynosi M.

Przykład po redakcji — `origin=nps rule=CORR-01 delivery=D1`.

Częściowy sukces partii, wykluczenie pętli i izolacja organizacji.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `syslog` | notify | P0 | 2 | agent · zakres podstawowy |
| `loki` | metrics | P1 | 4 | eksport offline · JSON |
| `otel` | metrics | P1 | 8 | eksport offline · OTLP JSON |
| `elastic` | notify | P2 | 0 | szkic offline · elastic |
| `fluent-bit` | metrics | P2 | 4 | plan · ustalić wersję |
| `graylog` | notify | P2 | 0 | szkic offline · graylog |
| `opensearch` | notify | P2 | 0 | szkic offline · opensearch |
| `splunk` | notify | P2 | 0 | szkic offline · splunk |
| `vector` | metrics | P2 | 4 | plan · ustalić wersję |

## Powiadomienia

SMTP TLS lub HTTPS. Minimalny dostęp obejmuje jedna trasa wysyłkowa po zgodzie. Szacowany koszt wynosi L.

Przykład po redakcji — `delivery=D1 revision=2 severity=high`.

Timeout po przyjęciu, 429, blokada wzmianek i nagłówków CRLF.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `smtp` | notify | P0 | 0 | agent · zakres podstawowy |
| `webhook` | notify | P0 | 0 | agent · zakres podstawowy |
| `apprise` | notify | P1 | 4 | szkic offline · apprise |
| `discord` | notify | P1 | 0 | szkic offline · discord |
| `gotify` | notify | P1 | 0 | szkic offline · gotify |
| `matrix` | notify | P1 | 0 | szkic offline · matrix |
| `ntfy` | notify | P1 | 4 | Hub · prywatny kanał |
| `slack` | notify | P1 | 0 | szkic offline · slack |
| `teams-workflows` | notify | P1 | 0 | szkic offline · teams-workflows |
| `telegram` | notify | P1 | 0 | szkic offline · telegram |
| `mattermost` | notify | P2 | 0 | szkic offline · mattermost |
| `pushover` | notify | P2 | 0 | szkic offline · pushover |

## Dyżury i bilety

Wersjonowany JSON. Minimalny dostęp obejmuje tylko zatwierdzona integracja lub prywatny projekt. Szacowany koszt wynosi L.

Przykład po redakcji — `case=I1 revision=2 reason=escalated`.

Jedno zgłoszenie przy niepewnej odpowiedzi i odwołanie zgody.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `pagerduty` | notify | P1 | 0 | szkic offline · pagerduty |
| `github` | notify | P2 | 0 | szkic offline · github |
| `gitlab` | notify | P2 | 0 | szkic offline · gitlab |
| `jira` | notify | P2 | 0 | szkic offline · jira |

## Niezależna dostępność

Pusty sygnał HTTPS. Minimalny dostęp obejmuje tylko jawnie wskazany odbiornik. Szacowany koszt wynosi L.

Przykład po redakcji — `body_bytes=0`.

Zatrzymanie pętli odbioru i zapisu wstrzymuje sygnał.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `healthchecks` | notify | P2 | 0 | Hub · pusty ping HTTPS |
| `uptime-kuma` | notify | P2 | 0 | plan · ustalić wersję |

## Biuletyny i priorytety

Lokalna kopia danych wydawcy. Minimalny dostęp obejmuje odczyt datowanej migawki na Hubie. Szacowany koszt wynosi H.

Przykład po redakcji — `advisory=A1 age_h=12`.

Wygasła migawka i niezgodne wydanie systemu. Bez wysyłki inwentarza.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `almalinux-errata` | intelligence | P2 | 0 | plan · ustalić wersję |
| `cisa-kev` | intelligence | P2 | 0 | plan · ustalić wersję |
| `debian-tracker` | intelligence | P2 | 0 | plan · ustalić wersję |
| `epss` | intelligence | P2 | 0 | plan · ustalić wersję |
| `nvd` | intelligence | P2 | 0 | plan · ustalić wersję |
| `osv` | intelligence | P2 | 0 | plan · ustalić wersję |
| `redhat-csaf` | intelligence | P2 | 0 | plan · ustalić wersję |
| `ubuntu-usn` | intelligence | P2 | 0 | plan · ustalić wersję |

## Wzbogacanie danych

Zatwierdzona kopia lub odpowiedź testowa. Minimalny dostęp obejmuje odczyt na Hubie po kontroli licencji i zgody. Szacowany koszt wynosi M.

Przykład po redakcji — `indicator=X1 status=unknown`.

Wycofanie zgody i wygasły wpis. Bez próbek, reputacji globalnej i zgłoszeń.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `abuseipdb` | intelligence | P2 | 0 | plan · ustalić wersję |
| `geoip-asn` | intelligence | P2 | 0 | plan · ustalić wersję |
| `misp` | intelligence | P2 | 0 | plan · ustalić wersję |
| `opencti` | intelligence | P2 | 0 | plan · ustalić wersję |
| `stix-taxii` | intelligence | P2 | 0 | plan · ustalić wersję |
| `virustotal` | intelligence | P2 | 0 | plan · ustalić wersję |

## Analiza opcjonalna

Zredagowane aliasy v1. Minimalny dostęp obejmuje oddzielny projekt na Hubie, opt-in i limit. Szacowany koszt wynosi M.

Przykład po redakcji — `rule=AUTH-01 offset_s=0`.

Wyłączone API, 429, wyścig o limit i błąd schematu.

| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |
|---|---|---|---:|---|
| `openai` | analysis | P1 | 0 | Hub · opcjonalna analiza v1 |
