"""Generate and validate the integration work list. No vendor tools or network access."""
from collections import Counter
import argparse
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'docs/BACKLOG.md'

# Each family gives requirements for every row in its table. Examples are synthetic
# post-redaction observations, not claims about vendor payloads.
FAMILIES = [
    ('Uwierzytelnienie i dzienniki', 'journald sshd rsyslog syslog-ng logrotate sudo sssd pam',
     'JSON journal lub syslog', 'odczyt wybranych zdarzeń i kursora', 'M',
     'method=password tty=false', 'Rotacja i kopia z drugiego źródła mają zachować jeden sukces bez TTY.'),
    ('Audyt i kontrola dostępu', 'auditd auditctl selinux apparmor usbguard fapolicyd',
     'raport audytu lub AVC', 'odczyt raportu bez sterowania usługą', 'M',
     'suspended=true lost=0', 'Rozdziel stan zapisu, lukę, odmowę i tryb raportowania. Odrzuć stary raport.'),
    ('Uruchomienia i zadania', 'systemd procfs atd cron',
     'metadane plików i procesów', 'odczyt wybranych wpisów bez środowiska', 'M',
     'boot=B1 pid=5 start=23', 'Powtórne użycie PID oraz drop-in podmieniony w czasie odczytu.'),
    ('Pakiety systemowe', 'rpm dpkg apt dnf debsums needrestart debsecan',
     'inwentarz pakietów lub raport aktualizacji', 'odczyt eksportu bez blokady bazy', 'M',
     'package=P1 release=2 arch=x86_64', 'Poprawka przeniesiona do starszej wersji i niepełny skan.'),
    ('Reguły sieci i gniazda', 'iproute2 firewalld nftables iptables ip6tables ufw conntrack ulogd',
     'wynik zdarzenia lub migawka reguł', 'odczyt raportu bez NET_ADMIN', 'M',
     'direction=outbound port=22 netns=N1', 'Sprawdź NAT, IPv6, duplikaty warstw zapory i nieustalony kierunek.'),
    ('Ochrona przed nadużyciami', 'fail2ban crowdsec',
     'dziennik decyzji lub JSON', 'odczyt eksportu decyzji', 'L',
     'action=ban applied=unknown', 'Wygaśnięcie decyzji oraz kolejne logowanie, bez założenia blokady.'),
    ('Stan hosta', 'chrony sensors sysstat acpid oomd snmpd',
     'szereg pomiarów lub status', 'odczyt ograniczonej próbki lokalnej', 'L',
     'metric=clock_offset unit=ms value=8', 'Zmiana jednostki, cofnięcie czasu i luka między próbkami.'),
    ('Dyski i macierze', 'smartmontools mdraid lvm nvme zfs btrfs',
     'raport stanu woluminu', 'wyłącznie odczyt raportu bez urządzeń blokowych', 'L',
     'volume=V1 health=degraded', 'Brak dysku i powrót macierzy. Oddziel ostrzeżenie od awarii.'),
    ('Panel i aplikacje', 'plesk agent360 wp-toolkit sogo roundcube gitlab-runner gitlab-self-managed',
     'wersjonowany eksport zdarzeń', 'odczyt raportu bez sesji administratora', 'L',
     'scope=A1 result=changed count=1', 'Brak licencji, dwie subskrypcje, zmiana praw i nieudany odczyt.'),
    ('WAF i ochrona hostingu', 'imunify360 modsecurity',
     'metadane WAF v1', 'odczyt zredagowanego eksportu', 'M',
     'scope=W1 result=detected count=1', 'Tryb obserwacji i powielony wpis nie oznaczają blokady.'),
    ('Usługi HTTP i FTP', 'nginx apache php-fpm proftpd vsftpd pure-ftpd haproxy varnish caddy',
     'agregat usługi', 'odczyt liczników bez treści żądań', 'L',
     'scope=A2 result=overloaded count=15', 'Testuj wspólną transakcję proxy i serwera oraz restart podczas wdrożenia.'),
    ('Poczta', 'postfix qmail dovecot rspamd spamassassin opendkim opendmarc',
     'agregat poczty', 'odczyt statusów bez adresów i treści', 'L',
     'scope=M1 result=deferred count=9', 'Ponowienie dostawy nie zwiększa liczby nowych wiadomości. Sprawdź zmianę MTA.'),
    ('Bazy i kolejki', 'mariadb postgresql redis mongo minio qdrant rabbitmq',
     'raport kondycji', 'odczyt eksportu bez logowania do bazy', 'L',
     'pool=D1 saturated=true', 'Zewnętrzna baza bez lokalnej jednostki i utrata raportu.'),
    ('Certyfikaty', 'certbot acme-sh',
     'termin ważności i wynik odnowienia', 'odczyt metadanych bez PEM', 'L',
     'certificate=C1 expires_in_days=14', 'Odnowiony certyfikat w magazynie, poprzedni we wdrożeniu.'),
    ('Kontenery', 'docker podman containerd cri-o crictl',
     'eksport zdarzeń runtime', 'odczyt strumienia bez gniazd zarządzania', 'M',
     'container=C1 action=oom owner=U1', 'Powtórna nazwa po restarcie i identyczny tag u dwóch użytkowników.'),
    ('Klaster', 'kubernetes kube-audit cilium k3s',
     'metadane audytu i przepływów', 'wybrany eksport bez kubeconfig', 'H',
     'cluster=K1 audit=A1 stage=response', 'Połącz etapy żądania, odróżnij przyjęcie przez API od wykonania.'),
    ('Integralność i host IDS', 'aide ossec samhain wazuh osquery auditbeat filebeat',
     'raport zmian, JSON lub ECS', 'odczyt ograniczonego raportu', 'M',
     'baseline=B1 changes=2', 'Stary wzorzec, różne hosty za managerem i przyrost bez migawki.'),
    ('Runtime i eBPF', 'falco tetragon tracee bpftrace bpftool',
     'JSON istniejącego sensora', 'odczyt eksportu bez ładowania programu', 'H',
     'exec=E1 parent=E0 lost=1', 'Zakończenie przed startem i utrata rodzica. Raportuj brak zasięgu.'),
    ('DNS i przepływy', 'suricata zeek netflow dns-logs unbound named dnsmasq bind-utils',
     'EVE, JSON lub eksport IPFIX', 'odczyt agregatów kolektora bez pakietów', 'H',
     'observer=O1 flow=F1 count=3', 'Rotacja szablonu i współdzielony resolver. Usuń nazwy oraz payload.'),
    ('Wyniki analizy plików', 'clamav freshclam yara yara-x rkhunter chkrootkit maldet clamav-unofficial-sigs',
     'istniejący raport wyników i wieku sygnatur', 'odczyt raportu bez próbek', 'M',
     'rule=R1 matches=2 signature_age_h=8', 'Stare sygnatury i duplikat trafienia. Brak automatycznej kwarantanny.'),
    ('Konfiguracja', 'openscap lynis scap-guide',
     'wynik kontroli profilu', 'odczyt gotowego raportu bez uruchamiania testów', 'M',
     'profile=P1 control=C1 result=fail', 'Wyjątek polityki i kontrola pominięta przez narzędzie.'),
    ('Zależności i SBOM', 'trivy grype syft osv-scanner govulncheck pip-audit npm composer dependency-track',
     'SBOM lub raport zależności', 'odczyt wskazanego wyniku CI', 'H',
     'artifact=A1 component=P1 fixed=2', 'Różne obrazy z tym samym pakietem oraz niepełny raport.'),
    ('Bezpieczeństwo CI', 'cosign gitleaks trufflehog semgrep gosec checkov hadolint',
     'JSON lub zredagowany SARIF', 'odczyt wyniku bez kodu i poświadczeń', 'M',
     'artifact=A2 rule=R3 findings=1', 'Pułapka w dowodzie i błąd narzędzia. Nie utrwalaj znalezionego tekstu.'),
    ('Kopie zapasowe', 'plesk-backup restic borg borgmatic kopia rclone duplicity proxmox-backup-client',
     'podsumowanie zadania', 'odczyt statusu bez dostępu do repozytorium kopii', 'L',
     'job=J1 backup=ok restore=unknown', 'Niedokończona kopia i brak testu odtworzenia.'),
    ('Metryki', 'prometheus node-exporter alertmanager grafana telegraf zabbix netdata nagios influx',
     'ekspozycja tekstowa lub ograniczone serie', 'odczyt lub zapis dedykowanych metryk', 'M',
     'nps_ntfy_pending 1', 'Granica liczby etykiet, brak próbek i zakaz ID hostów w etykietach.'),
    ('Logi i SIEM', 'syslog loki otel fluent-bit vector splunk elastic opensearch graylog',
     'syslog, JSON, ECS lub OTLP', 'zapis do zatwierdzonego strumienia', 'M',
     'origin=nps rule=CORR-01 delivery=D1', 'Częściowy sukces partii, wykluczenie pętli i izolacja organizacji.'),
    ('Powiadomienia', 'smtp webhook ntfy gotify apprise telegram discord slack teams-workflows matrix pushover mattermost',
     'SMTP TLS lub HTTPS', 'jedna trasa wysyłkowa po zgodzie', 'L',
     'delivery=D1 revision=2 severity=high', 'Timeout po przyjęciu, 429, blokada wzmianek i nagłówków CRLF.'),
    ('Dyżury i bilety', 'pagerduty jira gitlab github',
     'wersjonowany JSON', 'tylko zatwierdzona integracja lub prywatny projekt', 'L',
     'case=I1 revision=2 reason=escalated', 'Jedno zgłoszenie przy niepewnej odpowiedzi i odwołanie zgody.'),
    ('Niezależna dostępność', 'healthchecks uptime-kuma',
     'pusty sygnał HTTPS', 'tylko jawnie wskazany odbiornik', 'L',
     'body_bytes=0', 'Zatrzymanie pętli odbioru i zapisu wstrzymuje sygnał.'),
    ('Biuletyny i priorytety', 'almalinux-errata debian-tracker ubuntu-usn redhat-csaf cisa-kev epss osv nvd',
     'lokalna kopia danych wydawcy', 'odczyt datowanej migawki na Hubie', 'H',
     'advisory=A1 age_h=12', 'Wygasła migawka i niezgodne wydanie systemu. Bez wysyłki inwentarza.'),
    ('Wzbogacanie danych', 'abuseipdb virustotal misp opencti stix-taxii geoip-asn',
     'zatwierdzona kopia lub odpowiedź testowa', 'odczyt na Hubie po kontroli licencji i zgody', 'M',
     'indicator=X1 status=unknown', 'Wycofanie zgody i wygasły wpis. Bez próbek, reputacji globalnej i zgłoszeń.'),
    ('Analiza opcjonalna', 'openai',
     'zredagowane aliasy v1', 'oddzielny projekt na Hubie, opt-in i limit', 'M',
     'rule=AUTH-01 offset_s=0', 'Wyłączone API, 429, wyścig o limit i błąd schematu.'),
]

# Decoders backed by explicit operator metadata, distinct from vendor samples.
OPERATOR = set('plesk imunify360 modsecurity nginx apache php-fpm postfix qmail dovecot plesk-backup'.split())
HUB = {'prometheus': 'plik z metrykami', 'ntfy': 'prywatny kanał', 'healthchecks': 'pusty ping HTTPS',
       'openai': 'opcjonalna analiza v1'}
VERSIONS = {
    'syft': 'CycloneDX 1.5 / 1.6', 'trivy': 'SchemaVersion 2', 'grype': 'JSON matches',
    'suricata': 'EVE alert', 'fail2ban': 'Ban / Unban', 'gitleaks': 'JSON RuleID',
    'clamav': 'wiersz FOUND', 'restic': 'JSON summary', 'osquery': 'JSON added / removed',
    'docker': 'JSON container', 'podman': 'JSON container', 'wazuh': 'JSON rule.level',
    'falco': 'JSON priority', 'yara': 'wiersz trafienia',
}


def adapter_status():
    # Keep the documentation tied to the compiled allowlists. Fail on schema drift
    # instead of silently turning unclassified decoders into product guarantees.
    src = ROOT / 'internal/source'
    catalog = (src / 'catalog.go').read_text('utf-8')
    decoders = (src / 'adapters.go').read_text('utf-8')
    basic = re.search(r'case ([^:]+):\s*row\.Adapter\s*=\s*"inactive"', catalog)
    enabled = re.search(r'var adapters\s*=\s*map\[string\]bool\{([^}]+)\}', decoders)
    if not basic or not enabled:
        raise ValueError('review changed Go adapter lists')
    core = set(re.findall(r'"([^"]+)"', basic[1]))
    imported = set(re.findall(r'"([^"]+)"\s*:\s*true', enabled[1]))
    if imported != OPERATOR | VERSIONS.keys():
        raise ValueError(f'update adapter format notes: {imported ^ (OPERATOR | VERSIONS.keys())}')
    result = {key: 'agent · zakres podstawowy' for key in core}
    result.update({key: 'eksport operatora v1' for key in OPERATOR})
    result.update({key: 'parser · ' + note for key, note in VERSIONS.items()})
    result.update({key: 'Hub · ' + note for key, note in HUB.items()})
    connector = (ROOT / 'internal/connector/export.go').read_text('utf-8')
    names = re.search(r'func Formats\(\).*?return \[\]string\{([^}]+)\}', connector, re.S)
    if not names:
        raise ValueError('review changed offline export list')
    for key in re.findall(r'"([^"]+)"', names[1]):
        result[key] = 'szkic offline · ' + key
    result.update({'otel': 'eksport offline · OTLP JSON', 'loki': 'eksport offline · JSON'})
    return result


def generate():
    data = json.loads((ROOT / 'contracts/tools.json').read_text('utf-8'))
    index = {item['id']: item for item in data}
    ids = Counter(name for _, names, *_ in FAMILIES for name in names.split())
    if ids != Counter(index.keys()) or len(data) != len(index):
        raise ValueError(f'fix backlog mapping: {set(index) ^ set(ids)}, duplicates: {[k for k in ids if ids[k] > 1]}')
    partial = adapter_status()
    if partial.keys() - index.keys():
        raise ValueError('unknown adapter')
    lines = [
        '# Kolejka integracji NPS', '',
        f'W [rejestrze](../contracts/tools.json) jest {len(index)} pozycji. '
        f'{len(index)-len(partial)} czeka na adapter. Dla {len(partial)} istnieje wskazany fragment obsługi. '
        'Każda pozycja wymaga próby z produktem i właściwą wersją przed deklaracją zgodności.', '',
        'Wygenerowano przez `python3 tools/backlog.py`. Kontrolę kompletności i zgodności z kodem '
        'uruchamia `python3 tools/backlog.py --check`.', '',
        '## Jak czytać plan', '',
        '- Etap pochodzi z rejestru. Wskazówka oznacza możliwość pasywnej kontroli metadanych. '
        'Odczyt lub transport wymaga osobnego włączenia. Bez instalowania produktów z listy.',
        '- Opis rodziny określa minimalny dostęp, przykład po redakcji i test odbiorczy każdego wiersza. '
        'Przykłady to dane do zaprojektowania testu, bez gwarancji zgodności z formatem dostawcy.',
        '- Wersja produktu pozostaje niepotwierdzona. Dla każdego systemu zapisz wydanie, wersję formatu, '
        'wersję eksportera i datę testu. Dla adapterów planowanych przygotuj najpierw minimalny, wersjonowany eksport.',
        '- Koszt CPU i I/O jest szacunkiem do pomiaru. L oznacza sporadyczny mały rekord, M strumień lub '
        'partię, H duże raporty lub intensywną telemetrię. Koszt licencji i usług ustala operator przed włączeniem.',
        '- Każda pozycja wymaga odtworzenia poprawnego i uszkodzonego rekordu, niezgodnej wersji, '
        'odmowy dostępu, zaniku źródła, konfliktu dwóch źródeł, ponowienia po restarcie i próby wycieku sekretu. '
        'Dla usług użyj najpierw lokalnej atrapy i sprawdź brak ruchu bez zgody.',
        '- Szczegóły zawierają [narzędzia](TOOLS.md), [sensory](SENSORS.md), [hosting](HOSTING.md), '
        '[kanały](CONNECTORS.md), [szkice eksportu](EXPORTS.md) oraz [analiza](AI.md).', '',
    ]
    for name, members, fmt, access, cost, example, test in FAMILIES:
        lines.extend([f'## {name}', '', f'{fmt[0].upper() + fmt[1:]}. Minimalny dostęp obejmuje {access}. '
                      f'Szacowany koszt wynosi {cost}.', '', f'Przykład po redakcji — `{example}`.', '', test, '',
                      '| ID | Grupa | Etap | Ścieżki do kontroli | Zakres i wersja formatu |',
                      '|---|---|---|---:|---|'])
        for key in sorted(members.split(), key=lambda k: (index[k]['stage'], k)):
            item = index[key]
            if not all(re.fullmatch('[a-z0-9._-]+', v) for v in (key, item['group'])) or item['stage'] not in ('P0','P1','P2'):
                raise ValueError('invalid registry entry')
            state = partial.get(key, 'plan · ustalić wersję')
            lines.append(f"| `{key}` | {item['group']} | {item['stage']} | {len(item['markers'])} | {state} |")
        lines.append('')
    return '\n'.join(lines)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    output = generate()
    if args.check:
        if not OUT.exists() or OUT.read_text('utf-8') != output:
            raise SystemExit('stale docs/BACKLOG.md, run python3 tools/backlog.py')
    else:
        OUT.write_text(output, encoding='utf-8', newline='\n')
    print(output.splitlines()[2])
