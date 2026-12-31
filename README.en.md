![NPS](plesk/_meta/icons/64x64.png)

# NPS

[![Verification](https://github.com/nerdrip/na-pohybel-skurwysynom/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/nerdrip/na-pohybel-skurwysynom/actions/workflows/verify.yml) · [Apache-2.0](LICENSE) · [Release status](STATUS.md) · [Contributing](CONTRIBUTING.md)

[Polski](README.md) · **English** &nbsp; | &nbsp; [Administrator guide](docs/RUN.md) · [Security](SECURITY.md)

NPS monitors Linux servers for security incidents. When a root login is followed by a change to an executable and then to a service that starts at boot, NPS puts those events on a single timeline. It also shows when it lost access to a source and which observations it may have missed.

The agent runs independently. Administrators manage incidents through the CLI and can review them in an optional Plesk Obsidian panel in English or Polish. Administrators decide when and how to intervene.

> **Lab build 0.1.0** · Linux x86_64 with systemd. Local and container tests use synthetic data. Packages are unsigned. [VM acceptance testing with Plesk and SELinux in enforcing mode](docs/VM.md) is still pending.

## One incident in 68 seconds of simulated time

Run the demo from the project root as an unprivileged user in an isolated Linux environment. You need Go 1.27.5, Make, Python 3.10+, `sha256sum` and a populated [Go module](go.mod) cache. The [build guide](docs/RUN.md) covers setup. The commands below disable Go module and toolchain downloads.

```sh
export GOTOOLCHAIN=local GOPROXY=off
make demo
bin/npsctl --state build/demo incidents list --json
(cd build/demo/evidence && sha256sum -c SHA256SUMS)
```

The demo uses the actual agent and CLI, a simulated clock and a local file to capture alerts. It installs no services, reads no host logs and sends no external notifications.

| Time | Event | Expected result |
|---|---|---|
| 0 s | Root signs in over SSH with a password outside policy | `AUTH-01` opens an incident with `high` severity |
| +1 s | The operator acknowledges the alert | The state changes to `acknowledged` |
| +30 s | An executable changes | The agent adds the observation to the same incident |
| +68 s | A service startup definition changes | `CORR-01` raises severity to `critical` despite the acknowledgement |

**Check the result.** Open `build/demo/evidence/report.html` locally. Expect two notifications in `build/demo/alerts.jsonl` with the same incident ID. The checksum check should pass for both the HTML and JSON reports. Comparing the simulated timestamps with the current clock may produce a `STALE` status.

## Data flow

```mermaid
flowchart LR
    S["SSH · files · processes · network"] --> A["nps-agent"]
    A --> D[("SQLite · WAL")]
    C["npsctl"] --> D
    A --> L["Local syslog"]
    A -.->|summary.json| P["Plesk · read only"]
    A -.->|mTLS| H["nps-hub"]
```

- **On the server** the agent stores observations, incidents and the notification queue in SQLite. It opens no TCP listener by default. Optional channels include SMTP over TLS and a signed HTTPS webhook.
- **In the panel** administrators see a limited snapshot without raw logs or keys. Each snapshot holds up to 100 incidents and 32 timeline entries per incident. The panel hides incident data when the snapshot is over 60 seconds old.
- **On a separate machine** the optional Hub reports lost contact after 180 seconds without a valid heartbeat. With only the local agent, a host outage also stops local alerts. AI analysis is off by default.

## Tests

Run any of these targets in the same environment. Transport tests use loopback and simulated services.

| Command | Coverage |
|---|---|
| `make test` | Go and Python tests, 13 scenarios replayed through `npsctl` and validation of a sample policy |
| `make test-plesk` | Extension ZIP, demo, views with a simulated Plesk session and exports. Requires PHP CLI 8.1+ with POSIX |
| `make race` | Go race detection. Requires a C compiler and CGO enabled |
| `make verify` | All of the above plus RPM and DEB packages, offline eBPF sensor tests, source checks, SBOM and checksums. Requires the [full build environment](buildenv.Dockerfile) |

## Interpreting results

Events close together in time can help prioritize investigations. Timing alone cannot establish who made a change. The first file observation sets a baseline, and TCP sampling can miss short connections. Check source access and gaps in coverage before drawing conclusions.

The catalog lists 196 tools, services and protocols. The [integration inventory](docs/BACKLOG.md) distinguishes partial support from planned work. Finding a program on disk does not confirm that an adapter receives its events.

## Documentation

The detailed guides are in Polish.

| Topic | Guides |
|---|---|
| Agent and CLI | [Getting started](docs/RUN.md) · [File integrity](docs/INOTIFY.md) · [auditd](docs/AUDIT.md) · [CPU and cgroups](docs/CPU.md) |
| Hosting | [Panel and PHP tests](docs/PANEL-TESTS.md) · [Metadata imports](docs/HOSTING-IMPORT.md) |
| Integrations | [Hub receiver](docs/HUB-RUN.md) · [Offline export formats](docs/EXPORTS.md) · [Catalog](contracts/tools.json) |
| Maintenance | [Updates](docs/UPDATE-RUN.md) · [VM tests](docs/VM.md) · [Reporting security issues](SECURITY.md) |

## License

NPS is available under the [Apache License 2.0](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.txt) for dependencies included in the Linux executables. The [release guide](docs/RELEASE.md) describes the checks required before a stable release.
