# loglens

[![CI](https://github.com/Pratwhou/loglens/actions/workflows/ci.yml/badge.svg)](https://github.com/Pratwhou/loglens/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Java](https://img.shields.io/badge/Java-17%2B-ED8B00.svg)](https://adoptium.net/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](build.sh)

Zero-dependency Java 17+ CLI for instant log triage: auto-detects **NDJSON**, **logfmt**, **SLF4J/Logback**, and **Apache/Nginx access** logs, keeps multi-line stacktraces attached, collapses duplicate errors into normalized signatures, computes latency percentiles (`p50`/`p95`/`p99`), and correlates requests across multiple service logs with `Δms` hop deltas.

## Build & Run

No Maven or Gradle download required — pure JDK 17+:

```bash
# Linux / macOS
bash ./build.sh

# Windows PowerShell
.\build.ps1
```

This compiles with `--release 17`, runs the test suite, and outputs `build/loglens.jar`.

## Commands

`summary`, `filter`, and `trace` decompress files whose names end in `.gz` (such as `app.log.gz`) automatically. Standard input and `tail` do not decompress.

```bash
# Summarize levels, sparkline timeline, latency percentiles, and top error signatures
java -jar build/loglens.jar summary app.log --top 10
java -jar build/loglens.jar summary app.log --json

# Filter while keeping multi-line stacktraces attached to their log entry
java -jar build/loglens.jar filter app.log --level WARN --grep "timeout"
java -jar build/loglens.jar filter app.log --field service=billing --exclude healthcheck

# Correlate a single trace/request ID across multiple service logs with Δms deltas
java -jar build/loglens.jar trace req-abc123 edge.log api.log worker.log

# Follow a growing log file with ANSI severity highlighting
java -jar build/loglens.jar tail app.log --poll-ms 200
```

## Access logs

Common and Combined Log Format lines are detected automatically. `summary` adds HTTP status counts and the top paths (query strings removed, limited by `--top`). Status 5xx counts as `ERROR`, 4xx as `WARN`, anything else as `INFO`. `filter --field` accepts `host`, `method`, `path`, `status`, `bytes`, `referrer` and `userAgent`.

Latency is read only from a named field after the standard columns, such as `latency_ms=25` or `duration=2s`. A bare number (nginx `$request_time`, Apache `%D` or `%T`) is ignored because the line does not say its unit.

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) and check open `good first issue` tickets.

## License

GNU AGPLv3 © 2026 Pratwhou — see [LICENSE](LICENSE). Open-source contributions are welcome; derivative works and modified hosted services must remain open source under AGPLv3.
