<p align="center">
  <img src="assets/sundiata.png" alt="SUNDIATA" width="240">
</p>

# Sundiata

> **Identity & access security assessment framework.**
> A one-shot CLI for offline identity directory analysis: account
> enumeration, authentication and MFA posture, credential exposure,
> privilege mapping, secret discovery and identity attack paths.

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Readiness

**BETA.** Sundiata performs offline identity-directory analysis, refuses live collection, and redacts credentials before output. Implementation exists for exploration/testing but has not received final production-readiness approval. Its owner classification is `BETA` in the [Product Registry](../../../../knowledge/qyvora-docs/07-products/PRODUCT-REGISTRY.md); shipped implementation and tags do not promote it to `AVAILABLE`.

## Overview

Sundiata is QYVORA's identity & access security assessment framework for
**offline identity directory snapshots** and deterministic simulations.
It runs as a one-shot CLI and produces evidence-backed findings with
transparent risk scoring. **Credential material is redacted before output
and never stored.** Live identity source collection is **not implemented
and is refused honestly**.

- **One workflow, one surface** — every assessment runs through the one-shot
  CLI.
- **Deterministic `--sim`** — fixed dataset exercises every rule, no
  domain controller required, CI-ready.
- **Offline only** — analyzes only the directory files you explicitly
  provide.
- **Redaction first** — credential values are redacted, never stored,
  never printed.
- **Status** — shipped at v0.1.0 (Go 1.26+, MIT).

## Installation

```sh
git clone https://github.com/QYVORA/qyvora-sundiata.git
cd qyvora-sundiata
make build
sudo make install          # /usr/local layout (root)
make install-user          # ~/.local layout (no root)
```

Or build the single static binary directly with the Go toolchain:

```sh
go build ./cmd/sundiata
```

No release assets are published yet; `sundiata updates` installs release
builds once the first verifiable release exists.

## Quickstart

Full assessment, no input required, deterministic:

```sh
sundiata assess --sim       # risk 100/100 (critical)
```

Generate a sample identity directory and assess it:

```sh
sundiata directory --sim
sundiata assess directory.sim.json
```

The interactive console is retired and unavailable in this release. The
per-tool TUI is excluded from builds (`//go:build ignore`) per Decision D1 (2026-12-19): frameworks are one-shot CLIs and the interactive TUI belongs exclusively to qyvora-ai; a bare invocation prints
CLI usage. Use the one-shot commands above.

Machine-readable output:

```sh
sundiata capabilities -o json
sundiata assess -o json
sundiata report -o json
```

## Commands

```
assess        run the analysis pipeline against a directory or simulation
capabilities  print the machine-readable capability contract
directory     generate a deterministic sample identity directory
evidence      inspect the latest assessment evidence
findings      inspect the latest assessment findings
report        render the latest assessment report from disk
rules         list the registered analysis rules
sources       list supported identity sources and their status
target        manage assessment targets (directory files and simulation)
updates       check for and install verified releases
version       print version and build metadata
```

Global flags: `-o/--output`, `-q/--quiet`, `--no-color`.

## Analysis rules

```
SDT-001  Plaintext credential exposure                   critical
SDT-002  Credential rotation overdue                      medium
SDT-003  Privileged identity without MFA                   high
SDT-004  Password never expires                           medium
SDT-005  Disabled identity retains access                 medium
SDT-006  Credential reuse across identities                high
SDT-007  Secret material in files                          high
SDT-008  Excess privilege membership                       high
SDT-009  Identity attack path to sensitive group          critical
SDT-010  Impersonation relationship                       medium
SDT-011  Legacy privileged account                         high
SDT-012  Excessive session lifetime                         low
SDT-013  Legacy authentication hash exposure               high
```

## Capabilities

`sundiata capabilities` prints the machine-readable contract. The
deliberate boundary: `identity.live` (live identity source collection) is
disabled — **offline directory snapshots only; credential values are
redacted before output and never stored**.

## Documentation

- **[`docs/README.md`](docs/README.md) — the documentation index.** It lists what is
  actually written, and names every zero-byte placeholder file explicitly so
  nothing empty is cited as documentation.
- Pipeline stages, analysis rules and risk scoring: the tool's own
  `capabilities` output, `docs/README.md`, and the QYVORA product overview.
- Cross-project contracts: the QYVORA tool output spec and ecosystem doc.

> **Documentation gap.** This repository still has zero-byte placeholder
> files (including `LICENSE` and `NOTICE`). `docs/README.md` names them all.

## Support

See [SUPPORT.md](SUPPORT.md). Report issues on GitHub.

## About QYVORA

**QYVORA is an African cybersecurity company — built in Tamale, Ghana, serving the
whole continent.** Its mission is to build Africa's strongest cybersecurity
ecosystem and develop the talent to run it.

Sundiata is part of a fourteen-framework open-source offensive security toolkit. The
frameworks are unrestricted free software, published for defenders and researchers
across Africa and beyond.

- Company and services: https://qyvora.org
- All frameworks: https://github.com/QYVORA

## Contact

QYVORA OffSec — Tamale, Ghana
Website: https://qyvora.org · Security/Support: qyvorasec@gmail.com

## License

[MIT](LICENSE)

**Authorized use only.** Analyze identity directories you are authorized
to evaluate; no live sources are contacted and credential values are never
stored.

## CI pre-push checks

Run these from the repository root before pushing (they mirror `.github/workflows/ci.yml`):

```sh
test -z "$(gofmt -l .)"
go vet ./...
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...
```

CI needs the repository secret `QYVORA_CI_TOKEN` (fine-grained PAT or GitHub App token with read access to the private QYVORA Go module repositories). Without it the private-module preflight step fails with an explicit message.
