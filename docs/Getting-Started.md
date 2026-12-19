# Getting Started with SUNDIATA

Offline identity and access security assessment. SUNDIATA is a **one-shot CLI** — run one command in your terminal and it prints results and exits.

## 5-Step Quick Start

1. **Install `sundiata`** using the repository installer (`./install.sh` on Linux/macOS or `./install.ps1` on Windows), or build with Go (`go build ./cmd/sundiata` / `go build .`).
2. **Verify the binary** by running `sundiata version`.
3. **Check available commands** with `sundiata --help`.
4. **Run your first command (safe example):**
   ```sh
   sundiata recon assess --sim --profile quick
   ```
5. **Save machine-readable output** for reports or QYVORA AI using `-o json` (or `--format json`) and `--events stderr`.

## Real `--help` Output (excerpt)

```text
___       __
   _______  ______  ____/ (_)___ _/ /_____ _
  / ___/ / / / __ \/ __  / / __ `/ __/ __ `/
 (__  ) /_/ / / / / /_/ / / /_/ / /_/ /_/ /
/____/\__,_/_/ /_/\__,_/_/\__,_/\__/\__,_/



  Identity & access security assessment framework — QYVORA OffSec
  https://qyvora.org
  Built in Tamale, Ghana

sundiata analyzes offline identity directory snapshots and deterministic simulations for identity discovery, authentication and MFA posture, credential exposure, privilege and relationship mapping, secret discovery and identity attack paths. Credential material is redacted before output and never stored. Live identity source collection is not implemented and is refused honestly.

Commands follow the shared tier grammar
sundiata <tier> <module> [<action>] [target] [flags], where the tier is one of
recon, exploit, or report. Run it with no arguments to print this help;
assessment is one-shot.

Usage:
  sundiata [flags]
  sundiata [command]

Examples:
  sundiata recon assess --sim
```

## Example Output (excerpt)

```text
```
