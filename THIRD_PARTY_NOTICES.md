# Third-Party Notices & Attributions

**Enixera-Sec-Bot** is original defensive security software authored for Enixera. It does **not** copy, vendor, or redistribute source code, logos, UI themes, or proprietary rule bodies from third-party vendors. Below are the open-source dependencies, external tools, and trademarks referenced for interoperability.

## 1. Python Dependencies (Installed Separately via PyPI)

Declared in `pyproject.toml` and dynamically imported at runtime (not vendored in this repository):

| Package | Purpose | Upstream License |
| --- | --- | --- |
| `click` | CLI command routing | BSD-3-Clause |
| `openpyxl` | Local Excel workbook import (`rules ingest`) | MIT |
| `cryptography` | Fernet AES-128 Vault encryption (`[ssh]`) | Apache-2.0 / BSD-3-Clause |
| `psutil` | Read-only live host telemetry (`[ssh]`) | BSD-3-Clause |
| `paramiko` | Optional SSH transport (`[ssh]`) | LGPL-2.1 |
| `psycopg` | Optional PostgreSQL BYODB driver (`[postgres]`) | LGPL-3.0 |
| `pytest` | Test runner (`[dev]`) | MIT |

Users remain free under LGPL terms to inspect, upgrade, or replace dynamically imported `paramiko` and `psycopg` packages in their own Python environment.

## 2. Optional External Integrations (Not Bundled)

- **`morluto/rea` (`rea-agents`):** Optional external CLI invoked via subprocess when installed separately by the user (`npm install -g rea-agents`). Zero `rea` source files are included in this repository.
- **Detection Rule Feeds (User-Provided / On-Demand Read-Only Fetch):** This repository does **not** bundle Sigma, Elastic, Splunk, Anvilogic, Sublime, or Panther rule payloads or `.db`/`.xlsx` rule dumps. When users run `rules ingest` or `rules show --fetch-source`, rules are loaded by the user from public upstream repositories subject to each upstream feed's respective license (e.g., DRL 1.1, Elastic License v2, Apache-2.0).

## 3. Trademarks & Affiliation Disclaimer

- `MITRE®` and `MITRE ATT&CK®` are registered trademarks of The MITRE Corporation.
- `Postman®`, `Sigma`, `Elastic®`, `Splunk®`, `PostgreSQL`, `Supabase`, `Docker`, `IIS`, and `.NET` are trademarks or brand names of their respective owners, referenced solely to describe compatible schemas, log formats, and defensive checks.
- **Enixera-Sec-Bot is an independent project and is not affiliated with, endorsed by, or sponsored by any of the organizations listed above.**
