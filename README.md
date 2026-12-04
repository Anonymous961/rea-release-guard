# REA Release Guard

Automated pre-release security, leak, and AI model safety gate for GitHub Actions, powered by [REA (Reverse Engineer Anything)](https://github.com/morluto/rea).

Catch shipped exposures **before** they hit production or the App Store:
- **JavaScript & Electron:** Leaked source maps (`sourcesContent`), unsafe Electron fuses (`runAsNode`, `asarIntegrity`, `onlyLoadFromAsar`, `nodeCliInspect`), and extractable ASAR/SEA/PyInstaller payloads.
- **Credentials & Debug Info:** Provider-prefixed credential markers, `.pdb`/`.dSYM`/`.debug` companions, PE CodeView PDB paths, and Go/Rust build metadata.
- **AI Model Safety (`model-safety`):** Static pickle-opcode inspection on `.pt`, `.pth`, `.ckpt`, `.pkl`, `.gguf`, and `.safetensors` files—without loading or executing weights.
- **GitHub Native:** Posts/updates PR summary comments, writes Job Summaries, and exports **SARIF 2.1.0** for GitHub Code Scanning.

---

## Quick Start

Add `.github/workflows/release-guard.yml` to your repository:

```yaml
name: Release Guard

on:
  pull_request:
  release:
    types: [created]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # Build your Electron app, web bundle, or release directory first
      - name: Build release artifact
        run: npm ci && npm run build

      - name: Run REA Release Guard
        uses: ./release-guard
        with:
          target: ./dist
          fail-on: high
          sarif-output: release-guard.sarif

      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: release-guard.sarif
```

---

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `target` | *(required)* | Path to `.app`, `.asar`, build directory, executable, or model file. |
| `mode` | `auto` | `release-exposure`, `model-safety`, or `auto` (detects model extensions). |
| `fail-on` | `high` | Fail workflow if an exposed check meets `high`, `medium`, `low`, or `none`. |
| `comment-pr` | `true` | Post/update a summary comment on pull requests. |
| `sarif-output` | `""` | Optional path to write SARIF v2.1.0 JSON for GitHub Code Scanning. |
| `rea-version` | `latest` | Version of `rea-agents` to run. |

## Outputs

| Output | Description |
| --- | --- |
| `exposed-count` | Number of exposed checks found. |
| `highest-severity` | Highest exposed severity (`high`, `medium`, `low`, or `none`). |
| `report-json` | Path to the raw REA JSON report. |
| `report-markdown` | Path to the formatted Markdown summary. |

---

## Local Testing

```bash
cd release-guard
npm test
```
