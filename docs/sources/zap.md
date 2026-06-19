---
sidebar_position: 8
---

# OWASP ZAP

The `zap` source reads [OWASP ZAP](https://www.zaproxy.org/) (Zed Attack Proxy) JSON scan output and generates a DAST (Dynamic Application Security Testing) report.

## Input

The input must be a ZAP JSON report. Generate one with the ZAP baseline or full scan:

```bash
# Baseline scan (passive rules only)
docker run --rm -v $(pwd):/zap/wrk ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
  -t https://target.example.com \
  -J zap-report.json

# Full scan (active + passive rules)
docker run --rm -v $(pwd):/zap/wrk ghcr.io/zaproxy/zaproxy:stable zap-full-scan.py \
  -t https://target.example.com \
  -J zap-report.json
```

## Usage

```bash
cat zap-report.json | ci-reporter -source zap
```

```bash
cat zap-report.json | ci-reporter -source zap \
  -o zap-report.html \
  -title "DAST Scan — my-app (production)"
```

## Report Sections

| Section | Description |
|---|---|
| Header | Report title and scanned host(s) |
| Scan metadata | ZAP version, scan date, site count, total alert count |
| Status banner | Pass/fail based on presence of High, Medium, or Low alerts |
| Summary grid | Alert counts by risk level: High, Medium, Low, Info |
| Alerts overview | All alerts grouped by risk level with instance count, CWE, and WASC IDs |
| Alert details | Per-alert cards with description, solution, evidence (method + URI per instance), and references |

## Risk Levels

ZAP uses a four-level risk scale (no Critical tier):

| Risk | Description |
|---|---|
| High | Significant risk — should be remediated promptly |
| Medium | Moderate risk — remediation recommended |
| Low | Minor risk — remediate as time allows |
| Informational | No direct vulnerability — context or advisory finding |

`HasIssues` is `true` when there is at least one High, Medium, or Low alert.

## Multi-site Reports

When a ZAP scan covers more than one site, alert names are prefixed with the scanned host (e.g. `app.example.com: CSP: Wildcard Directive`). The subtitle shows up to three hosts; additional hosts appear as `+N more`.

## In GitLab CI/CD

```yaml
zap-scan:
  stage: security
  image: ghcr.io/zaproxy/zaproxy:stable
  variables:
    DEVOPS_REPORTER_VERSION: v0.2.0
    TARGET_URL: "https://${CI_ENVIRONMENT_SLUG}.example.com"
  before_script:
    - |
      wget -qO /usr/local/bin/ci-reporter \
        https://github.com/ndkprd/ci-reporter/releases/download/${DEVOPS_REPORTER_VERSION}/ci-reporter_linux_amd64
      chmod +x /usr/local/bin/ci-reporter
  script:
    - |
      zap-baseline.py -t ${TARGET_URL} -J zap-report.json || true
    - |
      cat zap-report.json | ci-reporter -source zap \
        -o zap-report.html \
        -title "DAST Scan — ${CI_PROJECT_NAME} (${CI_ENVIRONMENT_NAME})"
  artifacts:
    when: always
    paths:
      - zap-report.json
      - zap-report.html
    expire_in: 1 week
```

> **Note:** `zap-baseline.py` exits with a non-zero code when alerts are found. The `|| true` prevents the CI job from failing before `ci-reporter` generates the report. Gate on the report content instead, or remove `|| true` to fail the pipeline on any finding.
