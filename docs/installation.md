---
sidebar_position: 2
---

# Installation

## Pre-built Binaries

Download the latest release for your platform from the [GitHub Releases](https://github.com/ndkprd/ci-reporter/releases) page.

```bash
# Linux (amd64)
curl -sSL -o ci-reporter \
  https://github.com/ndkprd/ci-reporter/releases/latest/download/ci-reporter_linux_amd64
chmod +x ci-reporter
mv ci-reporter /usr/local/bin/ci-reporter
```

## Build from Source

Requires Go 1.21+.

```bash
git clone https://github.com/ndkprd/ci-reporter.git
cd ci-reporter
go build -o ci-reporter ./cmd/
```

## Docker

```bash
docker build -t ci-reporter .

# Run
docker run --rm -i ci-reporter -source argocd < input.json > report.html
```

Or pull from the GitHub Container Registry:

```bash
docker pull ghcr.io/ndkprd/ci-reporter:latest
```

## Verify

```bash
ci-reporter -version
```
