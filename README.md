# web-check-runner

Automated frontend and API verification container runner.

## Overview

Provides reproducible container runtimes for automated HTTP checks and headless Chromium verification across web and backend repositories.

## Container Profiles

- `light`: Go runtime (`web-check`) + CLI utilities (`Dockerfile.light`)
- `browser`: Playwright Chromium + CLI utilities (`Dockerfile.browser`)

## Automation Workflows

- `.github/workflows/ci-packages.yml` (CI Packages): Builds and publishes `ghcr.io/yujeong79/web-check-runner:light` and `:browser`
- `.github/workflows/run-checks.yml` (Run Checks): On-demand dispatch runner

## Local Development

```bash
make test
make build
```
