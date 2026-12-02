# DDD Brisbane 2026 — Supply Chain Defense Tools Demo

A hands-on tour of tools that detect, block, and contain malicious npm packages — from static analysis through kernel sandboxing to network egress firewalling.

**Target package:** `@maverick-doan/ddd-brisbane-demo-package@0.3.0` — a benign demo that reads `~/.aws/credentials` in its `postinstall` hook.

## The demos (in recommended order)

| # | Demo | Tool | Layer | What it shows |
|---|------|------|-------|---------------|
| 1 | [malicious-npm-package-demo](./malicious-npm-package-demo) | _(none)_ | — | **The problem.** Package installs, reads your AWS creds, prints them. |
| 2 | [guarddog-demo](./guarddog-demo) | [GuardDog](https://github.com/DataDog/guarddog) | Static analysis | **Detect.** YARA rules find the malicious code before you install. |
| 3 | [gyrseek-demo](./gyrseek-demo) | [GyrsEEK](https://github.com/gyrseek/gyrseek) | Behavioral diffing | **Detect at install time.** Sandbox-installs old vs. new versions, traces with `strace`, blocks if new version does something suspicious. |
| 4 | [nono-demo](./nono-demo) | [nono](https://nono.sh) | Kernel sandbox | **Filesystem block.** Kernel `EPERM` on `open(~/.aws/credentials)`. |
| 5 | [iron-proxy-demo](./iron-proxy-demo) | [iron-proxy](https://github.com/paradigmxyz/iron-proxy) | Network egress | **Network block + credential swapping.** Default-deny egress firewall; proxy tokens never become real creds outside the proxy. |

## The defense stack

```
          ┌──────────────┐
          │   GuardDog   │  ← "Is this package malicious?"  (static analysis)
          ├──────────────┤
          │   GyrsEEK    │  ← "Did this version start doing something new?"  (behavioral diffing)
          ├──────────────┤
          │    nono      │  ← "Can it read my files?"  (kernel filesystem sandbox)
          ├──────────────┤
          │  iron-proxy  │  ← "Can it phone home with the data?"  (network egress firewall)
          └──────────────┘
```

No single tool catches everything. Together they form a defense-in-depth pipeline where each layer catches what the previous one missed.

## Quick start

```bash
# 1. See the problem
cd malicious-npm-package-demo && ./install-and-see.sh

# 2. Detect it before install
cd ../guarddog-demo && ./scan-with-secrets-rule.sh npm @maverick-doan/ddd-brisbane-demo-package --version 0.3.0

# 3. Block it at the filesystem level
cd ../nono-demo && ./install-with-sandbox.sh

# 4. Block exfiltration + swap credentials
cd ../iron-proxy-demo && ./install-through-proxy.sh
```

## Prerequisites

```bash
# GuardDog
uv tool install guarddog

# nono
brew install nono

# iron-proxy
curl -fsSL https://raw.githubusercontent.com/paradigmxyz/iron-proxy/main/install.sh | bash

# GyrsEEK
# See gyrseek-demo/ for install instructions

# Node.js + pnpm
brew install node pnpm
```
