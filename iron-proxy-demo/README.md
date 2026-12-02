# iron-proxy-demo

Demonstrates **[iron-proxy](https://github.com/paradigmxyz/iron-proxy)** as a network egress firewall and credential-swapping proxy for untrusted workloads.

Two demos:

| Demo | What it shows |
|------|--------------|
| **Egress firewall** (`iron-proxy.yaml`) | Default-deny allowlist — only `registry.npmjs.org` allowed |
| **Credential swapping** (`iron-proxy-swap.yaml`) | Proxy token → real secret swap at the boundary |

## Install iron-proxy

```bash
# macOS arm64 one-liner:
curl -fsSL https://github.com/ironsh/iron-proxy/releases/latest/download/iron-proxy_$(curl -fsSL https://api.github.com/repos/ironsh/iron-proxy/releases/latest | grep tag_name | cut -d'"' -f4 | sed 's/^v//')_darwin_arm64.tar.gz | tar xz && mv iron-proxy /opt/homebrew/bin/

# Or official install script (Linux + macOS):
curl -fsSL https://raw.githubusercontent.com/paradigmxyz/iron-proxy/main/install.sh | bash
```

## Demo 1: Egress firewall (`npm install` through proxy)

iron-proxy blocks all outbound traffic except the npm registry. Package downloads but can't exfiltrate data.

**Run:**

```bash
cd iron-proxy-demo
./install-through-proxy.sh
```

Or the one-liner:

```bash
cd iron-proxy-demo && HTTP_PROXY=http://localhost:18080 HTTPS_PROXY=http://localhost:18080 iron-proxy -config iron-proxy.yaml & sleep 1 && npm install @maverick-doan/ddd-brisbane-demo-package@0.3.0 ; kill %1
```

## Demo 2: Credential swapping

The sandbox only knows `proxy-token-123`. iron-proxy swaps it for the real secret at the boundary — the workload never sees the real credential.

**One-liner:**

```bash
cd iron-proxy-demo && DEMO_API_KEY="sk-real-secret-key-abc123" iron-proxy -config iron-proxy-swap.yaml & sleep 2 && echo "Sent:    Authorization: Bearer proxy-token-123" && echo "Received:" && curl -x http://localhost:8080 -s -H "Authorization: Bearer proxy-token-123" http://httpbin.org/headers | python3 -m json.tool | grep -A1 Authorization ; kill %1
```

**Expected output:**

```
Sent:    Authorization: Bearer proxy-token-123
Received:
        "Authorization": "Bearer sk-real-secret-key-abc123",
```

The proxy token never reached the internet. The real secret was injected at the boundary, and the audit log records the swap:

```
"swapped":[{"secret":"DEMO_API_KEY","locations":["header:Authorization"]}]
```

## How it fits the defense stack

| Layer | Tool | Blocks |
|-------|------|--------|
| **Detect** | [GuardDog](../guarddog-demo) | Finds malicious code _before_ install |
| **Filesystem** | [nono](../nono-demo) | Kernel `EPERM` on `open(~/.aws/credentials)` |
| **Network** | [iron-proxy](./) | Egress firewall + credential swapping |

## Cleanup

iron-proxy stops when killed (`Ctrl-C` or `kill %1`).
