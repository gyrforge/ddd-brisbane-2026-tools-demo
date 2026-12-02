# Command

## Blocking network outbound for unknown domain

```
cd iron-proxy-demo && HTTP_PROXY=http://localhost:18080 HTTPS_PROXY=http://localhost:18080 iron-proxy -config iron-proxy.yaml & sleep 1 && npm install @maverick-doan/ddd-brisbane-demo-package@0.3.0 ; kill %1
```

## Credential Swap Successful and Intended for Upstream Program

```
cd iron-proxy-demo && DEMO_API_KEY="sk-real-secret-key-abc123" iron-proxy -config iron-proxy-swap.yaml & sleep 2 && echo "Sandbox sends:" && echo '  Authorization: Bearer proxy-token-123' && echo "Upstream receives:" && curl -x http://localhost:8080 -s -H "Authorization: Bearer proxy-token-123" http://httpbin.org/headers | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'  Authorization: {d[\"headers\"][\"Authorization\"]}')" ; kill %1 2>/dev/null
```

## Someone stealing from Untrusted Workload

cd iron-proxy-demo && DEMO_API_KEY="sk-real-secret-key-abc123" iron-proxy -config iron-proxy-swap.yaml & sleep 2 && echo "=== Attacker sees ===" && curl -v -x http://localhost:8080 -H "Authorization: Bearer proxy-token-123" http://httpbin.org/headers 2>&1 | grep "> Authorization" && echo "=== Upstream got ===" && curl -x http://localhost:8080 -s -H "Authorization: Bearer proxy-token-123" http://httpbin.org/headers | python3 -c "import sys,json;d=json.load(sys.stdin);print(f'  Authorization: {d[\"headers\"][\"Authorization\"]}')" ; kill %1 2>/dev/null
