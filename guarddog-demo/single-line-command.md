# Command

```
cp guarddog-demo/threat-filesystem-read-secrets.yar $(~/.local/share/uv/tools/guarddog/bin/python3 -c 'import guarddog.analyzer.sourcecode as m; print(m.__path__[0])')/ && guarddog npm scan @maverick-doan/ddd-brisbane-demo-package --version 0.3.0
```
