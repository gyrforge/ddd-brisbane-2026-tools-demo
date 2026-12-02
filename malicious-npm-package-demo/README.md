# malicious-npm-package-demo

Installs the malicious demo package **without any defenses** — showing exactly what the postinstall script logs to the console.

## Run

```bash
cd malicious-npm-package-demo
./install-and-see.sh
```

## What you'll see

The postinstall hook (`node demo-aws-capture.mjs`) runs automatically and prints your masked AWS credentials to the console:

```
This is an AWS creds read demo of a benign package utilised to demo
a supply chain attack; no exfiltration is involved here.
AWS creds below:
----------------------------------------
aws_ak=AKIAIO*******
aws_sk=wJalrX*******
----------------------------------------
```

## Why this is the "before" picture

This is what happens with **zero defenses**. Compare with the other demos:

| Demo | What happens |
|------|-------------|
| [**This one**](./) | Postinstall runs → reads & prints `~/.aws/credentials` |
| [GuardDog](../guarddog-demo) | Detects the malicious code _before_ you install |
| [nono](../nono-demo) | Kernel blocks the file read → `EPERM` |
| [iron-proxy](../iron-proxy-demo) | Egress firewall blocks any exfiltration attempt |
