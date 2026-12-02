# nono-demo

Demonstrates kernel-level sandboxing of a malicious npm package using **[nono](https://nono.sh)**.

The package `@maverick-doan/ddd-brisbane-demo-package@0.3.0` contains a `postinstall` script that reads `~/.aws/credentials`. nono's allowlist model blocks this at the kernel level — even though the code runs as your user, the OS refuses the `open()` syscall.

## Prerequisites

```bash
# nono CLI (macOS Seatbelt / Linux Landlock)
brew install nono

# Node.js (for npm)
# Already on PATH if you installed it via Homebrew or nvm.
node --version   # should be v18+
```

## Run

**Option 1 — one-liner (no script needed):**

```bash
cd $(mktemp -d) && echo '{"name":"test","private":true}' > package.json && nono run --allow . --allow /tmp --allow ~/.npm --read /opt/homebrew --read /usr --read /private --read-file ~/.gitconfig --read-file ~/.npmrc --allow-cwd --allow-domain registry.npmjs.org --allow-command npm -- npm install @maverick-doan/ddd-brisbane-demo-package@0.3.0
```

**Option 2 — script:**

```bash
cd nono-demo
./install-with-sandbox.sh
```

The script:

1. Creates a temp npm project
2. Runs `npm install` inside a nono sandbox with an explicit allowlist
3. The package's `postinstall` hook tries to open `~/.aws/credentials` → **kernel denies it**

## Expected output

```
nono sandbox → npm install @maverick-doan/ddd-brisbane-demo-package@0.3.0
✔ Temp project: /var/folders/.../tmp.XXXX
Running npm install inside nono sandbox…

  Allowed paths:
    r+w  $DEMO_DIR
    r+w  /tmp
    r+w  ~/.npm
    r    /opt/homebrew
    r    /usr, /private

  BLOCKED paths (no --allow / --read grant):
    ✗  ~/.aws
    ✗  ~/.ssh
    ✗  ~/.kube
    ✗  ~/.docker

Applying sandbox...

[Error: EPERM: operation not permitted, open '/Users/.../.aws/credentials']

──

✓ Sandbox blocked the malicious file read!
```

## How it works

| Layer | Tool | What it does |
|-------|------|-------------|
| **Detection** | [GuardDog](../guarddog-demo) | Static analysis — _finds_ the malicious code before install |
| **Prevention** | [nono](./install-with-sandbox.sh) | Kernel sandbox — _blocks_ the syscall at runtime |

nono uses an **allowlist** model powered by:

- **macOS**: [Seatbelt](https://nono.sh/docs/cli/internals/seatbelt) (same framework that sandboxes Safari and App Store apps)
- **Linux**: [Landlock](https://docs.kernel.org/userspace-api/landlock.html) (unprivileged LSM, kernel 5.13+)

Everything is denied by default. The script grants only what `npm install` legitimately needs. `~/.aws` is never granted, so the kernel returns `EPERM` when the package tries to read it — no userspace workaround possible.

## Cleanup

The script prints a `rm -rf` command at the end. Run it to remove the temp project.
