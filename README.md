# Pumpkin-Shell

**Use an AI coding IDE in full auto-approve mode without giving it your
machine.**

Pumpkin-Shell opens your project in an IDE such as Kiro inside a sandbox. The
AI in the IDE can read and change the project, but it cannot reach your SSH
keys, cloud logins, host files outside the project, or the internet except
through a checked proxy.

Version 1.0.5 supports **Linux** and **Kiro**. The Windows sandbox is in the
source on `main` and is not released yet. VS Code, Cursor and
Windsurf come after that. The released Windows download has no sandbox: see
[Install on Windows](#install-on-windows-preview-no-sandbox-yet).

License: MIT (see [LICENSE](LICENSE)).

---

## What it is, in plain words

AI coding tools can run commands, install packages and edit files. Most of the
time that is what you want. Sometimes a README, a package, or a prompt
injection makes the tool do something harmful, such as:

- reading `~/.ssh` or `~/.aws` and sending the keys out,
- turning on "auto-approve" for itself by editing its settings file,
- installing a package whose install script steals tokens,
- running `terraform destroy` on your real infrastructure.

Pumpkin-Shell takes away what the tool needs to do that harm, and tells you
about what it tried.

## Who it is for

- **Solo developers and startups** who use an AI IDE with auto-approve and are
  afraid of a deleted folder or a leaked `.env` file.
- **DevOps engineers** whose IDE sits next to `kubectl`, `terraform` and
  `~/.aws`.
- **Security leads** who want a record of what the AI tried to do.

## What it does for you

| You get | In plain words |
|---|---|
| A sandbox | The IDE runs where it cannot see your home folder, SSH agent, Docker socket or D-Bus session. |
| A network gate | Only the hosts on the allowlist are reachable. Unknown hosts ask you first (for 20 seconds), and are refused when no one can answer. |
| A package guard | npm and PyPI installs go through a local mirror. New versions wait 72 hours, packages younger than 30 days are blocked, known malware is refused, and tarballs are checked against their published hashes. Install scripts are off. |
| Staged changes | Protected files (such as `.envrc`, `.vscode/`, `.git/hooks`) are not written directly. You review each change with `pumpkin-shell review`. |
| Alerts | Decoy credentials, risky commands, direct network attempts and auto-approve settings raise alerts. A CRITICAL alert pauses the session. |
| A signed log | Every decision goes into a log that is hash-chained and signed. `pumpkin-shell log verify` checks that nothing was edited. |
| Snapshots | The project is snapshotted before the IDE starts. `pumpkin-shell restore` brings it back. |

## What it does not do

- It does not make the AI's code correct.
- It does not stop you from running code it produced after you leave the
  sandbox.
- It does not protect data sent to a domain you allowed (for example the AI
  model's own API).
- It is not a replacement for antivirus or an EDR product.
- Escape claims are measured, not promised. See
  [docs/ESCAPE-CORPUS.md](docs/ESCAPE-CORPUS.md): 32 of 32 attacks pass on
  corpus v1, on Linux.

---

## Install

### Linux

Ubuntu 24.04, Debian or Linux Mint, on a 64-bit Intel or AMD PC. Two steps.

#### Step 1: install Pumpkin-Shell

```sh
wget https://github.com/mazi3012/Pumpkin-Shell/releases/latest/download/pumpkin-shell_amd64.deb
sudo apt install ./pumpkin-shell_amd64.deb
```

`apt` also installs what Pumpkin-Shell needs: bubblewrap, Xephyr and xauth.
On Ubuntu 24.04 the package also loads its AppArmor profile when the system
requires it. Kiro is not installed by apt. Get it from
[kiro.dev](https://kiro.dev/).

#### Step 2: open your project in Kiro

```sh
mkdir -p ~/my-project && git -C ~/my-project init -q && pumpkin-shell kiro ~/my-project
```

Kiro opens in the sandbox. Use your own project folder in place of
`~/my-project`:

```sh
pumpkin-shell kiro /yourfolderhere
```

Pumpkin-Shell opens only the folder you give. Inside Kiro, the Open Folder
dialog cannot browse to other folders, so to work on another project, quit Kiro
and run the command again with that folder. To pick the folder in a window
instead, run `pumpkin-shell kiro` with no folder (this needs zenity, which the
package installs).

Kiro's own sign-in and service hosts are allowed by default, so no policy file
is needed. Other sites ask you first.

### Windows (beta)

Windows 10 or 11, 64-bit. Pumpkin-Shell is in beta for Windows. The sandbox is
included but may have some rough edges.

#### Step 1: download and install

```powershell
Invoke-WebRequest https://github.com/mazi3012/Pumpkin-Shell/releases/download/v1.0.6-beta/pumpkin-shell_windows_x86_64.zip -OutFile pumpkin-shell_windows_x86_64.zip
Invoke-WebRequest https://github.com/mazi3012/Pumpkin-Shell/releases/download/v1.0.6-beta/pumpkin-shell_windows_x86_64.zip.sha256 -OutFile pumpkin-shell_windows_x86_64.zip.sha256
```

Check the hash:

```powershell
$expected = Get-Content pumpkin-shell_windows_x86_64.zip.sha256
$actual = (Get-FileHash pumpkin-shell_windows_x86_64.zip -Algorithm SHA256).Hash
if ($actual -ne $expected) { throw "Hash mismatch" }
```

Install:

```powershell
.\install.ps1
```

The installer downloads the zip, checks its SHA-256 and (when cosign is installed) its
Sigstore signature, and refuses to install if either check fails. It asks
before it copies files to `%LOCALAPPDATA%\Programs\Pumpkin-Shell` and adds that
folder to your user PATH.

#### Step 2: install the sandbox

Run these in an **administrator PowerShell**, once:

```powershell
pumpkin-shell windows install     # account, service, Kiro copy
pumpkin-shell windows service start
```

Kiro must already be installed for your user (in
`%LOCALAPPDATA%\Programs\Kiro`).

#### Step 3: open your project in Kiro

From a normal PowerShell, `pumpkin-shell doctor` shows what is ready, and
`pumpkin-shell kiro C:\path\to\project` opens the project. Close the Kiro window
to end the session; the repo access, the settings-folder access and the Kiro
processes are removed then. The service starts manually, so run `windows service start` again
after a reboot. To remove everything, run `pumpkin-shell windows uninstall` in an
administrator PowerShell.

**Windows will show a warning.** The download is not signed with a Windows
(Authenticode) certificate yet, so Microsoft Defender SmartScreen may say
"Windows protected your PC" and name an unknown publisher the first time you
run it. That is what Windows shows for any new unsigned program. It does not by
itself mean the file is bad. The checks above (SHA-256, Sigstore) are what tell
you where the file came from.

**Smart App Control.** If your PC has Smart App Control turned on, Windows can
block an unsigned program with no "run anyway" button. Users of other unsigned
tools report that the only way around it is to turn Smart App Control off for
the whole PC. We do not suggest that. If that is your case, wait for a signed
build, or use Linux.

**Windows sandbox limits, compared with Linux:**
- It is not a box. The sandbox account is a normal local user, and the Kiro window
  shares your desktop (clipboard, screen). Whether the account can read your
  profile has not been tested yet.
- Network: TCP to any IPv4 loopback port is allowed, so the sandbox can reach
  services on this machine that listen on 127.0.0.1. Other hosts, IPv6 and DNS
  are blocked. Kiro's agent needs the loopback access.
- Protected files (`.git/hooks`, `.kiro/hooks`, `.kiro/settings`) are write-denied
  to the sandbox. There is no staged-write review yet (`review`, `allow-write`).
- No brokers (URL open, sign-in callback, git push approval) on Windows yet — they
  are built in the source on `main` and will be part of a future release.
- `watch`, `resume`, `kill` and `restore` are Linux-only.
- Kiro sign-in is kept in `%LOCALAPPDATA%\Pumpkin-Shell\kiro-user-data`; you sign
  in once.

If something fails, run `pumpkin-shell doctor`. Each FAIL line prints the fix.

The sandbox shows Kiro through X11. Wayland works only through XWayland, which
has not been tested.

### Advanced

**Check the download (optional).** Each release is signed with Sigstore. Install
[cosign](https://github.com/sigstore/cosign/releases), then run:

```sh
wget https://github.com/mazi3012/Pumpkin-Shell/releases/latest/download/pumpkin-shell_amd64.deb.sigstore.json
cosign verify-blob --bundle pumpkin-shell_amd64.deb.sigstore.json \
  --certificate-identity-regexp 'https://github.com/mazi3012/[Pp]umpkin-[Ss]hell/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  pumpkin-shell_amd64.deb
```

**Build from source instead of the package.** This builds the `main` branch
and installs `pumpkin-shell` to `/usr/local/bin`. Then go to Step 2.

```sh
(
set -e

# 1. Check the system: Ubuntu 24.04, Debian or Linux Mint on x86_64.
[ "$(uname -m)" = "x86_64" ] || { echo "Pumpkin-Shell needs an x86_64 machine." >&2; exit 1; }
command -v apt-get >/dev/null || { echo "This needs apt (Ubuntu, Debian or Linux Mint)." >&2; exit 1; }

# 2. System packages. Install only the ones that are missing.
PKGS="bubblewrap xserver-xephyr xauth zenity xclip libnotify-bin git build-essential curl ca-certificates"
MISSING=""
for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || MISSING="$MISSING $p"; done
if [ -n "$MISSING" ]; then
  echo "Installing system packages:$MISSING"
  sudo apt-get update
  sudo apt-get install -y $MISSING
else
  echo "System packages: already installed"
fi

# 3. Kiro is not installed by apt. Check for it; cell 2 needs it.
if command -v kiro >/dev/null 2>&1; then
  echo "Kiro: found"
else
  echo "Kiro: NOT FOUND. Install it from https://kiro.dev/ before running cell 2."
fi

# 4. Rust. Install rustup only when cargo is missing. The repo pins its Rust version.
export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v cargo >/dev/null 2>&1; then
  echo "Installing Rust with rustup"
  tmp=$(mktemp -d)
  base=https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu
  curl -fsSL -o "$tmp/rustup-init" "$base/rustup-init"
  curl -fsSL -o "$tmp/rustup-init.sha256" "$base/rustup-init.sha256"
  (cd "$tmp" && sha256sum -c rustup-init.sha256)
  chmod +x "$tmp/rustup-init"
  "$tmp/rustup-init" -y --profile minimal
  rm -rf "$tmp"
fi

# 5. Get the Pumpkin-Shell source, or update it if it is already there.
REPO="$HOME/pumpkin-shell"
if [ -d "$REPO/.git" ]; then
  git -C "$REPO" pull --ff-only
else
  git clone https://github.com/mazi3012/pumpkin-shell.git "$REPO"
fi

# 6. Build and install the pumpkin-shell command.
cd "$REPO"
cargo build --release --locked -p pks-cli
sudo install -m 0755 target/release/pumpkin-shell /usr/local/bin/pumpkin-shell
pumpkin-shell --version

# 7. Check the machine. A FAIL line prints the fix to run.
pumpkin-shell doctor || echo "doctor reported a FAIL. Apply the fix it printed, then run cell 2 again."
echo "Pumpkin-Shell is installed. Run cell 2 to launch Kiro."
)
```

The release notes and the escape corpus are in
[docs/ESCAPE-CORPUS.md](docs/ESCAPE-CORPUS.md) and
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

---

## Install on Windows (preview, no sandbox yet)

**Read this first.** The released Windows download is the command-line program
without the sandbox. `pumpkin-shell kiro` on that download stops with a
"Linux-only" message. CI builds it on Windows and runs `scan --ci` on it; other
commands have not been checked on Windows. If you want the sandbox today, use
Linux, or build the Windows sandbox from the branch described below.

### Windows sandbox (in the source, not released; build from source)

The source on `main` runs Kiro as a separate local account,
`pks-sandbox`, from a copy under `C:\Program Files\Pumpkin-Shell`. It is not
released. Kiro must already be installed for your user (in
`%LOCALAPPDATA%\Programs\Kiro`). Run these in an administrator PowerShell,
once:

```powershell
pumpkin-shell windows install     # account, service, Kiro copy
pumpkin-shell windows service start
```

Then, from a normal PowerShell, `pumpkin-shell doctor` shows what is ready, and
`pumpkin-shell kiro C:\path\to\project` opens the project. Close the Kiro window
to end the session; the repo access, the settings-folder access and the Kiro
processes are removed then. The service starts manually, so run `windows service start` again
after a reboot. To remove everything, run `pumpkin-shell windows uninstall` in an
administrator PowerShell.

Limits of the Windows sandbox, compared with Linux:

- It is not a box. The sandbox account is a normal local user, and the Kiro window
  shares your desktop (clipboard, screen). Whether the account can read your
  profile has not been tested yet.
- Network: TCP to any IPv4 loopback port is allowed, so the sandbox can reach
  services on this machine that listen on 127.0.0.1. Other hosts, IPv6 and DNS
  are blocked. Kiro's agent needs the loopback access.
- Protected files (`.git/hooks`, `.kiro/hooks`, `.kiro/settings`) are write-denied
  to the sandbox. There is no staged-write review yet (`review`, `allow-write`).
- No brokers (URL open, sign-in callback, git push approval), no decoy files,
  no exec or connect monitor, no pause on a critical finding, no `--publish`.
- `watch`, `resume`, `kill` and `restore` are Linux-only.
- Kiro sign-in is kept in `%LOCALAPPDATA%\Pumpkin-Shell\kiro-user-data`; you sign
  in once.

**Windows will show a warning.** The download is not signed with a Windows
(Authenticode) certificate yet, so Microsoft Defender SmartScreen may say
"Windows protected your PC" and name an unknown publisher the first time you
run it. That is what Windows shows for any new unsigned program. It does not by
itself mean the file is bad, and the warning going away would not prove the file
is good. The checks below are what tell you where the file came from.

**Smart App Control.** If your PC has Smart App Control turned on, Windows can
block an unsigned program with no "run anyway" button. Users of other unsigned
tools report that the only way around it is to turn Smart App Control off for
the whole PC. We do not suggest that. If that is your case, wait for a signed
build, or use Linux.

The first release that includes the Windows zip has not been published yet, so
the commands below work only once it is. Until then, build from source.

```powershell
# Download the installer, read it, then run it. Do not pipe it into iex.
Invoke-WebRequest https://github.com/mazi3012/Pumpkin-Shell/releases/latest/download/install.ps1 -OutFile install.ps1
notepad install.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

The installer downloads the zip, checks its SHA-256 and (when
[cosign](https://github.com/sigstore/cosign/releases) is installed) its
Sigstore signature, and refuses to install if either check fails. It asks
before it copies three files to `%LOCALAPPDATA%\Programs\Pumpkin-Shell` and adds
that folder to your user PATH. It needs no administrator rights and installs no
service. Without cosign it can only prove the file was not corrupted, not who
built it, and it says so. To undo it: `.\install.ps1 -Uninstall`.

To check the zip yourself with cosign:

```powershell
$files = 'pumpkin-shell_windows_x86_64.zip', 'pumpkin-shell_windows_x86_64.zip.sigstore.json'
$files | ForEach-Object { Invoke-WebRequest "https://github.com/mazi3012/Pumpkin-Shell/releases/latest/download/$_" -OutFile $_ }
cosign verify-blob --bundle pumpkin-shell_windows_x86_64.zip.sigstore.json `
  --certificate-identity-regexp 'https://github.com/mazi3012/[Pp]umpkin-[Ss]hell/.github/workflows/release.yml@refs/tags/v.*' `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com `
  pumpkin-shell_windows_x86_64.zip
```

A Scoop bucket is planned. A Scoop manifest needs the SHA-256 of a published
zip, so it is added after the first Windows release.

## Use it

### Open a server from the sandbox in your browser

When the agent starts a server inside the sandbox, a popup on your desktop asks:
"Your app started a local preview on port 3000. Open it?" Click **Open Preview**,
then open `http://127.0.0.1:3000/`. Click **Deny**, or close the popup, and the
port stays closed. Nothing inside the sandbox can click the popup for you.

What to know:

- Only the port you approve is shared, and only with this computer (`127.0.0.1`).
- A share ends when its server stops. If the server starts again on that port, you are asked again.
- A port you deny is not asked about again in the same session.
- A session asks at most 8 times. After that, no more popups appear. Use `--publish` for another port.
- The popup only offers ports from 1024 to 65535.
- The popup needs zenity and a desktop. `pumpkin-shell doctor` reports if either is missing. Without them, new ports are denied.
- The terminal prints a line when a share opens or closes. The dashboard lists each session's ports and their state.

To share a port without the popup, give it with `--publish`:

```sh
pumpkin-shell kiro /yourfolderhere --publish 3000
```

That port is shared from the start, and the banner lists it. Add `--no-publish-prompt` to turn the popup off for a session. Ports 3128 and 8765 are used by Pumpkin-Shell and cannot be shared.

**Open shared apps in a separate browser profile.** Any program on this computer can reach a shared port while it is open. A page the app serves runs in your browser, so it could use the cookies of your normal profile. A new profile has none of them. With Google Chrome:

```sh
google-chrome --user-data-dir="$(mktemp -d)" http://127.0.0.1:3000/
```

The new window has an empty profile in a temporary folder under `/tmp`. Delete that folder when you are done. The same flag works for other Chromium-based browsers.

Open a project in the sandboxed Kiro:

```sh
pumpkin-shell kiro /yourfolderhere
```

Without a folder, a window asks for one. (`pumpkin-shell ide kiro /yourfolderhere` does the same.) VS Code, Cursor and
Windsurf are after the first release.

A window opens with Kiro. Watch the terminal you started it from: it prints
alerts, and it asks you when a site is not on the allowlist.

| Command | What it does |
|---|---|
| `pumpkin-shell doctor` | Checks that this machine can run the sandbox. |
| `pumpkin-shell scan [PATH]` | Scans a repo for setups that let an agent escape its folder. Use `--ci` in a pipeline. |
| `pumpkin-shell kiro [PATH]` | Opens the project folder in Kiro inside the sandbox. Without a folder, a window asks for one. Same as `ide kiro`. |
| `pumpkin-shell ide kiro [PATH]` | The same, with the IDE name spelled out. Without a folder, a window asks for one. |
| `pumpkin-shell watch` | Shows findings from running sessions (WARN and above). |
| `pumpkin-shell review SESSION` | Lists staged changes, then approve or reject each one. |
| `pumpkin-shell allow-write SESSION PATH` | Approves one staged change. |
| `pumpkin-shell allow DOMAIN` | Adds a domain to the allowlist in your policy. |
| `pumpkin-shell resume SESSION` / `kill SESSION` | Continues or stops a paused session. |
| `pumpkin-shell restore SESSION` | Writes the snapshot taken before the session. |
| `pumpkin-shell trust [PATH]` | Pins the repo's `pumpkin-shell.toml` after you have read it. |
| `pumpkin-shell policy check [PATH]` | Prints the effective policy for a repo, and fails if the repo policy is not applied or tries to loosen a rule. |
| `pumpkin-shell log verify FILE` | Checks a session log's chain, signatures and checkpoint. |
| `pumpkin-shell dashboard [--port N]` | Live read-only page on 127.0.0.1 (default 8765). |

Where things live:

- Your policy: `~/.config/pumpkin-shell/policy.toml`. The sandbox cannot see it.
- Sessions, snapshots and logs: `~/.local/share/pumpkin-shell/sessions/`.

---

## Live dashboard

`pumpkin-shell kiro` and `pumpkin-shell ide` start the dashboard on
http://127.0.0.1:8765/ while the IDE is open. The start banner shows the link.
Use `--no-dashboard` to skip it.

To open the dashboard without an IDE:

```sh
pumpkin-shell dashboard          # then open http://127.0.0.1:8765/
```

Pumpkin-Shell Watch shows sessions, findings by severity, network blocks,
decoy reads, refused packages and each log's check, and refreshes every two
seconds. It listens on 127.0.0.1 only, is read-only, and loads nothing from the
internet. A tampered log is shown as failed.

![Pumpkin-Shell Watch](docs/dashboard.png)

## How it works

### The big picture

```mermaid
flowchart TB
  subgraph Host["Your computer: trusted"]
    CLI["pumpkin-shell ide kiro"] --> POL["Your policy"]
    CLI --> SNAP["Snapshot and staging"]
    PROXY["Egress proxy: exact hosts only"] --> ENG["Detection engine"]
    MIRROR["Package mirror: npm and PyPI"] --> PROXY
    BROKER["Brokers: open link, sign-in callback, git push"] --> ENG
    MON["Monitor: execve and connect"] --> ENG
    ENG --> LOG["Signed session log"]
    ENG --> ALERT["Desktop alerts and pause"]
  end
  subgraph SB["Sandbox: untrusted"]
    KIRO["Kiro IDE"] --> AGENT["AI agent, terminal, extensions, MCP servers"]
  end
  CLI --> SB
  SB -- "only route out" --> PROXY
  SB -- "package requests" --> MIRROR
  SB -- "open link or push" --> BROKER
  SB -- "program starts and connects" --> MON
```

### One session, step by step

```mermaid
sequenceDiagram
  autonumber
  actor You
  participant CLI as pumpkin-shell on the host
  participant SB as Sandbox
  participant K as Kiro
  You->>CLI: pumpkin-shell ide kiro project
  CLI->>CLI: take a snapshot of the project
  CLI->>CLI: protect sensitive files and plant decoy credentials
  CLI->>SB: start the sandbox with no host home, no SSH agent and no network
  SB->>CLI: hand the monitor's listener to the host
  SB->>K: start Kiro with Landlock and seccomp in place
  K->>CLI: ask to open a link, paste, or reach a host
  CLI-->>K: allow or deny by policy
  K-->>CLI: the session ends
  CLI->>CLI: keep staged changes for review and sign the log
```

### How the monitor decides

```mermaid
flowchart LR
  A["A program starts or connects"] --> B{"A watched call?"}
  B -- "no" --> Z["Runs unseen by the monitor"]
  B -- "yes" --> C["The host reads the arguments"]
  C --> D{"A rule matches?"}
  D -- "no" --> E["Call continues"]
  D -- "yes" --> F["Finding logged; CRITICAL pauses the session"]
  F --> E
```

The monitor only reports. It never blocks a call. What stops harm is that the
sandbox holds no credentials and only the proxy leads out.

### Where a network request goes

```mermaid
flowchart TD
  R["A request from inside the sandbox"] --> P{"Through the proxy?"}
  P -- "no" --> D1["Refused. NET-DIRECT-CONNECT is reported with a fix"]
  P -- "yes" --> H{"Host on the allowlist?"}
  H -- "yes" --> OK["Allowed"]
  H -- "no" --> Q{"Can you answer within 20 seconds?"}
  Q -- "yes" --> A["You allow once, allow for the session, or deny"]
  Q -- "no" --> N["Denied (headless)"]
```

### Packages

```mermaid
flowchart LR
  I["npm, pnpm, yarn, bun, pip, uv or poetry in the sandbox"] --> M["Local mirror"]
  M --> C{"Version older than 72 hours?"}
  C -- "no" --> HID["Hidden from the index"]
  C -- "yes" --> AGE{"Project older than 30 days?"}
  AGE -- "no" --> BLK["Blocked, REG-TOO-NEW"]
  AGE -- "yes" --> MAL{"Known malware (OSV MAL-)?"}
  MAL -- "yes" --> BLK2["Refused, REG-MALWARE"]
  MAL -- "no" --> HASH{"Hash matches the registry?"}
  HASH -- "no" --> BLK3["Refused, REG-INTEGRITY"]
  HASH -- "yes" --> OK2["Served. Install scripts are off"]
```

---

## Status

| Phase | What | Status |
|---|---|---|
| 1 to 4 | Dev setup, workspace, `doctor`, `scan` | done |
| 5 to 12 | Linux sandbox, policy and log, proxy, workspace integrity, alerts and review, brokers | done |
| 14 | npm and PyPI mirror, seven clients tested through it | done |
| 15 | Exec and connect monitor | done |
| 18 | v1.0 release: corpus, signed packages, threat model | done (v1.0.0, patch 1.0.5) |
| 19 | Live local dashboard (Pumpkin-Shell Watch) | done |
| 6 | Windows proof of concept (separate user, job object, firewall rules) | done; findings in [docs/poc/windows-kiro.md](docs/poc/windows-kiro.md) |
| 21 | Windows download: zip, hash, Sigstore, PowerShell installer | in progress (no sandbox on Windows) |
| 13, 16, 17 | Other IDEs, Windows sandbox, Windows parity | after the first release |

The decisions and their reasons are in [docs/DECISIONS.md](docs/DECISIONS.md).
The full design is in [docs/PRD.md](docs/PRD.md). The roadmap is in
[docs/PHASES.md](docs/PHASES.md).

## Develop

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked --workspace
cargo deny check
scripts/escape-corpus.sh
```

The sandbox tests run real `bwrap`, `Xephyr` and `curl` sandboxes. Some of
them reach the public registries, so they need internet access.

## Security

Please report a vulnerability privately to the maintainer rather than in a
public issue. Contact details will be added before the release.

## License

MIT. See [LICENSE](LICENSE).
