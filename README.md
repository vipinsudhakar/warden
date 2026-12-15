<div align="center">

# Warden

**A tiny macOS menu bar app that catches crypto miners and scans for malware when you ask it to.**

About 12 MB of RAM in the background. Native Swift, no third-party packages, no telemetry.

</div>

```
 🛡  Nothing suspicious running
 ─────────────────────────────────────
 Busiest right now (100% = one core)
    WindowServer   9%
    Safari         4%
 ─────────────────────────────────────
 Quick Scan
 Full Scan
 Last: No threats found, 15 Dec 2026
 Open Last Report
 ─────────────────────────────────────
 ✓ Open at Login
 Quit Warden
```

*The menu, with example values.*

## Why

A crypto miner's whole job is to eat your CPU, and many security tools eat plenty of it themselves. Warden splits the work in two: a very light watcher that is always on, and a heavy scanner that only exists while you are using it.

## What it does

**Watches for miners.** Every 10 seconds it checks what is running and adds up the evidence. If something looks wrong, you get a notification that explains why, with **Kill** and **Ignore** buttons. It never kills anything on its own.

**Watches startup items.** You are told when something new sets itself to launch at startup, with a stronger warning if it downloads files, runs encoded commands or lives in a temporary folder.

**Scans on demand.** Scans use [ClamAV](https://www.clamav.net/), and update its signatures first if they were last checked over a day ago.

| | Covers |
|---|---|
| **Quick Scan** | Downloads, Desktop, installed apps, running programs, startup items, shared and temporary folders |
| **Full Scan** | All of that, plus your whole home folder |

Infected files are listed for you to review. They only move to the Trash if you click it. A scan that fails or gets cancelled is reported as incomplete, never as clean.

## Install

You need an Apple Silicon Mac on macOS 14 or later, [Homebrew](https://brew.sh), and Apple's Command Line Tools with Swift 6 (`xcode-select --install`).

```bash
brew install clamav
git clone https://github.com/vipinsudhakar/warden.git
cd warden
./build.sh --install
```

This builds the app, puts it in `~/Applications`, starts it and turns on Open at Login (you can switch that off in the menu). Allow notifications when macOS asks. The first scan downloads about 110 MB of virus signatures.

macOS will ask before Warden reads folders like Downloads. Folders you refuse are skipped, and the report says how many files could not be read.

### From the terminal

```bash
~/Applications/Warden.app/Contents/MacOS/Warden --scan quick   # or: full, or a path
```

The exit code is `0` for clean, `1` if something was found and `2` if the scan was incomplete.

## How it spots a miner

High CPU alone never raises an alert, or every compile and every game would look like malware. Each sign is worth points instead:

| Sign | Points |
|---|---:|
| Named like a known miner (`xmrig`, `nbminer`, ...) | 60 |
| Started with a mining pool address (`stratum+tcp://...`) | 50 |
| Started with miner options (`--donate-level`, `--algo rx/0`) | 30 |
| Connected to a public address on a common pool port | 30 |
| Above 60% of a core for a minute or longer | 20 |
| Running from a temporary, shared or hidden location | 20 |
| Broken signature, or program file missing | 25 |
| No verified developer | 15 |
| Signed by a verified developer | −15 |

At **40** it is reported as suspicious, at **60** as a likely miner. Apple's own programs are skipped.

Ignoring a program stores its SHA-256 hash, so a different file at the same path is still flagged. Before killing anything, Warden checks that the process ID still belongs to the same process.

## What it costs to run

Measured on an M5 MacBook Air:

| | Memory | CPU |
|---|---|---|
| In the background | 12 MB, about 37 MB after opening the menu | well under 1% |
| During a scan | about 1.7 GB, used by ClamAV and freed afterwards | about one core, at low priority |

A quick scan of about 23,500 files took roughly 4 minutes.

## What it can't do

Warden adds to the protection built into macOS (XProtect and Gatekeeper). It does not replace it.

- ClamAV misses new and rare Mac malware.
- A renamed miner that limits its own CPU use and avoids the usual pool ports can go unnoticed. GPU-only mining is not measured.
- Files over 200 MB are not scanned. Neither are iCloud Drive and other cloud folders, because reading them would download everything.
- Quick Scan checks the programs inside signed apps, not all of their other files.
- Login items that apps register through macOS's newer built-in system are not tracked. macOS announces those itself.
- The app is signed locally, not notarized, so macOS may ask for folder access again after a rebuild.

## Privacy

Warden sends nothing about your Mac anywhere. Its only internet use is ClamAV's updater downloading signatures.

| | Where |
|---|---|
| Alerts and the last scan report | `~/Library/Logs/Warden` |
| Virus signatures | `~/Library/Application Support/Warden` |

## Project layout

```
Sources/WardenCore/   detection, signatures, startup items, scanning (no UI)
Sources/Warden/       menu bar app and the --scan command
Tests/                unit tests
build.sh              builds and installs Warden.app
```

Run the tests with `swift test`. If you only have the Command Line Tools and it says `TestingMacros` can't be found, point Swift at the plugin:

```bash
swift test -Xswiftc -plugin-path -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing
```

## Uninstall

Turn off **Open at Login** in the menu and quit Warden, then:

```bash
rm -rf ~/Applications/Warden.app ~/Library/Logs/Warden ~/Library/Application\ Support/Warden
brew uninstall clamav
```

## Credits

Scanning is done by [ClamAV](https://www.clamav.net/). The idea of checking startup items for suspicious commands came from [Mac Sai](https://github.com/iliyami/MacSai).

## License

[MIT](LICENSE)
