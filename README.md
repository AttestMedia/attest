# Attest for Windows 11

Official public hub, issue tracker, release SHA-256 ledger, and binary verification scripts for **[Attest](https://attest.media)** (`attest.`) by **AttestMedia**.

> **Note on source code:** Attest's desktop application is closed-source commercial software (Free core forever + optional GBP 14 one-time Pro licence across up to 3 Windows 11 PCs). This repository hosts public release checksums, our zero-dependency PowerShell binary/PE audit script, LGPL v3.0 FFmpeg licence notices, and the public bug / game-compatibility tracker.

## Highlights (v1.3.3)

| Metric / Capability | Verified v1.3.3 Value |
|---|---|
| Total size (3 native Rust binaries) | `12.23 MB` (`attest.exe`, `attest-daemon.exe`, `attest-cli.exe`) |
| Standby daemon RAM | `1.6 MB` (`0.4 MB` idle trim), `0 MB` UI RAM when closed |
| Active recording RAM (1080p60, 3 tracks, DiskRing) | `10.6 MB` (measured Win11 Radeon 890M, `15.5x` realtime `h264_amf`, `0` drops) |
| Capture daemon network & hook imports | `0` network DLLs (`winhttp.dll`, `ws2_32.dll`, `wininet.dll` absent), `0` WebView2, `0` global hooks |
| Audio isolation | 4 per-app WASAPI tracks (Game, Mic, Discord, Music), zero virtual cables, 19 RGB/utility apps auto-hidden |
| Discord 20 MB solver | First-try bitrate solver (`61.0 MB` 40.8s 1080p60 -> `18.8 MB` via GPU) + Outbox drag |
| Library migration | Reads existing Medal, Outplayed, ShadowPlay, and OBS folders in place (zero files moved) |
| Pricing | Free (`GBP 0` forever, zero login, zero watermark); optional Pro `GBP 14` once for up to 3 Win11 PCs |

## Official Downloads & Verification (v1.3.3)

- **Download page:** [https://attest.media/download](https://attest.media/download)
- **Signed release manifest:** [https://releases.attest.media/latest.json](https://releases.attest.media/latest.json)
- **Zero-upload browser Discord 20 MB compressor:** [https://attest.media/compress](https://attest.media/compress)
- **WinGet submission:** [microsoft/winget-pkgs#503746](https://github.com/microsoft/winget-pkgs/pull/503746) (`AttestMedia.Attest` 1.3.3, automated checks 01-10 passed, awaiting moderator approval)

### Published v1.3.3 SHA-256 Checksums (`2026-12-10T20:30:17Z`)

| Artifact | Size (bytes) | SHA-256 |
|---|---:|---|
| `AttestSetup-1.3.3.exe` | `12,525,819` | `4abd33768a4ae8831ef571032493db87f7e80969e023eb9135a722685236ea3a` |
| `Attest-1.3.3-portable.zip` | `16,188,480` | `ad450f4abe8448017485ab81ae6dc0b683cd143373993478b4dcbf01828351d5` |

`latest.json` Ed25519 signature:
```text
YstxwUK2y2o9B2hueLDJf8UUEg1z-H1Bb-R_qGOqESxGr21RSw33qnh58Arz3eCRrNqGDq0fi0R0Wo53hjTeAA
```

## Verify the Binary Yourself (Zero Dependencies)

Never trust a "trust me bro" privacy claim. Run [`verify-attest.ps1`](./verify-attest.ps1) in built-in Windows PowerShell (no Visual Studio or third-party tools required) to:

1. Check the SHA-256 hash of `AttestSetup-1.3.3.exe` or `Attest-1.3.3-portable.zip` against live `https://releases.attest.media/latest.json`.
2. Parse the PE32+ Import Directory Table of `attest-daemon.exe` directly and confirm **zero network DLLs** (`winhttp.dll`, `ws2_32.dll`, `wininet.dll`, `mswsock.dll`, `dnsapi.dll`, `urlmon.dll`), **zero WebView2**, and **zero global hook APIs** (`SetWindowsHookExA/W`).

```powershell
# Verify a downloaded installer against live latest.json
.\verify-attest.ps1 -FilePath .\AttestSetup-1.3.3.exe

# Audit the installed capture daemon PE imports directly
.\verify-attest.ps1 -DaemonPath "$env:LOCALAPPDATA\Programs\Attest\attest-daemon.exe"
```

## Reporting Issues & Compatibility

- **Bug reports:** [Open a bug report](https://github.com/AttestMedia/attest/issues/new?template=bug-report.yml)
- **Game capture / anti-cheat compatibility:** [Report a game compatibility check](https://github.com/AttestMedia/attest/issues/new?template=game-compatibility.yml)
- **Feature requests:** [Request a feature](https://github.com/AttestMedia/attest/issues/new?template=feature-request.yml)
- **Security disclosures:** See [`SECURITY.md`](./SECURITY.md) (`support@attest.media`)

## Third-Party Licences (LGPL v3.0 FFmpeg)

Attest invokes a minimal, shared-library LGPL v3.0 build of FFmpeg (`n7.1.1`, `--disable-gpl --disable-nonfree --enable-shared --disable-network`) as an external process. See [`THIRD_PARTY_LICENSES.txt`](./THIRD_PARTY_LICENSES.txt), [`LICENSE.LGPL-3.0.txt`](./LICENSE.LGPL-3.0.txt), and [`LICENSE.GPL-3.0.txt`](./LICENSE.GPL-3.0.txt) for full compliance notices, the `ATTEST_FFMPEG_PATH` override instructions, and our 3-year written source offer.
