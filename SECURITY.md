# Security Policy

## Reporting a Vulnerability

If you find a security issue in Attest (`attest.exe`, `attest-daemon.exe`, `attest-cli.exe`), `attest.media`, or `api.attest.media`:

- **Email:** `support@attest.media` with subject `[SECURITY] <short summary>`
- **Please do not** open a public GitHub issue for unpatched security vulnerabilities.
- Include reproduction steps, Windows 11 build (`winver`), and Attest version (`attest-cli.exe --version`).

We aim to acknowledge security reports within 48 hours and coordinate a fix before public disclosure.

## Architectural Security Guarantees

- `attest-daemon.exe` is compiled with zero networking DLLs (`winhttp.dll`, `ws2_32.dll`, `wininet.dll` absent) and zero global input hooks (`SetWindowsHookExA/W` absent).
- Local IPC between `attest.exe` and `attest-daemon.exe` uses a user-SID-restricted Windows named pipe.
- Release metadata (`https://releases.attest.media/latest.json`) is signed offline with Ed25519; every release artifact publishes a SHA-256 checksum.
- Optional anonymous app health stats are off by default and display the exact JSON payload inside Settings before anything can be sent.
