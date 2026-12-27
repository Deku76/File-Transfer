# FileDock

A small web server for uploading and downloading files, similar in use to Updog, but with HTTPS only, user accounts, and an audit trail. It is written in Python with Starlette and Uvicorn.

| Control | How it works |
| --- | --- |
| HTTPS | TLS 1.2 and 1.3 only. There is no plain-HTTP mode. |
| Authentication | scrypt password hashes, server-side sessions, idle and absolute timeouts |
| Roles | `uploader` (send only), `member` (send, list, download), `admin` (also delete) |
| Size limits | Per-file limit and total storage quota, checked before the body is read |
| Filenames | Paths, device names, alternate data streams, and control characters are neutralised. Uploads never overwrite. |
| Rate limits | Requests per IP, sign-ins per IP and per username, uploads per user |
| Audit log | JSON Lines, with user, IP, filename, size, and SHA-256 |
| Browser protections | CSRF tokens, strict Content-Security-Policy, downloads always sent as attachments |

## 1. Quick start

### Windows: three commands

You need Python 3.11 or later to build. The finished program does not need Python or OpenSSL. Open PowerShell in the folder that contains `build.ps1`, and run these one at a time:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
powershell -ExecutionPolicy Bypass -File .\setup.ps1
.\dist\filedock\filedock.exe
```

1. **`build.ps1`** installs the build tools in this folder, runs the tests, and builds the program.
2. **`setup.ps1`** checks for everything the program needs and creates what is missing: config, test certificate, first user, and data folders. It also checks the port, and can let other computers connect. Run it again whenever something is wrong, your IP address changes, or the test certificate expires. It keeps existing users and files.
3. **`filedock.exe`** starts the server and shows the addresses to open. Press Ctrl+C to stop.

`-ExecutionPolicy Bypass` applies to that one command only. If your organization controls PowerShell scripts, use its approved method instead.

The browser warns about the test certificate. That is expected for testing only.

Everything is kept in `FileDock` in your user folder, for example `C:\Users\you\FileDock`, so rebuilding does not delete it.

**That is all you need to try FileDock.** The rest of this guide is for production deployment, administration, and testing.

To run it on another Windows PC, copy the whole `dist\filedock` folder there, then run the `setup.ps1` inside it, followed by `filedock.exe`.

### Linux, or running from source

```bash
python3 -m venv .venv && . .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.txt
python -m filedock setup            # add --network to let other computers connect
python -m filedock
```

If you cannot bind port 443 on Linux, set `port = 8443` in `~/FileDock/filedock.toml`.

## 2. TLS certificates for production

`setup` has already made a test certificate. Read this section when you are ready to replace it.

Clients must reach the server by a name that appears in the certificate's Subject Alternative Name (SAN) and in `hostnames` in `filedock.toml`.

**Internal servers:** request a certificate from your organization's CA, such as AD CS. **Public names:** use a public CA or an ACME client. Do not use a self-signed certificate in production, because it teaches people to click through warnings.

FileDock needs two PEM files:

- `server.crt`: the server certificate first, then any intermediate certificates. Leave out the root.
- `server.key`: the matching private key.

**Only if** you were given a `.pfx` file, convert it with OpenSSL. On Windows, Git for Windows includes it at `C:\Program Files\Git\usr\bin\openssl.exe`.

```powershell
openssl pkcs12 -in server.pfx -clcerts -nokeys -out leaf.pem
openssl pkcs12 -in server.pfx -cacerts -nokeys -out chain.pem
openssl pkcs12 -in server.pfx -nocerts -noenc  -out certs\server.key
Get-Content leaf.pem, chain.pem | Set-Content certs\server.crt -Encoding ascii
```

Check the names and expiry date with `openssl x509 -in certs/server.crt -noout -subject -enddate -ext subjectAltName`.

- **Protect the key.** Only administrators and the service account should be able to read it. Never commit or email it.
- **Encrypted keys** work if `FILEDOCK_KEY_PASSWORD` is set in the server's environment.
- **Renewal:** replace both files, run `filedock check`, and restart. Set a reminder, because FileDock does not warn before a certificate expires.
- **HSTS:** once the production certificate works, set `hsts_seconds = 31536000`.

## 3. Build the Windows executable

Build on Windows, because PyInstaller does not cross-compile.

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

The script installs hash-pinned dependencies, runs the tests, checks for known vulnerabilities, runs PyInstaller, and writes `dist\SHA256SUMS.txt`. The result is the folder `dist\filedock`. Ship the whole folder, not just the `.exe`.

**Do not keep your own files in `dist`.** Each build deletes and recreates `dist\filedock`.

The build is deliberately easy to inspect:

- One-folder layout, so nothing is unpacked to a temporary folder at run time
- No UPX, packing, or obfuscation
- No administrator prompt, and version details in the file properties

Set your organization's name in `deploy\version_info.txt` before building.

### Code signing

Sign with a code-signing certificate from your internal CA, or from a public CA if the program will leave your organization. Keep the key in a hardware token, an HSM, or a managed signing service.

```powershell
.\build.ps1 -CertThumbprint <thumbprint>
```

This signs `filedock.exe` and `setup.ps1` with SHA-256, adds a timestamp so the signature stays valid after the certificate expires, and verifies the result.

### Security approval and allowlisting

New, unsigned, or rarely seen PyInstaller programs are sometimes flagged by antivirus or EDR. Treat a detection as something to review, not something to work around. Leave protection on and send your security team:

- The signed build and `SHA256SUMS.txt`
- This source code, `requirements.txt`, and the `pip-audit` result
- The purpose, owner, server name, port, service account, and expected users
- Expected behaviour: it listens on one TCP port, writes only to its data and log folders, starts no other programs, and makes no outbound connections

If an exception is approved, ask for a rule based on the **signing publisher** (WDAC or AppLocker), or on file hashes for one release. Avoid folder-wide exclusions, and never exclude the upload folder, because that is where scanning matters most. For a false positive, your security team can submit the file to the vendor.

## 4. Optional: production deployment on Windows, port 443

Skip this section if you are only trying FileDock. It runs the server in the background at every startup.

Run these in PowerShell opened with **Run as administrator**, in the folder that contains `build.ps1`. Administrator rights are needed for setup only. The server runs as the low-privilege `LOCAL SERVICE` account, and Windows does not require elevation to listen on port 443.

**Install the program and create its data folder**

```powershell
$app  = "C:\Program Files\FileDock"
$data = "C:\ProgramData\FileDock"
Copy-Item dist\filedock $app -Recurse
New-Item -ItemType Directory $data -Force
& "$app\filedock.exe" --config "$data\filedock.toml" init
```

**Restrict access.** The SIDs are SYSTEM, Administrators, and LOCAL SERVICE.

```powershell
icacls $data /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-19:(OI)(CI)RX"
icacls "$data\data" /grant "*S-1-5-19:(OI)(CI)M"
icacls "$data\logs" /grant "*S-1-5-19:(OI)(CI)M"
```

Other services on the machine may also run as LOCAL SERVICE and could then read this data, including the private key. On a shared server, use a dedicated account or gMSA instead.

**Configure.** Copy the certificate and key into `$data\certs`. In `filedock.toml`, set `host` to the server's IP, `hostnames` to its DNS name, and `allowed_networks` to your client ranges. Then:

```powershell
& "$app\filedock.exe" --config "$data\filedock.toml" user add alice --role admin
& "$app\filedock.exe" --config "$data\filedock.toml" check
```

**Open the firewall** for approved networks only:

```powershell
New-NetFirewallRule -DisplayName "FileDock HTTPS" -Direction Inbound -Action Allow `
  -Protocol TCP -LocalPort 443 -Program "$app\filedock.exe" -RemoteAddress 10.20.0.0/16 -Profile Domain
```

**Start at boot** with a scheduled task:

```powershell
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
  -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "FileDock" -Settings $settings `
  -Action (New-ScheduledTaskAction -Execute "$app\filedock.exe" -Argument "--config `"$data\filedock.toml`" serve") `
  -Trigger (New-ScheduledTaskTrigger -AtStartup) `
  -Principal (New-ScheduledTaskPrincipal -UserId "LOCALSERVICE" -LogonType ServiceAccount)
Start-ScheduledTask -TaskName "FileDock"
```

**If port 443 is taken,** find the owner. IIS and other services that use HTTP.sys appear as process ID 4.

```powershell
Get-NetTCPConnection -LocalPort 443 -State Listen | Select-Object LocalAddress, OwningProcess
netsh http show servicestate
```

Agree with that service's owner on a different port, IP address, or reverse proxy.

**To uninstall:** `Stop-ScheduledTask FileDock`, `Unregister-ScheduledTask FileDock`, `Remove-NetFirewallRule -DisplayName "FileDock HTTPS"`, then remove both folders once retention requirements are met.

## 5. Optional: production deployment on Linux, port 443

Ports below 1024 need a privilege. The supplied systemd unit grants only `CAP_NET_BIND_SERVICE`, so do not run FileDock as root.

```bash
sudo useradd --system --home /var/lib/filedock --shell /usr/sbin/nologin filedock
sudo install -d -o filedock -g filedock -m 700 /var/lib/filedock
sudo python3 -m venv /opt/filedock/.venv
sudo /opt/filedock/.venv/bin/pip install --require-hashes -r requirements.txt
sudo /opt/filedock/.venv/bin/pip install --no-deps .

fd() { sudo -u filedock /opt/filedock/.venv/bin/filedock -c /var/lib/filedock/filedock.toml "$@"; }
fd init
# Copy the certificate and key to /var/lib/filedock/certs (owner filedock, key mode 600).
# Edit /var/lib/filedock/filedock.toml, then:
fd user add alice --role admin

sudo cp deploy/filedock.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now filedock
```

`fd check` reports a missing capability for port 443, because only the systemd service has it. The other checks still apply. Also open TCP 443 in the host firewall for approved networks.

## 6. Operating it

**Users:** `filedock.exe user add NAME`, `user passwd`, `user remove`, and `user list` take effect immediately. Without `--config`, commands use the config in your user folder. Changing a password or removing a user ends that person's sessions. To change a role, remove the user and add them again.

**Audit log:** `logs/audit.jsonl` has one JSON object per line, with UTC timestamps:

```json
{"ts": "2026-12-27T09:26:45.877+00:00", "event": "upload", "outcome": "success", "file": "Q4 findings.pdf", "bytes": 300000, "sha256": "6386...", "user": "alice", "ip": "10.20.1.15"}
```

| Event | Outcomes |
| --- | --- |
| `login` | `success`, `failure`, `throttled` |
| `logout` | `success` |
| `upload` | `success`, `rejected` (by policy), `failed` (interrupted or not stored) |
| `download` | `started` (a resumed download is logged again, with its range) |
| `delete` | `success` |
| `authorization`, `request` | `denied` |
| `storage` | `error` |
| `user_add`, `user_passwd`, `user_remove` | `success` |
| `server` | `started`, `stopped` |

Forward the log to your SIEM. The service account can write to the local copy, so it is not tamper-proof. The log rotates at 20 MB and keeps 20 old files by default. Useful alerts are repeated `login` failures from one IP, any `throttled` event, and unusual download volume.

**Updating dependencies:** run `uv pip compile --universal --python-version 3.11 --generate-hashes --upgrade requirements.in -o requirements.txt`, do the same for `requirements-dev.in`, then test and rebuild.

## 7. Testing in an authorized environment

Test only on systems you own or have written permission to test. Use an isolated VM or lab network, dummy files, and throwaway accounts. Tell the SOC the time window and source IPs first, because the rate-limit and EICAR tests will raise alerts.

**Automated tests**, including a real TLS server on a temporary local port:

```
python -m pytest
```

**Manual checks** against the deployed server (on Windows, type `curl.exe`):

| Check | How | Expected |
| --- | --- | --- |
| Certificate is trusted | `curl -I --cacert ca.pem https://SERVER/login` | `200`, with no TLS error |
| Old TLS is refused | `nmap --script ssl-enum-ciphers -p 443 SERVER` | TLS 1.2 and 1.3 only |
| Sign-in is required | `curl https://SERVER/files/x` | `401` |
| Unknown host is refused | `curl -H "Host: wrong.example" https://SERVER/login` | `400` |
| Sign-in throttling | 11 wrong passwords within 5 minutes | The 11th returns `429` and is logged |
| Size limit | Upload a file over `max_upload_mb` | Refused, nothing left in `data/staging` |
| Roles | Sign in as `uploader` | No file list; downloads return `403` |
| Network limits | Connect from outside `allowed_networks` | Blocked by the firewall, or `403` |
| Antivirus is active | Upload the harmless [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) | Your endpoint protection detects it |
| Integrity | Compare a file's SHA-256 with the audit log | They match |

For a wider assessment, run your usual scanner, such as OWASP ZAP or Burp, against the lab instance with a test account.

## 8. Known limits

- **Meant for internal networks.** For internet exposure, put it behind a reverse proxy or VPN that adds SSO or MFA and connection-level DoS protection. Connections that open and send nothing count toward `max_connections`. Behind a proxy, set `trusted_proxies` and have the proxy preserve the `Host` header.
- **One process only.** Sessions and rate limits are in memory. A restart signs everyone out and resets the counters.
- **No MFA, SSO, or per-user folders.** Every `member` can see every file.
- **Username throttling** slows password guessing from many IPs, but someone could use it to block a known username for a few minutes.
- **Files are not encrypted at rest** or malware-scanned by FileDock. Use BitLocker or LUKS, and keep endpoint protection on.
- **No automatic deletion.** Set a retention process that suits your policy.

## Project layout

```
filedock/config.py      settings and validation
filedock/auth.py        passwords, roles, sessions
filedock/storage.py     filename rules, staging, quota
filedock/ratelimit.py   sliding-window limiter
filedock/audit.py       JSON Lines log
filedock/web.py         routes, CSRF, security headers
filedock/server.py      TLS and port checks
filedock/testcert.py    self-signed certificate for testing
filedock/cli.py         setup, user, check, serve, and other commands
filedock.spec           PyInstaller definition
build.ps1               Windows test, build, sign
setup.ps1               Windows setup: checks and creates what is missing
deploy/                 systemd unit, Windows version info
tests/                  automated tests
```
