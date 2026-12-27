# FileDock

FileDock is a small file-sharing server for Windows. Put `FileDock.exe` in a folder, run it, and signed-in users can browse, download, and upload files in that folder from a web browser.

It is a single `.exe` with nothing to install, and all traffic is encrypted with HTTPS.

## Quick start

1. Copy `FileDock.exe` into the folder you want to share, for example `D:\Reports`.
2. Run it.
3. The first time, create a username and a password of at least 12 characters.
4. Open one of the addresses it shows, and sign in.

```
FileDock is running on port 443. Open one of these in a browser:

  https://localhost
  https://192.168.1.25
```

Use `https://localhost` on the same computer, and the IP address from other computers. Press **Ctrl+C** to stop the server.

- **Browser warning:** FileDock creates its own test certificate, so browsers warn about it. See [Certificates](#certificates) to remove the warning.
- **Firewall:** if Windows asks, allow access so that other computers can connect. This may need an administrator.

> **Everyone who signs in can download everything in the shared folder and its subfolders.** Use a folder that holds only what you want to share, not `Downloads` or your Desktop.

## Using the web page

- **Open a folder** by clicking its name.
- **Download a file** by clicking its name.
- **Upload files** with **Choose files**, or by dragging them onto the page. They go into the folder you have open.

Uploads never replace an existing file. A second `report.pdf` is saved as `report (1).pdf`.

These items are not shown: hidden and system files, links to other folders, and `FileDock.exe` itself.

## Options

Run these from PowerShell or Command Prompt. In PowerShell, type `.\FileDock.exe`.

| Option | What it does | Default |
| --- | --- | --- |
| `--share PATH` | Shares a different folder | The folder `FileDock.exe` is in |
| `--port N` | Listens on another port | 443 |
| `--local` | Accepts connections from this computer only | Off |
| `--allow-delete` | Lets signed-in users delete files permanently | Off |
| `--max-mb N` | Largest upload, in MB | 3072 (3 GB) |
| `--keep-free-gb N` | Refuses uploads that would leave less disk space than this | 1 |
| `--cert THUMBPRINT` | Uses a certificate installed in Windows | Test certificate |
| `--dir PATH` | Private folder for users and the audit log | `FileDock` in your user folder |
| `--help` | Lists all options | |

Examples:

```
FileDock.exe --share "D:\Reports" --port 8443
FileDock.exe --max-mb 5120
```

With a port other than 443, include it in the address: `https://192.168.1.25:8443`.

## Users

```
FileDock.exe --add-user priya
FileDock.exe --remove-user priya
FileDock.exe --list-users
```

- `--add-user` also changes the password of an existing user.
- Changes apply immediately, even while the server is running. Changing a password or removing a user signs that person out.
- All users have the same access.
- If you start the server with `--dir`, use the same `--dir` with these commands.

## Certificates

The test certificate is fine for trying FileDock. To check that you are connected to the right server, compare the certificate's SHA-256 fingerprint in the browser with the one in the FileDock window.

For regular use, get a certificate from your organization:

1. Ask for a server certificate that covers the name or IP address people will type.
2. Install it, with its private key, in the **Personal** store of the user or computer.
3. Copy its thumbprint from the certificate's **Details** tab and remove any spaces.
4. Start FileDock with it:

```
FileDock.exe --cert 0123456789ABCDEF0123456789ABCDEF01234567
```

The account running FileDock must be allowed to use the certificate's private key.

## Audit log

Activity is shown in the window and saved in `C:\Users\<you>\FileDock\audit.jsonl`, with one JSON entry per line and times in UTC.

| Event | Outcomes |
| --- | --- |
| `login` | `success`, `failure`, `throttled` |
| `logout` | `success` |
| `upload` | `success` (with the file's SHA-256), `rejected`, `failed` |
| `download` | `started`, `completed` |
| `delete` | `success` |
| `request` | `denied`, `throttled` |
| `user` | `saved`, `removed` |
| `server` | `started`, `stopped`, `error` |

The log starts a new file at 20 MB and keeps the 10 previous files.

## Security

- **Encryption:** TLS 1.2 and 1.3 only. There is no unencrypted mode.
- **Passwords:** stored as salted PBKDF2-SHA256 hashes, never as plain text.
- **Sessions:** end after 30 minutes without activity, or 8 hours in total.
- **Sign-in limit:** 10 attempts per IP address every 5 minutes.
- **Upload limit:** 30 files per minute for each user.
- **File names:** unsafe names are cleaned up, and requests cannot leave the shared folder.
- **Program folder:** `.dll` files cannot be uploaded next to `FileDock.exe`, because Windows could load them into the program. Use a subfolder or a `.zip`.

Know the limits before you rely on it:

- It is meant for internal networks. Do not expose it directly to the internet; use a VPN.
- It has no multi-factor sign-in and no per-user folders.
- It does not scan files for malware. Keep your antivirus on, including for the shared folder.

If your security software flags the program, ask your security team to review and approve it. Signing the `.exe` with your organization's code-signing certificate helps.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| **Port 443 is not available** | Another program is using it. Close it, or run `FileDock.exe --port 8443`. |
| **It works here but not from other computers** | Allow FileDock through Windows Firewall, check that both computers are on the same network, and make sure you did not use `--local`. |
| **The page does not open** | Type `https://`, not `http://`, and include the port if it is not 443. |
| **Forgotten password** | Run `FileDock.exe --add-user NAME` and set a new one. |
| **Too many attempts** | Wait 5 minutes, then sign in again. |
| **The server could not store this file** | Your account may not have permission to write to that folder, or antivirus may have blocked the file. |
| **The server's disk is too full** | Free some space, or lower `--keep-free-gb`. |
| **This folder holds FileDock's private data** | Move `FileDock.exe` out of `C:\Users\<you>\FileDock`, or use `--share`. |

## Uninstall

1. Stop the server and delete `FileDock.exe`. Your shared files are not affected.
2. Delete `C:\Users\<you>\FileDock` to remove the users and audit log. Keep the log first if you need it.
3. Optional: run `certmgr.msc`, open **Personal > Certificates**, and delete **FileDock test certificate**.

## Build from source

Open `FileDock.sln` in Visual Studio with the **Desktop development with C++** workload, choose **Release** and **x64**, and select **Build Solution**. The program is created at `x64\Release\FileDock.exe`.
