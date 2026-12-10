# iis2shell: CVE-2026-142748 (NemesIIS) exploit for IIS + ASP.NET Framework

Pre-auth remote command execution against Microsoft IIS with ASP.NET Framework (.NET Framework 4.x).
One Python script, no dependencies.

```bash
python3 iis2shell.py http://TARGET --cmd whoami
```

```
[+] RCE confirmed via x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515: NEMESIS_OK
iis apppool\defaultapppool
```

Without `--cmd` it opens a prompt that runs one command per line.

The vulnerability is **CVE-2026-142748**, nicknamed NemesIIS by its author, found by Adam Kues of Searchlight Cyber and
[documented publicly](https://www.slcyber.io/research/nemesiis-writeup) on 2026-12-09. Microsoft
patched it on **2026-12-08**. Searchlight reported in-the-wild exploitation before publication.
This repository is an independent implementation of that writeup. It is not affiliated with
Searchlight Cyber or Microsoft.

**Use it only on systems you own or have written permission to test.**

## What it needs from the target

| Condition | Notes |
|---|---|
| IIS with ASP.NET Framework 4.x | Fingerprint: `X-AspNet-Version: 4.0.30319`. ASP.NET Core is not affected. |
| No December 2026 update | Patched hosts answer HTTP 400 to every attempt. |
| `debug` off in `web.config` | The default. With `debug="true"` the generated source starts with `#ExternalChecksum` and this payload does not compile. |
| `httpRuntime targetFramework` absent or below 4.6.2 | Keeps the legacy path handling that treats `...` as a traversal. |
| A known WinSxS directory | Three names are built in and cover Windows Server 2016 to 2025. Use `--winsxs` for other builds. |

## Tested

Amazon Windows Server images from before the patch, default IIS site, `debug` off.

| Build | System.Web | WinSxS directory | Result |
|---|---|---|---|
| Windows Server 2025 (10.0.26100.33822) | 4.8.9344.0 | `x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_e62aa92153a1f37b` | 10 of 10 commands |
| Windows Server 2022 (10.0.20348.5870) | 4.8.4805.0 | `..._4.0.15806.0_none_ef6ed2fb18694515` | 10 of 10 commands |
| Windows Server 2019 (10.0.17763.9487) | 4.8.4805.0 | `..._4.0.15744.161_none_e43af07bbe6f8f08` | 10 of 10 commands |
| Windows Server 2016 (10.0.14393) | 4.8.4805.0 | `..._4.0.15744.161_none_e43af07bbe6f8f08` | 10 of 10 commands |

Also tested:

- Site root six levels deep (`C:\sites\a\b\c\d\site`): works, found on the second attempt.
- Application under a path (`http://TARGET/app1`): works, same traversal count.
- Same Server 2019 after the December 2026 cumulative updates: HTTP 400, no execution.
- `debug="true"`: no execution, on all four builds.
- `httpRuntime targetFramework="4.8"`: no execution, tested on Server 2022.

Not tested: Windows 10, Windows 11, Windows Server Core, builds with a different WinSxS directory.

## Usage

```
python3 iis2shell.py http://TARGET                         interactive prompt
python3 iis2shell.py http://TARGET --cmd "whoami"          one command
python3 iis2shell.py http://TARGET/app --cmd whoami        application under /app
python3 iis2shell.py https://TARGET -k --cmd whoami        ignore the TLS certificate
python3 iis2shell.py http://TARGET -v                      show every attempt
python3 iis2shell.py http://TARGET --winsxs <directory>    build outside the built-in list
```

Requires Python 3. Nothing else.

How to read the result:

| Response | Meaning |
|---|---|
| Command output and exit code | Vulnerable, command executed |
| HTTP 400 on every attempt | Patched |
| HTTP 404 on every attempt | `targetFramework` 4.6.2 or newer, unknown WinSxS directory, or an application path missing from the target URL |
| HTTP 500 with no output | `debug="true"` in `web.config` |

## How it works

The chain is the one described in the writeup:

1. **Path traversal with `...`**. Under legacy path handling `System.IO.Path` collapses `...` to `..`, while IIS and HTTP.sys treat it as a normal name.
2. **Stale pointer in the cookieless rewrite**. `aspnet_filter.dll` removes the `(X(A))` token and misplaces the path/query boundary after a `/..?`, so `\..\..` sent as query string lands in the path info.
3. **Colon and length checks bypassed.** A `:` in the file path switches `IsSuspiciousPhysicalPath` to a fallback that only looks for `\..\`, and the normalized `Request.Path` reduces to `/`, so `maxUrlLength` does not apply.
4. **Code injection in the VB.NET compiler**. The page file name is written unescaped into `#ExternalSource(...)`. Pages without a `Language` directive compile as VB, and VB accepts `“`, `”` and U+2028 in place of quotes and newlines.

The target is a page that exists on every install and never declares a language:
`C:\Windows\WinSxS\x86_netfx4-aspnet_webadmin_<version>\default.aspx`.

Differences from the one-shot request in the writeup, found while testing on Server 2022:

- The payload is split into directories of up to 240 characters. A directory name longer than 254 makes the file lookup fail.
- The payload avoids `<`, `>`, `|`, `"`, `*`, `?`, `:` and slashes. The .NET Framework rejects legacy paths with those characters.
- It defines `Shared Sub New`, which runs when the page is instantiated, before ASP.NET throws on the path info.
- Every command uses a new nonce. The compiled page initializer runs once per URL.

## Limitations

- Runs as the application pool identity. No privilege escalation.
- Each command runs in a fresh `cmd.exe`: no state between commands. Commands must be one ASCII line.
- Output is cut at about 30 KB. One command at a time, around two seconds each.
- Noisy. Each command compiles a new page under `Temporary ASP.NET Files`, and the request URL carries the payload in clear text in the IIS logs. See [detection.md](detection.md).
- Does not work with `debug="true"`.

## Lab

See [lab/README.md](lab/README.md) to reproduce the test site on a VM.

## Author

Written by Luiz Viana, CTO at [Solyd](https://solyd.com.br) and [Guardsi](https://guardsi.com.br).

- [Solyd Offensive Security](https://solyd.com.br): courses and practical certifications in hacking and pentest, since 2015.
- [Guardsi Cybersecurity](https://guardsi.com.br): pentest for companies.

## License

[MIT](LICENSE)
