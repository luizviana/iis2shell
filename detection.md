# Detecting exploitation of CVE-2026-142748

Everything below was observed in a lab while running this script against an unpatched
Windows Server 2022. The first patch is the real fix: install the December 2026 cumulative
updates. In the lab, a patched Server 2019 answered HTTP 400 to every attempt.

## On the IIS server

**IIS logs** (`C:\inetpub\logs\LogFiles\W3SVC*`). The request URI is logged decoded and
carries the whole payload in clear text:

- `cs-uri-stem` beginning with `/(X(A))/`
- URI containing `/.../` segments followed by `/Windows/WinSxS/`
- URI containing `#ExternalSource`, `Shared Sub New`, `#Const P=1` or `End Sub`
- URI containing `/..?` followed by `\..\` sequences

Example from the lab, with each non-ASCII character replaced by `[..]` and the tail cut:

```
GET /(X(A))/:[..]",1)[..]#If+P=0[..]End+Sub[..]Shared+Sub+New[..]Dim+r=HttpContext.Current.Response[..]r.Headers([..]oX-Marker[..])=[..]ohackedhacked[..][..]r.End[..]End+Sub[..]Sub+R(__ctrl)[..]#Const+P=1[..]#EndIf'/.../.../.../.../.../.../.../.../Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d
```

This script adds a request header named `X-C0` and responds with `X-O`, `X-X` and `X-D`.

**Application event log**, source `ASP.NET 4.0.30319.0`:

- Event 3005, unhandled exception `Cannot use a leading .. to exit above the top directory.`
- Event 3007, compilation error, when a payload does not compile

**Compilation cache** (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files`):
new `App_Web_default.aspx.*` entries whose generated source names a path under
`C:\Windows\WinSxS\x86_netfx4-aspnet_webadmin_*`.

**Running processes**: `cmd.exe` children of `w3wp.exe`.

## On the network

A URI that combines a cookieless token such as `/(X(`, a `/..?` sequence and `/.../`
segments. In transit the curly quotes and U+2028 travel percent-encoded (`%E2%80%9C`,
`%E2%80%9D`, `%E2%80%A8`). A WAF or proxy rule on the URI does not depend on this script's
header names.
