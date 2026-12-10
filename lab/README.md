# Lab

A disposable Windows Server with IIS and ASP.NET Framework, without the December 2026 updates.

## VM

1. Create a VM with Windows Server 2016, 2019, 2022 or 2025. Use an image from before
   December 2026, or do not run Windows Update.
2. Run `Install-LabSite.ps1` as Administrator. It installs IIS with ASP.NET 4.x and creates the
   test site: a VB page without a `Language` directive, a login page and an `/admin` folder.
3. Check the fingerprint:

   ```powershell
   Invoke-WebRequest -UseBasicParsing http://localhost/Default.aspx -Method Head | Select-Object -ExpandProperty Headers
   ```

   `X-AspNet-Version` must be `4.0.30319`.
4. Take a snapshot. Apply the December 2026 updates on a copy to get a patched host for comparison.

`Install-LabSite.ps1` is the same setup used for the tests in the main README, minus the cloud
initialization. Run it in a VM: it removes everything under `C:\inetpub\wwwroot`.

## WinSxS directory

The exploit needs the name of the `x86_netfx4-aspnet_webadmin_*` directory on the host:

```powershell
Get-ChildItem C:\Windows\WinSxS -Filter 'x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_*' | Select-Object -ExpandProperty Name
```

Known so far:

| Windows Server | Directory |
|---|---|
| 2025 | `x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_e62aa92153a1f37b` |
| 2022 | `x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515` |
| 2019, 2016 | `x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_e43af07bbe6f8f08` |

## Variants used in the tests

- **Deep root**: create a second site with physical path `C:\sites\a\b\c\d\site`.
- **Application under a path**: add an application at `/app1`. Its `web.config` must not redeclare
  a handler already declared in the parent site.
- **`debug="true"`**: set `<compilation debug="true" targetFramework="4.8" />` in `web.config`.
- **New target framework**: set `<httpRuntime targetFramework="4.8" />` in `web.config`.
