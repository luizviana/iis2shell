# Creates the test site for CVE-2026-142748 on a disposable Windows Server VM.
# Installs IIS with ASP.NET 4.x and replaces everything under C:\inetpub\wwwroot.
# Run as Administrator. Do not run Windows Update afterwards, or the host stops being vulnerable.

$ErrorActionPreference = 'Stop'

Install-WindowsFeature -Name Web-Server, Web-Asp-Net45, NET-Framework-45-Core, Web-Default-Doc, Web-Static-Content, Web-Http-Logging -IncludeManagementTools | Out-Null

$root = 'C:\inetpub\wwwroot'
Get-ChildItem $root -Force | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$root\admin" | Out-Null

# No targetFramework on httpRuntime: keeps the legacy path handling.
# No debug attribute: the exploit does not work with debug="true".
@'
<configuration>
  <system.web>
    <compilation targetFramework="4.8" />
    <httpRuntime targetFramework="4.5" />
    <authentication mode="Forms">
      <forms loginUrl="~/Login.aspx" />
    </authentication>
    <authorization>
      <allow users="*" />
    </authorization>
  </system.web>
  <location path="admin">
    <system.web>
      <authorization>
        <deny users="?" />
      </authorization>
    </system.web>
  </location>
</configuration>
'@ | Set-Content -Path "$root\web.config" -Encoding UTF8

# VB page with no Language directive.
@'
<!DOCTYPE html>
<html>
<body>
    <%
        Dim currentTime As DateTime = DateTime.Now
    %>
    <p>Server time: <%= currentTime.ToString("yyyy-MM-dd HH:mm:ss") %></p>
</body>
</html>
'@ | Set-Content -Path "$root\Default.aspx" -Encoding UTF8

@'
<%@ Page Language="C#" %>
<!DOCTYPE html>
<html><body><p>AREA ADMIN</p></body></html>
'@ | Set-Content -Path "$root\admin\Default.aspx" -Encoding UTF8

@'
<%@ Page Language="C#" %>
<!DOCTYPE html>
<html><body><p>login page</p></body></html>
'@ | Set-Content -Path "$root\Login.aspx" -Encoding UTF8

Write-Host 'WinSxS directory (pass it with --winsxs if it is not one of the built-in names):'
Get-ChildItem 'C:\Windows\WinSxS' -Filter 'x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_*' | Select-Object -ExpandProperty Name
Write-Host 'System.Web version:'
(Get-Item 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll').VersionInfo.FileVersion
