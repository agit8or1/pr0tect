param([string]$Root, [int]$Port, [switch]$Cleanup)
$ErrorActionPreference = "Stop"
Import-Module WebAdministration
$name = "pr0tect-ci-$Port"
$thumb = Join-Path $Root 'thumbprint'
if ($Cleanup) {
    if (-not (Test-Path $thumb)) { return }
    if (Test-Path "IIS:\Sites\$name") { Remove-Website -Name $name }
    if (Test-Path "IIS:\SslBindings\127.0.0.1!$Port") {
        Remove-Item "IIS:\SslBindings\127.0.0.1!$Port"
    }
    if (Test-Path $thumb) {
        $id = Get-Content $thumb
        $store = [System.Security.Cryptography.X509Certificates.X509Store]::new("My", "LocalMachine")
        $store.Open("ReadWrite")
        try {
            $matchesInStore = $store.Certificates.Find('FindByThumbprint', $id, $false)
            foreach ($item in $matchesInStore) { $store.Remove($item) }
        } finally { $store.Close() }
    }
    return
}
if ((Test-Path "IIS:\Sites\$name") -or (Test-Path "IIS:\SslBindings\127.0.0.1!$Port")) {
    throw 'CI fixture binding already exists.'
}
$site = Join-Path $Root 'site'
New-Item -ItemType Directory -Path "$site\App_Code" -Force | Out-Null
Copy-Item "$PSScriptRoot\Handler.cs" "$site\App_Code\Handler.cs"
Copy-Item "$PSScriptRoot\web.config" "$site\web.config"
icacls $site /grant 'IIS_IUSRS:(OI)(CI)RX' 'IUSR:(OI)(CI)RX' | Out-Null
$flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet, PersistKeySet'
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new("$Root\origin.pfx", "", $flags)
$store = [System.Security.Cryptography.X509Certificates.X509Store]::new("My", "LocalMachine")
$store.Open("ReadWrite")
try { $store.Add($cert) } finally { $store.Close() }
$cert.Thumbprint | Set-Content $thumb
New-Website -Name $name -Port $Port -IPAddress 127.0.0.1 -Ssl -PhysicalPath $site -ApplicationPool DefaultAppPool | Out-Null
(Get-WebBinding -Name $name -Protocol https).AddSslCertificate($cert.Thumbprint, 'My')
if ((Get-Website -Name $name).State -ne "Started") { Start-Website $name }
Write-Output (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp').VersionString
