<#
  JAGAD (Jaga Aset Digital) - Cek dan perbaiki kesiapan endpoint untuk rule Wazuh

  Pakai (PowerShell sebagai Administrator):
    .\jagad_endpoint_check.ps1         -> hanya CEK (tidak mengubah konfigurasi apa pun)
    .\jagad_endpoint_check.ps1 -Fix    -> CEK + aktifkan audit policy + buat folder canary

  Yang dicek:
    1. Agent Wazuh (layanan dan versi)
    2. Sysmon (layanan, versi, konfigurasi ProcessCreate, dan uji nyata: cmd/powershell tercatat?)
    3. Windows Defender (real-time, tamper protection, log Operational)
    4. Audit policy (User Account Mgmt, Security Group Mgmt, Plug and Play)
    5. Folder canary C:\Kaizen_Canary (30 file umpan)
    6. Jejak di log agent (Sysmon, Defender, canary sudah dikumpulkan?)
#>
param([switch]$Fix)

$results = New-Object System.Collections.Generic.List[object]
function Add-Result($Item, $Status, $Detail) {
  $results.Add([pscustomobject]@{ Item = $Item; Status = $Status; Detail = $Detail })
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Jalankan PowerShell sebagai Administrator.' -ForegroundColor Red; exit 1 }

Write-Host ("JAGAD cek endpoint: {0}  (mode: {1})" -f $env:COMPUTERNAME, $(if ($Fix) { 'CEK + PERBAIKI' } else { 'CEK SAJA' })) -ForegroundColor Cyan

# ---------- 1. Agent Wazuh ----------
$agentDir = @("${env:ProgramFiles(x86)}\ossec-agent", "$env:ProgramFiles\ossec-agent") | Where-Object { Test-Path $_ } | Select-Object -First 1
$svc = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
if ($svc -and $agentDir) {
  $ver = (Get-Item "$agentDir\wazuh-agent.exe" -ErrorAction SilentlyContinue).VersionInfo.FileVersion
  Add-Result 'Agent Wazuh' $(if ($svc.Status -eq 'Running') { 'OK' } else { 'GAGAL' }) "Layanan $($svc.Status), versi $ver"
} else {
  Add-Result 'Agent Wazuh' 'GAGAL' 'Layanan WazuhSvc tidak ditemukan'
}

# ---------- 2. Sysmon ----------
$sysSvc = Get-Service | Where-Object { $_.Name -match '^Sysmon' } | Select-Object -First 1
if ($sysSvc) {
  Add-Result 'Sysmon layanan' $(if ($sysSvc.Status -eq 'Running') { 'OK' } else { 'GAGAL' }) "$($sysSvc.Name): $($sysSvc.Status)"

  $sysExe = @("$env:windir\Sysmon64.exe", "$env:windir\Sysmon.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
  if ($sysExe) {
    Add-Result 'Sysmon versi' 'INFO' (Get-Item $sysExe).VersionInfo.FileVersion
    $cfg = & $sysExe -c 2>&1 | Out-String
    $pcLine = ($cfg -split "`n" | Where-Object { $_ -match 'ProcessCreate\s+onmatch' } | Select-Object -First 1)
    if ($pcLine) {
      $pcLine = ($pcLine -replace '\s+', ' ').Trim()
      $mode = if ($pcLine -match 'onmatch:\s*include') { 'PERIKSA' } else { 'OK' }
      Add-Result 'Sysmon ProcessCreate' $mode "$pcLine  (mode include = hanya proses tertentu yang tercatat)"
    } elseif ($cfg -match 'No rules installed') {
      Add-Result 'Sysmon ProcessCreate' 'INFO' 'Konfigurasi bawaan (tanpa aturan): semua pembuatan proses dicatat. Lihat hasil uji nyata di bawah.'
    } else {
      Add-Result 'Sysmon ProcessCreate' 'INFO' 'Format konfigurasi tidak terbaca skrip. Andalkan hasil uji nyata di bawah.'
    }
  }

  # Uji nyata: apakah cmd dan powershell beserta command line-nya tercatat?
  $marker = 'JAGAD_TEST_' + (Get-Random -Maximum 99999)
  Start-Process -FilePath "$env:windir\System32\cmd.exe" -ArgumentList "/c powershell.exe -NoProfile -Command `"echo $marker`"" -WindowStyle Hidden -Wait
  Start-Sleep -Seconds 3
  $evs = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = (Get-Date).AddMinutes(-3) } -ErrorAction SilentlyContinue |
         Where-Object { $_.Message -match $marker }
  $cnt = @($evs).Count
  if ($cnt -ge 2) { Add-Result 'Sysmon uji nyata' 'OK' "cmd dan powershell dengan command line tercatat ($cnt event)" }
  elseif ($cnt -eq 1) { Add-Result 'Sysmon uji nyata' 'PERIKSA' 'Hanya 1 dari 2 proses tercatat: konfigurasi mungkin mengecualikan cmd atau powershell' }
  else { Add-Result 'Sysmon uji nyata' 'GAGAL' 'Event proses tidak tercatat: cek konfigurasi Sysmon' }
} else {
  Add-Result 'Sysmon layanan' 'GAGAL' 'Sysmon belum terpasang'
}

# ---------- 3. Windows Defender ----------
try {
  $mp = Get-MpComputerStatus -ErrorAction Stop
  $tamper = if ($null -ne $mp.IsTamperProtected) { $mp.IsTamperProtected } else { 'n/a' }
  $ok = $mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled
  Add-Result 'Defender' $(if ($ok) { 'OK' } else { 'GAGAL' }) "Antivirus=$($mp.AntivirusEnabled), RealTime=$($mp.RealTimeProtectionEnabled), TamperProtection=$tamper"
  if ($tamper -eq $false) { Add-Result 'Defender tamper' 'PERIKSA' 'Tamper Protection mati: disarankan aktif' }
} catch {
  Add-Result 'Defender' 'PERIKSA' 'Status tidak terbaca (mungkin antivirus lain aktif)'
}
$dlog = Get-WinEvent -ListLog 'Microsoft-Windows-Windows Defender/Operational' -ErrorAction SilentlyContinue
Add-Result 'Defender log' $(if ($dlog -and $dlog.IsEnabled) { 'OK' } else { 'PERIKSA' }) 'Channel Windows Defender/Operational'

# ---------- 4. Audit policy (pakai GUID agar tidak tergantung bahasa Windows) ----------
$audit = @(
  @{ Name = 'User Account Management';   Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Both = $true  },
  @{ Name = 'Security Group Management'; Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Both = $true  },
  @{ Name = 'Plug and Play Events';      Guid = '{0CCE9248-69AE-11D9-BED3-505054503030}'; Both = $false }
)
foreach ($a in $audit) {
  if ($Fix) {
    if ($a.Both) { auditpol /set /subcategory:"$($a.Guid)" /success:enable /failure:enable | Out-Null }
    else         { auditpol /set /subcategory:"$($a.Guid)" /success:enable | Out-Null }
  }
  $line = auditpol /get /subcategory:"$($a.Guid)" /r | Where-Object { $_.Trim() } | Select-Object -Skip 1 -First 1
  $val = if ($line) { ($line -split ',')[4] } else { '(tidak terbaca)' }
  $ok = $val -match 'Success|Berhasil|Sukses'
  Add-Result "Audit: $($a.Name)" $(if ($ok) { 'OK' } else { 'PERIKSA' }) "Setelan: $val"
}

# ---------- 5. Folder canary ----------
$canary = 'C:\Kaizen_Canary'
if (Test-Path $canary) {
  $n = @(Get-ChildItem $canary -File).Count
  Add-Result 'Folder canary' $(if ($n -ge 30) { 'OK' } else { 'PERIKSA' }) "$n file di $canary (target 30)"
} elseif ($Fix) {
  New-Item -ItemType Directory -Path $canary | Out-Null
  1..30 | ForEach-Object { Set-Content -Path "$canary\Dokumen_Penting_$_.docx" -Value ('jagad canary ' + [guid]::NewGuid()) }
  Add-Result 'Folder canary' 'OK' "Dibuat: $canary (30 file umpan)"
} else {
  Add-Result 'Folder canary' 'BELUM' 'Jalankan dengan -Fix untuk membuatnya'
}

# ---------- 6. Jejak di log agent ----------
if ($agentDir -and (Test-Path "$agentDir\ossec.log")) {
  $tail = Get-Content "$agentDir\ossec.log" -Tail 4000 -ErrorAction SilentlyContinue
  $s1 = $tail | Select-String -Pattern 'Sysmon/Operational' | Select-Object -Last 1
  $s2 = $tail | Select-String -Pattern 'Windows Defender/Operational' | Select-Object -Last 1
  $s3 = $tail | Select-String -Pattern 'kaizen_canary' | Select-Object -Last 1
  Add-Result 'Agent mengumpulkan Sysmon'  $(if ($s1) { 'OK' } else { 'BELUM' }) 'Perlu agent.conf grup jagad-pilot, lalu agent di-restart'
  Add-Result 'Agent mengumpulkan Defender' $(if ($s2) { 'OK' } else { 'BELUM' }) 'Sama seperti di atas'
  Add-Result 'Agent memantau canary'       $(if ($s3) { 'OK' } else { 'BELUM' }) 'Syscheck realtime aktif setelah konfigurasi grup diterima'
}

# ---------- Ringkasan ----------
Write-Host ''
$results | Format-Table -AutoSize -Wrap
$bad = @($results | Where-Object { $_.Status -in @('GAGAL', 'PERIKSA') }).Count
$pending = @($results | Where-Object { $_.Status -eq 'BELUM' }).Count
Write-Host ("Ringkasan: {0} perlu diperiksa/diperbaiki, {1} menunggu langkah lain." -f $bad, $pending) -ForegroundColor $(if ($bad -eq 0) { 'Green' } else { 'Yellow' })
if (-not $Fix) { Write-Host 'Tambahkan -Fix untuk mengaktifkan audit policy dan membuat folder canary.' -ForegroundColor Gray }
