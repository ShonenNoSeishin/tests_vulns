<#
.SYNOPSIS
  Test-NemesIIS.ps1 -- script UNIQUE et autonome qui cherche la faille dite "NemesIIS"
  (CVE-2026-142748, .NET Framework / ASP.NET, CVSS 9.8, exploitee activement, KEV CISA) :
  injection de code dans la compilation dynamique d'ASP.NET via une requete HTTP forgee,
  SANS authentification -> execution de code dans w3wp.exe (identite du pool d'applications).
  Verifie aussi, en complement, la faille HTTP.sys associee "IIS2Bleed" (CVE-2026-145705),
  corrigee par la mise a jour cumulative Windows et PAS par la mise a jour .NET.

  Ce script fait TROIS choses, en lecture seule :
    1. Correctif : KB .NET de decembre 2026 installe ET/OU version de System.Web.dll >= version
       corrigee (tableau officiel MSRC). Redemarrage en attente = [A VERIFIER].
    2. Exposition : IIS (W3SVC) + ASP.NET actifs ? quels sites ? Exchange/SharePoint/WSUS/RD Web ?
       Mitigation "UseLegacyPathHandling=false" presente ?
    3. Indices de compromission connus (fichiers, taches, comptes, exclusions Defender, traces
       dans les journaux IIS). Si un indice est trouve : lancer Export-NemesIISForensics.ps1
       AVANT tout nettoyage.

.USAGE
  .\Test-NemesIIS.ps1                       # (session PowerShell "Executer en tant qu'administrateur")
  .\Test-NemesIIS.ps1 -Since 2026-12-01     # date de debut pour la recherche d'indices
  .\Test-NemesIIS.ps1 -SkipIocScan          # uniquement correctif + exposition (rapide)

  LECTURE SEULE : rien n'est cree, modifie ni supprime. -ScanImages n'existe pas ici : la faille
  ne concerne que Windows/.NET Framework (voir README, section Conteneurs Windows).

  Codes de sortie : 0 = rien de vulnerable | 1 = a verifier | 2 = vulnerable OU compromission suspectee
#>
[CmdletBinding()]
param(
  [datetime]$Since = '2026-12-01',
  [switch]$SkipIocScan
)

$ErrorActionPreference = 'Continue'
$Vuln = 0; $Unk = 0; $Ok = 0; $Nc = 0; $Ioc = 0
$Findings = @()
function Section($t) { Write-Host "`n===== $t =====" }
function Add-Ioc($msg) { $script:Ioc++; $script:Findings += $msg; Write-Host "  [INDICE DE COMPROMISSION] $msg" }

# ---------------------------------------------------------------- 0. Prerequis
Section "0. Prerequis"
if ($env:OS -ne 'Windows_NT') {
  Write-Host "  [NON CONCERNE] systeme non Windows : NemesIIS ne touche que .NET Framework (Windows)."
  Write-Host "Confiance : COMPLETE"; exit 0
}
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) { Write-Host "  [!] pas lance en administrateur : certaines verifications (journaux, taches, Defender) seront incompletes" }
Write-Host "  PowerShell $($PSVersionTable.PSVersion) -- admin : $IsAdmin -- recherche d'indices depuis $($Since.ToString('yyyy-MM-dd'))"
$HaveHotfix = [bool](Get-Command Get-HotFix -ErrorAction SilentlyContinue)
$HaveMp     = [bool](Get-Command Get-MpPreference -ErrorAction SilentlyContinue)
$HaveLocalU = [bool](Get-Command Get-LocalUser -ErrorAction SilentlyContinue)

# ---------------------------------------------------------------- Tables officielles
# Source : API MSRC (sug/v2.0 affectedProduct, CVE-2026-142748), lue le 11/12/2026.
# Build Windows -> KB(s) .NET correctifs + version corrigee de la branche 3.5 (2.0.50727.x).
# Windows Server 2012 (9200) / 2012 R2 (9600) : ABSENTS du tableau officiel = aucun correctif publie.
$NetKb = @{
  14393 = @{ Name='Windows Server 2016 / Windows 10 1607'; Kb=@('KB5134786','KB5137295'); Fix35=8990 }
  17763 = @{ Name='Windows Server 2019 / Windows 10 1809'; Kb=@('KB5137290','KB5137289'); Fix35=9077 }
  20348 = @{ Name='Windows Server 2022';                   Kb=@('KB5137287','KB5137284'); Fix35=9192 }
  26100 = @{ Name='Windows Server 2025 / Windows 11 24H2';  Kb=@('KB5137282');             Fix35=9192 }
  19044 = @{ Name='Windows 10 21H2';                       Kb=@('KB5137288','KB5137285'); Fix35=9192 }
  19045 = @{ Name='Windows 10 22H2';                       Kb=@('KB5137288','KB5137285'); Fix35=9192 }
  26200 = @{ Name='Windows 11 25H2';                       Kb=@('KB5137282');             Fix35=9192 }
  28000 = @{ Name='Windows 11 26H1';                       Kb=@('KB5137297','KB5138063'); Fix35=9192 }
  26300 = @{ Name='Windows 11 26H2';                       Kb=@('KB5137299');             Fix35=9192 }
}
# IIS2Bleed (CVE-2026-145705, HTTP.sys) : UBR minimal corrige par build (meme source, lue le 11/12/2026).
# Server 2016 / 2012 : absents du tableau MSRC de cette CVE.
$HttpSysFix = @{ 17763=9623; 20348=6016; 26100=34029; 19044=7940; 19045=7940; 26200=10248; 26300=10248; 28000=3779 }
$HttpSysHotpatch = @{ 26100=@('KB5134633','KB5135659'); 26200=@('KB5135659'); 26300=@('KB5135659') }

# Version 4.x de System.Web.dll -> statut. Familles (MSRC) : 4.7.x -> 4.7.4152 ; 4.8 -> 4.8.4813 ;
# 4.8.1 (build 9000-9999) -> 4.8.9366 ; 4.8.1 Win11 26H2 (build >= 10000) -> 4.8.10011.
function Get-Net4Status([version]$v) {
  if ($v.Major -ne 4) { return 'unk' }
  if ($v.Minor -lt 7) { return 'vuln' }              # 4.6.x : jamais corrige sous ce numero
  if ($v.Minor -eq 7) { if ($v.Build -ge 4152) { 'ok' } else { 'vuln' }; return }
  if ($v.Minor -eq 8) {
    if ($v.Build -ge 10000) { if ($v.Build -ge 10011) { 'ok' } else { 'vuln' }; return }
    if ($v.Build -ge 9000)  { if ($v.Build -ge 9366)  { 'ok' } else { 'vuln' }; return }
    if ($v.Build -ge 4813) { 'ok' } else { 'vuln' }; return
  }
  return 'unk'
}
function Get-FileVer($p) {
  if (-not (Test-Path -LiteralPath $p)) { return $null }
  $fv = (Get-Item -LiteralPath $p).VersionInfo
  try { return [version]('{0}.{1}.{2}.{3}' -f $fv.FileMajorPart, $fv.FileMinorPart, $fv.FileBuildPart, $fv.FilePrivatePart) } catch { return $null }
}

# ---------------------------------------------------------------- 1. Systeme
Section "1. Systeme Windows"
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$Build = [int]$cv.CurrentBuildNumber; $Ubr = [int]$cv.UBR
Write-Host "  $($cv.ProductName) -- build $Build.$Ubr ($($cv.DisplayVersion))"
$Is2012 = $Build -in 9200, 9600
$OsRow = $NetKb[$Build]
if (-not $OsRow -and -not $Is2012) { Write-Host "  [!] build $Build absent du tableau officiel MSRC -- comparaison par version de fichier uniquement" }

$Hotfixes = @()
if ($HaveHotfix) { $Hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object { $_.HotFixID }) }
$RebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$LastBoot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
Write-Host "  dernier demarrage : $LastBoot -- redemarrage en attente : $RebootPending"

# ---------------------------------------------------------------- 2. .NET Framework
Section "2. .NET Framework (CVE-2026-142748 -- NemesIIS)"
$ndp4 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
$ndp35 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue
Write-Host "  .NET 4.x : $(if ($ndp4) { "$($ndp4.Version) (release $($ndp4.Release))" } else { 'absent' }) -- .NET 3.5 : $(if ($ndp35 -and $ndp35.Install -eq 1) { 'installe' } else { 'absent' })"

$kbFound = @()
if ($OsRow) { $kbFound = @($OsRow.Kb | Where-Object { $Hotfixes -contains $_ }) }
if ($OsRow) { Write-Host "  KB attendu(s) pour ce systeme : $($OsRow.Kb -join ' ou ') -- trouve(s) : $(if ($kbFound) { $kbFound -join ', ' } else { 'aucun' })" }

$NetVulnerable = $false
$checked = 0
foreach ($fw in 'Framework64','Framework') {
  foreach ($rt in 'v4.0.30319','v2.0.50727') {
    $dll = Join-Path $env:windir "Microsoft.NET\$fw\$rt\System.Web.dll"
    $v = Get-FileVer $dll
    if (-not $v) { continue }
    $checked++
    $ctx = "System.Web.dll $fw\$rt ($v)"
    if ($Is2012) {
      $Vuln++; $NetVulnerable = $true; $Findings += "$ctx -- Server 2012/2012 R2 sans correctif"
      Write-Host "  [VULNERABLE] $ctx : Windows Server 2012/2012 R2 -- AUCUN correctif publie par Microsoft"
      Write-Host "      (systeme absent du tableau officiel MSRC). A ESCALADER : mitigation + isolement, voir README."
      continue
    }
    if ($rt -eq 'v4.0.30319') { $st = Get-Net4Status $v }
    else {
      if (-not $OsRow) { $st = 'unk' } elseif ($v.Revision -ge $OsRow.Fix35) { $st = 'ok' } else { $st = 'vuln' }
    }
    # Croisement fichier <-> KB : un KB installe mais un fichier non remplace = redemarrage manquant
    if ($st -eq 'vuln' -and $kbFound) {
      $Unk++; $Findings += "$ctx -- KB present mais fichier non remplace"
      Write-Host "  [A VERIFIER] $ctx : KB $($kbFound -join ',') installe mais fichier encore en version vulnerable"
      Write-Host "      -> redemarrage probablement manquant. Redemarrer puis relancer ce script."
      continue
    }
    switch ($st) {
      'ok' {
        if ($RebootPending) {
          $Unk++; $Findings += "$ctx -- redemarrage en attente"
          Write-Host "  [A VERIFIER] $ctx : version corrigee sur disque MAIS redemarrage en attente -- w3wp.exe peut"
          Write-Host "      encore executer l'ancien code. Redemarrer puis relancer ce script."
        } else { $Ok++; Write-Host "  [CORRIGE] $ctx" }
      }
      'vuln' { $Vuln++; $NetVulnerable = $true; $Findings += "$ctx -- non corrige"
               Write-Host "  [VULNERABLE] $ctx : version anterieure au correctif du 08/12/2026" }
      default { $Unk++; $Findings += "$ctx -- version non reconnue"
                Write-Host "  [A VERIFIER] $ctx : version non reconnue, comparer a la main avec le tableau du README" }
    }
  }
}
if ($checked -eq 0) {
  if ($ndp4 -or ($ndp35 -and $ndp35.Install -eq 1)) {
    $Unk++; $Findings += ".NET present mais System.Web.dll introuvable"
    Write-Host "  [A VERIFIER] .NET Framework installe mais System.Web.dll introuvable aux emplacements standards"
  } else { $Nc++; Write-Host "  [NON CONCERNE] aucun .NET Framework ASP.NET (System.Web.dll) sur cette machine" }
}

# ---------------------------------------------------------------- 3. HTTP.sys (IIS2Bleed)
Section "3. HTTP.sys (CVE-2026-145705 -- IIS2Bleed, mise a jour cumulative Windows)"
if ($HttpSysFix.ContainsKey($Build)) {
  $hp = @($HttpSysHotpatch[$Build] | Where-Object { $_ -and $Hotfixes -contains $_ })
  if ($Ubr -ge $HttpSysFix[$Build] -or $hp) { $Ok++; Write-Host "  [CORRIGE] build $Build.$Ubr (>= $Build.$($HttpSysFix[$Build]) ou hotpatch $($hp -join ','))" }
  else { $Vuln++; $Findings += "HTTP.sys build $Build.$Ubr"
         Write-Host "  [VULNERABLE] build $Build.$Ubr < $Build.$($HttpSysFix[$Build]) -- installer la mise a jour cumulative de decembre 2026" }
} else {
  Write-Host "  [INFO] build $Build absent du tableau MSRC de CVE-2026-145705 (non liste = non affecte selon Microsoft, ou hors support)"
}

# ---------------------------------------------------------------- 4. Exposition
Section "4. Exposition (IIS + ASP.NET)"
$w3 = Get-Service W3SVC -ErrorAction SilentlyContinue
$AhcPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
$Sites = @()
if (-not $w3) {
  Write-Host "  [INFO] IIS (W3SVC) non installe : faille non exploitable a distance en l'etat (corriger quand meme)."
} else {
  Write-Host "  [INFO] IIS W3SVC : $($w3.Status) / demarrage $($w3.StartType)"
  if (Test-Path $AhcPath) {
    try {
      [xml]$ahc = Get-Content -LiteralPath $AhcPath -Raw
      foreach ($s in $ahc.configuration.'system.applicationHost'.sites.site) {
        $b = @($s.bindings.binding | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" }) -join ', '
        $root = ($s.application | Where-Object { $_.path -eq '/' }).virtualDirectory | Where-Object { $_.path -eq '/' }
        $phys = [Environment]::ExpandEnvironmentVariables([string]$root.physicalPath)
        $Sites += [pscustomobject]@{ Name=$s.name; Bindings=$b; Path=$phys }
        Write-Host "      site '$($s.name)' -> $phys [$b]"
      }
      $isapi = @($ahc.configuration.'system.webServer'.isapiFilters.filter | Where-Object { $_.name -like 'ASP.Net*' })
      if ($isapi) { Write-Host "  [INFO] filtre ISAPI ASP.NET enregistre (sessions cookieless traitees par defaut)" }
    } catch { Write-Host "  [!] applicationHost.config illisible : $($_.Exception.Message)" }
  }
  $apps = @()
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer') { $apps += 'Exchange (OWA/ECP)' }
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0\WSS') { $apps += 'SharePoint' }
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Update Services\Server\Setup') { $apps += 'WSUS' }
  if (Test-Path (Join-Path $env:windir 'Web\RDWeb')) { $apps += 'RD Web Access' }
  if (Test-Path 'HKLM:\SOFTWARE\Veeam\Veeam Backup Reporting') { $apps += 'Veeam Enterprise Manager' }
  if ($apps) { Write-Host "  [INFO] applications ASP.NET connues detectees (ciblees activement) : $($apps -join ', ')" }
  if ($NetVulnerable -and $w3.Status -eq 'Running') { Write-Host "  [!] .NET vulnerable ET IIS actif : EXPOSITION REELLE -- priorite maximale" }
}
$mitig = $false
foreach ($fw in 'Framework64','Framework') {
  $ac = Join-Path $env:windir "Microsoft.NET\$fw\v4.0.30319\Aspnet.config"
  if ((Test-Path $ac) -and (Select-String -LiteralPath $ac -Pattern 'UseLegacyPathHandling=false' -SimpleMatch -Quiet)) { $mitig = $true }
}
Write-Host "  [INFO] mitigation temporaire UseLegacyPathHandling=false dans Aspnet.config : $(if ($mitig) { 'PRESENTE' } else { 'absente' })"

# ---------------------------------------------------------------- 5. Indices de compromission
Section "5. Indices de compromission connus (depuis $($Since.ToString('yyyy-MM-dd')))"
if ($SkipIocScan) { Write-Host "  non verifies (-SkipIocScan)" }
else {
  # Fichiers connus (Huntress, Acronis, Rapid7, Talos -- decembre 2026)
  $paths = @("$env:windir\Temp\o_*.txt", "$env:windir\Temp\KB*.tmp", "$env:ProgramData\winsvc.exe", "$env:ProgramData\netsvc",
             "$env:windir\Temp\EdgeComponentStaging")
  Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    $paths += (Join-Path $_.FullName 'AppData\Local\Temp\EdgeComponentStaging')
    $paths += (Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\MicrosoftEdgeUpdate.cmd')
    $paths += (Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\WinComponent.lnk')
  }
  foreach ($p in $paths) { Get-Item -Path $p -Force -ErrorAction SilentlyContinue | ForEach-Object { Add-Ioc "fichier connu : $($_.FullName) ($($_.LastWriteTime))" } }

  # Webshells : .aspx/.ashx recents dans les racines web + aspnet_client ; noms _vti_<hex>.aspx
  $webRoots = @($Sites | ForEach-Object { $_.Path } | Where-Object { $_ -and (Test-Path $_) }) + @("$env:SystemDrive\inetpub") | Sort-Object -Unique
  foreach ($r in $webRoots) {
    Get-ChildItem -LiteralPath $r -Recurse -Force -File -Include *.aspx,*.ashx,*.asmx,*.asp,*.config -ErrorAction SilentlyContinue |
      Where-Object { $_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since -or $_.Name -match '^_vti_[0-9a-f]{6}\.aspx$' } |
      ForEach-Object { Add-Ioc "fichier web cree/modifie recemment : $($_.FullName) ($($_.LastWriteTime))" }
  }
  # Taches planifiees / Run
  Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match '^(MicrosoftEdgeUpdateTask[0-9a-f]{4}|WinComponent|WinUpdate|WinWatchdog)$' } |
    ForEach-Object { Add-Ioc "tache planifiee connue : $($_.TaskPath)$($_.TaskName)" }
  foreach ($rk in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
    $p = Get-ItemProperty $rk -ErrorAction SilentlyContinue
    if ($p -and $p.PSObject.Properties.Name -contains 'WinComponent') { Add-Ioc "cle Run 'WinComponent' dans $rk" }
  }
  # Comptes locaux
  if ($HaveLocalU) {
    Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object {
      if ($_.Name -like 'svc_iis*') { Add-Ioc "compte local suspect : $($_.Name) (motif connu svc_iis*)" }
      elseif ($_.Enabled -and $_.PasswordLastSet -and $_.PasswordLastSet -ge $Since) { Write-Host "  [INFO] compte local '$($_.Name)' : mot de passe defini le $($_.PasswordLastSet) -- verifier qu'il est legitime" }
    }
  }
  # Exclusions Defender
  if ($HaveMp) {
    $mp = Get-MpPreference -ErrorAction SilentlyContinue
    foreach ($e in @($mp.ExclusionPath) + @($mp.ExclusionProcess)) {
      if (-not $e) { continue }
      if ($e -match 'ProgramData\\netsvc|winsvc|EdgeComponentStaging|\\Temp\b') { Add-Ioc "exclusion Defender suspecte : $e" }
      else { Write-Host "  [INFO] exclusion Defender : $e -- verifier qu'elle a ete posee par vous" }
    }
  }
  # Journaux IIS : motifs de requete d'exploitation (indicateurs publics)
  $logDir = "$env:SystemDrive\inetpub\logs\LogFiles"
  try { if ($ahc) { $d = $ahc.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory; if ($d) { $logDir = [Environment]::ExpandEnvironmentVariables($d) } } } catch {}
  if (Test-Path $logDir) {
    $logs = Get-ChildItem $logDir -Recurse -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since }
    $hits = $logs | Select-String -Pattern 'WinSxS', '%E2%80%9C', '%E2%80%A8', 'aspnet_webadmin', 'NEMESIIS', '/o_[A-Za-z0-9]{6}\.txt' -ErrorAction SilentlyContinue
    if ($hits) {
      $byFile = $hits | Group-Object Path
      foreach ($g in $byFile) { Add-Ioc "journal IIS $($g.Name) : $($g.Count) ligne(s) correspondant aux motifs d'exploitation NemesIIS" }
    } else { Write-Host "  [INFO] journaux IIS ($($logs.Count) fichier(s) depuis $($Since.ToString('yyyy-MM-dd'))) : aucun motif connu" }
  } else { Write-Host "  [INFO] dossier de journaux IIS introuvable ($logDir)" }
  # Processus enfants de w3wp actuellement en cours
  $w3pids = @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" -ErrorAction SilentlyContinue | ForEach-Object { $_.ProcessId })
  if ($w3pids) {
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $w3pids -contains $_.ParentProcessId -and $_.Name -match '^(cmd|powershell|pwsh|certutil|mshta|whoami|net1?|netstat|ipconfig|tasklist|rundll32|regsvr32|csc|vbc)\.exe$' } |
      ForEach-Object { Add-Ioc "processus $($_.Name) (PID $($_.ProcessId)) lance par w3wp.exe : $($_.CommandLine)" }
  }
  if ($Ioc -eq 0) { Write-Host "  aucun indice connu trouve (ne prouve PAS l'absence de compromission : voir README)" }
}

# ---------------------------------------------------------------- Bilan
Section "Bilan"
Write-Host "  vulnerables : $Vuln | a verifier : $Unk | corriges : $Ok | non concernes : $Nc | indices de compromission : $Ioc"
if ($Findings.Count -gt 0) { Write-Host "  a traiter : $($Findings -join '; ')" }
if ($Ioc -gt 0) {
  Write-Host "  >>> COMPROMISSION SUSPECTEE : NE RIEN NETTOYER avant d'avoir lance Export-NemesIISForensics.ps1 <<<"
  Write-Host "Confiance : COMPROMISSION SUSPECTEE (indices trouves)"; exit 2
}
if ($Vuln -gt 0) { Write-Host "Confiance : element vulnerable CONFIRME"; exit 2 }
if ($Unk -gt 0) { Write-Host "Confiance : INCOMPLETE (au moins un element a verifier a la main)"; exit 1 }
if (-not $IsAdmin) { Write-Host "Confiance : PARTIELLE (relancer en administrateur)"; exit 0 }
Write-Host "Confiance : COMPLETE"; exit 0
