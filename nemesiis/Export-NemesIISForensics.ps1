<#
.SYNOPSIS
  Export-NemesIISForensics.ps1 -- collecte forensique COMPLETE d'un serveur Windows/IIS
  suspecte compromis (NemesIIS / CVE-2026-142748, mais utilisable pour toute compromission IIS).

  But : figer et exporter TOUT ce qui permet de retracer ce que l'attaquant a fait APRES
  l'intrusion, AVANT de nettoyer : journaux d'evenements complets, journaux IIS, DLL compilees par
  ASP.NET (le code injecte s'y trouve), webshells, comptes et groupes, taches planifiees,
  services, pilotes (rootkit), modules IIS, DLL non signees chargees dans les processus
  (injection), persistance registre/WMI/BITS, exclusions Defender, connexions reseau, historique
  PowerShell, Prefetch. Un fichier 00-RESUME.txt liste en tete tout
  ce qui merite d'etre regarde en premier.

  NE MODIFIE PAS le systeme analyse : il lit, copie et ecrit uniquement dans le dossier de sortie.
  Aucun processus n'est arrete, aucun fichier n'est supprime, aucune exclusion n'est ajoutee.

.USAGE
  (PowerShell "Executer en tant qu'administrateur" -- obligatoire)
  .\Export-NemesIISForensics.ps1
  .\Export-NemesIISForensics.ps1 -OutputPath E:\IR -Since 2026-12-01
  .\Export-NemesIISForensics.ps1 -NoFileCopy               # inventaire + hash, sans copier les fichiers suspects

  -OutputPath : idealement un disque/partage EXTERNE au serveur (cle USB, partage de l'equipe IR),
                jamais la racine web. Defaut : racine du disque systeme. Le script y cree
                IR-<machine>-<date>-<aleatoire>\ avec des droits restreints a Administrateurs +
                SYSTEM (collecte\ + archive .zip).
  -Since      : debut de la fenetre d'analyse (defaut 2026-12-01, la faille est publique depuis le
                08/12/2026 et exploitee depuis le 09/12/2026). Les journaux d'evenements sont
                exportes EN ENTIER quoi qu'il arrive ; -Since sert aux filtres/resumes et a la
                selection des fichiers recents.

  Resultat : un dossier + une archive .zip et son SHA256 (a noter dans le ticket d'incident).
  Codes de sortie : 0 = collecte terminee, rien de suspect dans le resume | 2 = elements suspects
                    listes dans 00-RESUME.txt | 1 = collecte incomplete (pas admin, erreurs)
#>
[CmdletBinding()]
param(
  [string]$OutputPath,
  [datetime]$Since = '2026-12-01',
  [switch]$NoFileCopy,
  [int]$MaxCopySizeMB = 50
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$Start = Get-Date
$Host_ = $env:COMPUTERNAME
# Dossier racine protege (Administrateurs + SYSTEM uniquement) : il contiendra
# configurations ASP.NET, journaux Security, historiques -- jamais lisible ni manipulable par l'identite du pool IIS (= l'attaquant).
# Par defaut : directement a la racine du disque systeme (pas de dossier parent partage qu'un utilisateur local
# aurait pu creer a l'avance), avec un suffixe aleatoire (nom imprevisible).
$Rand = -join ((48..57) + (97..122) | Get-Random -Count 8 | ForEach-Object { [char]$_ })
$ParentDir = if ($OutputPath) { $OutputPath } else { "$env:SystemDrive\" }
$IrRoot = Join-Path $ParentDir "IR-$Host_-$($Start.ToString('yyyyMMdd-HHmmss'))-$Rand"
$OutputPath = Join-Path $IrRoot 'collecte'

if ($env:OS -ne 'Windows_NT') { Write-Host "[ERREUR] script reserve a Windows (collecte IIS/.NET Framework)."; exit 1 }
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) { Write-Host "[ERREUR] lancer PowerShell en tant qu'administrateur (journaux Security, modules de processus)."; exit 1 }

if (-not (Test-Path -LiteralPath $ParentDir)) { $null = New-Item -ItemType Directory -Path $ParentDir -Force }
if ((Get-Item -LiteralPath $ParentDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
  Write-Host "[ERREUR] $ParentDir est un lien (jonction/symlink) : collecte annulee. Choisir un autre -OutputPath."; exit 1
}
# Creation ATOMIQUE du dossier avec ses droits restreints (aucun instant ou il herite des droits de C:\,
# ou "Utilisateurs authentifies" peut modifier les sous-dossiers -- sinon un attaquant pourrait y glisser une jonction).
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {   # Administrateurs, SYSTEM (SID : independant de la langue)
  $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
  $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
if (Test-Path -LiteralPath $IrRoot) { Write-Host "[ERREUR] $IrRoot existe deja : collecte annulee."; exit 1 }
$AclOk = $false
try {
  $di = New-Object System.IO.DirectoryInfo($IrRoot)
  if ($PSVersionTable.PSEdition -eq 'Core') { [System.IO.FileSystemAclExtensions]::Create($di, $acl) } else { $di.Create($acl) }
  $AclOk = [bool](Get-Acl -LiteralPath $IrRoot -ErrorAction Stop).AreAccessRulesProtected
} catch {}
if (-not (Test-Path -LiteralPath $IrRoot)) { Write-Host "[ERREUR] impossible de creer $IrRoot : collecte annulee."; exit 1 }
if (-not $AclOk) {
  if ($IrRoot -like "$env:SystemDrive\*") {
    Write-Host "[ERREUR] impossible de creer $IrRoot avec des droits restreints -- collecte annulee pour ne pas exposer de secrets sur le serveur."
    exit 1
  }
  Write-Host "[ATTENTION] droits non restreints sur $IrRoot (support sans ACL, ex. cle FAT32/exFAT) : garder ce support sous controle et le retirer du serveur des la fin."
}
# Verification d'un dossier : pas un lien, proprietaire = Administrateurs, SYSTEM ou le compte qui lance le script
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Assert-SafeDir($path) {
  $it = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
  $own = if ($AclOk -and $it) { (Get-Acl -LiteralPath $path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value } else { $null }
  if (-not $it -or ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($AclOk -and $own -notin 'S-1-5-32-544', 'S-1-5-18', $me)) {
    Write-Host "[ERREUR] $path : absent, lien ou proprietaire inattendu ($own) -- collecte annulee."; exit 1
  }
}
Assert-SafeDir $IrRoot
# Sous-dossiers : crees SANS -Force (echec si deja presents), puis verifies un par un
function New-SafeDir($path) {
  try { $null = New-Item -ItemType Directory -Path $path -ErrorAction Stop } catch { Write-Host "[ERREUR] $path existait deja ou creation impossible -- collecte annulee."; exit 1 }
  Assert-SafeDir $path
}
New-SafeDir $OutputPath
$Dirs = 'evtx','events','iis','iis\logs','aspnet','web','persistence','accounts','processes','network','defender','drivers','files','files\copies','users','system','web\configs'
foreach ($d in $Dirs) { New-SafeDir (Join-Path $OutputPath $d) }

$Summary = New-Object System.Collections.Generic.List[string]
$Errors  = 0
function Log($m) { $l = "[$((Get-Date).ToString('HH:mm:ss'))] $m"; Write-Host $l; Add-Content -LiteralPath (Join-Path $OutputPath 'collecte.log') -Value $l -Encoding UTF8 }
function Flag($cat, $m) { $Summary.Add("[$cat] $m"); Log "  ! $cat : $m" }
function Out($rel) { Join-Path $OutputPath $rel }
function ConvertTo-SafeCsv { process { $o = [ordered]@{}; foreach ($p in $_.PSObject.Properties) { $v = $p.Value; if ($v -is [string] -and $v -match '^[=+\-@\t\r]') { $v = "'" + $v }; $o[$p.Name] = $v }; [pscustomobject]$o } }   # texte venant des journaux : pas de formule Excel
function Save-Csv($obj, $rel) { try { $obj | ConvertTo-SafeCsv | Export-Csv -LiteralPath (Out $rel) -NoTypeInformation -Encoding UTF8 } catch { $script:Errors++; Log "  erreur export $rel : $($_.Exception.Message)" } }
function Run-Step($name, [scriptblock]$sb) {
  Log "== $name"
  try { & $sb } catch { $script:Errors++; Log "  ERREUR dans '$name' : $($_.Exception.Message)" }
}
function Get-Sha256($path) {
  try { $fs = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite,Delete'); try { $h = [Security.Cryptography.SHA256]::Create().ComputeHash($fs) } finally { $fs.Dispose() }
        return ([BitConverter]::ToString($h) -replace '-', '') } catch { return '' }
}
# Copie d'un fichier .config avec les SECRETS MASQUES (machineKey, mots de passe des chaines de connexion) :
# la collecte doit montrer OU sont les secrets a faire tourner, jamais en emporter les valeurs.
function Save-MaskedConfig($src, $dst) {
  try {
    $t = [IO.File]::ReadAllText($src)
    $t = $t -replace '(?i)\b(validationKey|decryptionKey)\s*=\s*"[^"]*"', '$1="***MASQUE***"'
    $t = $t -replace '(?i)\b(password|pwd)\s*=\s*"[^"]*"', '$1="***MASQUE***"'
    $t = $t -replace '(?i)\b(password|pwd)\s*=\s*(?!["*])[^;"]+', '$1=***MASQUE***'
    [IO.File]::WriteAllText($dst, $t)
  } catch { Log "  config illisible : $src" }
}
$SigCache = @{}
function Get-Sig($path) {
  if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return [pscustomobject]@{ Status='Absent'; Signer=''; Sha256='' } }
  if ($SigCache.ContainsKey($path)) { return $SigCache[$path] }
  $s = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
  $h = (Get-Sha256 $path)
  $r = [pscustomobject]@{ Status = [string]$s.Status; Signer = $(if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '' }); Sha256 = $h }
  $SigCache[$path] = $r; return $r
}
function Test-MsSigned($sig) { $sig.Status -eq 'Valid' -and $sig.Signer -match 'O=Microsoft Corporation' }
function Resolve-ImagePath($raw) {
  if (-not $raw) { return $null }
  $p = [Environment]::ExpandEnvironmentVariables([string]$raw).Trim()
  $p = $p -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:windir -replace '^(?i)system32\\', "$env:windir\System32\"
  if ($p -match '^"([^"]+)"') { return $Matches[1] }
  if ($p -match '^(.+?\.(exe|dll|sys|cmd|bat|ps1))\b') { return $Matches[1] }
  return $p
}
$CopyIndex = New-Object System.Collections.Generic.List[object]
function Copy-Evidence($path, $reason) {
  if ($NoFileCopy) { return }
  try {
    $fi = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if ($fi.Length -gt $MaxCopySizeMB * 1MB) { Log "  copie ignoree (> $MaxCopySizeMB Mo) : $path"; return }
    $h = (Get-Sha256 $path)
    # Copie renommee en <sha256>.bin : evite toute execution accidentelle depuis le dossier de preuves
    $dst = Out "files\copies\$h.bin"
    if (-not (Test-Path $dst)) { Copy-Item -LiteralPath $path -Destination $dst -Force }
    $CopyIndex.Add([pscustomobject]@{ Sha256=$h; Original=$path; Size=$fi.Length; Created=$fi.CreationTimeUtc; Modified=$fi.LastWriteTimeUtc; Reason=$reason })
  } catch { Log "  copie impossible : $path ($($_.Exception.Message))" }
}

Log "Collecte forensique NemesIIS -- machine $Host_ -- fenetre depuis $($Since.ToString('yyyy-MM-dd')) -- sortie $OutputPath"
Log "Lance par $env:USERDOMAIN\$env:USERNAME, PowerShell $($PSVersionTable.PSVersion)"

# ============================================================== 1. Systeme
Run-Step "1. Informations systeme" {
  $os = Get-CimInstance Win32_OperatingSystem
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  [pscustomobject]@{
    Machine=$Host_; Domaine=(Get-CimInstance Win32_ComputerSystem).Domain; OS=$cv.ProductName; Build="$($cv.CurrentBuildNumber).$($cv.UBR)"
    DernierDemarrage=$os.LastBootUpTime; InstallationOS=$os.InstallDate; HeureCollecteUTC=(Get-Date).ToUniversalTime(); FuseauHoraire=[TimeZoneInfo]::Local.Id
    NetFx4=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Version
  } | Format-List | Out-File (Out 'system\systeme.txt') -Encoding UTF8
  Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn | Select-Object HotFixID, Description, InstalledOn, InstalledBy | ForEach-Object { $_ } | Export-Csv (Out 'system\correctifs.csv') -NoTypeInformation -Encoding UTF8
  foreach ($fw in 'Framework64','Framework') { foreach ($rt in 'v4.0.30319','v2.0.50727') {
    $f = "$env:windir\Microsoft.NET\$fw\$rt\System.Web.dll"
    if (Test-Path $f) { "$f : $((Get-Item $f).VersionInfo.FileVersion)" | Add-Content (Out 'system\systeme.txt') }
  } }
  Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object DisplayName | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation | Sort-Object InstallDate -Descending |
    Export-Csv (Out 'system\logiciels-installes.csv') -NoTypeInformation -Encoding UTF8
  Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -and $_.InstallDate -and $_.InstallDate -ge $Since.ToString('yyyyMMdd') } |
    ForEach-Object { Flag 'LOGICIEL' "installe depuis $($Since.ToString('yyyy-MM-dd')) : $($_.DisplayName) $($_.DisplayVersion) ($($_.InstallDate))" }
}

# ============================================================== 2. Journaux d'evenements (complets)
Run-Step "2. Export complet des journaux d'evenements (.evtx)" {
  $channels = @(
    'Security','System','Application','Setup','Windows PowerShell',
    'Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Sysmon/Operational',
    'Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-Windows Defender/Operational',
    'Microsoft-Windows-WMI-Activity/Operational','Microsoft-Windows-Bits-Client/Operational',
    'Microsoft-Windows-WinRM/Operational','Microsoft-Windows-CodeIntegrity/Operational',
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
    'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
    'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational',
    'Microsoft-Windows-SMBServer/Security','Microsoft-Windows-SMBClient/Security',
    'Microsoft-Windows-IIS-Configuration/Operational','Microsoft-Windows-IIS-Logging/Logs',
    'Microsoft-Windows-AppLocker/EXE and DLL','Microsoft-Windows-AppLocker/MSI and Script',
    'Microsoft-Windows-DNS-Client/Operational','Microsoft-Windows-Windows Firewall With Advanced Security/Firewall',
    'Microsoft-Windows-Shell-Core/Operational','Microsoft-Windows-Kernel-PnP/Configuration',
    'Microsoft-Windows-NTLM/Operational','Microsoft-Windows-LSA/Operational','Directory Service','DNS Server'
  )
  foreach ($c in $channels) {
    $exists = Get-WinEvent -ListLog $c -ErrorAction SilentlyContinue
    if (-not $exists) { continue }
    $file = Out ("evtx\" + ($c -replace '[\\/ ]', '_') + '.evtx')
    & wevtutil.exe epl "$c" "$file" 2>$null
    if ($LASTEXITCODE -eq 0) { Log "  $c -> $([math]::Round((Get-Item $file).Length/1MB,1)) Mo ($($exists.RecordCount) evenements, plus ancien conserve : $(try { (Get-WinEvent -LogName $c -MaxEvents 1 -Oldest -ErrorAction Stop).TimeCreated } catch { '?' }))" }
    else { $script:Errors++; Log "  echec export $c" }
  }
  # Journal efface = signal fort
  Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=1102 } -ErrorAction SilentlyContinue | ForEach-Object { Flag 'JOURNAL' "journal Security EFFACE le $($_.TimeCreated)" }
  Get-WinEvent -FilterHashtable @{ LogName='System'; Id=104 } -ErrorAction SilentlyContinue | ForEach-Object { Flag 'JOURNAL' "journal efface le $($_.TimeCreated) : $($_.Message -replace '\s+',' ')" }
  & auditpol.exe /get /category:* > (Out 'evtx\politique-audit.txt') 2>&1
  $pa = Get-Content (Out 'evtx\politique-audit.txt') -Raw
  if ($pa -notmatch 'Process Creation\s+Success|Cr.ation du processus\s+Succ') { Flag 'AUDIT' "l'audit 'Creation de processus' (4688) n'etait PAS actif : l'historique des commandes lancees par w3wp sera partiel -- s'appuyer sur IIS, Temporary ASP.NET Files, Prefetch et Defender" }
}

# ============================================================== 3. Evenements cles filtres (lisibles en CSV)
Run-Step "3. Evenements cles depuis $($Since.ToString('yyyy-MM-dd')) (CSV lisibles)" {
  $wanted = @(
    @{ Log='Security'; Ids=4720,4722,4724,4725,4726,4738,4781; Name='comptes-crees-modifies' },
    @{ Log='Security'; Ids=4728,4732,4756,4729,4733,4757; Name='ajouts-groupes' },
    @{ Log='Security'; Ids=4698,4699,4700,4702; Name='taches-planifiees' },
    @{ Log='Security'; Ids=4697; Name='services-installes-security' },
    @{ Log='System'; Ids=7045,7040; Name='services-installes-system' },
    @{ Log='Security'; Ids=4688; Name='processus-crees'; Max=200000 },
    @{ Log='Security'; Ids=4624,4625,4648,4672; Name='ouvertures-session'; Max=200000 },
    @{ Log='Security'; Ids=4663,4657,4719,4907,4946,4947,4950; Name='acces-objets-politique-pare-feu' },
    @{ Log='Microsoft-Windows-PowerShell/Operational'; Ids=4104,4103; Name='powershell-scriptblocks' },
    @{ Log='Windows PowerShell'; Ids=400,403,600,800; Name='powershell-classique' },
    @{ Log='Microsoft-Windows-Windows Defender/Operational'; Ids=1006,1007,1008,1009,1015,1116,1117,1118,1119,5001,5004,5007,5010,5012,5013; Name='defender' },
    @{ Log='Microsoft-Windows-Sysmon/Operational'; Ids=1,3,6,7,8,10,11,12,13,22,25; Name='sysmon'; Max=300000 },
    @{ Log='Microsoft-Windows-TaskScheduler/Operational'; Ids=106,140,141,200,201; Name='taskscheduler' },
    @{ Log='Microsoft-Windows-WMI-Activity/Operational'; Ids=5857,5858,5859,5860,5861; Name='wmi' },
    @{ Log='Microsoft-Windows-Bits-Client/Operational'; Ids=3,59,60; Name='bits' },
    @{ Log='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Ids=21,22,24,25; Name='rdp-sessions' },
    @{ Log='Microsoft-Windows-CodeIntegrity/Operational'; Ids=3001,3002,3004,3010,3023,3033,3077,3089; Name='codeintegrity-pilotes' },
    @{ Log='Application'; Ids=1309,1310,1325; Name='aspnet-erreurs' }
  )
  foreach ($w in $wanted) {
    $max = if ($w.Max) { $w.Max } else { 100000 }
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName=$w.Log; Id=$w.Ids; StartTime=$Since } -MaxEvents $max -ErrorAction SilentlyContinue)
    if (-not $ev) { continue }
    $rows = foreach ($e in $ev) {
      $x = [xml]$e.ToXml(); $d = @{}
      foreach ($n in $x.Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = $n.'#text' } }
      [pscustomobject]@{ TimeCreated=$e.TimeCreated; Id=$e.Id; Provider=$e.ProviderName; Machine=$e.MachineName
        Data = (($d.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' | ')
        Message = ($e.Message -replace '\s+', ' ') }
    }
    Save-Csv $rows "events\$($w.Name).csv"
    Log "  $($w.Name) : $($ev.Count) evenement(s)"
  }
  # Signaux immediats
  Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4720; StartTime=$Since } -ErrorAction SilentlyContinue | ForEach-Object {
    $x = [xml]$_.ToXml(); $u = ($x.Event.EventData.Data | Where-Object Name -eq 'TargetUserName').'#text'; $by = ($x.Event.EventData.Data | Where-Object Name -eq 'SubjectUserName').'#text'
    Flag 'COMPTE' "compte CREE le $($_.TimeCreated) : '$u' (par '$by')" }
  Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4732,4728,4756; StartTime=$Since } -ErrorAction SilentlyContinue | ForEach-Object {
    $x = [xml]$_.ToXml(); $g = ($x.Event.EventData.Data | Where-Object Name -eq 'TargetUserName').'#text'; $m = ($x.Event.EventData.Data | Where-Object Name -eq 'MemberSid').'#text'
    Flag 'GROUPE' "ajout au groupe '$g' le $($_.TimeCreated) : SID $m" }
  Get-WinEvent -FilterHashtable @{ LogName='System'; Id=7045; StartTime=$Since } -ErrorAction SilentlyContinue | ForEach-Object {
    Flag 'SERVICE' "service INSTALLE le $($_.TimeCreated) : $(($_.Message -replace '\s+',' ').Substring(0, [Math]::Min(250, ($_.Message -replace '\s+',' ').Length)))" }
  Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4698; StartTime=$Since } -ErrorAction SilentlyContinue | ForEach-Object {
    $x = [xml]$_.ToXml(); $t = ($x.Event.EventData.Data | Where-Object Name -eq 'TaskName').'#text'
    Flag 'TACHE' "tache planifiee CREEE le $($_.TimeCreated) : $t" }
  Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Windows Defender/Operational'; Id=5007,5001; StartTime=$Since } -ErrorAction SilentlyContinue | ForEach-Object {
    Flag 'DEFENDER' "configuration Defender modifiee le $($_.TimeCreated) : $(($_.Message -replace '\s+',' ').Substring(0, [Math]::Min(300, ($_.Message -replace '\s+',' ').Length)))" }
  Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117; StartTime=$Since } -ErrorAction SilentlyContinue | ForEach-Object {
    Flag 'DEFENDER' "detection le $($_.TimeCreated) : $(($_.Message -replace '\s+',' ').Substring(0, [Math]::Min(300, ($_.Message -replace '\s+',' ').Length)))" }
  # Processus enfants de w3wp (4688 si audite, Sysmon 1 si present)
  Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4688; StartTime=$Since } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'w3wp\.exe' } | ForEach-Object {
    $x = [xml]$_.ToXml(); $p = ($x.Event.EventData.Data | Where-Object Name -eq 'ParentProcessName').'#text'
    if ($p -match 'w3wp\.exe$') { $cmd = ($x.Event.EventData.Data | Where-Object Name -eq 'CommandLine').'#text'; $np = ($x.Event.EventData.Data | Where-Object Name -eq 'NewProcessName').'#text'
      Flag 'W3WP-ENFANT' "$($_.TimeCreated) : w3wp.exe -> $np $cmd" } }
  Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=$Since } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'ParentImage: .*w3wp\.exe' } | ForEach-Object {
    $img = if ($_.Message -match '(?m)^Image: (.+)$') { $Matches[1].Trim() } else { '?' }
    $cmd = if ($_.Message -match '(?m)^CommandLine: (.+)$') { $Matches[1].Trim() } else { '' }
    Flag 'W3WP-ENFANT' "$($_.TimeCreated) (Sysmon) : w3wp.exe -> $img $cmd" }
  Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=$Since } -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'machineKey|AutoGenKeys|NEMESIIS|DownloadString|DownloadFile|FromBase64String|Add-MpPreference|Invoke-ConPtyShell|IEX|-enc' } |
    Select-Object -First 200 | ForEach-Object { Flag 'POWERSHELL' "$($_.TimeCreated) : script suspect -> $(($_.Message -replace '\s+',' ').Substring(0, [Math]::Min(300, ($_.Message -replace '\s+',' ').Length)))" }
}

# ============================================================== 4. IIS
$Sites = @()
Run-Step "4. IIS : configuration, sites, modules, journaux" {
  $inetCfg = "$env:windir\System32\inetsrv\config"
  if (-not (Test-Path $inetCfg)) { Log "  IIS non installe"; return }
  Get-ChildItem "$inetCfg\*.config" -File -ErrorAction SilentlyContinue | ForEach-Object { Save-MaskedConfig $_.FullName (Out ("iis\" + $_.Name)) }
  if (Test-Path "$inetCfg\schema") { Get-ChildItem "$inetCfg\schema" -File | Select-Object Name, Length, LastWriteTime | Export-Csv (Out 'iis\schema-files.csv') -NoTypeInformation -Encoding UTF8 }
  Get-ChildItem "$env:SystemDrive\inetpub\history" -Directory -ErrorAction SilentlyContinue | Select-Object Name, CreationTime | Export-Csv (Out 'iis\historique-config.csv') -NoTypeInformation -Encoding UTF8
  [xml]$ahc = Get-Content "$inetCfg\applicationHost.config" -Raw
  $script:ahc = $ahc
  foreach ($s in $ahc.configuration.'system.applicationHost'.sites.site) {
    foreach ($a in $s.application) { foreach ($v in $a.virtualDirectory) {
      $phys = [Environment]::ExpandEnvironmentVariables([string]$v.physicalPath)
      $script:Sites += [pscustomobject]@{ Site=$s.name; Id=$s.id; App=$a.path; VDir=$v.path; Path=$phys; Pool=$a.applicationPool
        Bindings = (@($s.bindings.binding | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" }) -join ', ') }
    } }
  }
  Save-Csv $Sites 'iis\sites-applications.csv'
  @($ahc.configuration.'system.applicationHost'.applicationPools.add) | Select-Object name, managedRuntimeVersion, managedPipelineMode, @{n='identityType';e={$_.processModel.identityType}}, @{n='userName';e={$_.processModel.userName}} |
    Export-Csv (Out 'iis\pools.csv') -NoTypeInformation -Encoding UTF8
  # Modules natifs IIS (persistance connue : module IIS malveillant = backdoor dans chaque requete)
  $mods = foreach ($m in $ahc.configuration.'system.webServer'.globalModules.add) {
    $img = Resolve-ImagePath $m.image; $sig = Get-Sig $img
    if (-not (Test-MsSigned $sig)) { Flag 'MODULE-IIS' "module natif IIS NON signe Microsoft : $($m.name) -> $img ($($sig.Status) $($sig.Signer))"; Copy-Evidence $img 'module IIS non Microsoft' }
    [pscustomobject]@{ Name=$m.name; Image=$img; Signature=$sig.Status; Signer=$sig.Signer; Sha256=$sig.Sha256; Modified=$(if (Test-Path -LiteralPath $img) { (Get-Item -LiteralPath $img).LastWriteTime }) }
  }
  Save-Csv $mods 'iis\modules-natifs.csv'
  @($ahc.configuration.'system.webServer'.modules.add) | Select-Object name, type, preCondition | Export-Csv (Out 'iis\modules-manages.csv') -NoTypeInformation -Encoding UTF8
  @($ahc.configuration.'system.webServer'.isapiFilters.filter) | Select-Object name, path | Export-Csv (Out 'iis\isapi-filters.csv') -NoTypeInformation -Encoding UTF8
  & "$env:windir\System32\inetsrv\appcmd.exe" list config -section:system.webServer/handlers > (Out 'iis\handlers.txt') 2>&1
  # Journaux IIS + HTTPERR (copie integrale de la fenetre)
  $logDir = "$env:SystemDrive\inetpub\logs\LogFiles"
  $d = $ahc.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory
  if ($d) { $logDir = [Environment]::ExpandEnvironmentVariables($d) }
  $logDirs = @($logDir) + @($ahc.configuration.'system.applicationHost'.sites.site | ForEach-Object { $_.logFile.directory } | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) }) | Sort-Object -Unique
  foreach ($ld in $logDirs) {
    if (-not (Test-Path $ld)) { continue }
    Get-ChildItem $ld -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since.AddDays(-7) } | ForEach-Object {
      $rel = $_.FullName.Substring($ld.TrimEnd('\').Length).TrimStart('\'); $dst = Out ("iis\logs\" + ($ld -replace '[:\\]', '_') + '\' + $rel)
      $null = New-Item -ItemType Directory -Force -Path (Split-Path $dst); Copy-Item -LiteralPath $_.FullName -Destination $dst -Force }
    $oldest = Get-ChildItem $ld -Recurse -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -First 1
    if ($oldest) { Log "  journaux IIS $ld : plus ancien fichier conserve $($oldest.Name) ($($oldest.LastWriteTime))" }
  }
  $httperr = "$env:windir\System32\LogFiles\HTTPERR"
  if (Test-Path $httperr) { $null = New-Item -ItemType Directory -Force (Out 'iis\logs\HTTPERR'); Get-ChildItem $httperr -File | Where-Object { $_.LastWriteTime -ge $Since.AddDays(-7) } | Copy-Item -Destination (Out 'iis\logs\HTTPERR') -Force }
  # Recherche des motifs NemesIIS dans les journaux copies (indicateurs publics de detection)
  $hits = Get-ChildItem (Out 'iis\logs') -Recurse -File | Select-String -Pattern 'WinSxS','%E2%80%9C','%E2%80%9D','%E2%80%A8','%E2%80%A9','aspnet_webadmin','NEMESIIS','/o_[A-Za-z0-9]{6}\.txt','/_vti_[0-9a-f]{6}\.aspx','\(S\([^)]*\)\)' -ErrorAction SilentlyContinue
  if ($hits) {
    $hits | Select-Object Path, LineNumber, Line | ConvertTo-SafeCsv | Export-Csv (Out 'iis\requetes-suspectes.csv') -NoTypeInformation -Encoding UTF8
    $ips = $hits | ForEach-Object { ($_.Line -split ' ') } | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$|^[0-9a-f:]{6,}$' } | Group-Object | Sort-Object Count -Descending | Select-Object -First 30
    $first = ($hits | ForEach-Object { if ($_.Line -match '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)') { $Matches[1] } } | Sort-Object | Select-Object -First 1)
    Flag 'IIS' "$($hits.Count) requete(s) correspondant aux motifs NemesIIS -- premiere : $first (UTC) -- detail iis\requetes-suspectes.csv"
    foreach ($i in $ips) { Flag 'IIS-IP' "adresse presente dans les requetes suspectes : $($i.Name) ($($i.Count) occurrence(s))" }
  }
}

# ============================================================== 5. ASP.NET : DLL compilees, config, machineKey
Run-Step "5. ASP.NET : Temporary ASP.NET Files, configuration, machineKey" {
  $tmpRoots = Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Directory -ErrorAction SilentlyContinue
  $rows = foreach ($t in $tmpRoots) {
    Get-ChildItem $t.FullName -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
      $recent = ($_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since)
      if ($recent -and $_.Extension -in '.dll','.cs','.vb','.cmdline','.out','.err','.compiled','.tmp') { Copy-Evidence $_.FullName 'Temporary ASP.NET Files recent (code compile a la volee)' }
      [pscustomobject]@{ Path=$_.FullName; Size=$_.Length; Created=$_.CreationTime; Modified=$_.LastWriteTime; Recent=$recent
        Sha256 = $(if ($_.Extension -eq '.dll') { (Get-Sha256 $_.FullName) }) }
    }
  }
  Save-Csv $rows 'aspnet\temporary-aspnet-files.csv'
  $recentDll = @($rows | Where-Object { $_.Recent -and $_.Path -match '\.dll$' })
  if ($recentDll) { Flag 'ASPNET' "$($recentDll.Count) DLL compilee(s) par ASP.NET depuis $($Since.ToString('yyyy-MM-dd')) (code potentiellement injecte -- copies dans files\copies, a decompiler avec ILSpy/dnSpy)" }
  # Fichiers de compilation lies au fichier vise par l'exploit (default.aspx de aspnet_webadmin dans WinSxS)
  $wa = $rows | Where-Object { $_.Path -match 'webadmin|winsxs' -and $_.Recent }
  foreach ($r in $wa) { Flag 'ASPNET' "artefact de compilation lie a aspnet_webadmin/WinSxS : $($r.Path) ($($r.Created))" }
  foreach ($fw in Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v*" -Directory -ErrorAction SilentlyContinue) {
    foreach ($f in 'Config\machine.config','Config\web.config','Aspnet.config') {
      $src = Join-Path $fw.FullName $f
      if (Test-Path $src) { Save-MaskedConfig $src (Out ("aspnet\" + $fw.Parent.Name + '_' + $fw.Name + '_' + ($f -replace '\\','_'))) }
    }
  }
  # machineKey : on note seulement OU elles sont definies (valeurs masquees) -- a faire tourner dans tous les cas
  $mk = Get-ChildItem (Out 'aspnet'), (Out 'iis') -File -ErrorAction SilentlyContinue | Select-String -Pattern '<machineKey' -ErrorAction SilentlyContinue
  $mk | ForEach-Object { "$($_.Path) : " + ($_.Line -replace '(validationKey|decryptionKey)="[^"]*"', '$1="***MASQUE***"') } | Out-File (Out 'aspnet\machinekeys-emplacements.txt') -Encoding UTF8
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys') { "Cles auto-generees presentes : HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys (a regenerer)" | Add-Content (Out 'aspnet\machinekeys-emplacements.txt') }
}

# ============================================================== 6. Racines web : webshells et fichiers modifies
Run-Step "6. Racines web : fichiers crees/modifies, webshells" {
  $roots = @($Sites | ForEach-Object { $_.Path }) + @("$env:SystemDrive\inetpub", "$env:windir\Web\RDWeb") | Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique
  $exts = '.aspx','.ashx','.asmx','.asax','.ascx','.asp','.config','.dll','.cs','.vb','.svc','.cshtml','.vbhtml','.php','.jsp','.exe','.ps1','.bat','.cmd','.vbs','.js','.hta','.txt'
  $rows = foreach ($r in $roots) {
    Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
      $recent = ($_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since)
      $sus = $_.Name -match '^_vti_[0-9a-f]{6}\.aspx$|^o_[A-Za-z0-9]{6}\.txt$' -or ($recent -and $_.Extension -in $exts) -or
             ($_.Extension -in '.aspx','.ashx','.asmx' -and $_.DirectoryName -match '\\(aspnet_client|system_web|App_Start|Config)(\\|$)')
      if ($sus) {
        Flag 'WEB' "fichier suspect : $($_.FullName) (cree $($_.CreationTime), modifie $($_.LastWriteTime))"
        Copy-Evidence $_.FullName 'fichier web suspect (webshell potentiel)'
      }
      [pscustomobject]@{ Path=$_.FullName; Size=$_.Length; Created=$_.CreationTime; Modified=$_.LastWriteTime; Recent=$recent; Suspect=$sus }
    }
  }
  Save-Csv $rows 'web\inventaire-racines-web.csv'
  # web.config des sites (handlers/modules ajoutes par l'attaquant ; secrets masques)
  foreach ($r in $roots) { Get-ChildItem -LiteralPath $r -Recurse -File -Filter web.config -ErrorAction SilentlyContinue | ForEach-Object {
    Save-MaskedConfig $_.FullName (Out ("web\configs\" + (($_.FullName -replace '[:\\]', '_').TrimStart('_')))) } }
}

# ============================================================== 7. Comptes et groupes
Run-Step "7. Comptes locaux, groupes, profils, domaine" {
  if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
    $u = Get-LocalUser | Select-Object Name, Enabled, SID, PasswordLastSet, LastLogon, PasswordExpires, UserMayChangePassword, Description, PrincipalSource
    Save-Csv $u 'accounts\utilisateurs-locaux.csv'
    foreach ($x in $u) {
      if ($x.Name -like 'svc_iis*') { Flag 'COMPTE' "compte local au nom connu des attaquants : $($x.Name) (svc_iis*)" }
      elseif ($x.Enabled -and $x.PasswordLastSet -ge $Since) { Flag 'COMPTE' "compte local '$($x.Name)' : mot de passe defini le $($x.PasswordLastSet) (cree ou reinitialise pendant la fenetre)" }
    }
    $gm = foreach ($g in Get-LocalGroup) { Get-LocalGroupMember -Group $g.Name -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Group=$g.Name; Member=$_.Name; Type=$_.ObjectClass; Source=$_.PrincipalSource; SID=$_.SID } } }
    Save-Csv $gm 'accounts\membres-groupes.csv'
  }
  & net.exe user > (Out 'accounts\net-user.txt') 2>&1
  & net.exe localgroup Administrators > (Out 'accounts\net-localgroup-administrators.txt') 2>&1
  Get-CimInstance Win32_UserProfile | Select-Object LocalPath, SID, LastUseTime, Special, Loaded | Export-Csv (Out 'accounts\profils.csv') -NoTypeInformation -Encoding UTF8
  Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -ge $Since } | ForEach-Object { Flag 'COMPTE' "profil utilisateur CREE le $($_.CreationTime) : $($_.FullName)" }
  # Controleur de domaine : comptes/groupes AD modifies
  if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4 -and (Get-Module -ListAvailable ActiveDirectory)) {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $sinceAd = $Since
    $ad = Get-ADUser -Filter { whenCreated -ge $sinceAd -or whenChanged -ge $sinceAd } -Properties whenCreated, whenChanged, memberOf, adminCount -ErrorAction SilentlyContinue
    Save-Csv ($ad | Select-Object SamAccountName, Enabled, whenCreated, whenChanged, adminCount, @{n='memberOf';e={$_.memberOf -join ';'}}) 'accounts\ad-utilisateurs-modifies.csv'
    $ad | Where-Object { $_.whenCreated -ge $Since } | ForEach-Object { Flag 'AD' "compte AD CREE le $($_.whenCreated) : $($_.SamAccountName)" }
    foreach ($g in 'Domain Admins','Enterprise Admins','Administrators','Schema Admins','Group Policy Creator Owners') {
      Get-ADGroupMember $g -ErrorAction SilentlyContinue | Select-Object @{n='Group';e={$g}}, SamAccountName, objectClass | Export-Csv (Out 'accounts\ad-groupes-privilegies.csv') -Append -NoTypeInformation -Encoding UTF8
    }
    if (Get-Command Get-GPO -ErrorAction SilentlyContinue) { Get-GPO -All -ErrorAction SilentlyContinue | Where-Object { $_.ModificationTime -ge $Since } | ForEach-Object { Flag 'AD' "GPO modifiee le $($_.ModificationTime) : $($_.DisplayName)" } }
  }
}

# ============================================================== 8. Persistance
Run-Step "8. Persistance : taches, services, Run, WMI, BITS, IFEO, LSA, Winlogon" {
  # Taches planifiees (XML complet + resume)
  $null = New-Item -ItemType Directory -Force (Out 'persistence\taches-xml')
  $tasks = foreach ($t in Get-ScheduledTask -ErrorAction SilentlyContinue) {
    $safe = (($t.TaskPath + $t.TaskName) -replace '[\\/:*?"<>|]', '_').TrimStart('_')
    try { Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath | Out-File (Out "persistence\taches-xml\$safe.xml") -Encoding UTF8 } catch {}
    $acts = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; '
    $reg = $null; try { $reg = [datetime]$t.Date } catch {}
    $exe = Resolve-ImagePath (($t.Actions | Select-Object -First 1).Execute)
    if ($t.TaskName -match '^(MicrosoftEdgeUpdateTask[0-9a-f]{4}|WinComponent|WinUpdate|WinWatchdog)$') { Flag 'TACHE' "tache au nom connu des attaquants : $($t.TaskPath)$($t.TaskName) -> $acts" }
    elseif ($t.TaskPath -notlike '\Microsoft\*' -and ($acts -match '(?i)\\(Temp|ProgramData|Users\\Public|AppData)\\|powershell|cmd\.exe|mshta|rundll32|regsvr32|certutil|pythonw|wscript|cscript' -or ($reg -and $reg -ge $Since))) {
      Flag 'TACHE' "tache hors \Microsoft\ a verifier : $($t.TaskPath)$($t.TaskName) (enregistree $reg, compte $($t.Principal.UserId)) -> $acts" }
    [pscustomobject]@{ Path=$t.TaskPath; Name=$t.TaskName; State=$t.State; Author=$t.Author; Date=$t.Date; RunAs=$t.Principal.UserId; Actions=$acts; Triggers=(($t.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ',') }
  }
  Save-Csv $tasks 'persistence\taches-planifiees.csv'
  # Services
  $svcs = foreach ($s in Get-CimInstance Win32_Service) {
    $img = Resolve-ImagePath $s.PathName; $sig = Get-Sig $img
    if ($img -and -not (Test-MsSigned $sig) -and ($img -match '(?i)\\(Temp|ProgramData|Users|PerfLogs|inetpub)\\' -or $sig.Status -ne 'Valid')) {
      Flag 'SERVICE' "service '$($s.Name)' ($($s.StartMode), $($s.State)) -> $img [signature : $($sig.Status) $($sig.Signer)]"; Copy-Evidence $img 'binaire de service suspect' }
    [pscustomobject]@{ Name=$s.Name; Display=$s.DisplayName; State=$s.State; StartMode=$s.StartMode; Account=$s.StartName; Path=$s.PathName; Image=$img; Signature=$sig.Status; Signer=$sig.Signer; Sha256=$sig.Sha256 }
  }
  Save-Csv $svcs 'persistence\services.csv'
  # Cles d'autodemarrage (HKLM + chaque ruche utilisateur chargee)
  $autoruns = New-Object System.Collections.Generic.List[object]
  $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon','HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager',
            'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows',
            'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\*','HKLM:\SOFTWARE\Microsoft\NetSh','HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjectDelayLoad','HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC\Parameters')
  Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '_Classes$' } | ForEach-Object {
    $keys += "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run"; $keys += "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    $keys += "Registry::$($_.Name)\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"; $keys += "Registry::$($_.Name)\Environment" }
  foreach ($k in $keys) {
    Get-Item -Path $k -ErrorAction SilentlyContinue | ForEach-Object {
      $item = $_
      foreach ($v in $item.GetValueNames()) { $autoruns.Add([pscustomobject]@{ Key=$item.Name; Value=$v; Data=(@($item.GetValue($v, $null, 'DoNotExpandEnvironmentNames')) -join ' ') }) }
    }
  }
  Save-Csv $autoruns 'persistence\registre-autodemarrage.csv'
  foreach ($a in $autoruns) {
    if ($a.Key -match '\\Run(Once)?$' -and ($a.Value -eq 'WinComponent' -or $a.Data -match '(?i)\\(Temp|ProgramData|Users\\Public)\\|powershell|mshta|pythonw|rundll32|regsvr32|wscript')) { Flag 'RUN' "$($a.Key) : $($a.Value) = $($a.Data)" }
    if ($a.Key -match 'Winlogon$' -and $a.Value -in 'Shell','Userinit' -and $a.Data -notmatch '^(explorer\.exe|C:\\Windows\\system32\\userinit\.exe,?)$') { Flag 'WINLOGON' "$($a.Value) modifie : $($a.Data)" }
    if ($a.Value -eq 'AppInit_DLLs' -and $a.Data.Trim()) { Flag 'APPINIT' "AppInit_DLLs = $($a.Data)" }
    if ($a.Key -match '\\Lsa$' -and $a.Value -in 'Security Packages','Authentication Packages','Notification Packages') { Log "  LSA $($a.Value) = $($a.Data)" }
    if ($a.Key -match '\\Environment$' -and $a.Value -match 'COR_PROFILER|COR_ENABLE_PROFILING|UserInitMprLogonScript') { Flag 'ENV' "$($a.Key) : $($a.Value) = $($a.Data)" }
  }
  # Variables d'environnement machine dangereuses (injection de profilers .NET dans w3wp)
  foreach ($n in 'COR_PROFILER','COR_PROFILER_PATH','COR_ENABLE_PROFILING','COMPlus_ETWEnabled') {
    $v = [Environment]::GetEnvironmentVariable($n, 'Machine'); if ($v) { Flag 'ENV' "variable machine $n = $v (detournement possible du runtime .NET)" } }
  # IFEO (debugger / GlobalFlag / SilentProcessExit)
  $ifeo = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath; if ($p.Debugger -or $p.GlobalFlag -or $p.VerifierDlls) { [pscustomobject]@{ Image=$_.PSChildName; Debugger=$p.Debugger; GlobalFlag=$p.GlobalFlag; VerifierDlls=$p.VerifierDlls } } }
  Save-Csv $ifeo 'persistence\ifeo.csv'
  foreach ($i in $ifeo) { if ($i.Debugger -or $i.VerifierDlls) { Flag 'IFEO' "$($i.Image) : Debugger=$($i.Debugger) VerifierDlls=$($i.VerifierDlls)" } }
  # Dossiers Demarrage
  $startup = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") + @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
  $st = foreach ($d in $startup) { Get-ChildItem $d -File -Force -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini' | ForEach-Object { Flag 'DEMARRAGE' "$($_.FullName) ($($_.LastWriteTime))"; Copy-Evidence $_.FullName 'dossier Demarrage'; [pscustomobject]@{ Path=$_.FullName; Modified=$_.LastWriteTime } } }
  Save-Csv $st 'persistence\dossiers-demarrage.csv'
  # WMI (abonnements permanents)
  foreach ($cls in '__EventFilter','__EventConsumer','__FilterToConsumerBinding') {
    $o = Get-CimInstance -Namespace root\subscription -ClassName $cls -ErrorAction SilentlyContinue
    if ($o) { $o | Select-Object * -ExcludeProperty Cim* | ConvertTo-SafeCsv | Export-Csv (Out "persistence\wmi-$cls.csv") -NoTypeInformation -Encoding UTF8 }
    if ($cls -eq '__EventConsumer') { $o | Where-Object { $_.Name -ne 'SCM Event Log Consumer' } | ForEach-Object { Flag 'WMI' "consommateur WMI permanent : $($_.Name) ($($_.CimClass.CimClassName)) $($_.CommandLineTemplate)$($_.ScriptText)" } }
  }
  # BITS
  if (Get-Command Get-BitsTransfer -ErrorAction SilentlyContinue) { Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue | Select-Object DisplayName, JobState, OwnerAccount, CreationTime, @{n='Files';e={($_.FileList | ForEach-Object { "$($_.RemoteName) -> $($_.LocalName)" }) -join ' ; '}} | ConvertTo-SafeCsv | Export-Csv (Out 'persistence\bits.csv') -NoTypeInformation -Encoding UTF8 }
  # netsh portproxy (pivot) et hosts
  & netsh.exe interface portproxy show all > (Out 'persistence\netsh-portproxy.txt') 2>&1
  if ((Get-Content (Out 'persistence\netsh-portproxy.txt') -Raw) -match '\d+\.\d+\.\d+\.\d+') { Flag 'PIVOT' "redirections netsh portproxy configurees (voir persistence\netsh-portproxy.txt)" }
}

# ============================================================== 9. Processus, DLL chargees (injection)
Run-Step "9. Processus en cours et DLL chargees (injection)" {
  $procs = Get-CimInstance Win32_Process
  $byPid = @{}; foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
  $rows = foreach ($p in $procs) {
    $sig = Get-Sig $p.ExecutablePath; $parent = $byPid[[int]$p.ParentProcessId]
    if ($parent -and $parent.Name -eq 'w3wp.exe' -and $p.Name -notin 'conhost.exe','WerFault.exe') { Flag 'W3WP-ENFANT' "en cours : w3wp.exe (PID $($parent.ProcessId)) -> $($p.Name) PID $($p.ProcessId) : $($p.CommandLine)" }
    if ($p.ExecutablePath -match '(?i)\\(Temp|ProgramData|Users\\Public|PerfLogs|AppData)\\' -and -not (Test-MsSigned $sig)) { Flag 'PROCESSUS' "processus depuis un dossier inhabituel : $($p.ExecutablePath) PID $($p.ProcessId) [$($sig.Status)]"; Copy-Evidence $p.ExecutablePath 'processus en cours depuis dossier inhabituel' }
    if ($p.Name -eq 'svchost.exe' -and $p.ExecutablePath -match '(?i)SysWOW64') { Flag 'INJECTION' "svchost.exe 32 bits (SysWOW64) PID $($p.ProcessId) : $($p.CommandLine) -- motif Cobalt Strike observe (svchost -k wksvc x86)" }
    if ($p.Name -eq 'WerFault.exe' -and $parent -and $parent.Name -notin 'svchost.exe','WerFault.exe' -and ((Get-Date) - $p.CreationDate).TotalMinutes -gt 30) { Flag 'INJECTION' "WerFault.exe qui tourne depuis $([int]((Get-Date) - $p.CreationDate).TotalHours) h (PID $($p.ProcessId), parent $($parent.Name)) -- motif Cobalt Strike observe" }
    if ($p.Name -match '^(xmrig|nm-helper|netsvc|winsvc|FinalNimAgent|GodPotato|PrintSpoofer|mimikatz)' ) { Flag 'MALWARE' "processus au nom connu : $($p.Name) PID $($p.ProcessId) $($p.ExecutablePath)" }
    if ($p.Name -eq 'pythonw.exe' -and $p.ExecutablePath -match 'EdgeComponentStaging') { Flag 'MALWARE' "porte derobee Python connue : $($p.ExecutablePath) $($p.CommandLine)" }
    [pscustomobject]@{ PID=$p.ProcessId; PPID=$p.ParentProcessId; Parent=$(if ($parent) { $parent.Name }); Name=$p.Name; Path=$p.ExecutablePath; CommandLine=$p.CommandLine
      Created=$p.CreationDate; Owner=$(try { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop; "$($o.Domain)\$($o.User)" } catch { '' }); Signature=$sig.Status; Signer=$sig.Signer; Sha256=$sig.Sha256 }
  }
  Save-Csv $rows 'processes\processus.csv'
  # DLL chargees : toutes, avec signature ; flag des DLL non signees dans les processus sensibles
  $sensitive = 'w3wp','lsass','svchost','WerFault','explorer','winlogon','services','spoolsv','sqlservr','MSExchange*','inetinfo'
  $mods = New-Object System.Collections.Generic.List[object]
  foreach ($pr in Get-Process -ErrorAction SilentlyContinue) {
    $ml = $null; try { $ml = $pr.Modules } catch { continue }
    foreach ($m in $ml) {
      $isSens = [bool]($sensitive | Where-Object { $pr.ProcessName -like $_ })
      $sig = $null
      if ($isSens -or $m.FileName -match '(?i)\\(Temp|ProgramData|Users|PerfLogs|inetpub)\\') { $sig = Get-Sig $m.FileName }
      if ($sig -and $sig.Status -ne 'Valid' -and $m.FileName -notmatch '(?i)\\Temporary ASP\.NET Files\\|\\assembly\\NativeImages_|\\Microsoft\.NET\\') {
        Flag 'DLL' "DLL non signee chargee dans $($pr.ProcessName) (PID $($pr.Id)) : $($m.FileName)"; Copy-Evidence $m.FileName "DLL non signee chargee dans $($pr.ProcessName)" }
      $mods.Add([pscustomobject]@{ PID=$pr.Id; Process=$pr.ProcessName; Module=$m.ModuleName; Path=$m.FileName; Signature=$(if ($sig) { $sig.Status }); Signer=$(if ($sig) { $sig.Signer }); Sha256=$(if ($sig) { $sig.Sha256 }) })
    }
  }
  Save-Csv $mods 'processes\dll-chargees.csv'
  # Assemblies .NET chargees dans w3wp depuis Temporary ASP.NET Files recentes
  $mods | Where-Object { $_.Process -eq 'w3wp' -and $_.Path -match 'Temporary ASP\.NET Files' } | ForEach-Object {
    $fi = Get-Item -LiteralPath $_.Path -ErrorAction SilentlyContinue
    if ($fi -and $fi.CreationTime -ge $Since) { Flag 'DLL' "assembly compilee recente chargee dans w3wp (PID $($_.PID)) : $($_.Path) ($($fi.CreationTime))" } }
}

# ============================================================== 10. Pilotes (rootkit)
Run-Step "10. Pilotes noyau (rootkit)" {
  $drv = foreach ($d in Get-CimInstance Win32_SystemDriver) {
    $img = Resolve-ImagePath $d.PathName; $sig = Get-Sig $img
    $fi = if ($img -and (Test-Path -LiteralPath $img)) { Get-Item -LiteralPath $img -Force }
    if ($img -and $sig.Status -ne 'Valid') { Flag 'PILOTE' "pilote NON signe/invalide : $($d.Name) ($($d.State)) -> $img [$($sig.Status)]"; Copy-Evidence $img 'pilote non signe' }
    elseif ($fi -and $fi.CreationTime -ge $Since -and -not (Test-MsSigned $sig)) { Flag 'PILOTE' "pilote tiers installe recemment : $($d.Name) -> $img ($($fi.CreationTime), $($sig.Signer))"; Copy-Evidence $img 'pilote tiers recent' }
    [pscustomobject]@{ Name=$d.Name; Display=$d.DisplayName; State=$d.State; StartMode=$d.StartMode; Image=$img; Created=$(if ($fi) { $fi.CreationTime }); Signature=$sig.Status; Signer=$sig.Signer; Sha256=$sig.Sha256 }
  }
  Save-Csv $drv 'drivers\pilotes.csv'
  & driverquery.exe /v /fo csv > (Out 'drivers\driverquery.csv') 2>&1
  # Pilotes presents dans System32\drivers mais pas declares comme service (charges manuellement ou residus)
  $known = @($drv | ForEach-Object { $_.Image }) -replace '^.*\\', ''
  Get-ChildItem "$env:windir\System32\drivers" -Filter *.sys -File -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -ge $Since -and $known -notcontains $_.Name } |
    ForEach-Object { Flag 'PILOTE' "fichier .sys recent non declare comme service : $($_.FullName) ($($_.CreationTime))"; Copy-Evidence $_.FullName 'pilote orphelin recent' }
  # Etat des protections noyau
  & bcdedit.exe /enum > (Out 'drivers\bcdedit.txt') 2>&1
  if ((Get-Content (Out 'drivers\bcdedit.txt') -Raw) -match '(?i)testsigning\s+Yes|nointegritychecks\s+Yes') { Flag 'PILOTE' "signature des pilotes DESACTIVEE (testsigning/nointegritychecks) -- voir drivers\bcdedit.txt" }
}

# ============================================================== 11. Reseau
Run-Step "11. Reseau : connexions, DNS, pare-feu, partages" {
  $procName = @{}; Get-Process | ForEach-Object { $procName[$_.Id] = $_.ProcessName }
  Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, @{n='Process';e={$procName[[int]$_.OwningProcess]}}, CreationTime | Export-Csv (Out 'network\tcp.csv') -NoTypeInformation -Encoding UTF8
  Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={$procName[[int]$_.OwningProcess]}} | Export-Csv (Out 'network\udp.csv') -NoTypeInformation -Encoding UTF8
  Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $procName[[int]$_.OwningProcess] -in 'w3wp','powershell','cmd','rundll32','regsvr32','pythonw','python','mshta','WerFault' -and $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0)' } |
    ForEach-Object { Flag 'RESEAU' "connexion sortante etablie par $($procName[[int]$_.OwningProcess]) (PID $($_.OwningProcess)) vers $($_.RemoteAddress):$($_.RemotePort)" }
  Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object Entry, Name, Data, TimeToLive | ConvertTo-SafeCsv | Export-Csv (Out 'network\cache-dns.csv') -NoTypeInformation -Encoding UTF8
  & ipconfig.exe /all > (Out 'network\ipconfig.txt') 2>&1
  & route.exe print > (Out 'network\routes.txt') 2>&1
  & arp.exe -a > (Out 'network\arp.txt') 2>&1
  & netsh.exe winhttp show proxy > (Out 'network\proxy.txt') 2>&1
  Copy-Item "$env:windir\System32\drivers\etc\hosts" (Out 'network\hosts.txt') -ErrorAction SilentlyContinue
  Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object Enabled -eq 'True' | Select-Object DisplayName, Direction, Action, Profile, Group, @{n='Program';e={($_ | Get-NetFirewallApplicationFilter).Program}}, @{n='LocalPort';e={($_ | Get-NetFirewallPortFilter).LocalPort}} |
    Export-Csv (Out 'network\pare-feu-regles.csv') -NoTypeInformation -Encoding UTF8
  Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name, Path, Description | Export-Csv (Out 'network\partages.csv') -NoTypeInformation -Encoding UTF8
  Get-SmbSession -ErrorAction SilentlyContinue | Export-Csv (Out 'network\sessions-smb.csv') -NoTypeInformation -Encoding UTF8
  & qwinsta.exe > (Out 'network\sessions-rdp.txt') 2>&1
}

# ============================================================== 12. Defender
Run-Step "12. Microsoft Defender : exclusions, detections, journaux" {
  if (-not (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) { Log "  Defender non disponible"; return }
  $mp = Get-MpPreference
  $mp | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension, ExclusionIpAddress, DisableRealtimeMonitoring, DisableBehaviorMonitoring, DisableIOAVProtection, DisableScriptScanning, MAPSReporting, SubmitSamplesConsent |
    Format-List | Out-File (Out 'defender\preferences.txt') -Encoding UTF8
  foreach ($e in @($mp.ExclusionPath) + @($mp.ExclusionProcess) + @($mp.ExclusionExtension)) { if ($e) { Flag 'DEFENDER' "exclusion presente : $e -- verifier qu'elle a ete posee par vous" } }
  if ($mp.DisableRealtimeMonitoring) { Flag 'DEFENDER' "protection en temps reel DESACTIVEE" }
  Get-MpComputerStatus | Format-List | Out-File (Out 'defender\etat.txt') -Encoding UTF8
  Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object InitialDetectionTime, ThreatID, ActionSuccess, ProcessName, DomainUser, @{n='Resources';e={$_.Resources -join ' ; '}} | Export-Csv (Out 'defender\detections.csv') -NoTypeInformation -Encoding UTF8
  $sup = "$env:ProgramData\Microsoft\Windows Defender\Support"
  if (Test-Path $sup) { Get-ChildItem $sup -File -Filter 'MPLog*' -ErrorAction SilentlyContinue | Copy-Item -Destination (Out 'defender') -Force }
}

# ============================================================== 13. Fichiers recents dans les dossiers a risque
Run-Step "13. Fichiers executables/scripts crees depuis $($Since.ToString('yyyy-MM-dd'))" {
  $dirs = @("$env:windir\Temp", "$env:ProgramData", "$env:SystemDrive\Users", "$env:SystemDrive\PerfLogs", "$env:SystemDrive\inetpub", "$env:windir\System32", "$env:windir\SysWOW64",
            "$env:windir\Tasks", "$env:windir\debug", "$env:SystemDrive\`$Recycle.Bin", "$env:windir\Microsoft.NET")
  $exts = '.exe','.dll','.sys','.ps1','.psm1','.bat','.cmd','.vbs','.js','.jse','.hta','.wsf','.scr','.aspx','.ashx','.py','.pyc','.jar','.lnk','.zip','.7z','.rar','.tmp','.txt','.config'
  $rows = foreach ($d in $dirs) {
    if (-not (Test-Path -LiteralPath $d)) { continue }
    $deep = $d -notmatch 'System32$|SysWOW64$'
    $items = if ($deep) { Get-ChildItem -LiteralPath $d -Recurse -File -Force -ErrorAction SilentlyContinue } else { Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue }
    foreach ($f in $items) {
      if (($f.CreationTime -lt $Since -and $f.LastWriteTime -lt $Since) -or $f.Extension -notin $exts) { continue }
      if ($f.FullName -match '(?i)\\(SoftwareDistribution|WinSxS\\Temp|Microsoft\\Windows Defender\\Definition Updates|Microsoft\\Windows Defender\\Scans|assembly\\NativeImages_)') { continue }
      $isBin = $f.Extension -in '.exe','.dll','.sys','.scr'
      $sig = if ($isBin) { Get-Sig $f.FullName } else { [pscustomobject]@{ Status='n/a'; Signer=''; Sha256=(Get-Sha256 $f.FullName) } }
      $risky = $f.FullName -match '(?i)\\Windows\\Temp\\|\\ProgramData\\[^\\]+\.(exe|dll)$|\\ProgramData\\netsvc|EdgeComponentStaging|\\Users\\Public\\|\\AppData\\Local\\Temp\\|\\PerfLogs\\|\\Recycle'
      if ($risky -and (-not $isBin -or -not (Test-MsSigned $sig)) -and $f.Extension -notin '.txt','.config','.tmp','.lnk' -or $f.Name -match '^o_[A-Za-z0-9]{6}\.txt$|^KB\d+\.tmp$|^(winsvc|netsvc|nm-helper|xmrig|GodPotato|PrintSpoofer|FinalNimAgent).*\.exe$') {
        Flag 'FICHIER' "$($f.FullName) (cree $($f.CreationTime)) [$($sig.Status) $($sig.Signer)]"; Copy-Evidence $f.FullName 'fichier recent dans dossier a risque' }
      [pscustomobject]@{ Path=$f.FullName; Size=$f.Length; Created=$f.CreationTime; Modified=$f.LastWriteTime; Signature=$sig.Status; Signer=$sig.Signer; Sha256=$sig.Sha256 }
    }
  }
  Save-Csv ($rows | Sort-Object Created) 'files\chronologie-fichiers-recents.csv'
}

# ============================================================== 14. Artefacts d'execution, historique
Run-Step "14. Historique PowerShell, Prefetch" {
  Get-ChildItem "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt" -Force -ErrorAction SilentlyContinue | ForEach-Object {
    $u = $_.FullName.Split('\')[2]; Copy-Item $_.FullName (Out "users\historique-powershell-$u.txt") -Force }
  foreach ($sp in "$env:windir\System32\config\systemprofile", "$env:windir\SysWOW64\config\systemprofile", "$env:windir\ServiceProfiles\NetworkService", "$env:windir\ServiceProfiles\LocalService") {
    $h = Join-Path $sp 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (Test-Path $h) { Copy-Item $h (Out ("users\historique-powershell-" + (Split-Path $sp -Leaf) + ".txt")) -Force; Flag 'POWERSHELL' "historique PowerShell d'un compte SYSTEME/service present : $h (commandes lancees par un service ou un attaquant)" }
  }
  if (Test-Path "$env:windir\Prefetch") { $null = New-Item -ItemType Directory -Force (Out 'system\prefetch'); Copy-Item "$env:windir\Prefetch\*.pf" (Out 'system\prefetch') -Force -ErrorAction SilentlyContinue
    Get-ChildItem "$env:windir\Prefetch" -Filter *.pf | Select-Object Name, CreationTime, LastWriteTime | Sort-Object LastWriteTime -Descending | Export-Csv (Out 'system\prefetch-liste.csv') -NoTypeInformation -Encoding UTF8 }
}

# ============================================================== 15. Resume, manifeste, archive
Log "== 15. Resume, manifeste d'integrite, archive"
Save-Csv $CopyIndex 'files\copies-index.csv'
$header = @(
  "RESUME DE COLLECTE -- NemesIIS (CVE-2026-142748)",
  "Machine        : $Host_",
  "Collecte       : $($Start.ToString('yyyy-MM-dd HH:mm:ss')) -> $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')) (heure locale, fuseau $([TimeZoneInfo]::Local.Id))",
  "Fenetre        : depuis $($Since.ToString('yyyy-MM-dd'))",
  "Erreurs        : $Errors (voir collecte.log)",
  "Fichiers copies: $($CopyIndex.Count) (files\copies\<sha256>.bin, index : files\copies-index.csv)",
  "",
  "LIRE D'ABORD : chaque ligne ci-dessous est un element a examiner, PAS une preuve. Croiser avec",
  "iis\requetes-suspectes.csv (heure d'entree), events\*.csv et files\chronologie-fichiers-recents.csv.",
  "Les heures des journaux IIS sont en UTC ; les autres en heure locale.",
  "",
  "ELEMENTS A EXAMINER ($($Summary.Count)) :"
)
$cats = $Summary | ForEach-Object { if ($_ -match '^\[([^\]]+)\]') { $Matches[1] } } | Group-Object | Sort-Object Count -Descending
$body = @(); foreach ($c in $cats) { $body += "  $($c.Name) : $($c.Count)" }
$body += ""; $body += ($Summary | Sort-Object)
if ($Summary.Count -eq 0) { $body = @("  aucun element suspect detecte automatiquement -- ne prouve pas l'absence de compromission (voir README).") }
($header + $body) | Out-File (Out '00-RESUME.txt') -Encoding UTF8

$manifest = Get-ChildItem $OutputPath -Recurse -File | Where-Object { $_.Name -ne 'MANIFEST-SHA256.csv' } | ForEach-Object {
  [pscustomobject]@{ File=$_.FullName.Substring($OutputPath.Length + 1); Size=$_.Length; Sha256=(Get-Sha256 $_.FullName) } }
$manifest | Export-Csv (Out 'MANIFEST-SHA256.csv') -NoTypeInformation -Encoding UTF8

$zip = Join-Path $IrRoot ((Split-Path $IrRoot -Leaf) + '.zip')   # dans le dossier protege
try {
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [System.IO.Compression.ZipFile]::CreateFromDirectory($OutputPath, $zip, [System.IO.Compression.CompressionLevel]::Optimal, $true)
  $zh = (Get-Sha256 $zip)
  "$zh  $(Split-Path $zip -Leaf)" | Out-File "$zip.sha256" -Encoding ASCII
  Log "Archive : $zip ($([math]::Round((Get-Item $zip).Length/1MB,1)) Mo) -- SHA256 $zh"
} catch { $Errors++; Log "  archive non creee : $($_.Exception.Message) (le dossier $OutputPath reste complet)" }

Write-Host ""
Write-Host "===== Termine : $($Summary.Count) element(s) a examiner, $Errors erreur(s) ====="
Write-Host "  Lire en premier : $(Out '00-RESUME.txt')"
Write-Host "  Copier l'archive HORS du serveur, noter le SHA256 dans le ticket, puis seulement ensuite nettoyer."
Write-Host "  Les fichiers copies peuvent etre detectes par l'antivirus du poste d'analyse : c'est attendu (ce sont des preuves)."
if ($Errors -gt 0 -and $Summary.Count -eq 0) { exit 1 }
if ($Summary.Count -gt 0) { exit 2 }
exit 0
