<#
  Rapport-NemesIIS.ps1
  RAPPORT GLOBAL NemesIIS (CVE-2026-142748) en une seule exécution :
    vérification (correctif, exposition) + contrôle (attaques réussies ou non) + triage (traces, persistance)
    + état de la protection (antivirus, journaux) + emplacement des clés ASP.NET + collecte des preuves si compromis
    + comparaison avec le passage précédent.
  LECTURE SEULE sur le système (écrit uniquement dans C:\ProgramData\IR-NemesIIS\, dossier réservé aux Administrateurs et à SYSTEM).
  Aucun secret n'est copié : les clés machineKey et mots de passe des fichiers .config sont masqués dans les preuves.

  Utilisation : PowerShell ISE en administrateur > Fichier > Ouvrir (ou Nouveau > coller > enregistrer en .ps1) > F5
                ou : powershell -ExecutionPolicy Bypass -File .\Rapport-NemesIIS.ps1   (PowerShell administrateur)
  Résultats  : C:\ProgramData\IR-NemesIIS\Rapport-<serveur>-<date>.html  (à envoyer au support)
               + .txt, + .csv des attaques, + .zip des preuves si le serveur est compromis
  Pour une collecte forensique complète (DLL injectées, pilotes, comptes, persistance détaillée) : Export-NemesIISForensics.ps1
#>

# ------------------------------------------------------------ Paramètres
$Since   = [datetime]'2026-12-01'   # début de la recherche (la faille est publique depuis le 08/12/2026)
$Collect = 'auto'                   # 'auto' = collecte des preuves si compromis ; $true = toujours ; $false = jamais
$outDir  = Join-Path $env:ProgramData 'IR-NemesIIS'

# ------------------------------------------------------------ Préparation
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "`n  Lancer PowerShell ISE en administrateur (clic droit > Exécuter en tant qu'administrateur).`n" -ForegroundColor Red; return
}

# Dossier de sortie réservé aux Administrateurs et à SYSTEM : il contient journaux, configurations et preuves que
# l'identité du pool IIS (donc l'attaquant) ne doit ni lire ni préparer à l'avance (sous ProgramData, les utilisateurs
# locaux peuvent créer des dossiers). Création en une seule opération avec ses droits, puis contrôle.
$me      = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$okSids  = @('S-1-5-32-544', 'S-1-5-18', $me)   # Administrateurs, SYSTEM, compte qui lance le script
if (-not (Test-Path -LiteralPath $outDir)) {
    $dacl = New-Object Security.AccessControl.DirectorySecurity
    $dacl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {
        $dacl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    try { (New-Object IO.DirectoryInfo $outDir).Create($dacl) }
    catch { Write-Host "`n  Impossible de créer $outDir : $($_.Exception.Message)`n" -ForegroundColor Red; return }
}
$why = $null
try {
    $di  = New-Object IO.DirectoryInfo $outDir
    $acl = $di.GetAccessControl()
    $own = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($di.Attributes -band [IO.FileAttributes]::ReparsePoint)  { $why = 'c''est un lien (jonction / lien symbolique)' }
    elseif ($own -notin $okSids)                                  { $why = "propriétaire inattendu ($own)" }
    elseif (-not $acl.AreAccessRulesProtected)                    { $why = 'il hérite des droits de ProgramData (lisible par d''autres comptes)' }
    elseif (@($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -notin $okSids }).Count) { $why = 'il donne des droits à d''autres comptes' }
} catch { $why = "droits illisibles ($($_.Exception.Message))" }
if ($why) {
    Write-Host "`n  Dossier $outDir refusé : $why." -ForegroundColor Red
    Write-Host "  Il a peut-être été préparé par un autre compte : le signaler à l'équipe sécurité, le renommer, puis relancer.`n" -ForegroundColor Red
    return
}

$ErrorActionPreference = 'SilentlyContinue'
$now    = Get-Date; $stamp = $now.ToString('yyyyMMdd-HHmm'); $srv = $env:COMPUTERNAME
$base   = Join-Path $outDir "Rapport-$srv-$stamp"
$F      = New-Object System.Collections.Generic.List[object]          # constats
$T      = [ordered]@{}                                                 # tableaux pour le HTML
function Add-F([string]$Sev, [string]$Sec, [string]$Txt) { $F.Add([pscustomobject]@{ Niveau = $Sev; Section = $Sec; Constat = $Txt }) }
function ConvertTo-SafeCsv { process { $o = [ordered]@{}; foreach ($p in $_.PSObject.Properties) { $v = $p.Value; if ($v -is [string] -and $v -match '^[=+\-@\t\r]') { $v = "'" + $v }; $o[$p.Name] = $v }; [pscustomobject]$o } }   # texte venant des journaux : pas de formule Excel
function Step([string]$t) { Write-Host "  ... $t" -ForegroundColor DarkGray }
function ToLocal($d, $t) { try { ([datetime]::SpecifyKind([datetime]"$d $t", 'Utc')).ToLocalTime() } catch { $null } }
# Copie d'un .config avec les secrets masqués (machineKey, mots de passe)
function Save-Masked($src, $dst) {
    try {
        $t = [IO.File]::ReadAllText($src)
        $t = $t -replace '(?i)\b(validationKey|decryptionKey)\s*=\s*"[^"]*"', '$1="***MASQUE***"'
        $t = $t -replace '(?i)\b(password|pwd)\s*=\s*"[^"]*"', '$1="***MASQUE***"'
        $t = $t -replace '(?i)\b(password|pwd)\s*=\s*(?!["*])[^;"]+', '$1=***MASQUE***'
        [IO.File]::WriteAllText($dst, $t)
    } catch { }
}
Write-Host "`n  Rapport NemesIIS pour $srv - patience, 2 à 5 minutes selon la taille des journaux.`n" -ForegroundColor White

# ============================================================ A. Serveur
Step 'Identification du serveur'
$os   = Get-CimInstance Win32_OperatingSystem; $build = [int]$os.BuildNumber
$cs   = Get-CimInstance Win32_ComputerSystem; $isDC = $cs.DomainRole -ge 4
$T['Serveur'] = @([pscustomobject]@{
    Serveur = $srv; Domaine = $cs.Domain; Systeme = "$($os.Caption) (build $($os.Version))"
    'Contrôleur de domaine' = $(if ($isDC) {'OUI'} else {'non'}); 'Dernier démarrage' = $os.LastBootUpTime.ToString('dd/MM/yyyy HH:mm') })
if ($isDC) { Add-F 'INFO' 'Serveur' 'Contrôleur de domaine : une compromission touche tout le domaine.' }

# ============================================================ B. Exposition
Step 'Configuration IIS'
$iis = Get-Service W3SVC; $pools = @(); $sites = @(); $logDirs = @(); $webRoots = @()
if ($iis) {
    Import-Module WebAdministration
    $allPools = @(Get-ChildItem IIS:\AppPools)
    $pools = @($allPools | Where-Object { $_.managedRuntimeVersion -in 'v4.0','v2.0' })
    foreach ($s in Get-ChildItem IIS:\Sites) {
        $root = [Environment]::ExpandEnvironmentVariables($s.physicalPath); $webRoots += $root
        Get-WebApplication -Site $s.Name | ForEach-Object { $webRoots += [Environment]::ExpandEnvironmentVariables($_.PhysicalPath) }
        $logDirs += Join-Path ([Environment]::ExpandEnvironmentVariables($s.logFile.directory)) "W3SVC$($s.id)"
        $sites += [pscustomobject]@{ Site = $s.Name; Etat = $s.State; Liaisons = (($s.bindings.Collection | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" }) -join ' | ')
                                     Pool = $s.applicationPool; Runtime = ($allPools | Where-Object Name -eq $s.applicationPool).managedRuntimeVersion }
    }
    $webRoots = @($webRoots + "$env:WINDIR\Web\RDWeb" | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)
}
$exposed  = [bool]($iis -and $pools.Count)
$hasRdWeb = [bool]($pools.Name -match 'RDWeb')
$T['Sites IIS'] = $sites
if (-not $iis)        { Add-F 'OK'   'Exposition' 'Pas de serveur web IIS : serveur non concerné.' }
elseif (-not $exposed){ Add-F 'OK'   'Exposition' 'IIS présent sans ASP.NET (.NET Framework) : risque faible.' }
else                  { Add-F 'WARN' 'Exposition' "Site(s) ASP.NET présents ($($pools.Count) pool(s) .NET Framework : $(($pools.Name) -join ', '))." }
if ($hasRdWeb)        { Add-F 'WARN' 'Exposition' 'RD Web Access présent : cible principale des attaques NemesIIS observées.' }

# ============================================================ C. Correctif
Step 'Correctif Microsoft'
$rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
$net = if ($rel -ge 533320) {'4.8.1'} elseif ($rel -ge 528040) {'4.8'} elseif ($rel -ge 394802) {'4.6.2-4.7.2'} elseif ($rel) {'<4.6.2'} else {'absent'}
$fixed = switch ($net) { '4.8.1' { [version]'4.8.9366.0' } '4.8' { [version]'4.8.4813.0' } '4.6.2-4.7.2' { [version]'4.7.4152.0' } }
$expected = switch ($build) {
    14393 { if ($net -eq '4.8') {'KB5137295'} else {'KB5134786'} }
    17763 { if ($net -eq '4.8') {'KB5137289'} else {'KB5137290'} }
    20348 { if ($net -eq '4.8.1') {'KB5137284'} else {'KB5137287'} }
    26100 { 'KB5137282' }
}
$dll = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
$dllVer = if (Test-Path $dll) { [version](((Get-Item $dll).VersionInfo.FileVersion -split ' ')[0]) }
$kbInstalled = [bool]($expected -and (Get-HotFix -Id $expected))
$patched = [bool]($dllVer -and $fixed -and $dllVer -ge $fixed)
$noFix   = $build -in 9200, 9600
$reboot  = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$patchState = if (-not $exposed) {'SANS OBJET'} elseif ($noFix) {'AUCUN CORRECTIF (2012)'} elseif ($patched) {'ACTIF'} elseif ($kbInstalled -or $reboot) {'INSTALLÉ - REDÉMARRAGE REQUIS'} else {'MANQUANT'}
$T['Correctif'] = @([pscustomobject]@{ '.NET Framework' = "$net (Release $rel)"; 'KB attendu' = $expected; 'KB installé' = $(if ($kbInstalled) {'oui'} else {'non détecté'})
                                        'System.Web.dll' = "$dllVer"; 'Version corrigée' = "$fixed"; 'Redémarrage en attente' = $(if ($reboot) {'OUI'} else {'non'}); Etat = $patchState })
switch ($patchState) {
    'ACTIF'                          { Add-F 'OK'   'Correctif' "Correctif actif (System.Web.dll $dllVer)." }
    'INSTALLÉ - REDÉMARRAGE REQUIS'  { Add-F 'CRIT' 'Correctif' 'Correctif installé mais PAS ACTIF : redémarrage nécessaire.' }
    'MANQUANT'                       { Add-F 'CRIT' 'Correctif' "Correctif absent : installer $expected puis redémarrer." }
    'AUCUN CORRECTIF (2012)'         { Add-F 'CRIT' 'Correctif' 'Windows 2012 / 2012 R2 : aucun correctif disponible, serveur à isoler ou migrer.' }
}

# ============================================================ D. Durcissement ASP.NET + emplacement des clés
Step 'Réglages ASP.NET'
$cfg = @(Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v*\Config\*.config")
foreach ($r in $webRoots) {
    if ($PSVersionTable.PSVersion.Major -ge 5) { $cfg += Get-ChildItem $r -Filter web.config -Recurse -Depth 3 }
    else { $cfg += Get-ChildItem $r -Filter web.config -Recurse }   # PowerShell 4 (Server 2012 R2) : pas de -Depth
}
$bad = @($cfg | Select-String -Pattern 'DoNotSanitizeCodeDomPragmaFileName|UseLegacySuspiciousPhysicalPathCheck' -List)
if ($bad.Count) { $bad | ForEach-Object { Add-F 'CRIT' 'Durcissement' "Protection ASP.NET désactivée : $($_.Path) ligne $($_.LineNumber)." } }
# Où sont les clés ASP.NET (machineKey) ? Valeurs jamais lues ni copiées : sert à choisir la procédure de renouvellement.
$mkRows = @()
foreach ($f in @($cfg.FullName | Select-Object -Unique)) {
    $c = [IO.File]::ReadAllText($f)
    foreach ($m in [regex]::Matches($c, '(?i)<machineKey\b[^>]*>')) {
        $explicit = ($m.Value -match '(?i)\b(validationKey|decryptionKey)\s*=\s*"(?!AutoGenerate)[^"]+"')
        $mkRows += [pscustomobject]@{ Emplacement = $f; Type = $(if ($explicit) {'EXPLICITE (écrite dans le fichier)'} else {'auto-générée'}) }
    }
}
foreach ($v in '4.0.30319.0', '2.0.50727.0') {
    $k = "HKLM:\SOFTWARE\Microsoft\ASP.NET\$v\AutoGenKeys"
    $n = @(Get-ChildItem $k).Count
    if ($n) { $mkRows += [pscustomobject]@{ Emplacement = "HKLM\SOFTWARE\Microsoft\ASP.NET\$v\AutoGenKeys ($n identité(s) de pool)"; Type = 'auto-générée (registre)' } }
}
if ($mkRows.Count) { $T['Clés ASP.NET (emplacements, valeurs non lues)'] = $mkRows }
$mkExplicit = @($mkRows | Where-Object Type -like 'EXPLICITE*')
if ($mkExplicit.Count) { Add-F 'INFO' 'Clés ASP.NET' "$($mkExplicit.Count) clé(s) machineKey écrite(s) dans des fichiers .config : à renouveler si le serveur a été exploité (procédure dans le README)." }

# ============================================================ E. Attaques dans les journaux IIS
Step "Journaux web depuis le $($Since.ToString('dd/MM/yyyy')) (étape la plus longue)"
$attackRx = 'Shared(\+|%20)Sub(\+|%20)New|#ExternalSource|aspnet_webadmin|nemesiis|%E2%80%9[CD]%2C1%29'
$cmdRx    = 'WScript|Process\.Start|\.Exec\(|X-Cmd|X-C[”"“]|cmd\.exe|powershell|DownloadFile|WebClient'
$keyRx    = 'machineKey|s_autogenKeys|ConfigurationManager|ValidationKey|DecryptionKey|GetApplicationConfig'
$attacks = foreach ($d in ($logDirs | Select-Object -Unique)) {
    Get-ChildItem $d -Filter 'u_ex*.log' | Where-Object LastWriteTime -ge $Since | ForEach-Object {
        $fields = ((Select-String -Path $_.FullName -Pattern '^#Fields:' | Select-Object -Last 1).Line -replace '^#Fields: ' -split ' ')
        $iIp = [array]::IndexOf($fields, 'c-ip'); $iSt = [array]::IndexOf($fields, 'sc-status'); $iB = [array]::IndexOf($fields, 'sc-bytes')
        Select-String -Path $_.FullName -Pattern $attackRx | ForEach-Object {
            $l = $_.Line; $v = $l -split ' '; $off = $v.Count - $fields.Count   # l'URL d'attaque contient des espaces
            $type = if ($l -match $cmdRx) { 'COMMANDE' } elseif ($l -match $keyRx) { 'VOL DE CLÉS' } else { 'TEST' }
            $act  = ($l -replace '^.*Shared\+Sub\+New','') ; $act = $act.Substring(0, [Math]::Min(90, $act.Length))
            [pscustomobject]@{ Heure = ToLocal $v[0] $v[1]; IP = $v[$iIp + $off]; Code = $v[$iSt + $off]; Octets = $v[$iB + $off]; Type = $type; Action = $act; Journal = $_.Filename }
        }
    }
}
$attacks = @($attacks | Sort-Object Heure)
$okTests = @($attacks | Where-Object { $_.Code -eq '200' -and $_.Type -eq 'TEST' })
$okKeys  = @($attacks | Where-Object { $_.Code -eq '200' -and $_.Type -eq 'VOL DE CLÉS' })
$cmds    = @($attacks | Where-Object { $_.Code -in '200','500' -and $_.Type -eq 'COMMANDE' })
$failed  = @($attacks | Where-Object { $_.Code -eq '500' -and $_.Type -ne 'COMMANDE' })
if ($attacks.Count) {
    $attacks | ConvertTo-SafeCsv | Export-Csv "$base-attaques.csv" -NoTypeInformation -Encoding UTF8
    $T['Attaques par IP'] = @($attacks | Group-Object IP | Sort-Object Count -Descending | ForEach-Object {
        $g = $_.Group; [pscustomobject]@{ IP = $_.Name; Requetes = $_.Count; Reussies = @($g | Where-Object Code -eq '200').Count
            Commandes = @($g | Where-Object Type -eq 'COMMANDE').Count; 'Vol de clés' = @($g | Where-Object { $_.Type -eq 'VOL DE CLÉS' -and $_.Code -eq '200' }).Count
            Premiere = ($g | Select-Object -First 1).Heure.ToString('dd/MM HH:mm'); Derniere = ($g | Select-Object -Last 1).Heure.ToString('dd/MM HH:mm') } })
    $T['Attaques ayant atteint l application (200 / 500)'] = @($attacks | Where-Object { $_.Code -in '200','500' } |
        Select-Object @{n='Heure';e={$_.Heure.ToString('dd/MM HH:mm:ss')}}, IP, Code, Type, Action)
    Add-F 'WARN' 'Attaques' "$($attacks.Count) requête(s) d'attaque de $(@($attacks.IP | Select-Object -Unique).Count) IP, du $($attacks[0].Heure.ToString('dd/MM HH:mm')) au $($attacks[-1].Heure.ToString('dd/MM HH:mm'))."
    if ($okTests.Count) { Add-F 'CRIT' 'Attaques' "$($okTests.Count) test(s) de la faille RÉUSSI(S) : le serveur était exploitable." }
    if ($okKeys.Count)  { Add-F 'CRIT' 'Attaques' "Clés ASP.NET VOLÉES ($($okKeys.Count) requête(s), IP $((@($okKeys.IP | Select-Object -Unique)) -join ', ')) : à renouveler même après le correctif." }
    if ($cmds.Count)    { Add-F 'CRIT' 'Attaques' "$($cmds.Count) commande(s) Windows envoyée(s) par l'attaquant (IP $((@($cmds.IP | Select-Object -Unique)) -join ', '))." }
    if ($failed.Count -and -not ($okTests.Count + $okKeys.Count + $cmds.Count)) { Add-F 'OK' 'Attaques' "$($failed.Count) tentative(s) arrivée(s) jusqu'à l'application mais ÉCHOUÉE(S) (500)." }
} else { Add-F 'OK' 'Attaques' 'Aucune tentative NemesIIS dans les journaux web.' }

# ============================================================ F. Traces sur le serveur
Step 'Traces sur le serveur'
$tempIoc = @(Get-ChildItem "$env:WINDIR\Temp" -File -Force | Where-Object { $_.CreationTime -ge $Since -and ($_.Name -match '^o_.{6}\.txt$|^n[0-9a-f]{8}$' -or $_.Name -in 'nn.txt','o','e') })
if ($tempIoc.Count) {
    $T['Fichiers laissés par l attaquant'] = @($tempIoc | ForEach-Object { [pscustomobject]@{ Fichier = $_.FullName; Cree = $_.CreationTime.ToString('dd/MM HH:mm:ss'); Taille = $_.Length
        Contenu = $(if ($_.Length -lt 2048) { ((Get-Content $_.FullName -TotalCount 5) -join ' / ') -replace '[^\x20-\x7E\u00C0-\u017F /|\\:.\-_]', '' }) } })
    Add-F 'CRIT' 'Traces' "$($tempIoc.Count) fichier(s) laissé(s) par l'attaquant dans C:\Windows\Temp : commandes exécutées sur le serveur."
}
$miner = @(Get-ChildItem 'C:\ProgramData\MyDaemon' -File -Force) + @(Get-ChildItem 'C:\Users\Public' -Recurse -File -Force | Where-Object { $_.CreationTime -ge $Since -and $_.Extension -in '.exe','.cmd','.bat','.ps1' })
$miner = @($miner | Where-Object { $_ })
if ($miner.Count) {
    $T['Programmes déposés'] = @($miner | ForEach-Object { [pscustomobject]@{ Fichier = $_.FullName; Cree = $_.CreationTime.ToString('dd/MM HH:mm'); SHA256 = (Get-FileHash $_.FullName -Algorithm SHA256).Hash } })
    Add-F 'CRIT' 'Traces' "Programme(s) déposé(s) par l'attaquant ($($miner.Count) fichier(s)), ex. mineur de cryptomonnaie MyDaemon. NE PAS EXÉCUTER."
    $running = @(Get-Process | Where-Object { $_.Path -match 'MyDaemon|\\Users\\Public\\' })
    if ($running.Count) { Add-F 'CRIT' 'Traces' "Programme malveillant EN COURS D'EXÉCUTION : $(($running | ForEach-Object { "$($_.Name) (PID $($_.Id))" }) -join ', ')." }
}
$shells = @(); foreach ($r in $webRoots) { $shells += Get-ChildItem $r -Recurse -File -Include *.aspx,*.ashx,*.asmx,*.asax -Force | Where-Object { $_.CreationTime -ge $Since } }
if ($shells.Count) {
    $T['Pages web créées récemment'] = @($shells | Select-Object FullName, @{n='Cree';e={$_.CreationTime.ToString('dd/MM HH:mm')}}, Length)
    Add-F 'CRIT' 'Traces' "$($shells.Count) page(s) web créée(s) depuis le $($Since.ToString('dd/MM')) : porte dérobée possible."
}
$tmpAsp = @(Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Recurse -File -Force | Where-Object LastWriteTime -ge $Since)
if ($tmpAsp.Count) { Add-F 'INFO' 'Traces' "$($tmpAsp.Count) fichier(s) compilé(s) récemment dans Temporary ASP.NET Files (normal après mise à jour, à vérifier sinon)." }

# Programmes lancés par le serveur web (audit 4688)
$secOldest = (Get-WinEvent -LogName Security -MaxEvents 1 -Oldest).TimeCreated
$secLog    = Get-WinEvent -ListLog Security
$has4688   = [bool](Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688 } -MaxEvents 1)
$procHits  = @()
if ($has4688) {
    $utc = $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
    $p = ("$env:WINDIR\System32\inetsrv\w3wp.exe", "$env:WINDIR\SysWOW64\inetsrv\w3wp.exe" | ForEach-Object { "Data[@Name='ParentProcessName']='$_'" }) -join ' or '
    Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4688 and TimeCreated[@SystemTime>='$utc']] and EventData[$p]]" | ForEach-Object {
        $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        $procHits += [pscustomobject]@{ Heure = $_.TimeCreated.ToString('dd/MM HH:mm:ss'); Programme = $d.NewProcessName; Commande = $d.CommandLine }
    }
}
if ($procHits.Count) { $T['Programmes lancés par le serveur web'] = $procHits; Add-F 'CRIT' 'Traces' "Le serveur web a lancé $($procHits.Count) programme(s) (cmd, powershell...)." }
$w3 = @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'")
$kids = @(Get-CimInstance Win32_Process | Where-Object { $_.ParentProcessId -in $w3.ProcessId })
if ($kids.Count) { $T['Processus actuellement lancés par w3wp'] = @($kids | Select-Object ProcessId, Name, CommandLine); Add-F 'CRIT' 'Traces' "Processus actuellement lancés par le serveur web : $(($kids.Name) -join ', ')." }
$ext = @(Get-NetTCPConnection -State Established | Where-Object { $_.OwningProcess -in $w3.ProcessId -and $_.RemoteAddress -notmatch '^(127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80)' })
if ($ext.Count) { $T['Connexions sortantes du serveur web'] = @($ext | Select-Object RemoteAddress, RemotePort, OwningProcess); Add-F 'CRIT' 'Traces' 'Le serveur web a des connexions vers Internet (possible prise de contrôle).' }

# ============================================================ G. Persistance
Step 'Persistance (tâches, services, comptes, démarrage)'
$tasks = @(Get-ScheduledTask | Where-Object { $_.Date -and [datetime]$_.Date -ge $Since } | ForEach-Object {
    [pscustomobject]@{ Tache = "$($_.TaskPath)$($_.TaskName)"; Date = $_.Date; Action = (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | ') } })
$tasksSusp = @(Get-ScheduledTask | Where-Object { ($_.Actions.Execute + ' ' + $_.Actions.Arguments) -match 'ProgramData\\(?!Microsoft)|\\Temp\\|\\Users\\Public|-enc|daemon|watchdog' })
if ($tasks.Count)     { $T['Tâches planifiées créées récemment'] = $tasks; Add-F 'WARN' 'Persistance' "$($tasks.Count) tâche(s) planifiée(s) créée(s) depuis le $($Since.ToString('dd/MM')) : à vérifier." }
if ($tasksSusp.Count) { Add-F 'CRIT' 'Persistance' "Tâche(s) planifiée(s) suspecte(s) : $(($tasksSusp | ForEach-Object { $_.TaskName }) -join ', ')." }
$svc = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $Since } | ForEach-Object {
    $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{ Date = $_.TimeCreated.ToString('dd/MM HH:mm'); Service = $d.ServiceName; Fichier = $d.ImagePath } })
if ($svc.Count) { $T['Services installés récemment'] = $svc; Add-F 'WARN' 'Persistance' "$($svc.Count) service(s) installé(s) depuis le $($Since.ToString('dd/MM')) : vérifier qu'ils sont légitimes." }
$acc = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720,4728,4732,4756; StartTime = $Since } | ForEach-Object {
    $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{ Date = $_.TimeCreated.ToString('dd/MM HH:mm'); Evenement = $(switch ($_.Id) { 4720 {'Compte créé'} default {'Ajout à un groupe'} }); Compte = $d.TargetUserName; Membre = $d.MemberName; Par = $d.SubjectUserName } })
if ($acc.Count) { $T['Comptes et groupes modifiés'] = $acc; Add-F 'WARN' 'Persistance' "$($acc.Count) création(s) de compte ou ajout(s) à un groupe depuis le $($Since.ToString('dd/MM')) : à vérifier." }
$run = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' | ForEach-Object {
    $k = $_; $p = Get-ItemProperty $k; if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { [pscustomobject]@{ Cle = ($k -split '\\')[-1]; Nom = $_.Name; Commande = "$($_.Value)" } } } })
$runSusp = @($run | Where-Object { $_.Commande -match 'ProgramData\\(?!Microsoft)|\\Temp\\|\\Users\\Public|-enc|daemon|watchdog' })
if ($runSusp.Count) { $T['Démarrage automatique suspect'] = $runSusp; Add-F 'CRIT' 'Persistance' 'Programme suspect au démarrage automatique (clé Run).' }
$wmi = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer | Where-Object { $_.Name -ne 'SCM Event Log Consumer' })
if ($wmi.Count) { Add-F 'CRIT' 'Persistance' "Abonnement WMI non standard : $(($wmi.Name) -join ', ')." }
$mods = @()
if ($iis) {
    $mods = @(Get-WebGlobalModule | Where-Object { $_.Image -and $_.Image -notmatch 'inetsrv|Microsoft\.NET|rpcproxy' })
    if ($mods.Count) { $T['Modules IIS non standard'] = @($mods | Select-Object Name, Image); Add-F 'CRIT' 'Persistance' "Module IIS non standard : $(($mods.Name) -join ', ')." }
}

# ============================================================ H. Protection et journaux
Step 'Antivirus et journaux'
$mp = Get-MpComputerStatus
# Antivirus / EDR tiers (Bitdefender GravityZone, etc.) : Defender passe alors en mode passif ou est désactivé, c'est normal.
$av3 = @(Get-Service | Where-Object { $_.Status -eq 'Running' -and ($_.Name -match '^(EPSecurityService|EPProtectedService|EPIntegrationService|bdredline|CSFalconService|SentinelAgent|ekrn|SAVService|Sophos|CylanceSvc|CbDefense|cyserver|TmCCSF|ds_agent)' -or $_.DisplayName -match 'Bitdefender|CrowdStrike|SentinelOne|Sophos|ESET|Trend Micro|Kaspersky|Cortex XDR|Carbon Black|Cylance|WithSecure|F-Secure') })
$avNames = @($av3.DisplayName | Select-Object -Unique)
$defOn   = [bool]($mp -and $mp.RealTimeProtectionEnabled -and "$($mp.AMRunningMode)" -notmatch 'Passive')
$avOk    = $defOn -or [bool]$av3.Count
if ($av3.Count)  { Add-F 'OK' 'Protection' "Antivirus / EDR actif : $($avNames -join ', '). Ses détections ne sont pas lues par ce rapport : consulter sa console pour ce serveur." }
elseif ($defOn)  { Add-F 'OK' 'Protection' 'Windows Defender actif.' }
elseif ($mp)     { Add-F 'WARN' 'Protection' 'Protection en temps réel de Windows Defender DÉSACTIVÉE et aucun autre antivirus détecté.' }
else             { Add-F 'WARN' 'Protection' 'Aucun antivirus détecté (ni Defender, ni antivirus tiers connu) : vérifier qu''un antivirus/EDR protège le serveur.' }
if ($mp) {
    $det = @(Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $Since })
    if ($det.Count) { $T['Détections antivirus (Defender)'] = @($det | Select-Object @{n='Date';e={$_.InitialDetectionTime}}, ThreatID, @{n='Fichiers';e={$_.Resources -join ' | '}}); Add-F 'CRIT' 'Protection' "$($det.Count) détection(s) Defender depuis le $($Since.ToString('dd/MM'))." }
}
$secDays = if ($secOldest) { [math]::Round(($now - $secOldest).TotalDays, 1) } else { 0 }
$cmdLine = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit').ProcessCreationIncludeCmdLine_Enabled -eq 1
$T['Journaux'] = @([pscustomobject]@{ 'Journal Security depuis' = $(if ($secOldest) { $secOldest.ToString('dd/MM/yyyy HH:mm') }); 'Couverture (jours)' = $secDays
    'Taille max (Mo)' = [math]::Round($secLog.MaximumSizeInBytes / 1MB); 'Audit processus 4688' = $(if ($has4688) {'oui'} else {'NON'}); 'Ligne de commande' = $(if ($cmdLine) {'oui'} else {'NON'}) })
if ($secDays -lt 7)       { Add-F 'WARN' 'Journaux' "Le journal Security ne couvre que $secDays jour(s) : l'agrandir (2 Go recommandés)." }
if (-not $has4688)        { Add-F 'WARN' 'Journaux' 'Audit des processus (4688) inactif : impossible de savoir ce qui a été exécuté.' }
elseif (-not $cmdLine)    { Add-F 'INFO' 'Journaux' 'Audit des processus actif mais sans la ligne de commande.' }
if ($has4688 -and $secOldest -gt $Since -and $attacks.Count) { Add-F 'INFO' 'Journaux' "L'audit des processus ne couvre pas toute la période d'attaque (journal depuis le $($secOldest.ToString('dd/MM HH:mm')))." }

# ============================================================ Verdict
$compromised = [bool]($tempIoc.Count -or $miner.Count -or $shells.Count -or $okKeys.Count -or $cmds.Count -or $procHits.Count -or $kids.Count -or $ext.Count -or $tasksSusp.Count -or $runSusp.Count -or $wmi.Count -or $mods.Count)
$exploited   = [bool]$okTests.Count
$attacked    = [bool]$attacks.Count
if     ($compromised)                    { $lvl='CRIT'; $verdict='SERVEUR COMPROMIS' }
elseif ($exploited)                      { $lvl='CRIT'; $verdict='FAILLE EXPLOITÉE - ANALYSE APPROFONDIE REQUISE' }
elseif (-not $exposed)                   { $lvl='OK';   $verdict='NON CONCERNÉ' }
elseif ($patchState -ne 'ACTIF')         { $lvl='WARN'; $verdict=$(if ($attacked) {'ATTAQUÉ SANS SUCCÈS - CORRECTIF À ACTIVER'} else {'VULNÉRABLE - CORRECTIF À ACTIVER'}) }
elseif ($attacked)                       { $lvl='OK';   $verdict='PROTÉGÉ (tentatives échouées)' }
else                                     { $lvl='OK';   $verdict='PROTÉGÉ' }

$todo = New-Object System.Collections.Generic.List[string]
if ($compromised -or $exploited) {
    'Couper immédiatement la publication Internet de ce serveur sur le firewall (pas seulement les IP).',
    'NE PAS redémarrer ni nettoyer avant : snapshot de la VM avec la RAM, et copie du .zip des preuves hors du serveur.',
    'Prévenir l''équipe sécurité avec ce rapport HTML (et lancer Export-NemesIISForensics.ps1 pour la collecte complète).' | ForEach-Object { $todo.Add($_) }
}
if ($exposed -and $patchState -ne 'ACTIF' -and -not $noFix) { $todo.Add($(if ($compromised -or $exploited) {'Après la collecte : '} else {''}) + "installer $expected (si absent) et redémarrer, puis relancer ce rapport.") }
if ($okKeys.Count -or $compromised -or $exploited) { $todo.Add('Renouveler les clés ASP.NET (machineKey) de RD Web Access et des autres sites avant toute remise en ligne : README NemesIIS, section « Renouveler les clés ASP.NET » (emplacements des clés : liste « CLÉS ASP.NET » ci-dessous).') }
if ($compromised -and $isDC)        { $todo.Add('Contrôleur de domaine compromis : restauration d''avant l''attaque, krbtgt réinitialisé deux fois, mots de passe administrateurs, services et utilisateurs à changer.') }
if ($miner.Count)                   { $todo.Add('Bloquer en sortie sur le firewall les serveurs de minage (config.json du mineur) et chercher le mineur sur les autres serveurs.') }
if (-not $avOk -and $mp)            { $todo.Add('Réactiver la protection en temps réel de Windows Defender (ou installer l''antivirus/EDR habituel).') }
if ($secDays -lt 7)                 { $todo.Add('Agrandir le journal Security (wevtutil sl Security /ms:2147483648) et activer la ligne de commande dans l''audit 4688.') }
if ($hasRdWeb)                      { $todo.Add('Publier RD Web Access via une passerelle avec double authentification ou un VPN, plus directement depuis ce serveur.') }
if (-not $todo.Count)               { $todo.Add('Rien à faire.') }

# ============================================================ Les 5 feux (lecture simple)
$protOk = [bool]($avOk -and $secDays -ge 7 -and $has4688)
$lights = @(
    [pscustomobject]@{ Q = 'Le serveur est-il concerné ?'; S = $(if ($exposed) {'WARN'} else {'OK'})
        R = $(if ($exposed) { "Oui : site web ASP.NET$(if ($hasRdWeb) {' (RD Web Access)'}) présent." } else { 'Non : pas de site web ASP.NET.' }) }
    [pscustomobject]@{ Q = 'Le correctif Microsoft est-il actif ?'; S = $(if (-not $exposed -or $patchState -eq 'ACTIF') {'OK'} else {'CRIT'})
        R = $(switch ($patchState) { 'ACTIF' {'Oui.'} 'SANS OBJET' {'Sans objet.'} 'INSTALLÉ - REDÉMARRAGE REQUIS' {'Non : installé mais il faut redémarrer.'} 'MANQUANT' {"Non : $expected à installer."} default {'Non : aucun correctif pour ce Windows.'} }) }
    [pscustomobject]@{ Q = 'Le serveur a-t-il été attaqué ?'; S = $(if ($attacked) {'WARN'} else {'OK'})
        R = $(if ($attacked) { "Oui : $($attacks.Count) tentative(s) depuis $(@($attacks.IP | Select-Object -Unique).Count) adresse(s) IP." } else { 'Non.' }) }
    [pscustomobject]@{ Q = 'L''attaque a-t-elle réussi ?'; S = $(if ($compromised -or $exploited) {'CRIT'} else {'OK'})
        R = $(if ($compromised) { 'OUI : l''attaquant a agi sur le serveur (voir détails).' } elseif ($exploited) { 'Probablement : la faille a répondu à l''attaquant.' } elseif ($attacked) { 'Non : toutes les tentatives ont échoué.' } else { 'Non.' }) }
    [pscustomobject]@{ Q = 'Antivirus et journaux sont-ils en ordre ?'; S = $(if ($protOk) {'OK'} else {'WARN'})
        R = $(if ($protOk) { 'Oui.' } else { (@($(if (-not $avOk) {'aucun antivirus actif détecté'}), $(if ($secDays -lt 7) {"journal de $secDays jour(s) seulement"}), $(if (-not $has4688) {'audit des programmes inactif'})) | Where-Object { $_ }) -join ', ' }) }
)

# ============================================================ Collecte des preuves (copies seulement, secrets masqués)
$zipInfo = $null
if ($Collect -eq $true -or ($Collect -eq 'auto' -and ($compromised -or $exploited))) {
    Step 'Collecte des preuves (serveur compromis)'
    $ev = "$base-preuves"; $null = New-Item -ItemType Directory -Path $ev -Force
    foreach ($d in ($logDirs | Select-Object -Unique)) { $t = Join-Path $ev ('IIS-' + (Split-Path $d -Leaf)); $null = New-Item -ItemType Directory -Path $t -Force; Get-ChildItem $d -Filter *.log | Where-Object LastWriteTime -ge $Since | Copy-Item -Destination $t }
    $t = Join-Path $ev 'HTTPERR'; $null = New-Item -ItemType Directory -Path $t -Force; Get-ChildItem "$env:WINDIR\System32\LogFiles\HTTPERR" -Filter *.log | Where-Object LastWriteTime -ge $Since | Copy-Item -Destination $t
    'Security','System','Application','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational' | ForEach-Object { wevtutil epl "$_" (Join-Path $ev (($_ -replace '[\\/ ]','_') + '.evtx')) 2>$null }
    $t = Join-Path $ev 'Temp'; $null = New-Item -ItemType Directory -Path $t -Force; $tempIoc | Copy-Item -Destination $t
    if ($miner.Count) { $t = Join-Path $ev 'Programmes-deposes-NE-PAS-EXECUTER'; $null = New-Item -ItemType Directory -Path $t -Force; $miner | ForEach-Object { Copy-Item $_.FullName (Join-Path $t ($_.Name + '.malware')) } }
    Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CommandLine, CreationDate | Export-Csv (Join-Path $ev 'processus.csv') -NoTypeInformation -Encoding UTF8
    netstat -anob > (Join-Path $ev 'netstat.txt') 2>&1
    Save-Masked "$env:WINDIR\System32\inetsrv\config\applicationHost.config" (Join-Path $ev 'applicationHost.config')
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = "$base-preuves.zip"; if (Test-Path $zip) { Remove-Item $zip -Force }
    try { [IO.Compression.ZipFile]::CreateFromDirectory($ev, $zip); $zipInfo = "$zip ($([math]::Round((Get-Item $zip).Length/1MB,1)) Mo, SHA256 $((Get-FileHash $zip -Algorithm SHA256).Hash))" }
    catch { $zipInfo = "ÉCHEC de la compression ($($_.Exception.Message)) : copier le dossier $ev" }
}

# ============================================================ Comparaison avec le passage précédent
$stateFile = Join-Path $outDir "etat-$srv.json"; $evol = @()
$state = [ordered]@{ Date = $now.ToString('dd/MM/yyyy HH:mm'); Verdict = $verdict; Correctif = $patchState; 'Redémarrage en attente' = [bool]$reboot; 'Attaques' = $attacks.Count; 'Antivirus actif' = [bool]$avOk }
if (Test-Path $stateFile) {
    $prev = Get-Content $stateFile -Raw | ConvertFrom-Json
    $evol = foreach ($k in @($state.Keys | Where-Object { $_ -ne 'Date' })) { [pscustomobject]@{ Element = $k; Avant = "$($prev.$k)"; Maintenant = "$($state[$k])"; Change = $(if ("$($prev.$k)" -ne "$($state[$k])") {'OUI'} else {''}) } }
    $T["Évolution depuis le $($prev.Date)"] = @($evol)
}
$state | ConvertTo-Json | Set-Content $stateFile -Encoding UTF8

# ============================================================ Rapport HTML (lecture simple en haut, détails repliés en bas)
$color = @{ CRIT = '#c62828'; WARN = '#e08a00'; OK = '#2e7d32'; INFO = '#546e7a' }
$label = @{ CRIT = 'CRITIQUE'; WARN = 'ATTENTION'; OK = 'OK'; INFO = 'INFO' }
$icon  = @{ CRIT = '&#10060;'; WARN = '&#9888;&#65039;'; OK = '&#9989;' }
$enc   = { param($s) [System.Net.WebUtility]::HtmlEncode("$s") }
$sb = New-Object System.Text.StringBuilder
[void]$sb.Append(@"
<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>NemesIIS - $srv - $($now.ToString('dd/MM/yyyy'))</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f5f7;color:#222}
.wrap{max-width:900px;margin:0 auto;padding:24px}
.head{color:#555;font-size:14px;margin-bottom:12px}.head b{color:#222;font-size:18px}
.verdict{padding:22px 24px;border-radius:10px;color:#fff;font-size:26px;font-weight:700;margin-bottom:18px}
.card{background:#fff;border-radius:10px;padding:6px 20px;margin-bottom:18px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.row{display:flex;align-items:center;padding:12px 0;border-bottom:1px solid #eee;font-size:16px}.row:last-child{border:0}
.ico{font-size:22px;width:40px}.q{width:330px;font-weight:600}.r{flex:1}
h2{font-size:18px;margin:14px 0 8px}ol{font-size:16px;line-height:1.6;padding-left:22px}
details{background:#fff;border-radius:10px;padding:12px 20px;box-shadow:0 1px 3px rgba(0,0,0,.08)}summary{cursor:pointer;font-weight:600;font-size:15px}
details h3{font-size:15px;margin:18px 0 6px;border-bottom:1px solid #ddd;padding-bottom:3px}
table{border-collapse:collapse;width:100%;font-size:12px;margin:4px 0}th,td{border:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-word}th{background:#f3f3f3}
.tag{display:inline-block;min-width:72px;text-align:center;color:#fff;border-radius:4px;padding:1px 5px;font-size:11px;font-weight:600}
.foot{color:#888;font-size:12px;margin-top:16px}</style></head><body><div class="wrap">
<div class="head"><b>Contrôle NemesIIS &ndash; $srv</b><br>$($now.ToString('dd/MM/yyyy HH:mm'))$(if ($isDC) {' &middot; contrôleur de domaine'})</div>
<div class="verdict" style="background:$($color[$lvl])">$(& $enc $verdict)</div>
<div class="card">
"@)
foreach ($l in $lights) { [void]$sb.Append("<div class='row'><div class='ico'>$($icon[$l.S])</div><div class='q'>$(& $enc $l.Q)</div><div class='r'>$(& $enc $l.R)</div></div>") }
[void]$sb.Append("</div><div class='card'><h2>À faire</h2><ol>")
$todo | ForEach-Object { [void]$sb.Append("<li>$(& $enc $_)</li>") }
[void]$sb.Append('</ol></div>')
if ($zipInfo) { [void]$sb.Append("<div class='card'><h2>Preuves collectées</h2><p>$(& $enc $zipInfo)</p><p><b>Copier ce fichier hors du serveur.</b></p></div>") }
[void]$sb.Append("<details><summary>Détails techniques (pour l'équipe sécurité) &ndash; cliquer pour ouvrir</summary><h3>Constats</h3><table><tr><th>Niveau</th><th>Section</th><th>Constat</th></tr>")
foreach ($sev in 'CRIT','WARN','INFO','OK') {
    $F | Where-Object Niveau -eq $sev | ForEach-Object { [void]$sb.Append("<tr><td><span class='tag' style='background:$($color[$sev])'>$($label[$sev])</span></td><td>$(& $enc $_.Section)</td><td>$(& $enc $_.Constat)</td></tr>") }
}
[void]$sb.Append('</table>')
foreach ($k in $T.Keys) {
    $rows = @($T[$k]); if (-not $rows.Count) { continue }
    [void]$sb.Append("<h3>$(& $enc $k)</h3>")
    if ($rows.Count -gt 200) { [void]$sb.Append("<p>$($rows.Count) lignes, 200 premières affichées (détail complet dans le CSV).</p>"); $rows = $rows | Select-Object -First 200 }
    [void]$sb.Append(($rows | ConvertTo-Html -Fragment) -join '')
}
[void]$sb.Append("</details><div class='foot'>Heures en heure locale. Contrôle en lecture seule. Fichiers : $(& $enc $base).*</div></div></body></html>")
$sb.ToString() | Set-Content "$base.html" -Encoding UTF8

# ============================================================ Écran (lecture simple) + TXT
$txt = New-Object System.Collections.Generic.List[string]
function Say([string]$s, [string]$c = 'Gray') { Write-Host $s -ForegroundColor $c; $txt.Add($s) }
$cc  = @{ CRIT = 'Red'; WARN = 'Yellow'; OK = 'Green'; INFO = 'Gray' }
$tag = @{ CRIT = '[ !! ]'; WARN = '[ ?? ]'; OK = '[ OK ]' }
Say ''; Say '=================================================================' White
Say "  CONTRÔLE NEMESIIS  -  $srv  -  $($now.ToString('dd/MM/yyyy HH:mm'))" White
Say '=================================================================' White
foreach ($l in $lights) { Say ("  {0}  {1,-42} {2}" -f $tag[$l.S], $l.Q, $l.R) $cc[$l.S] }
if ($evol | Where-Object Change) { Say ''; Say '  Changements depuis le dernier contrôle :' Cyan; $evol | Where-Object Change | ForEach-Object { Say "    $($_.Element) : $($_.Avant)  ->  $($_.Maintenant)" White } }
Say ''; Say '=================================================================' $cc[$lvl]
Say "  RÉSULTAT : $verdict" $cc[$lvl]
Say '=================================================================' $cc[$lvl]
Say '  À FAIRE :' White; $i = 1; $todo | ForEach-Object { Say "   $i. $_" White; $i++ }
$crit = @($F | Where-Object Niveau -eq 'CRIT')
if ($crit.Count) { Say ''; Say '  POURQUOI (constats critiques) :' Red; $crit | ForEach-Object { Say "   - [$($_.Section)] $($_.Constat)" Red } }
if ($mkRows.Count) { Say ''; Say '  CLÉS ASP.NET (où elles sont, valeurs non lues) :' White; $mkRows | ForEach-Object { Say "   - $($_.Type) : $($_.Emplacement)" White }
    Say '    Procédure : README NemesIIS, section « Renouveler les clés ASP.NET » (A = clé EXPLICITE, B = auto-générée).' White }
if ($zipInfo) { Say ''; Say "  Preuves : $zipInfo" Yellow }
Say ''; Say "  Rapport complet (à envoyer au support) : $base.html" White
@($txt) + '' + '--- Détails ---' + ($F | ForEach-Object { "[$($_.Niveau)] $($_.Section) : $($_.Constat)" }) | Set-Content "$base.txt" -Encoding UTF8
Write-Host ''
Invoke-Item "$base.html"
