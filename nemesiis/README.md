# CVE-2026-142748 — « NemesIIS »

> Faille **critique** (CVSS 3.1 **9.8**) dans **ASP.NET sur .NET Framework**, atteignable via **IIS**. Une seule requête HTTP forgée, **sans authentification**, suffit pour **exécuter du code sur le serveur**. **Exploitée massivement depuis le 09/12/2026** (Microsoft le confirme, ajoutée au **KEV CISA** le 09/12/2026, usage par des rançongiciels signalé). Corrigée le **08/12/2026** par les mises à jour .NET Framework de décembre. **Windows Server 2012 / 2012 R2 : aucun correctif.**

## En 30 secondes

| | |
|---|---|
| **Suis-je concerné ?** | Tout Windows (Server 2012 → 2025) avec **IIS + ASP.NET (.NET Framework 3.5 ou 4.x)** et une mise à jour .NET antérieure à décembre 2026. Exchange, SharePoint, WSUS, RD Web Access, Veeam Enterprise Manager et tout site ASP.NET « classique » sont concernés. **.NET 5+ / .NET Core / ASP.NET Core ne sont pas touchés.** |
| **Comment tester ?** | `.\Rapport-NemesIIS.ps1` en PowerShell (ISE) administrateur : **rapport HTML** à feux verts/rouges, lecture seule. Ou `.\Test-NemesIIS.ps1` pour un résultat en ligne de commande. |
| **Comment corriger ?** | Windows Update (mise à jour .NET Framework **+** mise à jour cumulative Windows de décembre 2026), puis **redémarrer** — sans redémarrage, rien n'est corrigé. |
| **Machine déjà attaquée ?** | **Ne rien nettoyer d'abord.** Lancer `.\Export-NemesIISForensics.ps1`, copier l'archive hors du serveur, **puis** suivre la section [Machine compromise](#machine-compromise--procédure). |

## Ce qui se passe, en clair

Quand IIS reçoit une requête vers une page ASP.NET, il peut la **compiler à la volée** en DLL. La faille enchaîne trois défauts de traitement du chemin de l'URL (sessions « cookieless », ancienne gestion des chemins Windows, contrôle de longueur contourné) pour faire compiler un fichier système existant en y **injectant du code** de l'attaquant. Ce code est compilé en DLL puis exécuté dans `w3wp.exe`, avec les droits du pool d'applications. Aucune application particulière n'est nécessaire : un IIS par défaut avec ASP.NET suffit.

Ce que font les attaquants ensuite (observé du 09 au 11/12/2026) : reconnaissance (`whoami`, `ipconfig`, `net user`…), **vol des clés machineKey ASP.NET** (qui permettent de revenir **même après le correctif**), dépôt de **webshells**, passage en **SYSTEM** (GodPotato / PrintSpoofer), création de **comptes administrateurs cachés**, **tâches planifiées** de persistance, **exclusions Defender**, Cobalt Strike **injecté** dans `WerFault.exe`/`svchost.exe`, mineurs de cryptomonnaie, vols d'identifiants (Mimikatz), parfois rebond vers le contrôleur de domaine.

**Faille associée à corriger en même temps : CVE-2026-145705 « IIS2Bleed »** (HTTP.sys, CVSS 7.5, fuite de mémoire pouvant contenir la machineKey). Elle est corrigée par la **mise à jour cumulative Windows**, pas par la mise à jour .NET : il faut **les deux**. Le script vérifie les deux.

## Versions et correctifs (tableau officiel Microsoft, lu le 11/12/2026)

| Système | .NET Framework | KB à installer | Version corrigée |
|---|---|---|---|
| **Windows Server 2012 / 2012 R2** | 3.5, 4.6.2 → 4.8 | **Aucun** (absent du tableau Microsoft) | — **à escalader**, voir plus bas |
| Windows Server 2016 | 3.5 + 4.6.2/4.7/4.7.1/4.7.2 | KB5134786 | 2.0.50727.8990 / 4.7.4152.0 |
| Windows Server 2016 | 4.8 | KB5137295 | 4.8.4813.0 |
| Windows Server 2019 | 3.5 + 4.7.2 | KB5137290 | 2.0.50727.9077 / 4.7.4152.0 |
| Windows Server 2019 | 3.5 + 4.8 | KB5137289 | 2.0.50727.9077 / 4.8.4813.0 |
| Windows Server 2022 | 3.5 + 4.8 | KB5137287 | 2.0.50727.9192 / 4.8.4813.0 |
| Windows Server 2022 | 3.5 + 4.8.1 | KB5137284 | 2.0.50727.9192 / 4.8.9366.0 |
| Windows Server 2025 | 3.5 + 4.8.1 | KB5137282 | 2.0.50727.9192 / 4.8.9366.0 |

Postes clients (rarement des serveurs IIS, mais affectés) : Windows 10 21H2/22H2 → KB5137288 (4.8) ou KB5137285 (4.8.1) ; Windows 11 24H2/25H2 → KB5137282 ; 26H1 → KB5137297 + KB5138063 ; 26H2 → KB5137299.

**IIS2Bleed (HTTP.sys)** — mise à jour cumulative Windows de décembre 2026 : Server 2019 ≥ 17763.9623 (KB5134640), Server 2022 ≥ 20348.6016 (KB5133464), Server 2025 ≥ 26100.34029 (KB5134635, ou hotpatch KB5134633). Server 2016 et 2012 ne figurent pas dans le tableau de cette CVE.

## Vérifier une machine

### Le plus simple : le rapport HTML (`Rapport-NemesIIS.ps1`)

PowerShell ISE **en administrateur** → *Fichier* → *Ouvrir* `Rapport-NemesIIS.ps1` → **F5**. Durée : 2 à 5 minutes. Le rapport s'ouvre dans le navigateur et répond à 5 questions (concerné ? correctif actif ? attaqué ? attaque réussie ? antivirus et journaux en ordre ?), puis donne la liste **À faire**.

- Résultats dans `C:\ProgramData\IR-NemesIIS\` (dossier réservé aux Administrateurs et à SYSTEM) : `Rapport-<serveur>-<date>.html` (**à joindre au ticket**), `.txt`, `.csv` des attaques.
- Si le serveur est compromis, il copie automatiquement les preuves de base (journaux IIS, journaux Windows, fichiers déposés…) dans un `.zip`, **secrets masqués**. Pour une collecte complète, lancer en plus `Export-NemesIISForensics.ps1` (voir [Machine compromise](#machine-compromise--procédure)).
- Il garde l'état de chaque passage : au lancement suivant, il affiche **ce qui a changé** (ex. correctif `MANQUANT` → `ACTIF`).
- Il indique **où sont les clés ASP.NET** du serveur (dans les détails techniques, valeurs jamais lues) : c'est ce qui permet de choisir la méthode pour [les renouveler](#renouveler-les-clés-aspnet-machinekey).
- Si le dossier `C:\ProgramData\IR-NemesIIS` existe déjà avec d'autres droits (créé par un autre compte), le script refuse de s'en servir : le signaler à l'équipe sécu, le renommer, relancer.

| Verdict | Que faire |
|---|---|
| `SERVEUR COMPROMIS` / `FAILLE EXPLOITÉE` | **Stop.** Suivre [Machine compromise](#machine-compromise--procédure). |
| `VULNÉRABLE` / `ATTAQUÉ SANS SUCCÈS - CORRECTIF À ACTIVER` | [Corriger](#corriger) tout de suite, relancer le rapport. |
| `PROTÉGÉ` / `PROTÉGÉ (tentatives échouées)` / `NON CONCERNÉ` | Rien, sauf les points « À faire » restants (journaux, antivirus). |

### En ligne de commande (`Test-NemesIIS.ps1`)

```powershell
# PowerShell "Exécuter en tant qu'administrateur"
.\Test-NemesIIS.ps1                    # correctif + exposition + indices d'attaque (depuis le 01/12/2026)
.\Test-NemesIIS.ps1 -Since 2026-11-01  # élargir la recherche d'indices
.\Test-NemesIIS.ps1 -SkipIocScan       # uniquement correctif + exposition (rapide)
```

Le script **ne modifie rien**. Il compare **à la fois** le KB installé et la version réelle de `System.Web.dll` (un KB installé sans redémarrage laisse l'ancien fichier en place → `[À VÉRIFIER]`).

| Résultat | Signification | Que faire |
|---|---|---|
| `[INDICE DE COMPROMISSION]` | Trace d'attaque connue trouvée (webshell, tâche, compte, requête dans les journaux IIS…) | **Stop.** Ne rien nettoyer. Lancer `Export-NemesIISForensics.ps1`, prévenir l'équipe sécu. |
| `[VULNÉRABLE]` | .NET non corrigé (ou Server 2012/2012 R2) | Corriger (ci-dessous). Si IIS est actif : **priorité maximale**. |
| `[À VÉRIFIER]` | KB installé mais redémarrage en attente / version non reconnue | Redémarrer, relancer le script. |
| `[CORRIGÉ]` | Version corrigée active | Faire quand même la recherche d'indices si le serveur était exposé entre le 08/12 et le correctif. |
| `[NON CONCERNÉ]` | Pas d'ASP.NET .NET Framework sur la machine | Rien. |

Codes de sortie : `0` rien de vulnérable · `1` à vérifier · `2` vulnérable **ou** compromission suspectée.

## Corriger

### Server 2016 / 2019 / 2022 / 2025 — action L1

1. Windows Update → installer **toutes** les mises à jour de décembre 2026 (la mise à jour **.NET Framework** *et* la **mise à jour cumulative Windows**). Hors ligne / WSUS : KB du tableau ci-dessus.
2. **Redémarrer le serveur** (obligatoire — `w3wp.exe` continue sinon d'utiliser l'ancien code). Derrière un répartiteur de charge : **chaque nœud**.
3. Relancer `.\Test-NemesIIS.ps1` → doit afficher `[CORRIGÉ]` partout.
4. Si le rapport indique une attaque réussie, un vol de clés ou une compromission : [renouveler les clés ASP.NET](#renouveler-les-clés-aspnet-machinekey) — le correctif ne rend pas inutiles des clés déjà volées.

### Server 2012 / 2012 R2 — **à escalader équipe sécu/infra**

Aucun correctif Microsoft. En attendant la migration :

1. **Retirer l'exposition Internet** du site IIS (pare-feu : n'autoriser que les IP nécessaires, ou passer derrière un VPN). C'est la seule protection fiable.
2. Si IIS n'héberge rien d'utile : `Stop-Service W3SVC; Set-Service W3SVC -StartupType Disabled`.
3. Mitigation temporaire publiée par VulnCheck (non reprise dans l'avis Microsoft, **à tester avant production**, peut casser une application ancienne) — désactiver l'ancienne gestion des chemins :
   ```xml
   <!-- %windir%\Microsoft.NET\Framework64\v4.0.30319\Aspnet.config, dans <runtime> (idem Framework\ en 32 bits) -->
   <AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=false" />
   ```
   puis `iisreset`. Le script indique si cette mitigation est présente — elle reste `[VULNÉRABLE]` : ce n'est pas un correctif.
4. Signature IPS disponible sur FortiGate (« MS NET Framework CVE-2026-142748 Remote Code Execution ») et règles WAF Azure/Cloudflare/Akamai : utiles en complément, jamais à la place.

## Machine compromise — procédure

**Règle d'or : collecter AVANT de nettoyer.** Supprimer un webshell ou un compte d'abord efface la preuve de ce qui a été fait et empêche de savoir si tout a été retiré.

### 1. Isoler (sans éteindre)
Couper l'accès Internet entrant/sortant du serveur au pare-feu (garder un accès d'administration). **Ne pas redémarrer, ne pas éteindre** : les processus injectés et les connexions en cours seraient perdus.

### 2. Collecter
```powershell
# PowerShell administrateur — de préférence vers un disque/partage EXTERNE au serveur
.\Export-NemesIISForensics.ps1 -OutputPath E:\IR
.\Export-NemesIISForensics.ps1 -OutputPath E:\IR -Since 2026-11-15
```
Le script **ne modifie pas le système** (il lit et copie uniquement). Durée : 5 à 30 minutes selon la taille des journaux. Il produit un dossier `IR-<machine>-<date>-<aléatoire>` (à la racine de `C:\` par défaut), **lisible uniquement par les Administrateurs et SYSTEM** — il contient des données sensibles (journaux de sécurité, configurations, historiques) que l'identité du pool IIS, donc l'attaquant, ne doit pas pouvoir lire. **Aucun secret n'est emporté** : clés machineKey et mots de passe des fichiers `.config` sont masqués dans les copies, et ni les ruches SAM/SECURITY ni aucune autre ruche ne sont collectées. Dedans : `collecte\`, une archive `.zip` et son empreinte SHA256 (**à noter dans le ticket**).

| Dossier | Ce qu'il contient | À quoi ça sert |
|---|---|---|
| `00-RESUME.txt` | **À lire en premier** : liste des éléments suspects trouvés automatiquement, par catégorie | Savoir par où commencer |
| `iis\` | Configuration IIS complète, sites, pools, **modules natifs** (signature), journaux IIS + HTTPERR, `requetes-suspectes.csv` | **Heure d'entrée** et IP de l'attaquant ; module IIS malveillant |
| `aspnet\` | Inventaire **Temporary ASP.NET Files** (DLL compilées = code injecté), machine.config/web.config/Aspnet.config, emplacement des machineKey (valeurs masquées) | Ce que l'exploit a exécuté ; clés à faire tourner |
| `web\` | Inventaire de toutes les racines web avec dates | **Webshells** ajoutés/modifiés |
| `evtx\` | **Export complet** des journaux Windows (Security, System, PowerShell, Sysmon, Defender, RDP, tâches, WMI, BITS…) + politique d'audit | Analyse approfondie (Chainsaw, Hayabusa, Event Viewer) |
| `events\` | Les événements clés en **CSV lisibles** : comptes créés (4720), ajouts aux groupes (4732…), services installés (7045), tâches (4698), processus (4688), sessions, scripts PowerShell (4104), Defender | Retracer **qui/quoi/quand** sans outil |
| `accounts\` | Utilisateurs et groupes locaux, profils, et sur un contrôleur de domaine : comptes AD modifiés, groupes privilégiés, GPO | **Comptes ajoutés** |
| `persistence\` | Tâches planifiées (XML complet), services (+ signature), clés Run/Winlogon/LSA/AppInit/IFEO, dossiers Démarrage, WMI, BITS, portproxy | **Tout ce qui relance l'attaquant** |
| `processes\` | Processus (ligne de commande, parent, signature) et **toutes les DLL chargées** dans chaque processus | **Injections** (DLL non signée dans w3wp/lsass/svchost, WerFault qui tourne en continu, svchost 32 bits) |
| `drivers\` | Pilotes noyau + signature, pilotes récents/orphelins, `bcdedit` | **Rootkit** |
| `network\` | Connexions TCP/UDP par processus, cache DNS, routes, ARP, hosts, proxy, pare-feu, partages, sessions RDP | Serveurs de contrôle (C2), rebonds |
| `defender\` | Exclusions, état, détections, journaux MPLog | Exclusions ajoutées par l'attaquant |
| `files\` | Chronologie des exécutables/scripts créés depuis la date `-Since` (hash + signature) ; `copies\` = fichiers suspects renommés `<sha256>.bin` | Outils déposés ; échantillons pour analyse |
| `users\`, `system\` | Historiques PowerShell (y compris SYSTEM), Prefetch, KB installés, logiciels | Ce qui a été exécuté, même effacé depuis |
| `MANIFEST-SHA256.csv` | Empreinte de chaque fichier collecté | Intégrité de la preuve |

> L'antivirus du poste d'analyse peut détecter des fichiers de `files\copies\` : c'est attendu, ce sont les échantillons. Ne pas ouvrir/exécuter ces fichiers.
>
> Antivirus sur le poste qui télécharge (Bitdefender, Defender…) : le script contient, pour les **reconnaître**, des noms d'outils d'attaque (Mimikatz, GodPotato…). Un blocage reste possible : vérifier l'empreinte SHA256 du fichier, puis demander une exception ciblée sur ce fichier à l'administrateur de l'antivirus. **Jamais d'exclusion de dossier sur un serveur compromis.**

### 3. Analyser — retracer la chronologie
1. `iis\requetes-suspectes.csv` → **première requête d'exploitation** (heure UTC) et IP sources.
2. `aspnet\temporary-aspnet-files.csv` + `files\copies\` → DLL compilées à cette heure-là : **le code injecté** (décompilable avec ILSpy/dnSpy).
3. `events\processus-crees.csv` / `events\sysmon.csv` → commandes lancées par `w3wp.exe` (si l'audit 4688 ou Sysmon était actif — le résumé le signale sinon).
4. `files\chronologie-fichiers-recents.csv` → outils déposés après cette heure.
5. `events\comptes-crees-modifies.csv`, `events\ajouts-groupes.csv`, `events\services-installes-*.csv`, `events\taches-planifiees.csv` → persistance mise en place.
6. `network\tcp.csv` + `network\cache-dns.csv` → où le serveur se connecte.

### 4. Décider : nettoyer ou reconstruire — **à escalader équipe sécu**
**Reconstruire** (réinstallation propre + restauration des **données** uniquement, depuis une sauvegarde antérieure au 08/12/2026) si l'un de ces éléments est présent : passage en SYSTEM (GodPotato, PrintSpoofer, compte admin créé), pilote non signé ou inconnu, injection dans un processus système, Mimikatz / accès à LSASS, ou rebond vers un contrôleur de domaine. Dans ces cas, un nettoyage ne garantit rien.
Sinon (code exécuté uniquement en tant que pool IIS, webshell sans élévation), un nettoyage ciblé est envisageable.

### 5. Nettoyer (si décidé) — dans cet ordre
L'ordre compte : certaines tâches **re-téléchargent** l'implant toutes les 5 minutes. Supprimer d'abord ce qui relance, ensuite les fichiers.

```powershell
# a) Appliquer le correctif + redémarrer (sinon réinfection immédiate)
# b) Persistance — adapter les noms à ce que liste 00-RESUME.txt
Unregister-ScheduledTask -TaskName 'WinComponent' -Confirm:$false          # idem WinUpdate, WinWatchdog, MicrosoftEdgeUpdateTask<xxxx>
Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'WinComponent'
Stop-Service '<service>'; sc.exe delete '<service>'                          # services listés [SERVICE]
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer | Where-Object Name -eq '<nom>' | Remove-CimInstance   # [WMI]
# c) Comptes
Remove-LocalUser -Name '<svc_iis...>'                                      # et retirer les ajouts aux groupes [GROUPE]
# d) Defender
Remove-MpPreference -ExclusionPath '<chemin listé [DEFENDER]>'
# e) Fichiers : webshells [WEB], outils [FICHIER], dossiers EdgeComponentStaging / ProgramData\netsvc / winsvc.exe, modules IIS [MODULE-IIS]
# f) Code compilé injecté
iisreset /stop; Remove-Item "$env:windir\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files\*" -Recurse -Force; iisreset /start
```

### 6. Faire tourner les secrets (obligatoire, même après reconstruction)
- **Clés ASP.NET (machineKey)** : voir [Renouveler les clés ASP.NET](#renouveler-les-clés-aspnet-machinekey). Les clés volées permettent sinon de revenir **sans exploit**, même sur un serveur corrigé.
- Mots de passe des **comptes de pool**, **chaînes de connexion** (SQL…), clés d'API et certificats présents sur le serveur ; mots de passe de **tous les comptes qui se sont connectés** au serveur depuis le 08/12 si Mimikatz/LSASS est en cause.
- Cloud : considérer l'identité managée / le rôle de l'instance comme compromis.

### 7. Vérifier
Relancer `.\Test-NemesIIS.ps1` : `[CORRIGÉ]` et **aucun** `[INDICE DE COMPROMISSION]`. Surveiller les journaux IIS et les connexions sortantes pendant au moins 2 semaines.

## Renouveler les clés ASP.NET (machineKey)

**Pourquoi.** Les clés ASP.NET signent et chiffrent les cookies de connexion et les données des pages (ViewState). Un attaquant qui les a volées peut **fabriquer une requête que le serveur exécute**, **sans passer par la faille** : le correctif ne le bloque pas. Seules de nouvelles clés le bloquent.

**Quand.** Si le rapport indique `SERVEUR COMPROMIS`, `FAILLE EXPLOITÉE` ou un **vol de clés**. Par prudence, aussi pour un serveur **exposé sur Internet et non corrigé** pendant la vague d'attaques (à partir du 09/12/2026).

**Avant de commencer — dans cet ordre :**
1. Correctif **actif** (rapport : `Le correctif Microsoft est-il actif ? Oui`) et nettoyage terminé. Sinon l'attaquant vole aussi les nouvelles clés.
2. Prévenir : **tous les utilisateurs du site seront déconnectés** (RD Web Access compris) et les formulaires en cours seront perdus. Le faire hors heures de pointe.
3. Regarder **où sont les clés** : rapport HTML → *Détails techniques* → tableau **Clés ASP.NET** (ou `aspnet\machinekeys-emplacements.txt` dans la collecte de l'export). Deux cas possibles, souvent les deux sur un même serveur.

| Le rapport indique | Ce que ça veut dire | Méthode |
|---|---|---|
| `EXPLICITE (écrite dans le fichier)` + chemin d'un `web.config` | La clé est écrite en clair dans ce fichier | **A** |
| `auto-générée (registre)` ou `auto-générée` | Windows a créé la clé tout seul et la garde dans le registre | **B** |
| Exchange, SharePoint, ou plusieurs serveurs derrière un répartiteur de charge | Clés partagées entre serveurs ou gérées par le produit | **À escalader équipe sécu/infra** (voir plus bas) |

### Méthode A — clé écrite dans un `web.config` (action L2, ou L1 accompagné)

**Avec le Gestionnaire IIS :** sélectionner le site ou l'application dont le `web.config` est cité → *Clé d'ordinateur* (Machine Key) → Méthode de validation **HMACSHA256**, Méthode de chiffrement **AES** → dans le volet *Actions* : **Générer les clés** → **Appliquer**.

**Ou en PowerShell administrateur** (les clés ne sont jamais affichées) :
```powershell
Import-Module WebAdministration
# Chemin IIS du site / de l'application dont le web.config contient la clé (voir Get-Website et Get-WebApplication)
$cible = 'IIS:\Sites\Default Web Site\RDWeb\Pages'
# Sauvegarde du web.config dans le dossier protégé (contient les anciennes clés : à supprimer une fois le site validé)
$wc = Join-Path ([Environment]::ExpandEnvironmentVariables((Get-Item $cible).PhysicalPath)) 'web.config'
Copy-Item $wc "$env:ProgramData\IR-NemesIIS\web.config.$((Get-Date).ToString('yyyyMMdd-HHmm')).avant-rotation"
function New-HexKey([int]$octets) { $b = New-Object byte[] $octets; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { $_.ToString('X2') }) }
Set-WebConfigurationProperty -PSPath $cible -Filter system.web/machineKey -Name validation    -Value HMACSHA256
Set-WebConfigurationProperty -PSPath $cible -Filter system.web/machineKey -Name decryption    -Value AES
Set-WebConfigurationProperty -PSPath $cible -Filter system.web/machineKey -Name validationKey -Value (New-HexKey 64)
Set-WebConfigurationProperty -PSPath $cible -Filter system.web/machineKey -Name decryptionKey -Value (New-HexKey 32)
```
Répéter pour **chaque** `web.config` listé `EXPLICITE`. IIS recharge le site tout seul quand son `web.config` change.

Si la clé est dans `machine.config` ou dans le `web.config` racine de `C:\Windows\Microsoft.NET\Framework*\…\Config\` (niveau serveur, tous les sites) : Gestionnaire IIS → **nœud du serveur** → *Clé d'ordinateur*, même manipulation, puis `iisreset`. Les dossiers `Framework` (32 bits) et `Framework64` ont chacun leur fichier : en cas de doute, **escalader**.

### Méthode B — clé auto-générée (registre)

ASP.NET garde une clé par identité de pool d'applications. On efface les clés stockées ; ASP.NET en crée de nouvelles au redémarrage d'IIS.
```powershell
foreach ($v in '4.0.30319.0', '2.0.50727.0') {
  Get-ChildItem "HKLM:\SOFTWARE\Microsoft\ASP.NET\$v\AutoGenKeys" -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-ItemProperty -Path $_.PSPath -Name AutoGenKeyV4, AutoGenKey, AutoGenKeyCreationTime, AutoGenKeyFormat -ErrorAction SilentlyContinue
  }
}
iisreset
```
Pool qui tourne sous un **compte de service dédié avec profil chargé** : sa clé est dans le profil de ce compte, pas sous `AutoGenKeys`. Dans ce cas, ou si le doute persiste : appliquer la **méthode A** à ce site. Une clé écrite dans le `web.config` remplace la clé auto-générée, quel que soit l'endroit où celle-ci est stockée.

### Exchange, SharePoint, fermes de serveurs — à escalader équipe sécu/infra
- **Plusieurs serveurs derrière un répartiteur de charge** : ils doivent tous avoir **les mêmes** nouvelles clés. Générer une fois (méthode A), puis recopier le bloc `<machineKey>` sur les autres nœuds par un canal sûr : **jamais par e-mail ni dans un ticket**.
- **SharePoint** : la rotation se fait avec les commandes SharePoint (`Set-SPMachineKey` puis `Update-SPMachineKey` par application web), puis `iisreset` sur **tous** les serveurs de la ferme. Ne pas modifier les `web.config` à la main.
- **Exchange** : ne pas modifier les `web.config` d'Exchange à la main ; suivre la procédure Microsoft pour la version installée.

### Vérifier
1. Le site s'ouvre et on peut se reconnecter (pour RD Web Access : connexion et lancement d'une application).
2. Relancer `Rapport-NemesIIS.ps1` : verdict sans nouvelle alerte.
3. Supprimer les sauvegardes `web.config.*.avant-rotation` une fois le site validé.
4. Changer aussi les autres secrets du serveur : mots de passe des **chaînes de connexion** (SQL…), des **comptes de pool**, clés d'API (voir [étape 6 de la procédure compromission](#6-faire-tourner-les-secrets-obligatoire-même-après-reconstruction)).

## Indices de compromission connus (publiés par Huntress, Acronis, Rapid7, Talos, CrowdStrike)

| Type | Indice |
|---|---|
| Journaux IIS | Chemins anormalement longs (150-300 caractères), guillemets/séparateurs Unicode encodés (`%E2%80%9C`, `%E2%80%A8`…), jeton de session `(S(...))`, référence à `WinSxS` / `aspnet_webadmin`, puis lecture d'un fichier `o_xxxxxx.txt`. **Le code HTTP (200/404/500) ne prouve rien.** |
| Processus | `w3wp.exe` qui lance `csc.exe`/`vbc.exe` hors déploiement, `cmd.exe`, `powershell.exe`, `certutil.exe`, `mshta.exe`, `whoami`, `net`, `netstat`, `ipconfig`, `tasklist` |
| Fichiers | `C:\Windows\Temp\o_*.txt`, `C:\Windows\Temp\KB*.tmp`, `C:\ProgramData\winsvc.exe`, `C:\ProgramData\netsvc\`, `%TEMP%\EdgeComponentStaging\` (Python embarqué), webshells `_vti_<6 hex>.aspx` dans `aspnet_client`, `system_web`, `Config`, `App_Start` |
| Persistance | Tâches `WinComponent`, `WinUpdate`, `WinWatchdog`, `MicrosoftEdgeUpdateTask<4 hex>` ; valeur Run `WinComponent` ; `MicrosoftEdgeUpdate.cmd` / `WinComponent.lnk` dans Démarrage |
| Comptes | Administrateur local caché commençant par `svc_iis` |
| Defender | Exclusions ajoutées (`C:\ProgramData\netsvc`, dossier de l'implant) |
| Outils | Cobalt Strike (injecté dans `WerFault.exe` ou `svchost.exe -k wksvc` 32 bits), GodPotato, PrintSpoofer, Mimikatz, XMRig, FinalNimAgent, NukeRAT, Invoke-ConPtyShell |

Ces indices évoluent vite et plusieurs groupes exploitent la faille avec des outils différents : **l'absence d'indice connu ne prouve pas l'absence de compromission**. Le script d'export ne se limite pas à cette liste (anomalies génériques : signatures, dates, emplacements).

## Limites connues

- **Pas de script bash** : la faille ne concerne que Windows / .NET Framework. Linux (y compris Mono) n'est pas visé par l'avis Microsoft.
- **Conteneurs Windows** (`mcr.microsoft.com/dotnet/framework/aspnet`) : non sondés par le script. Reconstruire l'image sur une base de décembre 2026 (`docker pull` de l'image de base puis rebuild).
- La détection compare `System.Web.dll` aux versions du tableau Microsoft du 11/12/2026. Une mise à jour .NET ultérieure (janvier 2027…) donnera des versions plus élevées, correctement vues comme corrigées.
- Les journaux IIS ne sont analysés que s'ils existent encore (rotation, suppression par l'attaquant) ; sans audit 4688 ni Sysmon, les commandes exécutées ne sont visibles qu'indirectement (Prefetch, fichiers déposés, Defender).
- Le script d'export ne collecte **ni ruches de registre (SAM/SECURITY/SYSTEM/SOFTWARE), ni Amcache, ni capture mémoire** : ce sont des opérations proches de celles d'un vol d'identifiants, réservées aux outils forensiques de l'équipe sécu (KAPE, Velociraptor…). Les clés de persistance du registre sont tout de même exportées en CSV.
- `Rapport-NemesIIS.ps1` lit les détections de **Windows Defender** uniquement. Avec un autre antivirus/EDR (Bitdefender…), il le signale comme actif mais **ses détections sont à consulter dans sa propre console**.
- Pas de **capture mémoire** : si un implant purement en mémoire est suspecté (Cobalt Strike), faire une capture avec l'outil de l'équipe sécu **avant** tout redémarrage.

## Impact sur nos solutions

| Solution | Statut | Remarque |
|---|---|---|
| Proxmox VE | Non impacté | L'hyperviseur (Debian) n'utilise pas .NET Framework ; les **VM Windows** hébergées doivent être vérifiées individuellement |
| Docker | À vérifier | Seulement les conteneurs **Windows** basés sur `dotnet/framework/aspnet` ; conteneurs Linux non concernés |
| LXC | Non impacté | Conteneurs Linux uniquement |
| Veeam | À vérifier | **Veeam Backup Enterprise Manager** s'appuie sur IIS + ASP.NET : impacté s'il est installé ; serveur B&R seul : vérifier si IIS est présent |
| Nakivo | Non impacté | Director basé sur Java/Tomcat, pas ASP.NET |
| 3CX | À vérifier | 3CX v20 (Debian) non concerné ; anciennes installations **3CX sous Windows** pouvaient utiliser IIS |
| Elastix | Non impacté | Linux/PHP |
| Andrisoft WANGuard | Non impacté | Linux |
| Datalust Seq | À vérifier | Seq utilise .NET moderne (non affecté par NemesIIS), mais sous Windows il écoute via **HTTP.sys** → concerné par IIS2Bleed (CVE-2026-145705) : appliquer la mise à jour cumulative |
| LibreNMS | Non impacté | Linux/PHP |
| Observium | Non impacté | Linux/PHP |
| Debian | Non impacté | Non visé par l'avis (Mono est une implémentation distincte) |
| Ubuntu | Non impacté | Non visé par l'avis (Mono est une implémentation distincte) |
| Windows Server 2012 / 2012 R2 | Impacté | **Aucun correctif** — isoler/mitiger, escalade, migration |
| Windows Server 2016 | Impacté | KB5134786 ou KB5137295 + redémarrage |
| Windows Server 2019 | Impacté | KB5137290 ou KB5137289 + CU KB5134640 (IIS2Bleed) + redémarrage |
| Windows Server 2022 | Impacté | KB5137287 ou KB5137284 + CU KB5133464 + redémarrage |
| Windows Server 2025 | Impacté | KB5137282 + CU KB5134635 + redémarrage |
| SMB (Samba, Debian) | Non impacté | — |
| SFTP (Debian) | Non impacté | — |
| Cisco | Non impacté | — |
| Ubiquiti | Non impacté | — |
| HP/Aruba | Non impacté | — |
| FortiGate | Non impacté | Non vulnérable ; signature IPS disponible pour protéger les IIS situés derrière |
| FortiAnalyzer | Non impacté | Utile pour rechercher les alertes IPS NemesIIS dans l'historique |
| FortiManager | Non impacté | — |
| Sophos | Non impacté | Non vulnérable ; vérifier la disponibilité d'une signature IPS pour les IIS situés derrière |
| nginx | Non impacté | Non vulnérable ; un nginx en reverse-proxy devant IIS ne protège pas (la requête est transmise) |
| Certbot | Non impacté | — |
| Odoo (self-hosted) | Non impacté | Python |
| Nextcloud | Non impacté | PHP |
| JumpCloud | Non impacté | L'agent Windows n'est pas une application ASP.NET |
| Python | Non impacté | — |
| Django | Non impacté | — |
| React | Non impacté | Front-end ; si servi par un IIS avec ASP.NET installé, c'est le serveur IIS qui est concerné |
| PHP | Non impacté | PHP sous IIS (FastCGI) n'est pas ASP.NET, mais le **serveur IIS** reste vulnérable si ASP.NET est installé |
| MikroTik | Non impacté | — |
| Ceph | Non impacté | — |
| QEMU-KVM | Non impacté | — |

## Références

- [Microsoft — CVE-2026-142748 (.NET Framework Remote Code Execution)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Microsoft — CVE-2026-145705 (HTTP.sys Information Disclosure, « IIS2Bleed »)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [CISA — Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FortiGuard Outbreak Alert — NemesIIS](https://fortiguard.fortinet.com/outbreak-alert/nemesiis)
- [Huntress — Exploitation of NemesIIS (indices de compromission)](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Rapid7 — NemesIIS analysis](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/)
- [Cisco Talos — NemesIIS and IIS2Bleed](https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation)
- [Acronis — NemesIIS, persistance observée](https://www.acronis.com/en/blog/posts/critical-nemesiis-vulnerability-in-iis-and-aspnet-what-you-need-to-know/)
