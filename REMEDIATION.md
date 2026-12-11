# Arbre de décision — quelle action de remédiation effectuer ?

Ce document ne répète pas les tableaux de versions corrigées (ils sont déjà dans
[`php2shell/README.md`](php2shell/README.md) et [`broccoli2shell/README.md`](broccoli2shell/README.md)).
Il sert à répondre à une seule question, une fois qu'un script a affiché `[VULNÉRABLE]` ou
`[À VÉRIFIER]` : **concrètement, quelle commande lancer, ou quelle doc aller lire ?**

Suivre l'arbre dans l'ordre : type de machine → OS → distribution/version → mode
d'installation (gestionnaire de paquets / Docker / Snap) → faille concernée → action.

## Vue d'ensemble

```
Type de machine
 ├─ VM / bare-metal ─────┐
 ├─ LXC ──────────────────┤  → même procédure que VM/bare-metal (voir note kernel ci-dessous)
 └─ Image/conteneur Docker/Podman lui-même → jamais patché en place, voir §5
                          │
                          ▼
                    Windows / Linux
                          │
              ┌───────────┴───────────┐
              ▼                       ▼
        Distribution Linux      Variante Windows
        (Debian/Ubuntu/Alpine/   (XAMPP/WAMP, IIS,
         autre)                   installeur officiel,
              │                    Docker Desktop)
              ▼                       │
      Gestionnaire de paquets   Mode d'installation
      (apt/apk/snap/pip/nvm/    (installeur/IIS/
       binaire manuel)           winget/choco/Docker)
              │                       │
              └───────────┬───────────┘
                          ▼
                 Quelle faille, quel composant ?
                 (PHP2Shell / Broccoli2Shell)
                          │
                          ▼
                 Doc / commande de remédiation (§6)
```

## 1. Type de machine

### VM ou bare-metal
Rien de particulier — aller directement à la section 2 (OS).

### LXC (conteneur système, ex. Proxmox)
Un LXC **partage le kernel de son hôte** (contrairement à une VM), mais cela ne change
**rien** à la procédure de remédiation **pour une faille userspace** (PHP2Shell,
Broccoli2Shell, CVE-2026-109518/APT) : les versions de PHP, Node.js, libbrotli, .NET, APT
installées *dans* le LXC sont des paquets/binaires userspace, totalement indépendants du
kernel de l'hôte Proxmox. → Traiter exactement comme "VM/bare-metal", en continuant à la
section 2 avec la distribution installée **dans le LXC** (pas celle du host Proxmox).

⚠️ **Exception : CVE-2026-98432 (faille du noyau).** Pour une faille **kernel**, c'est
l'inverse : patcher **l'hôte Proxmox uniquement** protège tous ses LXC (qui partagent son
noyau) — inutile et sans effet de lancer `test_cve-2026-98432.sh` dans chaque LXC. En
revanche, une **VM** Proxmox a son propre noyau indépendant : elle doit être vérifiée et
patchée **séparément**, le correctif de l'hôte ne la protège pas.

### Image ou conteneur Docker/Podman (c'est lui l'objet vulnérable, pas l'hôte)
Ne jamais corriger *dans* un conteneur en cours d'exécution (`exec` + `apt upgrade`
dans le conteneur) : il sera recréé avec l'ancienne image au prochain déploiement/reboot,
et la correction disparaît. Toujours :
1. `docker pull` une image upstream déjà corrigée, ou
2. reconstruire l'image (`docker build`) avec une base (`FROM ...`) mise à jour,

puis redéployer. Avant de conclure qu'aucune image locale n'est concernée, relancer le
script avec `--scan-images`/`-ScanImages` (sinon une image jamais démarrée reste invisible
— voir "Confiance : PARTIELLE" dans le [`README.md`](README.md) racine).

## 2. Système d'exploitation

- **Linux** → section 3, puis 4a.
- **Windows** → section 4b directement (pas de notion de distribution/gestionnaire de paquets système équivalente).

## 3. Linux — distribution et version

| Distribution détectée | Remarque |
|---|---|
| Debian 12 / 13 | Rétroportage de sécurité suivi — voir tableau Debian dans `php2shell/README.md` / `broccoli2shell/README.md` |
| Ubuntu 22.04 / 24.04 / 26.04 / 26.10 | Idem, rétroportage suivi dans le dépôt principal |
| Ubuntu 16.04 / 18.04 / 20.04 | Rétroportage uniquement si **Ubuntu Pro/ESM** est actif — sinon EOL réel, pas de correctif possible sans migration |
| Alpine | Suivi via `apk` — versions souvent alignées sur upstream, vérifier le tableau Alpine |
| Autre (RHEL/CentOS, Arch, compilé maison) | **Non couvert par les tableaux distro** — se fier uniquement à la version upstream réelle du binaire (`php -v`, `node -v`, etc.) |

## 4. Mode d'installation

### 4a. Linux

| Gestionnaire / mode | Action type |
|---|---|
| `apt`/`dpkg` (paquet trouvé via `dpkg -S`) | `sudo apt update && sudo apt install --only-upgrade <paquet>` — nom exact donné par le script (ligne `PKG`) |
| `apk` (Alpine) | `sudo apk update && sudo apk add --upgrade <paquet>` |
| `snap` | `sudo snap refresh <nom-du-snap>` (ex. `sudo snap refresh node`, `sudo snap refresh php8`) |
| `pip` (Python Brotli/brotlicffi) | `pip install --upgrade brotli brotlicffi` — dans le **même venv/interpréteur** que celui signalé par le script |
| NodeSource (dépôt officiel Node.js) | `sudo apt update && sudo apt install --only-upgrade nodejs` |
| `nvm` | `nvm install --lts && nvm alias default lts/*` |
| Binaire manuel / compilé maison (aucun paquet trouvé) | Pas de commande système : télécharger/recompiler la version corrigée vous-même, puis remplacer le binaire |
| Node/PHP installé par défaut via **apt Debian/Ubuntu** (pas NodeSource/Sury) et EOL depuis longtemps | ⚠️ Piège fréquent : le dépôt distro par défaut fige souvent une vieille version sans suivi de sécurité actif pour Node.js (contrairement à PHP, qui lui bénéficie d'un vrai rétroportage distro — voir §3). Dans ce cas, changer de source (NodeSource) plutôt qu'attendre un correctif distro qui ne viendra pas. |

### 4b. Windows

| Mode d'installation | Action type |
|---|---|
| XAMPP / WAMP (trouvé par recherche récursive, PHP) | Réinstaller le paquet XAMPP/WAMP packageant une version PHP ≥ corrigée — **Windows Update ne les met pas à jour** |
| IIS + FastCGI (`applicationHost.config`) | Télécharger un `php-cgi.exe` corrigé sur <https://windows.php.net/download/>, remplacer le binaire au chemin trouvé, redémarrer le pool d'applications IIS |
| Node.js installeur officiel / PATH | Réinstaller depuis <https://nodejs.org> (choisir la ligne LTS active), ou `winget upgrade OpenJS.NodeJS.LTS` |
| IIS + ASP.NET (.NET Framework 3.5/4.x, intégré à Windows) | Windows Update uniquement (mise à jour .NET Framework mensuelle) puis **redémarrage** — `winget` ne concerne pas .NET Framework (voir `nemesiis/`) |
| .NET runtime | `winget upgrade Microsoft.DotNet.Runtime.8` (adapter la version concernée : 8/9/10) |
| .NET self-contained (appli publiée avec son propre runtime) | Un upgrade système ne suffit pas — republier l'application avec le SDK à jour |
| Docker Desktop (conteneurs/images) | Même règle que §1 "Image Docker" : `docker pull`/rebuild, jamais de correctif en place |

## 5. Docker/Podman ou Snap présents sur l'hôte, quelle que soit la distribution

- **Docker/Podman installé** → toujours relancer le script correspondant avec
  `--scan-images`/`-ScanImages` avant d'affirmer que la machine n'est pas vulnérable (une
  image locale jamais démarrée est invisible sinon — c'est la différence entre
  "Confiance : PARTIELLE" et "Confiance : COMPLÈTE", voir [`README.md`](README.md)).
- **Snap installé** → vérifier aussi les paquets snap (`snap list`) pour `php*`/`node*` en
  plus du gestionnaire de paquets système : un snap suit son propre cycle de mise à jour,
  indépendant de `apt`/`apk`.

## 6. Quelle faille, quelle doc lire pour corriger

| Faille | Composant trouvé vulnérable | Doc à lire en détail | Commande type (voir §4 pour le mode exact) |
|---|---|---|---|
| PHP — lot 19/11/2026 (18 CVE) | PHP via paquet système, Debian | [`php-novembre-2026/README.md`](php-novembre-2026/README.md) — tableau Debian | `apt install --only-upgrade 'php*'` |
| PHP — lot 19/11/2026 (18 CVE) | PHP via paquet système, Ubuntu (aucune USN à ce jour) | [`php-novembre-2026/README.md`](php-novembre-2026/README.md) — avertissement Ubuntu | Surveiller `ubuntu.com/security/notices`, ou dépôt tiers Sury en dernier recours |
| PHP2Shell | PHP via paquet système | [`php2shell/README.md`](php2shell/README.md) — tableau "Paquets Debian/Ubuntu" | `apt install --only-upgrade php8.x-*` |
| PHP2Shell | Branche EOL sans rétroportage trouvé | [`php2shell/README.md`](php2shell/README.md) — section "Procédure" | Migrer vers 8.2/8.3/8.4/8.5 |
| PHP2Shell | XAMPP/WAMP/IIS (Windows) | [`php2shell/README.md`](php2shell/README.md) | Voir §4b ci-dessus |
| PHP2Shell | Conteneur Docker/Podman | [`php2shell/README.md`](php2shell/README.md) — "Mitigation" | Voir §1 "Image Docker" ci-dessus |
| Broccoli2Shell | `libbrotli` système | [`broccoli2shell/README.md`](broccoli2shell/README.md) — tableau "Paquets" | `apt/apk install --only-upgrade libbrotli1` |
| Broccoli2Shell | Node.js | [`broccoli2shell/README.md`](broccoli2shell/README.md) — tableau Node | Voir §4a/4b "Node" ci-dessus |
| Broccoli2Shell | Python `brotli`/`brotlicffi` | [`broccoli2shell/README.md`](broccoli2shell/README.md) — section Python | `pip install --upgrade brotli brotlicffi` |
| Broccoli2Shell | .NET (partagé ou self-contained) | [`broccoli2shell/README.md`](broccoli2shell/README.md) — section .NET | Voir §4a/4b ".NET" ci-dessus |
| Broccoli2Shell | Copie embarquée (Pillow, 7-Zip, DuckDB, woff2…) | [`broccoli2shell/README.md`](broccoli2shell/README.md) — "Copies embarquées" | Mettre à jour le paquet applicatif qui l'embarque (ex. `pip install --upgrade Pillow`), pas de commande système directe |
| Broccoli2Shell | Conteneur Docker/Podman | [`broccoli2shell/README.md`](broccoli2shell/README.md) — "Mitigation" | Voir §1 "Image Docker" ci-dessus |
| CVE-2026-98432 (kernel TCP) | Hôte Proxmox VE | [`cve-2026-98432/README.md`](cve-2026-98432/README.md) | `apt update && apt upgrade` puis **reboot obligatoire** (migrer les VM avant, un nœud à la fois) |
| CVE-2026-98432 (kernel TCP) | VM Linux (Debian/Ubuntu) | [`cve-2026-98432/README.md`](cve-2026-98432/README.md) | Idem, **dans la VM**, indépendamment de l'hôte — voir §1 "Exception LXC/VM" ci-dessus |
| CVE-2026-98432 (kernel TCP) | Ubuntu, pas de correctif stable disponible | [`cve-2026-98432/README.md`](cve-2026-98432/README.md) — "Action à mener" | Mitigation temporaire (`sysctl net.mptcp.enabled=0`) + escalade équipe sécu/infra, pas une action L1 |
| CVE-2026-98432 (kernel TCP) | MikroTik RouterOS 7 | [`cve-2026-98432/README.md`](cve-2026-98432/README.md) | Mise à jour RouterOS standard puis reboot du routeur |
| CVE-2026-98432 (kernel TCP) | Sophos / FortiGate | [`cve-2026-98432/README.md`](cve-2026-98432/README.md) — "Limites" | Non testé par le script — suivre l'avis du fournisseur, escalade équipe sécu |
| CVE-2026-109518 (APT) | Paquet système (Debian/Ubuntu/Proxmox) | [`cve-2026-109518/README.md`](cve-2026-109518/README.md) | `apt update && apt upgrade -o Acquire::Retries=0` |
| CVE-2026-109518 (APT) | Conteneur Docker/Podman | [`cve-2026-109518/README.md`](cve-2026-109518/README.md) | Voir §1 "Image Docker" ci-dessus — reconstruire l'image |
| CVE-2026-109518 (APT) | Ubuntu ≤ 20.04 sans Ubuntu Pro | [`cve-2026-109518/README.md`](cve-2026-109518/README.md) — "Action à mener" | Escalade équipe infra (Ubuntu Pro / migration / mitigation HTTPS) |
| sshole (CVE-2026-123158) | sshd sur Alpine/musl sans PAM (hôte ou conteneur) | [`sshole-cve-2026-123158/README.md`](sshole-cve-2026-123158/README.md) | `apk upgrade openssh-server && rc-service sshd restart` ; reconstruire l'image Docker |
| Fortinet novembre 2026 | FortiManager / FortiAnalyzer / FortiOS en version antérieure aux correctifs | [`fortinet-novembre-2026/README.md`](fortinet-novembre-2026/README.md) | Mise à niveau (8.0.1/7.6.8/7.4.6/7.2.9 FGFM ; 8.0.3/7.6.8 API JRPC ; 8.0.2/7.6.8/7.4.13/7.2.14 FortiOS) |
| Fortinet novembre 2026 | FortiManager/FortiAnalyzer, API JSON activée, correctif 8.0.3 pas encore publié | [`fortinet-novembre-2026/README.md`](fortinet-novembre-2026/README.md) — "En attendant" | `config system admin profile` / `set rpc-permit none` en attendant le correctif |
| NGINX2Root (CVE-2026-123007/123633) | nginx en version antérieure aux correctifs (hôte, conteneur ou image) | [`nginx2root/README.md`](nginx2root/README.md) | `apt install --only-upgrade nginx` si déjà disponible, sinon dépôt officiel nginx.org ; voir §1 "Image Docker" si c'est un conteneur |
| NGINX2Root (CVE-2026-123007/123633) | nginx Plus | [`nginx2root/README.md`](nginx2root/README.md) — "Piège de version" | Comparer manuellement sur le portail support F5, viser 37.0.8.1/37.3.0.1 |
| Apache2Root (CVE-2026-119618) | Apache httpd 2.4.55-2.4.70 avec mod_http2 chargé (hôte, conteneur ou image) | [`apache2root/README.md`](apache2root/README.md) | `apt install --only-upgrade apache2` (Debian/Ubuntu, déjà rétroporté) ; sinon recompiler/reinstaller en 2.4.71+ |
| Apache2Root (CVE-2026-119618) | mod_http2 non chargé, ou module mod_h2 (projet GitHub icing/mod_h2) compilé à part | [`apache2root/README.md`](apache2root/README.md) — "Limites connues" | Si non chargé : non concerné (vérifier avant de patcher en urgence) ; si mod_h2 séparé : comparer manuellement à la version 2.0.43+ du projet |
| Drupal2Root (CVE-2026-132165) | Drupal Core < 10.6.22 / 11.3.22 / 11.4.13 (branche encore maintenue) | [`drupal2root/README.md`](drupal2root/README.md) | `composer require 'drupal/core:^10.6.22'` (adapter le numéro à la branche) puis `drush updatedb -y` |
| Drupal2Root (CVE-2026-132165) | Drupal 7/8/9, ou branche 10.5.x/11.2.x et antérieure (fin de vie, aucun correctif direct) | [`drupal2root/README.md`](drupal2root/README.md) — "Comment corriger" | Migration de branche majeure obligatoire (à escalader équipe sécu/infra) ; en attendant, bloquer l'accès réseau à `/core/install.php` côté serveur web |
| Proxmox novembre 2026 (PSA-00088 à 00095) | Nœud Proxmox VE, paquets `pve-*`/`libpve-*` antérieurs aux correctifs | [`proxmox-novembre-2026/README.md`](proxmox-novembre-2026/README.md) | `apt update && apt full-upgrade` (une seule opération couvre les sept avis) |
| nfs2root (CVE-2026-99362) | Proxmox VE / Debian 12 (bookworm) / Debian 13 (trixie), noyau antérieur au correctif | [`nfs2root/README.md`](nfs2root/README.md) | `apt update && apt upgrade && reboot` (migrer les VM avant, un nœud Proxmox à la fois) |
| nfs2root (CVE-2026-99362) | Ubuntu, toutes branches, aucun correctif disponible | [`nfs2root/README.md`](nfs2root/README.md) — "Comment corriger" | Mitigation : désactiver `nfs-kernel-server` si inutile, sinon restreindre le port 2049/tcp par pare-feu ; surveiller `ubuntu.com/security/CVE-2026-99362` |
| nfs2root (CVE-2026-99362) | Serveur NFS non nécessaire sur la machine (toute distribution) | [`nfs2root/README.md`](nfs2root/README.md) — "Comment corriger" | `systemctl stop nfs-kernel-server && systemctl disable nfs-kernel-server` — action L1 immédiate, sans risque |
| NemesIIS (CVE-2026-142748) | Windows Server 2016/2019/2022/2025, IIS + ASP.NET (.NET Framework), mise à jour .NET antérieure à décembre 2026 | [`nemesiis/README.md`](nemesiis/README.md) | Windows Update (mise à jour .NET **et** cumulative de décembre 2026) puis **redémarrage obligatoire** ; relancer `Test-NemesIIS.ps1` |
| NemesIIS (CVE-2026-142748) | Windows Server 2012 / 2012 R2 (aucun correctif Microsoft) | [`nemesiis/README.md`](nemesiis/README.md) — "Server 2012" | Escalade équipe sécu/infra : retirer l'exposition Internet d'IIS, mitigation `UseLegacyPathHandling=false` à tester, migration |
| NemesIIS (CVE-2026-142748) | `[INDICE DE COMPROMISSION]` (webshell, compte `svc_iis*`, tâche, requête d'exploitation dans les journaux IIS) | [`nemesiis/README.md`](nemesiis/README.md) — "Machine compromise" | **Ne rien nettoyer** : isoler, `Export-NemesIISForensics.ps1`, puis décision nettoyer/reconstruire par l'équipe sécu + rotation des machineKey |
| Joomla2Root (CVE-2026-123214) | Joomla 4.0.0-5.4.10 / 6.0.0-6.2.0, dossier `/installation` encore présent | [`joomla2root/README.md`](joomla2root/README.md) | `rm -rf installation/` immédiatement (mitigation directe), puis mise à jour vers 5.4.11/6.2.1 via `com_joomlaupdate` |
| Joomla2Root (CVE-2026-123214) | Joomla version très ancienne, mise à jour directe vers 5.4.11/6.2.1 risquée (extensions/templates) | [`joomla2root/README.md`](joomla2root/README.md) — "Comment corriger" | Migration par étapes à planifier (escalade équipe sécu/infra) ; en attendant, supprimer `/installation` suffit à neutraliser cette CVE précise |

Dans tous les cas : après toute action, **relancer le script correspondant**
(`test_php2shell.sh`/`Test-Php2Shell.ps1`, `test_broccoli2shell.sh`/`Test-Broccoli2Shell.ps1`,
`test_cve-2026-98432.sh`/`Test-CVE-2026-98432.ps1` ou `test_cve-2026-109518.sh`/`Test-CVE-2026-109518.ps1`,
avec `--scan-images`/`-ScanImages` si Docker/Podman est présent) pour confirmer que la ligne
passe de `[VULNÉRABLE]`/`[À VÉRIFIER]` à `[CORRIGÉ]`/`[OK]`, et que la ligne finale affiche
`Confiance : COMPLÈTE`.
