# Machine compromise : restaurer un snapshot ou une sauvegarde — NemesIIS

Si vous avez un **snapshot ou une sauvegarde d'avant l'entrée de l'attaquant**, restaurer est **plus sûr et plus rapide** que nettoyer à la main : on ne peut jamais être certain d'avoir tout retiré d'une machine compromise. Mais une restauration mal faite ne sert à rien : la machine restaurée est **de nouveau vulnérable** et contient **les mêmes clés ASP.NET que celles qui ont été volées**. L'ordre ci-dessous compte.

## En bref

| Étape | Quoi | Pourquoi |
|---|---|---|
| 0 | Reprendre la main par la **console de l'hyperviseur** | Un mineur sature le processeur : RDP ne répond plus |
| 1 | Trouver **l'heure d'entrée** de l'attaquant | Pour choisir un snapshot **d'avant** |
| 2 | **Garder les preuves** (rapport + snapshot de l'état actuel) | Savoir ce qui a été fait, même après restauration |
| 3 | Restaurer **réseau débranché** | La machine restaurée n'a pas le correctif |
| 4 | **Corriger** avant de reconnecter | Sinon elle est réattaquée en quelques minutes |
| 5 | **Renouveler les clés ASP.NET** et les mots de passe | Le snapshot contient les clés déjà volées |
| 6 | Réintégrer les **données** récentes, données seulement | Ne pas réimporter les fichiers de l'attaquant |
| 7 | Reconnecter, vérifier, surveiller | |

## 0. Reprendre la main quand RDP ne répond plus

Symptôme fréquent : processeur à 100 %, connexion RDP impossible. La cause habituelle est un **mineur de cryptomonnaie** lancé par l'attaquant.

- Utiliser la **console de la VM dans l'hyperviseur** (Proxmox : *Console* ; VMware : *Remote Console* ; Hyper-V : *Se connecter*) : elle fonctionne même si le réseau ou RDP est saturé.
- Si la console est inutilisable : **réduire temporairement le nombre de cœurs ou la limite CPU de la VM** dans l'hyperviseur pour protéger les autres VM, et **déconnecter sa carte réseau**.
- Ne pas supprimer le programme tout de suite : d'abord les étapes 1 et 2.

## 1. Trouver l'heure d'entrée de l'attaquant

L'heure d'entrée est celle de la **première requête d'exploitation réussie** (code 200) dans les journaux IIS. Les heures des journaux IIS sont en **UTC**.

- Le plus simple : `Rapport-NemesIIS.ps1` → *Détails techniques* → tableau **Attaques ayant atteint l'application** : prendre la première ligne en code 200.
- Ou à la main (journaux IIS au format par défaut) :
```powershell
Get-ChildItem C:\inetpub\logs\LogFiles -Recurse -Filter u_ex*.log |
  Select-String 'Shared\+Sub\+New|aspnet_webadmin' |
  Where-Object { $_.Line -match ' 200 \d+ \d+ \d+$' } |
  ForEach-Object { $_.Line.Substring(0, 19) } | Sort-Object | Select-Object -First 1
```
- Prendre une **marge** : choisir un snapshot d'au moins quelques heures **avant** cette heure. Les premiers passages sont souvent de simples tests, mais ils prouvent que la machine était exploitable.
- **Tout ce qui est postérieur est suspect**, y compris les snapshots et les sauvegardes faits après cette heure : ne pas restaurer le **système** depuis ceux-là.
- Si les journaux IIS ne remontent pas assez loin ou ont été effacés : prendre un snapshot **antérieur au 08/12/2026** (publication de la faille).

## 2. Garder les preuves

1. Copier **hors du serveur** le rapport HTML et le `.zip` des preuves (`Rapport-NemesIIS.ps1`), et si possible l'archive de `Export-NemesIISForensics.ps1`.
2. Faire un **snapshot de l'état actuel** (avec la mémoire vive si l'hyperviseur le permet), nommé clairement, par exemple `COMPROMIS-preuve-AAAAMMJJ`. Ne pas le supprimer avant la fin de l'incident.
3. Noter dans le ticket : heure d'entrée, IP de l'attaquant, fichiers déposés, empreintes SHA256.

## 3. Restaurer, réseau débranché

1. Dans l'hyperviseur, **déconnecter la carte réseau** de la VM (ou la placer dans un VLAN isolé).
2. Restaurer le snapshot choisi à l'étape 1.
3. Démarrer et vérifier par la console que la machine fonctionne.

Ne **jamais** reconnecter une machine restaurée avant l'étape 4 : elle n'a pas le correctif, et les serveurs exposés sont réattaqués en continu.

## 4. Corriger avant de reconnecter

- Avec un serveur de mises à jour interne (WSUS) joignable depuis un réseau isolé : installer la mise à jour .NET Framework **et** la mise à jour cumulative Windows de décembre 2026.
- Sinon : télécharger les fichiers `.msu` depuis le **Catalogue Microsoft Update** sur un poste sain (numéros de KB : tableau du README), les présenter à la VM par une **image ISO** montée dans l'hyperviseur, puis :
```powershell
wusa.exe D:\windows10.0-kbXXXXXXX-x64.msu /quiet /norestart   # une fois par fichier
Restart-Computer
```
- Vérifier : `.\Test-NemesIIS.ps1` → `[CORRIGÉ]`, ou `Rapport-NemesIIS.ps1` → *Le correctif Microsoft est-il actif ? Oui*.

## 5. Renouveler les clés ASP.NET et les mots de passe

**Obligatoire, même après restauration.** Les clés ASP.NET existaient avant l'attaque : le snapshot restauré contient **exactement les clés que l'attaquant a emportées**. Avec elles, il peut faire exécuter du code au serveur **sans la faille**, donc malgré le correctif.

- Clés ASP.NET : suivre le guide **Renouveler les clés ASP.NET** (`CLES-ASPNET.md`).
- Mots de passe présents sur le serveur au moment de l'attaque : comptes de pool d'applications, chaînes de connexion (SQL…), comptes de service, clés d'API.
- Si l'attaquant est passé administrateur ou SYSTEM (compte créé, outil d'élévation, accès à LSASS) : mots de passe de **tous les comptes qui se sont connectés** au serveur pendant la période.

## 6. Réintégrer les données récentes

La restauration fait perdre ce qui a changé depuis le snapshot. Récupérer **uniquement des données**, depuis la sauvegarde la plus récente :

| Réintégrer | Ne pas réintégrer |
|---|---|
| Documents, partages de fichiers | `C:\Windows`, `C:\Program Files`, `C:\ProgramData` |
| Bases de données (par restauration de base, pas par copie de fichiers système) | `C:\inetpub`, racines web, `web.config` |
| Boîtes aux lettres, données applicatives | Exécutables, scripts, DLL, tâches planifiées, profils utilisateurs entiers |

Analyser les données réintégrées avec l'antivirus avant de les remettre en service.

## 7. Reconnecter, vérifier, surveiller

1. Reconnecter la carte réseau. Ne rouvrir l'accès Internet qu'en dernier.
2. Relancer `Rapport-NemesIIS.ps1` : correctif actif, aucune trace.
3. Pendant 2 semaines : surveiller le processeur, les connexions sortantes, les journaux IIS (requêtes d'attaque en code 200, POST vers des `.ashx` / `.aspx` inconnus).
4. Activer l'**audit de création de processus avec ligne de commande** et agrandir le journal Security (2 Go) : sans cela, impossible de savoir ce qu'un attaquant exécute.

## Cas particuliers — à escalader équipe sécu/infra

| Machine | Pourquoi ce n'est pas une simple restauration |
|---|---|
| **Contrôleur de domaine** | Avec plusieurs DC, restaurer un snapshot peut casser la réplication (retour arrière USN) : suivre la procédure de restauration Active Directory. Si l'attaquant a exécuté du code sur un DC : prévoir la double réinitialisation de `krbtgt` et le changement des mots de passe administrateurs et de service. |
| **Serveur membre restauré de plus de 30 jours** | Le mot de passe du compte machine a pu changer : relation d'approbation cassée (`Test-ComputerSecureChannel -Repair`). |
| **SQL Server, Exchange** | Restaurer les bases avec les outils du produit, pas seulement le snapshot de la VM. |
| **Ferme de serveurs web** | Mêmes clés ASP.NET sur tous les nœuds : les renouveler partout en même temps. |
| **Pas de snapshot antérieur à l'entrée** | Réinstallation propre + données, ou nettoyage ciblé décidé par l'équipe sécu (README, section Machine compromise). |

## Ce que la restauration ne règle pas

- **Les clés et mots de passe volés** : étape 5.
- **Les autres machines.** Les programmes déposés ne font pas que miner : certains embarquent un **module de propagation** qui balaie le réseau interne et tente d'entrer ailleurs (SSH par essais de mots de passe, bases de données, API Docker exposée, serveurs de messagerie applicative). Vérifier les serveurs du même réseau : échecs de connexion en rafale venant de la machine compromise, conteneurs inconnus, processeur saturé.
- **L'exposition.** Un portail (RD Web Access, application ASP.NET) publié directement sur Internet reste une cible : essais de mots de passe en continu, prochaine faille. Le placer derrière un VPN ou une passerelle avec double authentification, et ne pas héberger de site web sur un contrôleur de domaine.
- **Les sauvegardes faites pendant la compromission** : elles contiennent les fichiers de l'attaquant. Les marquer comme telles, ne les utiliser que pour des données.

## Est-ce suffisant ?

| Situation constatée | Restauration + étapes 4 et 5 |
|---|---|
| Code exécuté avec les droits du pool IIS, mineur ou webshell, **aucune** trace d'élévation, snapshot d'avant l'entrée | **Suffisant** pour la machine. Vérifier quand même les autres machines du réseau. |
| Clés ASP.NET volées | Suffisant **seulement si** l'étape 5 est faite. |
| Élévation de privilèges, compte créé, accès à LSASS, pilote inconnu | **Insuffisant seul** : ajouter le changement de tous les mots de passe concernés ; décision équipe sécu. |
| Contrôleur de domaine touché | **Insuffisant seul** : traitement Active Directory (ci-dessus) ; décision équipe sécu. |
| Audit des processus désactivé pendant l'attaque | On ne sait pas tout ce qui a été exécuté : traiter comme le cas le plus grave **plausible** pour cette machine. |
