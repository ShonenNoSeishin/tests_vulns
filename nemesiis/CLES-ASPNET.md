# Renouveler les clés ASP.NET (machineKey) — NemesIIS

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

## Méthode A — clé écrite dans un `web.config` (action L2, ou L1 accompagné)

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

## Méthode B — clé auto-générée (registre)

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

## Exchange, SharePoint, fermes de serveurs — à escalader équipe sécu/infra
- **Plusieurs serveurs derrière un répartiteur de charge** : ils doivent tous avoir **les mêmes** nouvelles clés. Générer une fois (méthode A), puis recopier le bloc `<machineKey>` sur les autres nœuds par un canal sûr : **jamais par e-mail ni dans un ticket**.
- **SharePoint** : la rotation se fait avec les commandes SharePoint (`Set-SPMachineKey` puis `Update-SPMachineKey` par application web), puis `iisreset` sur **tous** les serveurs de la ferme. Ne pas modifier les `web.config` à la main.
- **Exchange** : ne pas modifier les `web.config` d'Exchange à la main ; suivre la procédure Microsoft pour la version installée.

## Vérifier
1. Le site s'ouvre et on peut se reconnecter (pour RD Web Access : connexion et lancement d'une application).
2. Relancer `Rapport-NemesIIS.ps1` : verdict sans nouvelle alerte.
3. Supprimer les sauvegardes `web.config.*.avant-rotation` une fois le site validé.
4. Changer aussi les autres secrets du serveur : mots de passe des **chaînes de connexion** (SQL…), des **comptes de pool**, clés d'API (voir étape 6 de la procédure « Machine compromise » du README).
