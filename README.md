# 🚀 SMBSessionForensics


# 🚀 Requis : Droits administrateur

## Vue d'Ensemble

**SMBSessionForensics** est un outil forensics avancé pour l'analyse des **sessions SMB actives**, la détection de **lateral movement** et l'identification d'activités suspectes via les partages réseau Windows. L'outil parse les sessions, fichiers ouverts et named pipes pour détecter des techniques d'attaque comme **PsExec**, **admin shares** et exfiltration de données.

### Catégorie
**Forensics - Réseau & Communications** (WinToolsSuite Série 3)

### Caractéristiques Techniques
- **Architecture**: Monolithique, Unicode, Win32 GUI
- **APIs Utilisées**: `netapi32.lib` (NetSessionEnum, NetFileEnum), `comctl32.lib`
- **Threading**: Scan asynchrone (UI réactive)
- **Export**: CSV UTF-8 avec BOM
- **Logging**: Horodatage complet des opérations
- **UI**: 100% Français

- --


## ✨ Fonctionnalités

### 1. Énumération Sessions SMB Actives

Utilise **`NetSessionEnum`** pour lister toutes les sessions SMB :

| Champ | Description |
|-------|-------------|
| **Client IP** | Adresse IP de la machine cliente |
| **Username** | Compte utilisateur connecté |
| **Durée** | Temps de connexion (heures/minutes/secondes) |
| **Share** | Partage réseau accédé |

#### Détection Admin Shares
Les partages administratifs sont automatiquement flaggés comme suspects :
- **C$**, **D$**, etc. : Accès disque complet
- **ADMIN$** : Répertoire Windows
- **IPC$** : Inter-Process Communication (utilisé par PsExec)

### 2. Énumération Fichiers Ouverts via SMB

Utilise **`NetFileEnum`** pour lister fichiers actuellement ouverts :

```cpp
NetFileEnum(
    NULL,            // Local server
    NULL,            // Tous les chemins
    NULL,            // Tous les utilisateurs
    3,               // Niveau 3 (détails complets)
    &files,
    MAX_PREFERRED_LENGTH,
    &entriesRead,
    &totalEntries,
    NULL
);
```

#### Fichiers Suspects Détectés
| Extension | Risque | Usage Malveillant |
|-----------|--------|-------------------|
| **.exe** | Exécutable | Déploiement malware via SMB |
| **.dll** | Bibliothèque | DLL hijacking, injection |
| **.ps1** | PowerShell | Scripts malveillants, Living-off-the-Land |
| **.bat/.cmd** | Batch | Scripts automatisés d'attaque |
| **.vbs** | VBScript | Macros malveillantes, droppers |

### 3. Énumération Named Pipes

Scanne **`\\.\pipe\*`** pour détecter pipes accessibles à distance :

#### Pipes Lateral Movement
| Nom Pipe | Outil | Description |
|----------|-------|-------------|
| **psexesvc** | PsExec (Sysinternals) | Exécution distante de commandes |
| **paexec** | PAExec (PowerAdmin) | Alternative PsExec |
| **remcom** | RemCom | Exécution distante |
| **csexec** | CSExec | Custom remote exec |
| **winexe** | WinEXE | Outil Linux→Windows |
| **msagent_*** | Metasploit | Framework exploitation |
| **msse-*** | Cobalt Strike | C2 framework (beacon) |
| **status_*** | Diverses RAT | Remote Access Trojans |

### 4. Détection Lateral Movement

L'outil applique des heuristiques pour détecter les déplacements latéraux :

```cpp
bool IsSuspect() {
    // Admin shares + fichiers exécutables
    if (IsAdminShare(share) && IsSuspectFile(filename))
        return true;

    // Named pipes lateral movement
    if (IsSuspectPipe(pipeName))
        return true;

    // Durée anormalement longue (> 24h)
    if (duration > 86400)
        return true;

    return false;
}
```

- --


## Interface Utilisateur

### Colonnes du ListView

| Colonne | Description | Exemple |
|---------|-------------|---------|
| **Client IP** | Adresse IP source | `192.168.1.50` |
| **Utilisateur** | Compte connecté | `DOMAIN\admin` |
| **Share** | Partage accédé | `C$`, `IPC$`, `Share` |
| **Fichier Ouvert** | Chemin complet du fichier | `\\SRV\C$\Windows\System32\cmd.exe` |
| **Named Pipe** | Nom du pipe exposé | `psexesvc`, `msse-1234-pipe` |
| **Durée** | Temps de connexion | `2h 34m 12s` |
| **Suspect** | OUI si heuristiques déclenchées | `OUI` |
| **Raison** | Explication détaillée | `Admin share (C$) \| Fichier exécutable` |

### Boutons d'Action

1. **Scanner Sessions**: Lance l'énumération complète (thread asynchrone)
2. **Rafraîchir**: Re-scan (alias de Scanner Sessions)
3. **Déconnecter Session**: ⚠️ Désactivé (requiert NetSessionDel - risque interruption légitime)
4. **Exporter CSV**: Sauvegarde en `smb_sessions.csv` (UTF-8 BOM)

- --


## Compilation

### Prérequis
- **MSVC** (Visual Studio 2019+)
- **Windows SDK** (pour `lm.h` - LAN Manager API)
- **Droits Administrateur** (pour exécution)

### Commande
```batch
go.bat
```

### Détails
```batch
cl.exe /EHsc /W4 /O2 /DUNICODE SMBSessionForensics.cpp /link netapi32.lib comctl32.lib
```

- --


## 🚀 Utilisation

### Lancement
```cmd
SMBSessionForensics.exe
```

### Workflow Forensics

#### 1️⃣ Scan Initial
```
1. Cliquer "Scanner Sessions"
2. Attendre énumération (sessions + fichiers + pipes)
3. Vérifier colonne "Suspect" pour anomalies
```

#### 2️⃣ Analyse des Suspects
```
Filtrer/Trier par colonne "Suspect" = OUI
Examiner :
  - Client IP : Machine source de l'attaque
  - Utilisateur : Compte compromis
  - Raison : Type de suspicion détecté
```

#### 3️⃣ Export et Analyse
```
1. Cliquer "Exporter CSV"
2. Ouvrir smb_sessions.csv dans Excel/Python
3. Corréler avec logs réseau (firewall, IDS)
```

- --


## 💡 Exemples de Détection

### Attaque PsExec Classique

```
Client IP: 192.168.1.100
Utilisateur: CORP\admin
Share: IPC$
Fichier Ouvert: -
Named Pipe: psexesvc
Durée: 12s
Suspect: OUI
Raison: Named pipe lateral movement détecté
```

**Analyse**: Attaquant utilise PsExec pour exécution distante via `IPC$` et pipe `psexesvc`.

- --

### Exfiltration via Admin Share

```
Client IP: 10.0.0.55
Utilisateur: CORP\user123
Share: C$
Fichier Ouvert: \\SRV\C$\Users\victim\Documents\secrets.docx
Durée: 5m 23s
Suspect: OUI
Raison: Admin share (C$)
```

**Analyse**: Accès à `C$` pour exfiltration de fichiers sensibles.

- --

### Déploiement Malware

```
Client IP: 192.168.10.20
Utilisateur: CORP\svc_deploy
Share: ADMIN$
Fichier Ouvert: \\SRV\ADMIN$\System32\evil.exe
Durée: 8s
Suspect: OUI
Raison: Admin share (ADMIN$) | Fichier exécutable ouvert via SMB
```

**Analyse**: Déploiement d'exécutable malveillant via partage administratif.

- --

### Cobalt Strike Beacon

```
Client IP: (local/remote)
Utilisateur: (inconnu)
Share: -
Fichier Ouvert: -
Named Pipe: msse-4521-server
Durée: 0s
Suspect: OUI
Raison: Named pipe lateral movement détecté
```

**Analyse**: Named pipe Cobalt Strike (pattern `msse-*`) détecté, indique C2 actif.

- --


## Détails Techniques

### API NetSessionEnum

```cpp
NET_API_STATUS NetSessionEnum(
    LMSTR servername,        // NULL = local
    LMSTR UncClientName,     // NULL = tous clients
    LMSTR username,          // NULL = tous users
    DWORD level,             // 10 = SESSION_INFO_10 (détails)
    LPBYTE* bufptr,          // Buffer résultats
    DWORD prefmaxlen,        // MAX_PREFERRED_LENGTH
    LPDWORD entriesread,     // Nombre sessions lues
    LPDWORD totalentries,    // Total sessions
    LPDWORD resume_handle    // NULL
);
```

#### Structure SESSION_INFO_10
```cpp
typedef struct _SESSION_INFO_10 {
    LMSTR sesi10_cname;      // Nom client (\\IP ou \\hostname)
    LMSTR sesi10_username;   // Nom utilisateur
    DWORD sesi10_time;       // Secondes depuis connexion
    DWORD sesi10_idle_time;  // Secondes idle
} SESSION_INFO_10;
```

### API NetFileEnum

```cpp
NET_API_STATUS NetFileEnum(
    LMSTR servername,        // NULL = local
    LMSTR basepath,          // NULL = tous fichiers
    LMSTR username,          // NULL = tous users
    DWORD level,             // 3 = FILE_INFO_3 (complet)
    LPBYTE* bufptr,
    DWORD prefmaxlen,
    LPDWORD entriesread,
    LPDWORD totalentries,
    PDWORD_PTR resume_handle
);
```

#### Structure FILE_INFO_3
```cpp
typedef struct _FILE_INFO_3 {
    DWORD fi3_id;            // ID unique fichier
    DWORD fi3_permissions;   // Permissions (READ/WRITE)
    DWORD fi3_num_locks;     // Nombre de locks
    LMSTR fi3_pathname;      // Chemin UNC complet
    LMSTR fi3_username;      // Utilisateur ayant ouvert
} FILE_INFO_3;
```

### Named Pipes Enumeration

Les named pipes sont accessibles via le pseudo-système de fichiers `\\.\pipe\` :

```cpp
WIN32_FIND_DATA ffd;
HANDLE hFind = FindFirstFile(L"\\\\.\\pipe\\*", &ffd);

while (FindNextFile(hFind, &ffd)) {
    // ffd.cFileName contient le nom du pipe
    // Ex: "psexesvc", "lsass", "eventlog"
}
```

**Note**: Tous les pipes ne sont pas accessibles à distance. Seuls ceux créés avec `FILE_FLAG_FIRST_PIPE_INSTANCE` et sans ACL restrictives sont exposés via SMB.

- --


## Patterns d'Attaque Détectés

### 1. PsExec (Sysinternals)

**Comportement**:
```
1. Connexion IPC$
2. Copie fichier PSEXESVC.exe vers ADMIN$
3. Création service distant
4. Communication via named pipe "psexesvc"
```

**Détection**:
- Share `IPC$` actif
- Pipe `psexesvc` détecté
- Fichier `.exe` dans `ADMIN$`

- --

### 2. Pass-the-Hash (PTH)

**Comportement**:
```
1. Authentification NTLM sans mot de passe clair
2. Accès admin shares (C$, ADMIN$)
3. Exécution distante via WMI ou scheduled tasks
```

**Détection**:
- Session sur admin shares
- Utilisateur privilégié (admin, domain admin)
- Durée courte (attaque rapide)

- --

### 3. Exfiltration de Données

**Comportement**:
```
1. Connexion share utilisateur
2. Lecture massive fichiers (.docx, .xlsx, .zip)
3. Transfert via SMB vers machine attaquant
```

**Détection**:
- Fichiers ouverts en lecture sur partages sensibles
- Volume élevé de fichiers accédés
- Utilisateur non-légitime

- --

### 4. Ransomware Deployment

**Comportement**:
```
1. Accès C$ via compte admin compromis
2. Copie ransomware.exe vers multiples machines
3. Exécution distante via PsExec/WMI
4. Chiffrement fichiers réseau
```

**Détection**:
- `.exe` copiés vers C$
- Sessions multiples simultanées
- Patterns de nommage suspects (random.exe)

- --


## Logs

Tous les événements sont enregistrés dans **`SMBSessionForensics_log.txt`** :

```
[2025-10-20 15:12:08] SMBSessionForensics v1.0 - Prêt (droits admin requis)
[2025-10-20 15:12:11] Scan sessions SMB en cours...
[2025-10-20 15:12:12] 23 sessions/fichiers/pipes analysés, 4 suspects
[2025-10-20 15:13:45] Sessions SMB exportées: smb_sessions.csv
```

- --


## Export CSV

### Format (UTF-8 BOM)
```csv
ClientIP,Utilisateur,Share,FichierOuvert,NamedPipe,Durée,Suspect,Raison
"192.168.1.100","CORP\admin","IPC$","","psexesvc","12s","OUI","Named pipe lateral movement détecté"
"10.0.0.55","CORP\user123","C$","\\SRV\C$\secrets.docx","","5m 23s","OUI","Admin share (C$)"
```

### Import dans SIEM
Le CSV peut être ingéré dans des SIEM (Splunk, ELK, QRadar) pour corrélation avec :
- Logs firewall (connexions SMB ports 445, 139)
- Logs Active Directory (authentifications suspectes)
- EDR logs (process creation sur machines cibles)

- --


## 🚀 Cas d'Usage Forensics

### 1. Post-Intrusion Analysis
```
Scénario : Compromission détectée, analyse lateral movement
Action :
  1. Scanner sessions SMB actuelles
  2. Identifier machines sources (Client IP)
  3. Vérifier comptes compromis (Utilisateur)
  4. Corréler avec logs Active Directory
```

### 2. Ransomware Investigation
```
Scénario : Chiffrement réseau en cours
Action :
  1. Détecter fichiers .exe suspects sur admin shares
  2. Identifier machine "patiente zéro" (première infection)
  3. Tracer propagation via sessions SMB multiples
```

### 3. Data Exfiltration Hunt
```
Scénario : Fuite de données suspectée
Action :
  1. Lister fichiers sensibles ouverts via SMB
  2. Vérifier durées de connexion (longues = transfert volumineux)
  3. Identifier utilisateurs légitimes vs attaquants
```

- --


## Limitations

### 1. Requiert Droits Administrateur
`NetSessionEnum` et `NetFileEnum` nécessitent élévation → Impossibilité d'audit non-privilégié

### 2. Snapshot Instantané
L'outil ne capture que l'état **actuel** → Sessions courtes peuvent être manquées

**Solution**: Scan périodique (scheduled task toutes les 5 minutes) ou intégration ETW (Event Tracing)

### 3. Named Pipes Locaux vs Distants
Impossible de distinguer pipes accessibles uniquement en local vs réseau sans tester connexion distante

### 4. Pas de Contexte Historique
Pas d'accès logs SMB passés → Utiliser Event Viewer (Security logs, Event ID 5140/5145)

- --


## Améliorations Futures

### Version 1.1 (Planifié)
- [ ] **Déconnexion sécurisée sessions** (NetSessionDel avec confirmation)
- [ ] **Intégration Event Log** (Security Event ID 5140 - Share access)
- [ ] **Détection beaconing** (connexions périodiques C2)
- [ ] **Whitelist utilisateurs/IPs** (réduction faux positifs)

### Version 1.2
- [ ] **Monitoring temps réel** (ETW provider Microsoft-Windows-SMBServer)
- [ ] **Corrélation processus** (identifier .exe créateur de pipe)
- [ ] **Export JSON pour SIEM**
- [ ] **Alerting** (notification si patterns lateral movement détectés)

- --


## Intégration WinToolsSuite

### Synergie avec Autres Outils

| Outil | Complémentarité |
|-------|-----------------|
| **ProcessForensicsAnalyzer** | Identifier processus ayant créé named pipes suspects |
| **WFPFilterInspector** | Vérifier si filtres WFP autorisent traffic SMB malveillant |
| **NetworkConnectionAnalyzer** | Corréler sessions SMB avec connexions TCP 445 actives |
| **EventLogForensics** | Analyser Event ID 5140/5145 (accès shares) historiques |

### Pipeline Incident Response
```
1. SMBSessionForensics     → Détecter lateral movement actif
2. ProcessForensicsAnalyzer → Identifier processus malveillant
3. DriverEnumerator        → Vérifier rootkits SMB kernel-mode
4. NetworkConnectionAnalyzer → Tracer connexions C2
5. EventLogForensics       → Timeline complète de l'attaque
```

- --


## Références Techniques

### Documentation Microsoft
- [NetSessionEnum](https://docs.microsoft.com/en-us/windows/win32/api/lmshare/nf-lmshare-netsessionenum)
- [NetFileEnum](https://docs.microsoft.com/en-us/windows/win32/api/lmshare/nf-lmshare-netfileenum)
- [Named Pipes](https://docs.microsoft.com/en-us/windows/win32/ipc/named-pipes)
- [SMB Security Event IDs](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5140)

### Techniques d'Attaque (MITRE ATT&CK)
- **T1021.002** - Remote Services: SMB/Windows Admin Shares
- **T1570** - Lateral Tool Transfer
- **T1543.003** - Create or Modify System Process: Windows Service
- **T1021.003** - Remote Services: Distributed Component Object Model

### Outils Offensive Security
- **PsExec** (Sysinternals) : Exécution distante légitime
- **Impacket** (Python) : Suite SMB exploitation
- **Cobalt Strike** : C2 framework avec named pipes
- **Metasploit** : psexec module, smb_relay

- --


## 🔧 Dépannage

### Erreur: "Accès refusé" (NetSessionEnum)
**Cause**: Droits administrateur manquants
**Solution**: Lancer avec "Exécuter en tant qu'administrateur"

### Aucune Session Détectée
**Cause**: SMB Server désactivé ou pas de partages actifs
**Solution**: Vérifier service `LanmanServer` : `net start server`

### Named Pipes Non Listés
**Cause**: Permissions insuffisantes sur `\\.\pipe\`
**Solution**: Élévation requise (UAC)

- --


## 🔒 Avertissements de Sécurité

⚠️ **Usage Forensics Uniquement**

Cet outil est conçu pour la **réponse à incidents** et l'**audit de sécurité**.

**Utilisations interdites**:
- Attaques lateral movement
- Déni de service (déconnexion massive sessions légitimes)
- Exfiltration de données

**Utilisations légitimes**:
- Détection ransomware
- Investigation post-intrusion
- Audit compliance (PCI-DSS, HIPAA)

- --


## 📄 Licence

**WinToolsSuite** - Outils forensics et analyse malware Windows
Développé pour la recherche en sécurité et la réponse à incidents.

- --


## 👤 Auteur

**WinToolsSuite Project**
Série 3 - Forensics Réseau & Communications
Outil 13/15 - SMBSessionForensics v1.0

- --

**Dernière Mise à Jour**: 2025-10-20
**Compatibilité**: Windows 7+ (NetSessionEnum disponible depuis NT)


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>