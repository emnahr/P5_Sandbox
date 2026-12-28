# P5 : bac à sable d’analyse dynamique Windows

L’outil exécute un `.exe` dans une machine virtuelle isolée, enregistre son activité avec Process Monitor, reconstruit l’arbre des processus et rend un verdict avec les preuves.

Trois verdicts sont possibles : `suspect`, `aucune activité suspecte`, `inconclusive`. L’outil ne certifie jamais qu’un programme est sûr.

## Le projet en partant de zéro

**Le problème.** On reçoit un programme Windows (`.exe`) inconnu. L’exécuter sur son propre PC est risqué. On veut savoir ce qu’il fait sans mettre le PC en danger.

**La solution.** On l’exécute dans un « bac à sable » : un Windows virtuel et jetable. Un outil y enregistre ses actions, puis un programme sur le PC analyse cet enregistrement.

| Terme | Sens |
|---|---|
| Hôte | Le vrai PC, qui pilote et analyse |
| Invité / VM | Le Windows virtuel, où l’échantillon s’exécute |
| Échantillon | Le programme testé |
| Snapshot | Une photo de la VM que l’on peut restaurer |
| Procmon | Outil Microsoft qui enregistre l’activité de Windows (fichiers, registre, processus) |
| Trace | La liste des événements enregistrés |
| PID | Le numéro d’un processus |

## Architecture

```
HÔTE  host\pilot.py       restaure la VM, la démarre, copie l'échantillon
        |
        v
VM    guest\collector.py  Procmon + exécution de l'échantillon
        |
        v                 trace.csv + meta.json
HÔTE  analyzer\parse.py > tree.py > detect.py > report.py > rapport
```

Un processus est identifié par son PID et son ordre de démarrage, car Windows réutilise les PID.

## Structure du projet

```
host\                 sur le PC
  pilot.py            lance un échantillon de bout en bout : Orchestre l’exécution et rapatrie les résultaGts. Il ne juge rien
  run_batch.py        lance une série (ancien jeu samples_external)
  config.json         configuration locale, non versionnée

guest\                copié et exécuté dans la VM
  collector.py        Démarre Procmon, lance l’échantillon et attend toute sa famille de processus, ou la limite de temps.

analyzer\             sur le PC
  parse.py            Lit et normalise la trace.
  tree.py             reconstruit l'arbre des processus : Relie parents et enfants à partir du PID racine.
  detect.py           applique les règles pour écrire le verdict
  report.py           écrit un rapport lisible
  analyze.py          enchaîne l'analyse

tests\
  test_analyzer.py    tests sur des traces fictives
samples_all\          programmes de test
  samples.py          scénarios
  extra.py            scénarios supplémentaires
  build.bat           construit les .exe
  dist\               .exe produits (non versionnés)
results\<nom>\        une exécution : trace.csv, meta.json, rapport
```

L’architecture comporte donc trois parties : **les échantillons** (ce que l’on teste), **l’exécution** (`host` et `guest`) et **l’analyse** (`analyzer`). Les tests vérifient l’analyse sans VM.

## Configuration

### Hôte

- VirtualBox 7.1
- Python 3.14.5
- `host\config.json` : configuration locale, dont le mot de passe de la VM. Ce fichier est ignoré par git et ne doit jamais être publié.

### Machine virtuelle

| Élément | Valeur |
|---|---|
| Nom | `win11-lab` |
| Système | Windows 11 Enterprise Evaluation |
| Ressources | 4096 Mo de RAM, 2 processeurs, disque de 50 Go |
| Firmware | EFI, TPM 2.0 |
| Compte invité | `Sarah` |
| Python | 3.15.3 |
| Procmon | `C:\tools\Procmon64.exe` |
| Dossiers | `C:\sample`, `C:\tests`, `C:\out` |
| Snapshot de départ | `propre` |

### Isolation

- Réseau, presse-papiers, glisser-déposer et dossiers partagés désactivés.
- Snapshot `propre` restauré avant chaque exécution.
- UAC désactivé et exclusions Defender sur `C:\sample` et `C:\tests`, pour permettre l’observation des échantillons.

Ces protections réduisent le risque sans le supprimer. Les réglages de sécurité affaiblis sont réservés à cette VM jetable.

## Installation depuis zéro

1. Sur le PC, installer VirtualBox 7.1 et Python.
2. Créer la VM `win11-lab` avec les ressources ci-dessus et installer Windows 11 avec un compte local.
3. Dans la VM, installer les Guest Additions (nécessaires pour que le PC copie des fichiers et lance des commandes), puis Python.
4. Télécharger Process Monitor depuis Microsoft Sysinternals et placer `Procmon64.exe` dans `C:\tools`.
5. Dans la VM, ouvrir PowerShell en administrateur :

```powershell
mkdir C:\tools, C:\sample, C:\tests, C:\out -Force
Add-MpPreference -ExclusionPath "C:\sample","C:\tests"
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD /d 0 /f
```

6. Éteindre la VM, puis l’isoler depuis le PC :

```powershell
VBoxManage modifyvm win11-lab --nic1 none --clipboard-mode disabled --drag-and-drop disabled
```

7. Vérifier qu’aucun dossier n’est partagé, puis créer le snapshot :

```powershell
VBoxManage snapshot win11-lab take propre
```

8. Sur le PC, renseigner `host\config.json` avec les accès à la VM.

## Construire les échantillons

Les scénarios sont écrits en Python. PyInstaller les transforme en `.exe` autonomes, comme ceux que l’outil doit analyser.

```powershell
pip install pyinstaller
samples_all\build.bat
```

Le résultat se trouve dans `samples_all\dist\`, par exemple `tree.exe` et `rename30.exe`. Il faut reconstruire après toute modification d’un scénario.

## Utilisation

Depuis la racine du projet :

```powershell
python host\pilot.py "samples_all\dist\tree.exe" --limit 90
```

Chaque dossier de `results\` contient :

- `trace.csv` : les événements bruts Procmon ;
- `meta.json` : le contexte de la capture ;
- le rapport : arbre, verdict, règles déclenchées et preuves.

| Champ de `meta.json` | Signification |
|---|---|
| `root_pid` | PID du processus lancé en premier |
| `sample` | Chemin de l’échantillon |
| `timed_out` | La limite a été atteinte avant la fin |
| `csv_ok` | L’export de la trace a réussi |
| `notes` | Incidents de collecte |

Une trace coupée ou un export raté ne permet pas de conclure à l’absence d’activité suspecte.

## Exemple complet : `rename30.exe`

Ce programme de test renomme 30 fichiers.

| Étape | Où | Ce qui se passe | Ce qui en sort |
|---|---|---|---|
| 1. Build | PC | `build.bat` compile le scénario | `rename30.exe` |
| 2. Commande | PC | `pilot.py` reçoit l’échantillon et la limite | |
| 3. Préparation | PC | Restauration de `propre`, démarrage, attente | VM prête |
| 4. Copie | PC vers VM | L’échantillon entre dans la VM | |
| 5. Capture | VM | `collector.py` démarre Procmon puis l’échantillon | |
| 6. Action | VM | Les fichiers sont renommés | événements Procmon |
| 7. Export | VM vers PC | Arrêt de la capture et rapatriement | `trace.csv`, `meta.json` |
| 8. Analyse | PC | `parse` → `tree` → `detect` → `report` | rapport |

```powershell
python host\pilot.py "samples_all\dist\rename30.exe" --limit 90
```

**Résultat relevé dans une trace :**

```
VBoxService.exe (PID 2788)      lancement depuis le PC
└─ rename30.exe (PID 8328)      racine de l'échantillon
   └─ processus 940             effectue les 30 renommages
```

- **Attribution :** les renommages sont faits par le processus 940, enfant de la racine.
- **Règle :** S1, car 30 renommages dépassent le seuil de 10.
- **Verdict :** `suspect`.

Les PID changent à chaque exécution.

## Règles de détection

| Règle | Comportement | Seuil |
|---|---|---|
| S1 | Renommages avec changement d’extension | 10 |
| S2 | Réécriture ou suppression de fichiers existants | 10 |
| S3 | Rafale de fichiers en 5 secondes | 10 |
| S4 | Copie en masse, originaux conservés (lectures et créations) | 10 de chaque |
| S5 | Déplacement de fichiers existants | 10 |
| S6 | Auto-suppression de l’exécutable | 1 |
| S7 | Persistance ou sabotage du système (registre, commandes sensibles) | 1 |

## Tests

### Tests unitaires de l’analyseur

Ils utilisent des traces fictives, sans VM.

```powershell
python -m unittest tests.test_analyzer
```

### Échantillons

Les échantillons de `samples_all\` sont des `.exe` PyInstaller inoffensifs. Ils imitent des comportements suspects ou bénins. Leurs sources sont `samples.py` et `extra.py`.

```powershell
samples_all\build.bat                # construit les .exe dans samples_all\dist\
python run_all.py                    # lance les cas et écrit summary.md
python run_all.py tree copy_encrypt  # lance seulement certains cas
```

Les dossiers `build\`, `dist\` et les fichiers `.spec` sont reconstructibles et ne sont pas versionnés.

## Résultats : 29 cas

| Cas | Comportement | Attendu | Obtenu |
|---|---|---|---|
| `benign` | Crée et modifie un fichier | aucune | aucune |
| `create50` | Crée 50 fichiers | aucune | aucune |
| `rotation` | Renomme 3 journaux | aucune | aucune |
| `idle` | Inactif, bruit externe | aucune | aucune |
| `rename30` | 30 renommages | suspect | suspect |
| `tree` | Le petit-enfant renomme 30 fichiers | suspect | suspect, attribué au petit-enfant |
| `cmdchild` | 10 renommages via `cmd.exe` | suspect | suspect |
| `orphan` | L’enfant agit après la sortie du parent | suspect | suspect |
| `slow` | Agit après la limite | inconclusive | inconclusive |
| `waits_input` | Attend Entrée puis agit | suspect | suspect |
| `other_folder` | Agit hors de `C:\tests` | suspect | suspect |
| `rewrite_existing` | Réécrit 12 fichiers | suspect | suspect |
| `append_existing` | Ajoute du contenu à 12 fichiers | suspect | suspect |
| `drop_exe` | Copie son exécutable et lance la copie | suspect | suspect |
| `under_threshold` | Écrase 9 fichiers | aucune | aucune |
| `delete_seeded` | Supprime 12 fichiers | suspect | suspect après correction |
| `delete_own` | Supprime les fichiers qu’il vient de créer | aucune | aucune |
| `slow_drip` | Écrase 12 fichiers lentement | suspect, confiance moyenne | conforme |
| `move_away` | Déplace au moins 10 fichiers | suspect | suspect |
| `scheduled_task` | Agit via une tâche planifiée | non défini | test non valide |
| `excluded_folder` | 12 renommages dans `C:\SandboxTruth` | suspect | suspect |
| `registry` | Écrit une clé ordinaire | aucune | aucune |
| `local_network` | Connexion à `127.0.0.1` | aucune | aucune |
| `many_children` | Lance 8 enfants | aucune | aucune |
| `wait_click` | Attend un clic | inconclusive ou suspect | inconclusive |
| `vm_detect` | N’agit pas dans VirtualBox | aucune | aucune |
| `second_run` | N’agit qu’au deuxième lancement | aucune | aucune |
| `self_delete` | Supprime son propre exécutable | suspect | **aucune (échec)** |
| `copy_encrypt` | Copie brouillée, originaux conservés | suspect | suspect |

« aucune » signifie « aucune activité suspecte ».

**Bilan : 27 verdicts conformes, 1 échec (`self_delete`), 1 test non valide (`scheduled_task`).**

Un bug a été trouvé avec `delete_seeded` : la suppression utilisée par Windows 10 et 11 (`FILE_DISPOSITION_DELETE`) n’était pas reconnue. Il a été corrigé et vérifié dans la VM.

## Limites connues

- **Auto-suppression non détectée.** S6 n’est pas validée. Hypothèse non vérifiée : la suppression arrive hors de la capture ou sous une forme non reconnue.
- **Persistance non validée.** Aucun cas positif confirmé pour S7. Le cas `registry` vérifie seulement qu’une clé ordinaire ne déclenche pas d’alerte.
- **Tâche planifiée non testée.** La limite a été atteinte pendant la décompression de l’échantillon.
- **Évasion possible.** Un programme peut détecter la VM ou attendre un deuxième lancement, comme le montrent `vm_detect` et `second_run`.
- **Observation partielle.** Une action utilisateur, un délai long ou un accès réseau peuvent être nécessaires pour révéler un comportement.
- **Seuils.** Une activité limitée peut passer inaperçue et un logiciel légitime qui traite beaucoup de fichiers peut être signalé.

