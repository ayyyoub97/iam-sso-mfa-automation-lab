# IAM, SSO, MFA & NetDevOps Security Lab (PFE – Master 2 SIR)

Maquette de laboratoire isolée (**EVE-NG / VMware Workstation**) simulant une architecture d'entreprise multi-couches (**Enterprise-Lab**) autour de 5 piliers complémentaires :
- **IAM centralisé** : Active Directory (AD DS), AD CS (PKI interne) et Microsoft NPS (RADIUS)
- **Réseau haute disponibilité** : Cisco Core/Distribution/Access (`HSRP` + `EtherChannel LACP`)
- **Sécurité périmétrique** : FortiGate (`FortiOS v7.2.0`) et politiques de filtrage par zones
- **MFA & SSO applicatif** : Cisco Duo Authentication Proxy (`RADIUS` + `Duo Push`) & **Keycloak 26.6.3** (`OIDC` Identity Provider) relié à WordPress Multisite
- **Automatisation NetDevOps & Défense active** : outil de déploiement RADIUS (`Cisco` / `Huawei` / `Fortinet`) et script Python surveillant Keycloak pour bloquer dynamiquement les attaques Brute Force via l'API REST CMDB FortiGate

> **Note de sécurité et d'anonymisation :** Toutes les adresses IP présentées (`192.168.x.x`, `172.16.x.x`, `10.0.x.x`) appartiennent à un plan d'adressage **de laboratoire isolé**. Tous les secrets (`FORTIGATE_API_TOKEN`, clés Duo `ikey`/`skey`, secret RADIUS, Client Secret Keycloak et identifiants AD) ont été exclus ou remplacés par des placeholders.

---

## 1. Architecture réseau & haute disponibilité

[docs/topology.png]

| Segment / Interface | Sous-réseau (Lab) | Rôle |
| --- | --- | --- |
| FortiGate `port3` | `192.168.254.0/24` | Sortie Internet (NAT) |
| FortiGate `port1` | `192.168.1.0/24` | Lien vers le cœur réseau (`R2` / `R1` / `R3` / `D1` / `D2` / `A1`) |
| FortiGate `port2` | `192.168.127.0/24` | Zone serveur d'identités (`WinServer` : AD DS / AD CS / NPS / Duo Proxy / Keycloak) |
| FortiGate `port4` | `192.168.128.0/24` | Zone serveur Web / SSO (`IIS` / WordPress Multisite) |
| VLAN 2 / VLAN 3 | `10.0.2.0/24`, `10.0.3.0/24` | Utilisateurs & administration LAN (`D1`, `D2`, `A1`) |

- **Redondance LAN (Cisco)** : `HSRP` déployé entre `D1` et `D2` (passerelles virtuelles `10.0.2.254` et `10.0.3.254`) + agrégation de liens **EtherChannel (`LACP`)** sur 4 liens parallèles (`Gi0/0`–`Gi0/3`).

---

## 2. Windows Server : AD DS, AD CS & NPS (RADIUS)

Le serveur central **`WinServer` (`192.168.127.2`)** héberge les services d'identité :

| Composant | Rôle & Configuration clé |
| --- | --- |
| **Active Directory (AD DS)** | Niveau fonctionnel forêt/domaine Windows Server 2016 ; OUs dédiées (utilisateurs réseau, métier, audit, groupes sécurité, équipements, comptes de service) |
| **Groupes de sécurité** | `GRP_NetAdmins` (Privilege 15), `GRP_NetTech` (Privilege 5), `GRP_Auditeurs` (lecture seule), `GRP_Users_Métier` (LAN) |
| **AD CS (PKI interne)** | Enterprise Root CA (`SHA-256`, clé `RSA 2048 bits`, validité 5 ans) pour sécuriser PEAP / EAP-TLS |
| **Microsoft NPS (RADIUS)** | Clients RADIUS déclarés (`D1`, `D2`, `A1`, `R1`–`R3`, FortiGate) ; écoute sur **UDP 1812** |

**Stratégies réseau NPS (ordre de priorité) :**
- `Cisco-Admin-Access` (attribut `Cisco-AV-Pair = shell:priv-lvl=15`)
- `Cisco-Monitors-Access`
- `Fortinet-Admin-Access`
- `Fortinet-Monitors-Access`

[docs/nps_policies.png]

---

## 3. Pare-feu FortiGate : politiques & intégration RADIUS

| Priorité | Nom de la politique | Source (`srcintf`) | Dest (`dstintf`) | Source | Action / NAT | Objectif |
| :---: | --- | :---: | :---: | :---: | :---: | --- |
| 1 | `DENY_BlackList_Bruteforce` | `any` | `any` | `BLACK_LIST` | `deny` | Blocage dynamique prioritaire des IP attaquantes |
| 2 | `WinServer_Internet` | `port2` | `port3` | `all` | `accept` (NAT) | Sortie `WinServer` / Duo Proxy vers le cloud Duo |
| 3 | `Internal_to_RADIUS` | `port1` | `port2` | `all` | `accept` | Accès réseau interne vers AD / RADIUS |
| 4 | `WinServer_to_Internal` | `port2` | `port1` | `all` | `accept` | Réponses du serveur vers le réseau interne |
| 5 | `AD_to_WebServer_SSO` | `port2` | `port4` | `all` | `accept` | Flux AD / Keycloak vers le serveur Web SSO |
| 6 | `serveur web to internet` | `port4` | `port3` | `all` | `accept` | Sortie Internet du serveur Web |

| Test connectivité RADIUS (`FortiGate → WinServer`) | Politique de blocage `BLACK_LIST` |
| :---: | :---: |
| [docs/fortigate_radius_test.png] | [docs/fortigate_deny_policy.png] |

---

## 4. MFA (Cisco Duo) & SSO (Keycloak OIDC + WordPress)

- **MFA avec Duo Authentication Proxy** : écoute sur **UDP `18120`** (pour éviter le conflit avec NPS sur `1812`), validation primaire auprès d'AD (`client=ad_client`), puis notification **Duo Push** sur smartphone.
- **SSO avec Keycloak 26.6.3 (`Identity Provider`)** : fédération via **OpenID Connect (OIDC)** avec WordPress Multisite. Une seule authentification sur **Site 1** délivre le jeton de session permettant l'accès transparent à **Site 2** sans reconnexion.

| Notification Duo Push | Client OIDC dans Keycloak |
| :---: | :---: |
| [docs/duo_push.png] | [docs/keycloak_oidc_client.png] |

| Site 1 (après authentification Keycloak) | Site 2 (accès transparent SSO) |
| :---: | :---: |
| [docs/sso_site1.png] | [docs/sso_site2.png] |

---

## 5. Automatisation NetDevOps (déploiement RADIUS)

En complément du lab réseau, l'outil **`RADIUS Deployment Automation Tool`** centralise les paramètres NPS et génère des modèles de configuration AAA/RADIUS homogènes pour des équipements hétérogènes (**Cisco**, **Huawei**, **Fortinet**).

| Interface Global Config | Journal de validation de l'environnement |
| :---: | :---: |
| [docs/radius_automation_gui.png] | [docs/radius_automation_log.png] |

--- 

## 6. Défense active automatisée (Closed-Loop Brute-Force Defense)

1. `scripts/sso_brute_force.py` lit la fin du fichier `KeycloakService.out.log` en temps réel (`seek(0, 2)`).
2. À chaque ligne `type="LOGIN_ERROR"`, il extrait le champ `ipAddress="..."` (en excluant la passerelle et `localhost`).
3. Après **3 échecs** (`THRESHOLD = 3`) pour une même IP, il appelle l'API REST CMDB FortiOS v7.2 :
   - `POST /api/v2/cmdb/firewall/address` → création de `BLOCK_<ip>`
   - `GET /api/v2/cmdb/firewall/addrgrp/BLACK_LIST` → lecture des membres actuels
   - `PUT /api/v2/cmdb/firewall/addrgrp/BLACK_LIST` → ajout dynamique de `BLOCK_<ip>`
4. La politique `DENY_BlackList_Bruteforce` (priorité 1) bloque immédiatement l'IP.

| Console de détection Python (3 échecs → blocage) | Objet `BLOCK_<IP>` créé dans FortiGate |
| :---: | :---: |
| [docs/brute_force_console.png] | [docs/fortigate_block_object.png] |

---

## Structure du dépôt

```text
.
├── .gitignore
├── configs/
│   ├── duo/
│   │   └── authproxy.cfg.example              # Configuration Duo Proxy anonymisée
│   └── fortigate/
│       └── fortigate_config_sanitized.txt     # Extrait CLI FortiOS v7.2.0 sans secrets
├── scripts/
│   ├── sso_brute_force.py                     # Surveillance logs Keycloak + blocage API REST
│   └── simulate_attack.ps1                    # Script PowerShell de simulation Brute Force
└── docs/
    ├── topology.png
    ├── nps_policies.png
    ├── fortigate_radius_test.png
    ├── fortigate_deny_policy.png
    ├── duo_push.png
    ├── keycloak_oidc_client.png
    ├── sso_site1.png
    ├── sso_site2.png
    ├── radius_automation_gui.png
    ├── radius_automation_log.png
    ├── brute_force_console.png
    └── fortigate_block_object.png
```

*Non inclus dans cette version : exports complets `show running-config` des équipements Cisco (`R1`–`R3`, `D1`–`D2`, `A1`) et export `realm-export.json` de Keycloak.*

---

## Problèmes techniques résolus

- **Conflit de port RADIUS (`UDP 1812` vs `18120`)** : Windows NPS occupant déjà `UDP 1812` sur `WinServer`, Duo Proxy a été déplacé sur `UDP 18120` et FortiGate pointé vers ce port.
- **Expiration RADIUS lors du Duo Push** : passage du `timeout` RADIUS à **60 secondes** (recommandation officielle Duo) pour laisser le temps d'approuver la notification mobile.
- **Réponse API FortiOS v7.2** : `results` étant retourné comme une `list` (et non un `dict`), ajout de `isinstance(results, list)` pour éviter l'erreur `'list' object has no attribute 'get'`.
- **Extraction stricte de l'IP** : ciblage du champ `ipAddress="..."` et exclusion de la passerelle et de `localhost` pour éviter l'auto-blocage.

## Améliorations prévues (Production)

- Basculer les appels API REST FortiGate de **HTTP** vers **HTTPS** avec validation TLS stricte.
- Utiliser un gestionnaire de secrets dédié pour la rotation automatique des clés et tokens.
- Ajouter les exports Cisco (`show running-config`) et Keycloak (`realm-export.json`) nettoyés.
