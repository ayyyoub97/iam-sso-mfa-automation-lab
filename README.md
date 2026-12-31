# IAM, SSO, MFA & Automated Brute-Force Defense Lab (PFE – Master 2 SIR)

Maquette de laboratoire isolée (**EVE-NG / GNS3**) modélisant une architecture d'entreprise multi-couches (**Enterprise-Lab**) combinant :
- **Gestion centralisée des identités (IAM)** : Active Directory (AD DS) / LDAP
- **Authentification unique (SSO)** : Keycloak 26.6.3 (OIDC)
- **Authentification multifacteur (MFA)** : Cisco Duo Authentication Proxy (RADIUS + Duo Push)
- **Défense active automatisée (Closed-Loop)** : Script Python surveillant les logs Keycloak et bloquant dynamiquement les IP attaquantes sur **FortiGate (FortiOS v7.2.0)** via l'API REST CMDB

> **Note de sécurité et d'anonymisation :** Toutes les adresses IP présentées (`192.168.x.x`, `172.16.x.x`, `10.0.x.x`) appartiennent à un plan d'adressage **de laboratoire isolé** (simulation). Tous les secrets (`FORTIGATE_API_TOKEN`, clés Duo `ikey`/`skey`, secret RADIUS et identifiants AD) ont été remplacés par des placeholders.

---

## Architecture réseau

[docs/topology.png]

| Segment / Interface | Sous-réseau (Lab) | Rôle |
| --- | --- | --- |
| FortiGate `port3` | `192.168.254.0/24` | Sortie Internet (NAT) |
| FortiGate `port1` | `192.168.1.0/24` | Lien vers le cœur réseau (`R2` / `R1` / `R3` / `D1` / `D2` / `A1`) |
| FortiGate `port2` | `192.168.127.0/24` | Zone serveur d'identités (`WinServer` : AD / NPS / Duo Proxy / Keycloak) |
| FortiGate `port4` | `192.168.128.0/24` | Zone serveur Web / SSO (`IIS` / tests) |
| VLAN 2 / VLAN 3 | `10.0.2.0/24`, `10.0.3.0/24` | Utilisateurs & administration LAN (`D1`, `D2`, `A1`) |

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
    ├── topology.png                           # Topologie EVE-NG
    ├── duo_push.png                           # Validation Duo Push sur smartphone
    ├── brute_force_console.png                # Console de détection (3 échecs → blocage)
    └── fortigate_block_object.png             # Objet BLOCK_<IP> créé sur FortiGate
```

*Non inclus dans cette version : exports `show running-config` complets des équipements Cisco (`R1`–`R3`, `D1`–`D2`, `A1`) et export `realm-export.json` de Keycloak.*

---

## Flux d'automatisation (Closed-Loop Defense)

1. `scripts/sso_brute_force.py` suit la fin du fichier `KeycloakService.out.log` en temps réel (`seek(0, 2)`).
2. À chaque ligne `type="LOGIN_ERROR"`, le script extrait le champ `ipAddress="..."` (en ignorant la passerelle et `localhost`).
3. Après **3 échecs** (`THRESHOLD = 3`) pour une même IP, il appelle l'API REST CMDB FortiOS v7.2 :
   - `POST /api/v2/cmdb/firewall/address` → création de l'objet `BLOCK_<ip>`
   - `GET /api/v2/cmdb/firewall/addrgrp/BLACK_LIST` → lecture des membres actuels
   - `PUT /api/v2/cmdb/firewall/addrgrp/BLACK_LIST` → ajout dynamique de `BLOCK_<ip>`
4. La politique pare-feu `DENY_BlackList_Bruteforce` (priorité 1) bloque immédiatement le trafic.

---

## Preuves de validation

| Validation MFA (Duo Push) | Détection Python (3 échecs) | Objet créé sur FortiGate |
| :---: | :---: | :---: |
| [docs/duo_push.png] | [docs/brute_force_console.png] | [docs/fortigate_block_object.png] |

---

## Problèmes techniques rencontrés et résolus

- **Conflit de port RADIUS (UDP 1812 vs 18120)** : Windows NPS occupant déjà `UDP 1812` sur `WinServer`, Duo Authentication Proxy a été configuré sur `UDP 18120` et FortiGate a été pointé vers ce port.
- **Expiration RADIUS lors du Duo Push** : passage du `timeout` RADIUS à **60 secondes** (recommandation officielle Duo) pour laisser le temps d'approuver la notification mobile.
- **Réponse API FortiOS v7.2** : le champ `results` étant retourné comme une `list` (et non un `dict`), ajout de `isinstance(results, list)` pour éviter l'erreur `'list' object has no attribute 'get'`.
- **Extraction d'IP dans les logs Keycloak** : ciblage strict du motif `ipAddress="..."` et exclusion de la passerelle et de `localhost` pour éviter l'auto-blocage.

## Améliorations prévues (Production)

- Passer les appels API REST FortiGate en **HTTPS** avec validation TLS stricte (les tests de lab utilisaient HTTP dans un réseau isolé).
- Centraliser la rotation des secrets dans un gestionnaire de secrets dédié.
- Ajouter les exports Cisco (`show running-config`) et Keycloak (`realm-export.json`) nettoyés.
