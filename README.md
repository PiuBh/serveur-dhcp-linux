# Serveur DHCP sous Linux Debian — Lab Netkit

> Configuration et déploiement d'un serveur DHCP avec attribution dynamique
> et baux fixes par adresse MAC, simulé sous Netkit. Analyse du protocole
> DORA et étude des vecteurs d'attaque (DHCP spoofing, DoS par épuisement
> de pool).

**Auteur** : Piyush Bhatt BUT Informatique, IUT Gustave Eiffel 2025-2026
**Module** : R2.05 Services Réseaux


## Stack technique

| Composant | Outil |
|-----------|-------|
| Système | Debian Linux |
| Émulation réseau | Netkit-ng (User-Mode Linux) |
| Serveur DHCP | `isc-dhcp-server` |
| Validation | `dhclient`, `ifconfig`, `route`, `ping`, fichiers de baux |


## Architecture du réseau

5 machines sur un même domaine de collision (`A` dans `lab.conf`) — réseau `192.168.1.0/24` :

```
                        ┌──────────────────┐
                        │     serveur      │   192.168.1.1   (statique)
                        │   DHCP autoritaire │
                        └────────┬─────────┘
                                 │
                        Hub virtuel "A"
                                 │
        ┌──────────┬─────────────┼─────────────┬──────────┐
        │          │             │             │          │
     ┌──┴──┐    ┌──┴──┐       ┌──┴──┐       ┌──┴──┐
     │ M1  │    │ M2  │       │ M3  │       │ M4  │
     │.100 │    │.10-19│      │.10-19│      │.200 │
     └─────┘    └──────┘      └──────┘      └─────┘
     (fixe)    (dynamique)   (dynamique)    (fixe)
```


## Plan d'adressage

| Élément | IP | Type d'attribution |
|---------|-----|---------------------|
| Serveur DHCP | `192.168.1.1` | Statique (config manuelle) |
| Plage dynamique | `192.168.1.10` → `192.168.1.19` | Bail dynamique |
| **M1** | `192.168.1.100` | Bail fixe par MAC `b6:be:e1:41:cd:64` |
| **M4** | `192.168.1.200` | Bail fixe par MAC `fe:bf:e9:99:39:c9` |
| M2, M3 | `192.168.1.1x` | Bail dynamique dans la plage |
| Passerelle annoncée | `192.168.1.254` | Option DHCP `routers` |
| DNS annoncés | `.2`, `.3`, `.4` | Option DHCP `domain-name-servers` |
| Domaine | `sae.lan` | Option DHCP `domain-name` |


## Ce qui a été réalisé

- Création d'un lab Netkit complet (1 serveur + 4 clients) sur un même hub virtuel
- Configuration d'`isc-dhcp-server` en mode **authoritative** - le serveur fait autorité sur le réseau et répond par un `DHCPNAK` à toute demande d'IP invalide, forçant le client à recommencer le DORA
- Plage d'IP dynamiques pour les clients sans MAC déclarée
- **Baux fixes par adresse MAC** pour M1 et M4 (utile pour tracer les machines critiques)
- Annonce automatique de la passerelle, du domaine `sae.lan` et de 3 serveurs DNS
- Configuration des durées de bail : `default-lease-time` 600s (10 min), `max-lease-time` 7200s (2h)
- Validation : tests `ping` inter-machines, lecture de la table des baux côté serveur (`dhcpd.leases`) et côté client (`dhclient.leases`), libération et renouvellement d'IP


## Reproduire le lab

Prérequis : Netkit-ng installé, droits root sur l'hôte.

```bash
# 1. Lancer la simulation
cd lab/
lstart

# 2. Le serveur démarre automatiquement (serveur.startup) :
#    - eth0 configurée en 192.168.1.1
#    - Service isc-dhcp-server démarré

# 3. Chaque client (M1 à M4) lance dhclient eth0 au boot
#    et reçoit son IP du serveur

# 4. Vérifier l'attribution côté client
ifconfig eth0
cat /var/lib/dhcp/dhclient.leases

# 5. Vérifier la table des baux côté serveur
cat /var/lib/dhcp/dhcpd.leases

# 6. Tester la connectivité
ping -c 4 192.168.1.1     # vers le serveur
ping -c 4 192.168.1.100   # vers M1

# 7. Libérer une IP
dhclient -r eth0
```


## Le protocole DORA en 4 messages

Chaque attribution suit la séquence DORA, échangée en UDP sur les ports 67 (serveur) et 68 (client) :

| Étape | Sens | Description |
|-------|------|-------------|
| **D**iscover | Client → broadcast | Le client diffuse `0.0.0.0 → 255.255.255.255` pour trouver un serveur DHCP |
| **O**ffer | Serveur → client | Le serveur propose une IP avec masque, passerelle, DNS, durée du bail |
| **R**equest | Client → broadcast | Le client accepte l'offre (broadcast pour informer tous les serveurs) |
| **A**cknowledge | Serveur → client | Le serveur confirme. Le client peut utiliser l'IP |

Détail dans `docs/rapport-technique.pdf` (section 1.2).


## Analyse de sécurité

Le rapport explore plusieurs vecteurs d'attaque liés à DHCP, particulièrement amplifiés par notre topologie en hub où **toutes les trames sont visibles par toutes les machines** :

- **DHCP Spoofing** — un faux serveur DHCP introduit sur le réseau peut distribuer une fausse passerelle et permettre un Man-in-the-Middle
- **DoS par épuisement de pool** — flood de `Discover` avec des MAC aléatoires pour saturer la plage d'IP attribuables
- **Contre-mesures en production** — DHCP Snooping côté switch + 802.1X pour filtrer les serveurs non autorisés

Voir slide 7 de `docs/presentation.pdf` et section 5 du rapport.


## Captures de la manipulation

20 captures organisées chronologiquement dans `docs/screenshots/` :

| # | Contenu |
|---|---------|
| 01-04 | Fichiers de configuration (`lab.conf`, `*.startup`, `dhcpd.conf`, validation) |
| 05-06 | Arborescence du projet |
| 07-08 | Lab Netkit lancé — 5 machines actives |
| 09-11 | Configuration réseau côté client (M1) |
| 12-14 | Attribution des baux (M1 fixe, M2 dynamique, M4 fixe) |
| 15-16 | Tables des baux côté serveur et côté client |
| 17-19 | Tests de connectivité par `ping` |
| 20 | Libération d'une IP (`dhclient -r`) |


## Difficultés rencontrées et résolues

Documenté dans la slide 4 de la présentation :
- `lstart` ne lançait que le serveur, les écrans M1-M4 ne s'ouvraient pas → résolu par `vstart Mx --eth0=A`
- `lhalt` ne fermait que le serveur → résolu par `vhalt` machine par machine


## Structure du dépôt

```
serveur-dhcp-linux/
├── README.md                          ← ce fichier
├── LICENSE                            ← MIT
├── lab/                               ← lab Netkit reproductible
│   ├── lab.conf
│   ├── serveur.startup
│   └── M1.startup à M4.startup
├── config/                            ← config du serveur DHCP
│   ├── dhcpd.conf                     ← /etc/dhcp/dhcpd.conf
│   └── isc-dhcp-server                ← /etc/default/isc-dhcp-server
└── docs/
    ├── rapport-technique.pdf          ← rapport complet 15 pages
    ├── presentation.pdf               ← slides de soutenance
    └── screenshots/                   ← 20 captures de la démo
```


## Licence

MIT - voir `LICENSE`.
