<div align="center">

# Enterprise SOC Lab
![Architecture](docs/images/architecture-soc-lab.png)
**Un lab SOC virtuel et isolé : réseau d'entreprise simulé, supervision réseau (Zeek, Suricata), logs de pare-feu FortiGate et SIEM OpenSearch.**

![EVE-NG](https://img.shields.io/badge/EVE--NG-2.0.3-blue)
![FortiOS](https://img.shields.io/badge/FortiOS-6.0.2-red)
![Zeek](https://img.shields.io/badge/Zeek-8.0.11-orange)
![Suricata](https://img.shields.io/badge/Suricata-8.0.8-yellow)
![OpenSearch](https://img.shields.io/badge/OpenSearch-2.13.0-005EB8)
![Vector](https://img.shields.io/badge/Vector-0.38.0-purple)
![Statut](https://img.shields.io/badge/lab-isol%C3%A9%20uniquement-critical)

</div>

---

## Sommaire

1. [Présentation](#présentation)
2. [Architecture](#architecture)
3. [Plan d'adressage](#plan-dadressage)
4. [Stack technique](#stack-technique)
5. [Capture du trafic](#capture-du-trafic)
6. [Pipeline de logs](#pipeline-de-logs)
7. [Scénarios de test](#scénarios-de-test)
8. [Dashboards](#dashboards)
9. [Démarrage](#démarrage)
10. [Structure du dépôt](#structure-du-dépôt)
11. [Sécurité](#sécurité)
12. [Limites connues](#limites-connues)
13. [Pistes d'amélioration](#pistes-damélioration)

---

## Présentation

Ce projet construit un petit réseau d'entreprise dans EVE-NG et le supervise comme le ferait un SOC : un sensor Ubuntu analyse le trafic avec **Zeek** et **Suricata**, reçoit les logs du pare-feu **FortiGate**, puis envoie le tout vers **OpenSearch** où six dashboards permettent de suivre l'activité et de repérer des attaques simulées.

Chaque composant a été validé par un test réel avant d'être considéré comme fonctionnel. Les résultats, y compris ce qui n'est pas prouvé, sont décrits honnêtement dans [Limites connues](#limites-connues).

**Ce que le lab démontre**

- Segmentation par VLAN (Users, Server, Attacker) et routage inter-VLAN par un pare-feu FortiGate.
- Collecte du trafic par un tap `tc` quand le SPAN du switch ne fonctionne pas.
- Détection d'un scan de ports (MITRE ATT&CK T1046) et d'un outil d'attaque web (T1190) avec des règles Suricata personnalisées.
- Corrélation de trois sources de logs (Zeek, Suricata, FortiGate) dans un même SIEM.

> **Lab isolé uniquement.** Ne jamais exposer OpenSearch, Dashboards ou le management à un réseau réel.

---

## Architecture

```mermaid
flowchart LR
    NET([Internet / Net]) -- port1 --> FG[FortiGate]
    FG -- "port2 trunk dot1q" --> SW[Switch Cisco IOL]
    SW -- "Et0/0 VLAN 10" --> V1[VPC1 Users]
    SW -- "Et0/1 VLAN 20" --> V2[VPC2 Server]
    SW -- "Et0/2 VLAN 30" --> V3[VPC3 Attacker]
    FG -- "port3 syslog UDP 514" --> V[Vector]
    FG -. "tap tc sur le trunk" .-> ZS["Zeek + Suricata (ens37)"]
    subgraph UBUNTU [Sensor Ubuntu 24.04]
      ZS --> V
      V --> OS[(OpenSearch)]
      OS --> D[Dashboards]
    end
```

![Topologie EVE-NG](docs/images/topologie-eve-ng.png)

*Topologie EVE-NG. Le nuage « SPAN » relié à e1/0 est un reste de l'essai de SPAN, abandonné et remplacé par le tap `tc` (voir ci-dessous).*

Le routage inter-VLAN passe par le FortiGate (router-on-a-stick) : un paquet inter-VLAN traverse donc le trunk deux fois.

![Interfaces du FortiGate](docs/images/fortigate-interfaces-vlan.png)

---

## Plan d'adressage

| Machine / lien | VLAN | Adresse | Note |
| --- | --- | --- | --- |
| VPC1 (utilisateur) | 10 | 192.168.10.10/24 | passerelle 192.168.10.1 |
| VPC2 (serveur) | 20 | 192.168.20.10/24 | passerelle 192.168.20.1 |
| VPC3 (attaquant) | 30 | 192.168.30.10/24 | passerelle 192.168.30.1 |
| FortiGate vlan10 / 20 / 30 (sur port2) | 10 / 20 / 30 | 192.168.10.1 / .20.1 / .30.1 (/24) | routage inter-VLAN |
| FortiGate port1 (Internet) | — | DHCP | NAT |
| FortiGate port3 (SOC-MGMT) | — | 10.10.40.1/24 | source du syslog |
| Ubuntu ens38 (SOC-MGMT) | — | 10.10.40.10/24 | Vector écoute UDP 514 |
| Ubuntu ens37 (SOC-CAPTURE) | — | sans IP, promisc | capture Zeek / Suricata |

Hôtes de test créés sur l'hôte EVE-NG (namespaces réseau) : `user10` 192.168.10.20, `srv20` 192.168.20.20 (serveur HTTP + DNS minimal), `atk30` 192.168.30.20.

**Règles du FortiGate**

| # | Nom | Sens | Action |
| --- | --- | --- | --- |
| 1 | USERS-to-SERVER | vlan10 → vlan20 | accept (PING, HTTP, HTTPS, DNS), logs all |
| 2 | USERS-to-INTERNET | vlan10 → port1 | accept, NAT, logs all |
| 3 | ATTACKER-to-SERVER-DENY | vlan30 → vlan20 | deny (action par défaut), logs all |

---

## Stack technique

| Composant | Version | Rôle |
| --- | --- | --- |
| EVE-NG | 2.0.3-110 | émulation du réseau, dans VMware Workstation (Windows 11, 32 Go RAM) |
| FortiGate VM | FortiOS 6.0.2 | pare-feu, routage inter-VLAN, NAT, syslog (licence d'évaluation) |
| Cisco IOL | — | switch L2, 3 VLAN, trunk dot1q |
| Ubuntu | 24.04 | sensor (7,7 Go RAM, 2 CPU) |
| Zeek | 8.0.11 | logs de connexions, DNS, HTTP (JSON, `af_packet`) |
| Suricata | 8.0.8 | détection : ET Open (53 615 règles) + `soc_lab.rules` |
| Vector | 0.38.0 | collecte, nettoyage (VRL) et envoi vers OpenSearch |
| OpenSearch + Dashboards | 2.13.0 | stockage et visualisation (un nœud, heap 2 Go) |
| Docker / Compose | 29.10.1 / v5.8.1 | exécution d'OpenSearch, Dashboards et Vector |

---

## Capture du trafic

Le SPAN du switch Cisco IOL ne copie pas le trafic des utilisateurs (test réel négatif). Le trafic est donc recopié par un **tap `tc`** sur l'hôte EVE-NG : tout ce qui passe sur l'interface du trunk FortiGate ↔ switch (`vunl0_1_1`) est dupliqué vers une carte dédiée (`eth1`, réseau SOC-CAPTURE), qui arrive sur l'interface `ens37` du sensor.

Le script est [`eve-ng/soc-tap.sh`](eve-ng/soc-tap.sh). Il doit être relancé après chaque démarrage du FortiGate.

---

## Pipeline de logs

```text
ens37 ──► Zeek ──► /var/log/zeek/*.log      ──┐
ens37 ──► Suricata ──► eve.json              ──┼──► Vector ──► OpenSearch ──► Dashboards
FortiGate port3 ──► syslog UDP 10.10.40.10:514 ┘
```

- Un index par source : `soc-zeek-*`, `soc-suricata-*`, `soc-fortigate-*`.
- `@timestamp` vient de la source pour Zeek et Suricata. Pour FortiGate, c'est l'heure de réception, car son horloge est fausse ; `fg_event_time` et `fg_clock_skew_s` conservent l'heure et l'écart d'origine.

**Règles Suricata personnalisées** ([`sensor/suricata/soc_lab.rules`](sensor/suricata/soc_lab.rules))

| SID | Détection | MITRE ATT&CK |
| --- | --- | --- |
| 9100001 | scan SYN : 20 SYN en 10 s depuis une même source | T1046 |
| 9100002 | User-Agent `sqlmap` | T1190 |

---

## Scénarios de test

Tous lancés depuis l'hôte EVE-NG et vérifiés dans OpenSearch.

| # | Scénario | Commande | Preuve observée |
| --- | --- | --- | --- |
| 1 | Trafic normal utilisateur → serveur | `ip netns exec user10 curl -s -m 5 http://192.168.20.20/` | FortiGate accept ; Zeek conn + http (`curl/7.47.0`) |
| 2 | Requêtes DNS | `ip netns exec user10 python3 /root/dnsq.py <nom> 192.168.20.20` | Zeek dns.log : NOERROR pour `*.lab.local`, NXDOMAIN pour le reste |
| 3 | Scan de ports (T1046) | `ip netns exec atk30 python3 /root/scan.py 192.168.20.20 1 200` | 199 refus FortiGate (policyid 3) ; alerte Suricata sid 9100001 |
| 4 | Outil d'attaque web (T1190) | `ip netns exec user10 curl -A "sqlmap/1.7" http://192.168.20.20/` | Zeek http `sqlmap/1.7` ; alerte Suricata sid 9100002 |
| 5 | Accès Internet via NAT | trafic vlan10 → port1 | FortiGate policyid 2 avec SNAT |

---

## Dashboards

Six dashboards (29 visualisations) sont créés par [`siem/make_dashboards.py`](siem/make_dashboards.py) dans le tenant *Private* de l'admin.

### 1. Vue d'ensemble

![Vue d'ensemble](docs/images/dashboard-1-vue-ensemble.png)

### 2. Pare-feu FortiGate

![Pare-feu FortiGate](docs/images/dashboard-2-fortigate.png)

### 3. Alertes Suricata

![Alertes Suricata](docs/images/dashboard-3-suricata.png)

### 4. Réseau Zeek

![Réseau Zeek](docs/images/dashboard-4-zeek.png)

### 5. DNS

![DNS](docs/images/dashboard-5-dns.png)

### 6. HTTP

![HTTP](docs/images/dashboard-6-http.png)

---

## Démarrage

1. **Windows** : vérifier que C: a plus de 10 Go libres, puis démarrer les VM (EVE-NG, Ubuntu).
2. **EVE-NG** : démarrer le lab (FortiGate, switch, VPCS), puis lancer `/root/soc-tap.sh`. Attendu : `TAP actif sur vunl0_1_1 -> eth1`.
3. **EVE-NG** : lancer `/root/soc-hosts.sh` pour recréer `user10`, `srv20` et `atk30` (perdus à chaque reboot d'EVE).
4. **Ubuntu** : `cd siem && sudo docker compose ps`. Si `curl` vers 127.0.0.1:9200 ou :5601 donne HTTP 000, lancer `sudo systemctl restart docker`.
5. **Ubuntu** : contrôler que Suricata ne perd pas de paquets (`kernel_drops` de la dernière ligne `stats` d'`eve.json` ne doit pas monter) ; sinon `sudo systemctl restart suricata`.
6. **Windows** : `ssh -L 5601:127.0.0.1:5601 <utilisateur>@<IP Ubuntu>`, puis ouvrir http://127.0.0.1:5601 et choisir le tenant **Private**.
7. Si le port1 du FortiGate reste à `0.0.0.0`, vérifier sur EVE-NG que `vunl0_1_0` et `vunl0_1_2` sont dans `pnet0` et `pnet2` (`brctl show`) ; sinon `brctl addif pnet0 vunl0_1_0` et `brctl addif pnet2 vunl0_1_2`. Ne pas toucher à `vunl0_1_1`, qui sert à la capture.

**Mot de passe OpenSearch** : copier `.env.example` en `.env` dans `siem/` et choisir un mot de passe fort (8+ caractères avec majuscule, minuscule, chiffre et symbole). Le fichier `.env` est ignoré par Git.

**Création des dashboards**

```bash
cd siem
OS_PW="$(cut -d= -f2 .env)" python3 -u make_dashboards.py
```

---

## Structure du dépôt

```text
.
├── README.md
├── .env.example               # modèle du mot de passe OpenSearch (le vrai .env n'est pas versionné)
├── .gitignore
├── docs/images/               # topologie et captures des dashboards
├── eve-ng/                    # scripts exécutés sur l'hôte EVE-NG
│   ├── soc-tap.sh             # tap de capture
│   ├── soc-hosts.sh           # hôtes de test (namespaces)
│   ├── dns_srv.py, dnsq.py    # mini serveur DNS et client de test
│   └── scan.py                # scan de ports de test
├── sensor/
│   ├── zeek/local.zeek
│   ├── suricata/soc_lab.rules
│   └── systemd/               # services soc-zeek et soc-capture-nic
└── siem/
    ├── docker-compose.yml, docker-compose.override.yml
    ├── vector.toml            # pipeline Zeek, Suricata, FortiGate
    └── make_dashboards.py
```

---

## Sécurité

- Lab **isolé** : aucun lien vers un réseau réel en dehors de la sortie Internet du FortiGate.
- OpenSearch et Dashboards écoutent seulement sur `127.0.0.1` ; l'accès se fait par tunnel SSH.
- Le mot de passe admin est dans un `.env` non versionné (`chmod 600`). Aucun secret n'est publié dans ce dépôt.
- Les attaques de test visent uniquement les machines du lab.

---

## Limites connues

- Licence FortiGate d'évaluation : expiration vers le 2026-12-07 d'après l'horloge du FortiGate, peu fiable. Ensuite, plus de tests en direct côté pare-feu.
- Le tap `tc` doit être relancé après chaque démarrage du FortiGate.
- `dns.log` et certaines alertes Suricata apparaissent en double ; l'hypothèse (trafic inter-VLAN vu deux fois sur le trunk) est plausible mais **non prouvée**.
- L'horloge du FortiGate retarde de plusieurs jours (écart constant, cause inconnue).
- 199 refus FortiGate pour un scan de 200 ports : l'écart d'un port n'est pas expliqué.
- Le bridge Docker hôte → conteneurs a cassé deux fois (contournement : redémarrer Docker) ; cause inconnue.
- Suricata a perdu 100 % des paquets après une coupure de l'interface de capture ; un redémarrage a résolu le problème.
- Vector ne vérifie pas le certificat TLS d'OpenSearch (certificats de démo) et OpenSearch 2.13.0 est ancien. Acceptable uniquement dans ce réseau isolé.
- Seules deux règles de détection personnalisées existent : ce n'est pas un jeu de détection complet.

---

## Pistes d'amélioration

- Remplacer les certificats de démo par une PKI de lab et activer la vérification TLS dans Vector.
- Ajouter des règles de détection (DNS tunneling, brute force, exfiltration) avec une cartographie MITRE ATT&CK complète.
- Ajouter des alertes OpenSearch (monitors) en plus des dashboards.
- Automatiser le démarrage du lab (tap, hôtes de test, contrôle des pertes Suricata).
- Prouver ou réfuter l'hypothèse du double comptage inter-VLAN en capturant des deux côtés du FortiGate.
