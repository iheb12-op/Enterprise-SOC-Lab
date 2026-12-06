# Enterprise SOC Lab

Lab SOC virtuel et isolé : un réseau d'entreprise simulé dans EVE-NG (FortiGate, switch Cisco IOL, VPCS) supervisé par un sensor Ubuntu (Zeek + Suricata + Vector) qui envoie les logs vers OpenSearch + Dashboards. Les 5 scénarios de test ont produit des preuves réelles ; les limites sont listées en fin de document.

> Lab isolé uniquement. Ne jamais exposer OpenSearch, Dashboards ou le management à un réseau réel.

## Architecture

```text
Internet/Net -- port1 [FortiGate] port2 (trunk dot1q) -- Et0/3 [Switch IOL]
                        |                                   |-- Et0/0 VLAN10 Users    (VPC1)
                      port3 10.10.40.1                      |-- Et0/1 VLAN20 Server   (VPC2)
                        |                                   '-- Et0/2 VLAN30 Attacker (VPC3)
                   syslog UDP 514
                        |
                 SOC-MGMT segment --> Ubuntu ens38 10.10.40.10 (Vector)

Tap : vunl0_1_1 (EVE-NG) --tc mirred--> eth1 --> SOC-CAPTURE --> Ubuntu ens37 (promisc)

Ubuntu : ens37 -> Zeek + Suricata -> /var/log/zeek, /var/log/suricata/eve.json
         Vector (Docker) lit ces fichiers + syslog -> OpenSearch -> Dashboards
```

Le SPAN du switch IOL ne duplique pas le trafic utilisateur (test réel négatif) ; il est remplacé par un tap `tc` sur l'hôte EVE-NG (`eve-ng/soc-tap.sh`). Le routage inter-VLAN passe par le FortiGate (router-on-a-stick) : un paquet inter-VLAN traverse donc le trunk deux fois.

## Plan d'adressage

| Machine / lien | VLAN | Adresse | Note |
| --- | --- | --- | --- |
| VPC1 (utilisateur) | 10 | 192.168.10.10/24 | passerelle 192.168.10.1 |
| VPC2 (serveur) | 20 | 192.168.20.10/24 | passerelle 192.168.20.1 |
| VPC3 (attaquant) | 30 | 192.168.30.10/24 | passerelle 192.168.30.1 |
| FortiGate vlan10 / 20 / 30 (sur port2) | 10 / 20 / 30 | 192.168.10.1 / .20.1 / .30.1 (/24) | routage inter-VLAN |
| FortiGate port1 (Internet) | — | DHCP (NAT) | |
| FortiGate port3 (SOC-MGMT) | — | 10.10.40.1/24 | source du syslog |
| Ubuntu ens38 (SOC-MGMT) | — | 10.10.40.10/24 | Vector écoute UDP 514 |
| Ubuntu ens37 (SOC-CAPTURE) | — | sans IP, promisc | capture Zeek/Suricata |

Hôtes de test créés sur l'hôte EVE-NG (namespaces réseau) : `user10` 192.168.10.20, `srv20` 192.168.20.20 (serveur HTTP + DNS minimal), `atk30` 192.168.30.20.

## Versions

| Composant | Version |
| --- | --- |
| EVE-NG | 2.0.3-110 (dans VMware Workstation) |
| FortiGate VM | FortiOS 6.0.2, licence d'évaluation |
| Ubuntu (sensor) | 24.04, 7,7 Go RAM, 2 CPU |
| Zeek | 8.0.11 (`af_packet`, logs JSON) |
| Suricata | 8.0.8 (ET Open 53 615 règles + `soc_lab.rules`) |
| Docker / Compose | 29.10.1 / v5.8.1 |
| OpenSearch + Dashboards | 2.13.0 (nœud unique, heap 2 Go) |
| Vector | 0.38.0 |

## Contenu du dépôt

| Dossier | Contenu |
| --- | --- |
| `eve-ng/` | scripts exécutés sur l'hôte EVE-NG (tap de capture, hôtes de test) |
| `sensor/` | configuration Zeek, règles Suricata, services systemd, netplan |
| `siem/` | docker-compose, pipeline Vector, script de création des dashboards |
| `docs/` | notes de configuration FortiGate et switch |

## Démarrage

1. Windows : vérifier que C: a plus de 10 Go libres, puis démarrer les VM (EVE-NG, Ubuntu).
2. EVE-NG : démarrer le lab (FortiGate, switch, VPCS), puis `/root/soc-tap.sh` (attendu : `TAP actif sur vunl0_1_1 -> eth1`).
3. EVE-NG : `/root/soc-hosts.sh` pour recréer `user10`, `srv20`, `atk30` (perdus à chaque reboot d'EVE).
4. Ubuntu : `sudo docker compose ps` dans `siem/`. Si `curl` vers 127.0.0.1:9200 ou :5601 donne HTTP 000, `sudo systemctl restart docker` (contournement d'un bridge Docker qui casse ; cause inconnue).
5. Ubuntu : contrôler que Suricata ne perd pas de paquets (`kernel_drops` de la dernière ligne stats d'`eve.json` ne doit pas monter) ; sinon `sudo systemctl restart suricata`.
6. Windows : `ssh -L 5601:127.0.0.1:5601 tp@<IP Ubuntu>` puis http://127.0.0.1:5601, tenant **Private**.
7. Si le port1 du FortiGate reste à `0.0.0.0`, vérifier sur EVE-NG que `vunl0_1_0` et `vunl0_1_2` sont dans `pnet0` et `pnet2` (`brctl show`) ; sinon `brctl addif pnet0 vunl0_1_0` et `brctl addif pnet2 vunl0_1_2`. Ne pas toucher à `vunl0_1_1`.

Les dashboards se créent avec :

```bash
cd siem
OS_PW="$(cut -d= -f2 .env)" python3 -u make_dashboards.py
```

Les objets sont créés dans le tenant Private de l'admin.

## Scénarios de test

| # | Scénario | Commande (sur EVE-NG) | Preuve observée |
| --- | --- | --- | --- |
| 1 | Trafic normal utilisateur → serveur | `ip netns exec user10 curl -s -m 5 http://192.168.20.20/` | FortiGate accept ; Zeek conn + http |
| 2 | Requêtes DNS | `ip netns exec user10 python3 /root/dnsq.py <nom> 192.168.20.20` | Zeek dns.log : NOERROR / NXDOMAIN |
| 3 | Scan de ports (T1046) | `ip netns exec atk30 python3 /root/scan.py 192.168.20.20 1 200` | 199 refus FortiGate (policyid 3) ; alerte Suricata sid 9100001 |
| 4 | Outil d'attaque web (T1190) | `ip netns exec user10 curl -A "sqlmap/1.7" http://192.168.20.20/` | Zeek http sqlmap/1.7 ; alerte Suricata sid 9100002 |
| 5 | Accès Internet via NAT | trafic vlan10 → port1 | FortiGate policyid 2 avec SNAT |

## Limites et points non prouvés

- Licence FortiGate d'évaluation (expiration vers le 2026-12-07 d'après l'horloge du FortiGate, peu fiable).
- Le tap `tc` doit être relancé après chaque démarrage du FortiGate.
- dns.log contient des entrées doublées ; l'hypothèse (trafic inter-VLAN vu deux fois sur le trunk) est plausible mais non prouvée. Les alertes Suricata apparaissent aussi en double.
- L'horloge du FortiGate est en retard de plusieurs jours (écart constant, cause inconnue) ; `@timestamp` des logs FortiGate est l'heure de réception, `fg_event_time` et `fg_clock_skew_s` conservent l'heure d'origine.
- 199 refus FortiGate pour un scan de 200 ports : l'écart d'un port n'est pas expliqué.
- Le bridge Docker hôte→conteneurs a cassé deux fois ; cause inconnue.
- Suricata a perdu 100 % des paquets après une coupure de l'interface de capture ; un redémarrage a résolu le problème.
- Vector ne vérifie pas le certificat TLS d'OpenSearch (certificats de démo) ; OpenSearch 2.13.0 est ancien. Acceptable uniquement dans ce réseau isolé.
- Plusieurs détections reposent sur 2 règles personnalisées simples ; ce n'est pas un jeu de détection complet.
