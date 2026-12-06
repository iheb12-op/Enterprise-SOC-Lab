#!/bin/bash
# Recopie le trafic du trunk FortiGate port2 <-> switch (tap vunl0_1_1) vers eth1 (SOC-CAPTURE).
# A relancer apres chaque demarrage du noeud FortiGate.
TAP=vunl0_1_1
if ! ip link show "$TAP" >/dev/null 2>&1; then echo "ERREUR: $TAP absent. Demarre d'abord le FortiGate dans le lab."; exit 1; fi
tc qdisc del dev $TAP ingress 2>/dev/null; tc qdisc del dev $TAP root 2>/dev/null
tc qdisc add dev $TAP handle ffff: ingress || exit 1
tc filter add dev $TAP parent ffff: protocol all u32 match u32 0 0 action mirred egress mirror dev eth1 || exit 1
tc qdisc add dev $TAP handle 1: root prio || exit 1
tc filter add dev $TAP parent 1: protocol all u32 match u32 0 0 action mirred egress mirror dev eth1 || exit 1
echo "TAP actif sur $TAP -> eth1"
