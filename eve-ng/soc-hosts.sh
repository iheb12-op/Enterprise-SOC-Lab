#!/bin/bash
# Machines de test du lab SOC (network namespaces sur EVE-NG)
mk() {
  NS=$1; TAPN=$2; IP=$3; GW=$4
  BR=$(basename "$(readlink /sys/class/net/$TAPN/master 2>/dev/null)")
  if [ -z "$BR" ] || [ ! -d /sys/class/net/$BR ]; then
    echo "ERREUR: pont de $TAPN introuvable (lab demarre ?)"; return 1
  fi
  ip netns del $NS 2>/dev/null
  ip link del h_$NS 2>/dev/null
  ip netns add $NS
  ip link add h_$NS type veth peer name n_$NS
  ip link set n_$NS netns $NS
  ip link set h_$NS master $BR
  ip link set h_$NS up
  ip netns exec $NS ip link set lo up
  ip netns exec $NS ip link set n_$NS up
  ip netns exec $NS ip addr add $IP dev n_$NS
  ip netns exec $NS ip route add default via $GW
  ip netns exec $NS sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  echo "OK $NS $IP via $BR"
}
mk user10 vunl0_2_0  192.168.10.20/24 192.168.10.1
mk srv20  vunl0_2_16 192.168.20.20/24 192.168.20.1
mk atk30  vunl0_2_32 192.168.30.20/24 192.168.30.1
mkdir -p /root/www
echo "<h1>srv20 - serveur du lab SOC</h1>" > /root/www/index.html
pkill -f "http.server 80" 2>/dev/null
pkill -f dns_srv.py 2>/dev/null
ip netns exec srv20 nohup bash -c 'cd /root/www && exec python3 -m http.server 80' >/root/http.log 2>&1 &
ip netns exec srv20 nohup python3 /root/dns_srv.py >/root/dns.log 2>&1 &
sleep 1
echo "Services demarres dans srv20 (HTTP 80, DNS 53)"
