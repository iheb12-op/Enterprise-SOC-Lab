
# SOC Lab - config Zeek (Zeek 8.0)
@load policy/tuning/json-logs
@load policy/protocols/conn/vlan-logging
@load policy/protocols/conn/mac-logging
@load misc/stats
@load misc/capture-loss
@load policy/frameworks/notice/extend-email/hostnames

# Pas de rotation pour l'instant (Vector suit le fichier courant)
redef Log::default_rotation_interval = 0 secs;
# Les checksums sont faux sur des NIC virtuelles
redef ignore_checksums = T;
