# 2026-12-11 21:00:00 by RouterOS 7.16
# model = CCR2216-1G-12XS-2XQ
/interface bridge
add name=bridge-mgmt
/system identity
set name="Edge-POP-Gamma-CCR"
/ip address
add address=10.20.0.30/24 interface=bridge-mgmt network=10.20.0.0
/ip service
set telnet port=23
set ftp port=21
set www port=80
set ssh port=22
set api port=8728
set winbox disabled=yes
/ip ssh
set strong-crypto=no
/snmp
set enabled=yes
/snmp community
set [ find default=yes ] name=public