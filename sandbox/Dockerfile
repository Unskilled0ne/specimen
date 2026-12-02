# Detonation image. Runs one sample per container with no network, a read-only root,
# no capabilities and tight resource limits (see specimen/sandbox.py).
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends strace qemu-user procps \
 && rm -rf /var/lib/apt/lists/* \
 # Decoy content malware commonly probes for.
 && mkdir -p /root/.ssh /etc/cron.d \
 && printf 'Linux router 4.14.0 #1 SMP armv7l\n' > /etc/issue.net \
 # Inert stand-ins for tools droppers call, so each call shows up in the trace with
 # its full arguments instead of failing PATH lookup silently.
 && mkdir -p /opt/stubs \
 && for tool in wget curl tftp ftpget nc ncat busybox iptables ufw crontab useradd chattr systemctl \
                service setenforce pkill killall python python3 perl; do \
      printf '#!/bin/sh\nexit 0\n' > /opt/stubs/$tool; chmod 0755 /opt/stubs/$tool; \
    done

ENV PATH=/opt/stubs:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

COPY detonate.sh /usr/local/bin/detonate
RUN chmod 0755 /usr/local/bin/detonate

ENTRYPOINT ["/usr/local/bin/detonate"]
