FROM ubuntu:24.04
ENV container=docker
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus sudo openssh-server ca-certificates curl iproute2 dnsutils nftables kmod procps sshpass \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && systemctl mask systemd-resolved.service getty@.service systemd-logind.service || true
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
