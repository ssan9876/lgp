FROM rockylinux/rockylinux:9
ENV container=docker
RUN dnf -y install systemd sudo openssh-server openssh-clients sshpass authselect procps-ng iproute bind-utils nftables kmod which \
    && dnf clean all \
    && systemctl mask getty@.service
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/sbin/init"]
