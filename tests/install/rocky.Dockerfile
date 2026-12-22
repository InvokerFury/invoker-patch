# A throwaway Rocky Linux host that boots systemd. An older minor release is
# used on purpose, so security updates are always pending.
FROM rockylinux/rockylinux:9.5
RUN dnf install -y systemd procps-ng && dnf makecache && : > /etc/machine-id
ENV container=docker
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/sbin/init"]
