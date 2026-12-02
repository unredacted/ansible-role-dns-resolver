# Test image for molecule: Debian 13 with systemd as PID 1.
# Dependabot keeps the digest current.
FROM debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2

ENV container=docker \
    DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus python3 python3-apt sudo ca-certificates iproute2 \
 && rm -f /lib/systemd/system/multi-user.target.wants/getty.target
# The apt lists are kept on purpose. Without them, apt's cache looks fresh to
# Ansible (cache_valid_time) but holds no packages.

STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
