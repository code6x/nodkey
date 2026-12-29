# A host with systemd as PID 1, for the test of sealtap setup move
# (test/move/ci.sh, which can name another base image). By default Debian 13,
# with the same base as contrib/ansible/test/Dockerfile.
ARG base=debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
FROM $base

RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      systemd systemd-sysv dbus passwd \
      openssh-client openssl procps python3 strace \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/log/journal

# The credentials of a unit need shared mounts, as on a real host.
RUN printf '[Unit]\nDefaultDependencies=no\nBefore=sysinit.target\n[Service]\nType=oneshot\nExecStart=/usr/bin/mount --make-rshared /\n[Install]\nWantedBy=sysinit.target\n' \
      >/etc/systemd/system/shared-mounts.service \
 && systemctl enable shared-mounts.service

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
