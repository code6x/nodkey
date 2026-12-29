# The machine of TestSetupBroker (test/e2e): Debian with the programs of
# systemd, and nft, that sealtap setup broker runs. systemd itself does not
# run in it, but for TestFirewallAtBoot, which gives its container the rights
# for that. The other containers get no more rights than any other; only that
# of TestSetupFirewall may change the network of its own (NET_ADMIN).
#
# The base image is pinned by the digest of its multi-platform index.
FROM debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587

RUN apt-get update \
 && apt-get install --yes --no-install-recommends nftables systemd \
 && rm -rf /var/lib/apt/lists/*

COPY test.sh /test.sh
ENTRYPOINT ["/bin/sh", "/test.sh"]
