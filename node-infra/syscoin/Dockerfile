# Syscoin Core v5.1.2 runtime using verified upstream Linux binaries.
#
# This image deliberately does not compile or upgrade Syscoin. The binaries
# are supplied from a verified release or private archive and their hashes are checked
# during the image build.
FROM debian:bookworm-slim

ARG SYSCOIND_SHA256=a89cb0abf68f457dda5f9fffbb999dbf3a1da69bacda7444475f87aed156c5a8
ARG SYSCOIN_CLI_SHA256=9d0b6c47e1bdfa2ec84502b644a949c8591a19b4addc93ac72997804ca74c583

RUN groupadd --gid 1000 syscoin \
    && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/syscoin syscoin

COPY binaries/syscoind /usr/local/bin/syscoind
COPY binaries/syscoin-cli /usr/local/bin/syscoin-cli

RUN printf '%s  %s\n' \
        "${SYSCOIND_SHA256}" /usr/local/bin/syscoind \
        "${SYSCOIN_CLI_SHA256}" /usr/local/bin/syscoin-cli \
    | sha256sum --check --strict - \
    && chmod 0755 /usr/local/bin/syscoind /usr/local/bin/syscoin-cli \
    && mkdir -p /data /config \
    && chown syscoin:syscoin /data /config

USER syscoin:syscoin
WORKDIR /data

ENTRYPOINT ["syscoind"]
CMD ["--version"]
