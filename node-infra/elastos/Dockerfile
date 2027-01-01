# Elastos v1.0.3 runtime using the two verified upstream Linux binaries.
#
# This image deliberately does not compile or upgrade Elastos. The binaries
# are supplied from a verified release or private archive and their hashes are checked
# during the image build.
FROM debian:bookworm-slim

ARG ELA_SHA256=176c27be61fd60dee2aba5e5e21651e41134973a054336822ccee4230524a0ad
ARG ELA_CLI_SHA256=51059471fa8923f3934b1eaacf98f7fa1d49602a2377dd236c5591d29f30c5c2

RUN groupadd --gid 1000 ela \
    && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/ela \
        --shell /usr/sbin/nologin ela

COPY --chmod=0755 ela /usr/local/bin/ela
COPY --chmod=0755 ela-cli /usr/local/bin/ela-cli
RUN printf '%s  %s\n' \
        "${ELA_SHA256}" /usr/local/bin/ela \
        "${ELA_CLI_SHA256}" /usr/local/bin/ela-cli \
    | sha256sum --check --strict - \
    && mkdir -p /data /config \
    && chown ela:ela /data /config

USER 1000:1000
WORKDIR /data

CMD ["/usr/local/bin/ela-cli", "--version"]
