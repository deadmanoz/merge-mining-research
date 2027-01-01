# RSKj Vetiver 9.0.4 runtime from the verified upstream JAR.
FROM --platform=linux/amd64 ubuntu:24.04

ARG RSK_JAR_SHA256=79c2ea69c91092d6804dea75012d03e40057b11b1894783cd4923fd401f7c064
ARG RSK_JAR_FILE=rskj-core-9.0.4-VETIVER-all.jar
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openjdk-17-jre-headless=17.0.20.1+1-1~24.04 \
        ca-certificates curl jq \
    && rm -rf /var/lib/apt/lists/*

COPY --chmod=0755 binaries/${RSK_JAR_FILE} /opt/rsk/${RSK_JAR_FILE}
COPY --chmod=0755 rsk-rpc.sh /usr/local/bin/rsk-rpc

RUN printf '%s  %s\n' "$RSK_JAR_SHA256" \
        /opt/rsk/${RSK_JAR_FILE} | sha256sum -c - \
    && if ! getent group 1000 >/dev/null; then groupadd --gid 1000 rsk; fi \
    && if ! getent passwd 1000 >/dev/null; then \
        useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin rsk; \
    fi

USER 1000:1000
WORKDIR /data
ENTRYPOINT ["java"]
CMD ["-version"]
