# Namecoin Core nc32.0 from signed source commit d542944055817d0c194cabd74ae547b25d39f245.
# Supply the verified archive as the ignored source.tar.gz; no private data enters the build.
FROM ubuntu:24.04 AS build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake ninja-build python3-venv libboost-dev libsqlite3-dev libzmq3-dev pkgconf ca-certificates && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/venv
COPY source.tar.gz /src/source.tar.gz
RUN echo '64c4e77f95a3a06eba3b448985cb755ccf109550742ce46b2633bd255a876505  /src/source.tar.gz' | sha256sum -c - && tar -xzf /src/source.tar.gz -C /src --strip-components=1 && rm /src/source.tar.gz
WORKDIR /src
RUN . /opt/venv/bin/activate && cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DENABLE_IPC=OFF -DBUILD_GUI=OFF -DWITH_ZMQ=ON && cmake --build build -j 4
RUN . /opt/venv/bin/activate && ctest --test-dir build --output-on-failure -j 4
RUN . /opt/venv/bin/activate && python build/test/functional/test_runner.py --jobs=2 auxpow_mining.py auxpow_invalidpow.py name_registration.py name_reorg.py
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends libsqlite3-0 libzmq5 ca-certificates && rm -rf /var/lib/apt/lists/* && mkdir -p /data /config && chown 1000:1000 /data /config
COPY --from=build /src/build/bin/namecoind /usr/local/bin/namecoind
COPY --from=build /src/build/bin/namecoin-cli /usr/local/bin/namecoin-cli
USER 1000:1000
WORKDIR /data
ENTRYPOINT ["namecoind"]
CMD ["-help"]
