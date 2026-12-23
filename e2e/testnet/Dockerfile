# A private, single-node Hive testnet for `pnpm test:live`, built from Hive's own source because there is no public
# testnet image. The build takes a while and needs a few GB of disk; the chain starts empty every time.
#   docker build -t hive-testnet e2e/testnet
#   docker run --rm -p 127.0.0.1:8091:8091 hive-testnet
FROM ubuntu:24.04 AS build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y git ca-certificates python3 python3-jinja2 build-essential cmake ninja-build \
  pkg-config autoconf automake libtool perl libboost-all-dev libssl-dev libbz2-dev libsnappy-dev libreadline-dev \
  libncurses-dev liburing-dev zlib1g-dev xxd zopfli
RUN git clone --depth 1 --branch 1.28.3 https://github.com/openhive-network/hive.git /src
WORKDIR /src
RUN git submodule update --init --depth 1 -- libraries/fc/vendor/secp256k1-zkp libraries/fc/vendor/websocketpp \
  libraries/vendor/zstd libraries/vendor/rocksdb libraries/chain/compression_dictionaries
# Hive's own tests need submodules from another server and are not used here.
RUN sed -i -E 's/^\s*add_subdirectory\(\s*tests\s*\)//' CMakeLists.txt \
  && cmake -GNinja -B /build -DCMAKE_BUILD_TYPE=Release -DBUILD_HIVE_TESTNET=ON . \
  && ninja -C /build hived

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y nginx-light && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/programs/hived/hived /usr/local/bin/hived
COPY start.sh /start.sh
EXPOSE 8091
CMD ["/start.sh"]
