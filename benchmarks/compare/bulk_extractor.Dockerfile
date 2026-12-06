# bulk_extractor is not packaged in current Ubuntu/Debian, so it is built from the upstream source.
FROM ubuntu:24.04 AS build
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    git ca-certificates build-essential autoconf automake libtool pkg-config flex bison \
    libssl-dev libexpat1-dev zlib1g-dev libxml2-dev libsqlite3-dev libre2-dev libgcrypt20-dev python3 \
    && rm -rf /var/lib/apt/lists/*
RUN git clone --recurse-submodules --depth 1 https://github.com/simsong/bulk_extractor.git /src
WORKDIR /src
RUN (bash bootstrap.sh && ./configure --disable-opencv && make -j"$(nproc)" && make install) 2>&1 | tail -40

FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    libssl3t64 libexpat1 zlib1g libxml2 libsqlite3-0 libre2-10 libgcrypt20 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/ /usr/local/
ENTRYPOINT ["bulk_extractor"]
