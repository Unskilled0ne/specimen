# Cross-compilers for the benign test samples.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      make gcc libc6-dev gcc-arm-linux-gnueabi libc6-dev-armel-cross gcc-mips-linux-gnu libc6-dev-mips-cross \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
