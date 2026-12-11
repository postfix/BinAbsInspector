# Multi-stage production OCI image for the BinAbsInspector headless Ghidra worker (§1, §2).
# Stage 1 builds Z3 4.8.15 JNI/Java bindings against pinned OpenJDK 25 and builds the Ghidra extension.
# Stage 2 assembles a minimal runtime-only OCI image with non-root USER baiworker and zero build tools.

FROM docker.io/library/eclipse-temurin@sha256:acc4d8b32758e9f7d0b00de5ac67a44d84681a4e771f2e7b4519f6d35446614d AS builder

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        curl \
        python3 \
        unzip \
    && rm -rf /var/lib/apt/lists/*

# Install pinned Ghidra 12.2_PUBLIC_20261016 (Gate G0b pin)
ARG GHIDRA_RELEASE_TAG=Ghidra_12.2_build
ARG GHIDRA_BUILD=ghidra_12.2_PUBLIC_20261016
ARG GHIDRA_SHA256=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67
RUN curl -fsSL -o /tmp/ghidra.zip \
        "https://github.com/NationalSecurityAgency/ghidra/releases/download/${GHIDRA_RELEASE_TAG}/${GHIDRA_BUILD}.zip" \
    && echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c - \
    && mkdir -p /tmp/ghidra-unpack \
    && unzip -q -d /tmp/ghidra-unpack /tmp/ghidra.zip \
    && rm -f /tmp/ghidra.zip \
    && mv /tmp/ghidra-unpack/ghidra_* /opt/ghidra \
    && rmdir /tmp/ghidra-unpack

ENV GHIDRA_INSTALL_DIR="/opt/ghidra"

# Build pinned Z3 4.8.15 C++ and Java/JNI bindings against OpenJDK 25 headers
ARG Z3_VERSION=4.8.15
ARG Z3_SHA256=2abe7f5ecb7c8023b712ffba959c55b4515f4978522a6882391de289310795ac
RUN mkdir -p /opt/z3/build \
    && curl -fsSL -o /tmp/z3.tar.gz \
        "https://github.com/Z3Prover/z3/archive/refs/tags/z3-${Z3_VERSION}.tar.gz" \
    && echo "${Z3_SHA256}  /tmp/z3.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/z3.tar.gz -C /opt/z3 --strip-components=1 \
    && rm -f /tmp/z3.tar.gz \
    && cd /opt/z3/build \
    && cmake \
        -DCMAKE_BUILD_TYPE=Release \
        -DZ3_BUILD_JAVA_BINDINGS=ON \
        -DZ3_INSTALL_JAVA_BINDINGS=ON \
        -DJAVA_HOME="${JAVA_HOME}" \
        .. \
    && cmake --build . --parallel "$(nproc)" \
    && cmake --install .

WORKDIR /work

COPY settings.gradle build.gradle extension.properties Module.manifest ./
COPY gradle ./gradle
COPY gradlew ./
COPY contract ./contract
COPY supervisor ./supervisor
COPY dex-worker ./dex-worker
COPY lib ./lib
COPY src ./src
COPY ghidra_scripts ./ghidra_scripts
COPY worker_scripts ./worker_scripts

# Verify embedded profile manifest digests match the OCI labels in Stage 2, then build extension & worker scripts.
RUN printf '%s\n' \
        "12570bcda28982c2d03de852d56a3f35f148b33470bed6db30bc5cd75bc5e483  contract/src/main/resources/profiles/linux-x86_64-elf-sysv-v1.json" \
        "4a3d3ee662389d43a69f2cf888da4e8f32f81e88705f3afbd76610bc17553fd3  contract/src/main/resources/profiles/win-x86_64-pe-msx64-v1.json" \
        "9ab436994852e1fdb237e56c2e0e85eb4669867fdbbf9bfcffa4a8ee03740070  contract/src/main/resources/profiles/win-x86_32-pe-x86-v1.json" \
        | sha256sum -c - \
    && chmod +x gradlew \
    && ./gradlew --no-daemon -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar buildExtension compileWorkerScripts --warning-mode all

# ---------------------------------------------------------------------------
# Stage 2: Runtime-only OCI image (zero cmake, gcc, g++, make, or gradle)
# ---------------------------------------------------------------------------
FROM docker.io/library/eclipse-temurin@sha256:acc4d8b32758e9f7d0b00de5ac67a44d84681a4e771f2e7b4519f6d35446614d AS runtime

LABEL org.opencontainers.image.title="BinAbsInspector Worker" \
      org.opencontainers.image.version="1.0.0-SNAPSHOT" \
      com.bai.ghidra.version="12.2_PUBLIC_20261016" \
      com.bai.ghidra.sha256="2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67" \
      com.bai.z3.version="4.8.15" \
      com.bai.z3.sha256="2abe7f5ecb7c8023b712ffba959c55b4515f4978522a6882391de289310795ac" \
      com.bai.manifest_sha256.linux-x86_64-elf-sysv-v1="12570bcda28982c2d03de852d56a3f35f148b33470bed6db30bc5cd75bc5e483" \
      com.bai.manifest_sha256.win-x86_64-pe-msx64-v1="4a3d3ee662389d43a69f2cf888da4e8f32f81e88705f3afbd76610bc17553fd3" \
      com.bai.manifest_sha256.win-x86_32-pe-x86-v1="9ab436994852e1fdb237e56c2e0e85eb4669867fdbbf9bfcffa4a8ee03740070"

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
        libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

# Copy unpacked Ghidra 12.2 and install built BinAbsInspector extension ZIP
COPY --from=builder /opt/ghidra /opt/ghidra
COPY --from=builder /work/dist/*.zip /opt/ghidra/Ghidra/Extensions/
RUN cd /opt/ghidra/Ghidra/Extensions \
    && for z in *.zip; do jar xf "$z"; done \
    && rm -f *.zip

# Wrap native decompiler binary with sacrificial best-effort oom_score_adj=+500 wrapper
RUN mv /opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile \
       /opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile.real
COPY container/decompile-wrapper.sh /opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile
RUN chmod 0755 /opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile \
               /opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile.real

# Install Z3 native & JNI shared libraries
COPY --from=builder /opt/z3/build/libz3*.so* /usr/local/lib/
RUN chmod 0755 /usr/local/lib/libz3*.so* && ldconfig

# Install isolated worker scripts and container entrypoint
COPY worker_scripts/BinAbsInspectorPreAnalysis.java worker_scripts/BinAbsInspectorWorker.java /opt/bai/scripts/
COPY container/worker-entrypoint.sh /opt/bai/worker-entrypoint.sh
RUN chmod 0755 /opt/bai/worker-entrypoint.sh \
    && chmod 0644 /opt/bai/scripts/*.java \
    && chmod -R a+rX /opt/ghidra /opt/bai \
    && mkdir -p /run/input /run/work \
    && chmod 0755 /run/input /run/work \
    && groupadd --gid 10001 baiworker \
    && useradd --uid 10001 --gid baiworker --create-home --shell /usr/sbin/nologin baiworker

ENV GHIDRA_INSTALL_DIR="/opt/ghidra"
ENV LD_LIBRARY_PATH="/usr/local/lib"
ENV PATH="/opt/ghidra:/opt/ghidra/support:${PATH}"

USER baiworker
WORKDIR /run/work

ENTRYPOINT ["/opt/bai/worker-entrypoint.sh"]
