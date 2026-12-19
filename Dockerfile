# VALIDATE - validator runtime image
#
# Runs the pipeline. Does NOT build the analysed binaries (that is the
# Rust image, kept separately as docker/build-samples.Dockerfile).
#
# Build (context = repo root):
#   docker build -t validate .
#
# Run:
#   docker run --rm -it \
#     -v /path/to/delft:/binaries:ro \
#     -v "$PWD/results:/out" \
#     validate
#
# The image runs as a non-root user (uid 1000) so files written to /out are
# not root-owned on the host. If a capture needs privilege, override with
# --user 0 and add --cap-add SYS_PTRACE.

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
SHELL ["/bin/bash", "-c"]

# Pinned versions. radare2 is pinned because axis_checker parses its textual
# disassembly - a version change can alter verdicts, not just formatting.
ARG R2_COMMIT=81069a48beddefd295f992d960610dfdf16951fb
ARG DR_VERSION=11.3.0
# the GitHub tag carries a -1 suffix for 11.3.0; the tarball name does not
ARG DR_TAG=release_11.3.0-1

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash coreutils bc \
        build-essential cmake pkg-config \
        python3.12 python3-venv \
        git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# --- python env, in its own layer so code edits do not reinstall deps --------
RUN python3.12 -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt

# --- radare2, pinned commit -------------------------------------------------
# Shallow fetch of the single commit rather than a full clone. If the server
# refuses a fetch by SHA, drop --depth 1 and fetch the whole history.
RUN git init -q /opt/radare2 \
    && cd /opt/radare2 \
    && git remote add origin https://github.com/radareorg/radare2.git \
    && git fetch -q --depth 1 origin ${R2_COMMIT} \
    && git checkout -q FETCH_HEAD \
    # --install copies files; the default symlinks into /opt/radare2, which is deleted below
    && ./sys/install.sh --install --prefix=/usr/local \
    && ldconfig \
    && r2 -v \
    && cd / && rm -rf /opt/radare2

# --- DynamoRIO, pinned release ---------------------------------------------
# If this URL 404s, check the release assets page: the tarball name varies
# between releases (DynamoRIO-Linux-<ver>.tar.gz).
RUN curl -fL -o /tmp/dr.tar.gz \
        "https://github.com/DynamoRIO/dynamorio/releases/download/${DR_TAG}/DynamoRIO-Linux-${DR_VERSION}.tar.gz" \
    && mkdir -p /opt/dynamorio \
    && tar -xzf /tmp/dr.tar.gz -C /opt/dynamorio --strip-components=1 \
    && rm /tmp/dr.tar.gz \
    && test -x /opt/dynamorio/bin64/drrun \
    && test -d /opt/dynamorio/cmake

# --- pipeline code ----------------------------------------------------------
WORKDIR /app
COPY code/ /app/
COPY patterns.json /app/patterns.json

# the input tables are generated rather than shipped, so the directory exists
# but starts empty -- generate_* writes into it, or mount one at run time
RUN mkdir -p /app/inputs

# The sources are assembled on a filesystem without mode bits, so the COPY
# above loses +x - without this, ./run_pipeline.sh is "permission denied".
RUN chmod +x /app/*.sh

# --- DR client --------------------------------------------------------------
# The patched clients resolve their file paths from DR_CLIENT_DIR, so they can
# live anywhere.
COPY dr_client/ /app/dr_client/
RUN mkdir -p /app/dr_client/build \
    && cd /app/dr_client/build \
    && cmake .. -DDynamoRIO_DIR=/opt/dynamorio/cmake \
    && make -s

# --- runtime configuration --------------------------------------------------
# DR_CLIENT_DIR must be exported into the target process, which the pipeline
# scripts do; these ENV values are what they inherit.
ENV BIN_BASE_DIR=/binaries \
    TARGET_ROOT=/binaries \
    DR_CLIENT_DIR=/app/dr_client \
    DRRUN=/opt/dynamorio/bin64/drrun \
    PATTERNS_JSON=/app/patterns.json \
    OUT_DIR=/out/binaries \
    DR_LOG_DIR=/out/logs \
    MPLBACKEND=Agg \
    PYTHONUNBUFFERED=1

# ubuntu:24.04 ships a default "ubuntu" user on uid 1000; drop it so the uid is free
RUN mkdir -p /out/binaries /out/logs \
    && (userdel -r ubuntu 2>/dev/null || true) \
    && useradd -m -u 1000 -s /bin/bash validator \
    && chown -R validator:validator /app /out

USER validator

VOLUME ["/binaries", "/out"]
WORKDIR /app
CMD ["bash"]
