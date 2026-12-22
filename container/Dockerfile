# Talahon agent container image (talahon-agent:latest)
#
# Build with the REPOSITORY ROOT as context:
#
#   ./container/build.sh [tag]
#   docker build -f container/Dockerfile -t talahon-agent:latest .
#
# The context is filtered by container/Dockerfile.dockerignore (allowlist:
# only the Cargo workspace, the anon-proxy field list and the files below are
# sent — never .env, store/, data/, groups/ or target/).
#
# Stages
#   rust-builder  compiles talahon-agent, talahon-anon-proxy, talahon-opensearch-mcp,
#                 talahon-mysql-mcp and talahon-cve-mcp from the workspace
#   py-builder    builds the Python MCP server virtualenvs under /opt
#   runtime       debian:bookworm-slim: no compilers, no node, no sudo
#
# Runtime contract (docs/RUST_ARCHITECTURE.md §3.3). The host launches:
#
#   docker run --rm -i --cap-drop=ALL --cap-add=CHOWN,SETUID,SETGID,FOWNER,
#     DAC_OVERRIDE,KILL --security-opt=no-new-privileges --read-only
#     --tmpfs /tmp --tmpfs /run --tmpfs /etc/mcp-secrets(0711) --tmpfs /home/agent
#     -e TZ -e RUN_UID -e RUN_GID ... talahon-agent:latest
#
# and /usr/local/bin/talahon-entrypoint (root) stages per-MCP secrets into
# /etc/mcp-secrets (owner mcp-<id>, 0600), locks MemPalace data to
# mcp-palace and execs `talahon-agent supervise`, which runs every MCP server
# as its mcp-* user and the agent as `agent`.

# Base images are pinned by digest (multi-arch index); Dependabot proposes
# updates (.github/dependabot.yml). Override with --build-arg to test a newer
# base.
ARG RUST_IMAGE=rust:1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c
ARG DEBIAN_IMAGE=debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc

# ---------------------------------------------------------------------------
# 1. Rust binaries
# ---------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS rust-builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    set -eux; \
    cargo build --release --locked --bin talahon-agent --bin talahon-anon-proxy \
        --bin talahon-opensearch-mcp --bin talahon-mysql-mcp --bin talahon-cve-mcp; \
    install -D -m 0755 target/release/talahon-agent /out/talahon-agent; \
    install -D -m 0755 target/release/talahon-anon-proxy /out/talahon-anon-proxy; \
    install -D -m 0755 target/release/talahon-opensearch-mcp /out/talahon-opensearch-mcp; \
    install -D -m 0755 target/release/talahon-mysql-mcp /out/talahon-mysql-mcp; \
    install -D -m 0755 target/release/talahon-cve-mcp /out/talahon-cve-mcp

# ---------------------------------------------------------------------------
# 2. Python MCP servers (built here so the runtime has no compilers)
# ---------------------------------------------------------------------------
FROM ${DEBIAN_IMAGE} AS py-builder

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates git python3 python3-venv python3-dev build-essential; \
    rm -rf /var/lib/apt/lists/*

# Every MCP server is pinned in container/mcp-versions.env (git sources by
# commit SHA, PyPI packages by exact version); nothing floats.
COPY container/mcp-versions.env /tmp/mcp-versions.env

# OpenSearch (SIEM) MCP server.
RUN . /tmp/mcp-versions.env \
    && python3 -m venv /opt/opensearch-mcp \
    && /opt/opensearch-mcp/bin/pip install --quiet \
       "opensearch-mcp-server==${OPENSEARCH_MCP_VERSION}"

# MySQL MCP server (Python). Env: MYSQL_HOST/PORT/USER/PASSWORD/DATABASE —
# the wrapper also accepts MYSQL_PASS/MYSQL_DB.
RUN . /tmp/mcp-versions.env \
    && python3 -m venv /opt/mysql-mcp \
    && /opt/mysql-mcp/bin/pip install --quiet \
       "mysql-mcp-server==${MYSQL_MCP_VERSION}"

# pymysql for the mysql-query helper (locked to mcp-mysql below).
RUN . /tmp/mcp-versions.env \
    && python3 -m venv /opt/mysql-tools \
    && /opt/mysql-tools/bin/pip install --quiet "pymysql==${PYMYSQL_VERSION}" \
    && mkdir -p /opt/mysql-tools/lib

RUN . /tmp/mcp-versions.env \
    && python3 -m venv /opt/copilot-mcp \
    && /opt/copilot-mcp/bin/pip install --quiet \
       "git+https://github.com/socfortress/copilot-mcp-server.git@${COPILOT_MCP_REF}"

RUN . /tmp/mcp-versions.env \
    && python3 -m venv /opt/wazuh-mcp \
    && /opt/wazuh-mcp/bin/pip install --quiet \
       "git+https://github.com/socfortress/wazuh-mcp-server.git@${WAZUH_MCP_REF}"

RUN . /tmp/mcp-versions.env \
    && python3 -m venv /opt/velociraptor-mcp \
    && /opt/velociraptor-mcp/bin/pip install --quiet \
       "git+https://github.com/socfortress/velociraptor-mcp-server.git@${VELOCIRAPTOR_MCP_REF}"

# Shuffle: interactive access to Shuffle's app catalog mid-investigation.
RUN . /tmp/mcp-versions.env \
    && python3 -m venv /opt/shuffle-mcp \
    && /opt/shuffle-mcp/bin/pip install --quiet \
       "git+https://github.com/socfortress/shuffle-mcp-server.git@${SHUFFLE_MCP_REF}"

# CVE / threat-intel server (CVE, EPSS, KEV, exploit availability, IP
# reputation, VirusTotal, urlscan, MITRE ATT&CK, GitHub advisories).
RUN . /tmp/mcp-versions.env \
    && python3 -m venv /opt/cve-mcp \
    && /opt/cve-mcp/bin/pip install --quiet \
       "mcp[cli]==${CVE_MCP_SDK_VERSION}" \
       "git+https://github.com/mukul975/cve-mcp-server.git@${CVE_MCP_REF}"

# MemPalace (semantic memory; chromadb is large — keep this layer last).
RUN . /tmp/mcp-versions.env \
    && python3 -m venv /opt/mempalace \
    && /opt/mempalace/bin/pip install --quiet \
       "chromadb==${CHROMADB_VERSION}" "tokenizers==${TOKENIZERS_VERSION}" "pyyaml==${PYYAML_VERSION}" \
       "mempalace==${MEMPALACE_VERSION}"

# chromadb's embedding model (all-MiniLM-L6-v2, ~90 MB). Containers cannot
# download it. chromadb checks the archive against the SHA-256 it ships; the
# last line fails the build if the model does not work.
RUN set -eux; \
    HOME=/tmp/model-home /opt/mempalace/bin/python3 -c "from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2 as E; assert len(E()(['x'])[0]) == 384"; \
    mkdir -p /opt/mempalace-model; \
    mv /tmp/model-home/.cache/chroma/onnx_models/all-MiniLM-L6-v2 /opt/mempalace-model/; \
    rm -rf /tmp/model-home /opt/mempalace-model/all-MiniLM-L6-v2/onnx.tar.gz; \
    chmod -R a+rX /opt/mempalace-model; \
    test -s /opt/mempalace-model/all-MiniLM-L6-v2/onnx/model.onnx

# Byte-compile everything now: the runtime root filesystem is read-only.
RUN python3 -m compileall -q /opt >/dev/null || true

# ---------------------------------------------------------------------------
# 3. Runtime
# ---------------------------------------------------------------------------
FROM ${DEBIAN_IMAGE} AS runtime

# Optional headless browser for web tooling (adds ~400 MB).
ARG INSTALL_CHROMIUM=false

LABEL org.opencontainers.image.title="talahon-agent" \
      org.opencontainers.image.description="Talahon SOC analyst agent runtime (privilege-separated)" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates bash coreutils findutils grep sed gawk curl git jq less \
        procps util-linux passwd python3; \
    if [ "$INSTALL_CHROMIUM" = "true" ]; then \
        apt-get install -y --no-install-recommends \
            chromium fonts-liberation fonts-noto-color-emoji; \
    fi; \
    # No privilege-escalation helpers in the image, ever.
    apt-get purge -y --allow-remove-essential sudo 2>/dev/null || true; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*

# Users (§3.3). `agent` is remapped to RUN_UID/RUN_GID at start-up. Every
# isolated MCP server gets its own system account; `mcp-default` runs servers
# without a `runAs`. MCP ids live in a high range so they cannot collide with
# host user ids (the entrypoint refuses RUN_UID/RUN_GID equal to any of them).
# mcp-palace's 61008 is also used by the host for its one-shot palace
# container (`--user 61008:61008`, talon_container::palace::MCP_PALACE_UID;
# a unit test keeps both in sync) and owns /workspace/extra/mempalace-data
# (the entrypoint re-owns it, 0700, before dropping privileges).
RUN set -eux; \
    groupadd -g 1000 agent; \
    useradd -u 1000 -g 1000 -M -d /home/agent -s /bin/bash agent; \
    for spec in siem:61001 mysql:61002 wazuh:61003 copilot:61004 shuffle:61005 \
                velociraptor:61006 cve:61007 palace:61008 default:61009; do \
        id="${spec%%:*}"; num="${spec##*:}"; \
        groupadd -r -g "$num" "mcp-$id"; \
        useradd -r -u "$num" -g "$num" -M -d /nonexistent -s /usr/sbin/nologin "mcp-$id"; \
    done; \
    # Staging dir for host bind mounts of secret files: root only.
    install -d -m 0700 -o root -g root /etc/mcp-staging; \
    # Secrets dir (a 0711 tmpfs at runtime): traversable, not listable.
    install -d -m 0711 -o root -g root /etc/mcp-secrets; \
    install -d -m 0755 /workspace /workspace/group /workspace/global \
        /workspace/project /workspace/extra /workspace/ipc /run/talon; \
    install -d -m 0700 -o agent -g agent /home/agent

COPY --from=py-builder /opt/ /opt/
COPY --from=rust-builder /out/talahon-agent /usr/local/bin/talahon-agent
COPY --from=rust-builder /out/talahon-anon-proxy /usr/local/bin/talahon-anon-proxy
# Native OpenSearch MCP server; used instead of the Python one only when
# siem.env sets TALAHON_OPENSEARCH_MCP=rust (siem/opensearch-mcp.sh).
COPY --from=rust-builder /out/talahon-opensearch-mcp /usr/local/bin/talahon-opensearch-mcp
# Native MySQL MCP server; used instead of the Python one only when
# mysql.env sets TALAHON_MYSQL_MCP=rust (mysql/mysql-mcp.sh).
COPY --from=rust-builder /out/talahon-mysql-mcp /usr/local/bin/talahon-mysql-mcp
# Offline CVE / EPSS / KEV MCP server (no network; reads the database the
# host writes with `talahon cve sync`); used instead of the online one only
# when cve.env sets TALAHON_CVE_MCP=offline (cve-mcp/cve-mcp.sh).
COPY --from=rust-builder /out/talahon-cve-mcp /usr/local/bin/talahon-cve-mcp
COPY container/entrypoint.sh /usr/local/bin/talahon-entrypoint
COPY container/mysql-tools/mysql_query.py /opt/mysql-tools/lib/mysql_query.py
COPY container/mysql-tools/mysql-query /usr/local/bin/mysql-query

# The binaries were called talon-* up to 2.x. The old names stay as symlinks
# for one major version, so MCP configurations, wrapper scripts and hosts
# that still name them keep working with this image.
RUN set -eux; \
    for name in entrypoint agent anon-proxy opensearch-mcp mysql-mcp; do \
        ln -s "talahon-$name" "/usr/local/bin/talon-$name"; \
    done

RUN set -eux; \
    chown -R root:root /usr/local/bin /opt; \
    chmod 0755 /usr/local/bin/talahon-entrypoint /usr/local/bin/talahon-agent \
        /usr/local/bin/talahon-anon-proxy /usr/local/bin/talahon-opensearch-mcp \
        /usr/local/bin/talahon-mysql-mcp /usr/local/bin/talahon-cve-mcp \
        /usr/local/bin/mysql-query; \
    chmod -R go-w /opt; \
    # pymysql + helper usable by mcp-mysql only.
    chown -R mcp-mysql:mcp-mysql /opt/mysql-tools; \
    chmod -R go-rwx /opt/mysql-tools; \
    # Strip setuid/setgid bits (inert under no-new-privileges anyway).
    find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true; \
    ! command -v sudo

WORKDIR /workspace/group

# Starts as root by design (secret staging + privilege separation); the
# entrypoint drops to `agent` / mcp-* users via talahon-agent supervise.
ENTRYPOINT ["/usr/local/bin/talahon-entrypoint"]
