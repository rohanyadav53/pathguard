# syntax=docker/dockerfile:1.7
# PathGuard scanner image: Python app + pinned, checksum-verified opa binary.

ARG PYTHON_VERSION=3.12

# ---- build the wheel ---------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS builder
WORKDIR /src
RUN pip install --no-cache-dir build==1.2.2
COPY pyproject.toml README.md ./
COPY src ./src
COPY policies ./policies
RUN python -m build --wheel --outdir /dist

# ---- fetch and verify opa ----------------------------------------------------
FROM debian:bookworm-slim AS opa
ARG TARGETARCH
ARG OPA_VERSION=0.70.0
# SHA-256 of the official static release binaries for OPA_VERSION
# (https://github.com/open-policy-agent/opa/releases/tag/v0.70.0, *.sha256 files).
ARG OPA_SHA256_AMD64=00d114b94fdb1606a48cccdfc73c9ccdc62c38721150131ae578d5ff3df5c084
ARG OPA_SHA256_ARM64=48061407a2d7b0b59440fc3a257e7bb251e9ec62f6ce7b1e45c142263ae24413
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    arch="${TARGETARCH:-amd64}"; \
    case "$arch" in \
      amd64) sha="$OPA_SHA256_AMD64" ;; \
      arm64) sha="$OPA_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 3 -o /opa \
      "https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/opa_linux_${arch}_static"; \
    echo "${sha}  /opa" | sha256sum -c -; \
    chmod 0755 /opa

# ---- runtime -----------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS runtime
LABEL org.opencontainers.image.title="pathguard" \
      org.opencontainers.image.description="CI/CD supply-chain and attack-path analyzer" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PATHGUARD_POLICY_DIR=/opt/pathguard/policies
COPY --from=opa /opa /usr/local/bin/opa
COPY --from=builder /dist/*.whl /tmp/
RUN pip install /tmp/*.whl && rm -f /tmp/*.whl \
 && useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin pathguard \
 && mkdir -p /work && chown pathguard:pathguard /work
COPY policies /opt/pathguard/policies
USER 10001:10001
WORKDIR /work
RUN opa version >/dev/null && pathguard version
ENTRYPOINT ["pathguard"]
CMD ["--help"]
