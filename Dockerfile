# TEMS container image.
#
# Default: runs as an unprivileged user in dry-run mode (no host changes).
# Live response (--execute) needs root, NET_ADMIN and usually the host network:
#   docker run --rm -it --user root --cap-add NET_ADMIN --network host tems run --execute ...
# Without --network host, isolation only affects the container's own network namespace.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TEMS_CONFIG=/app/config/policy_rules.yaml \
    TEMS_AUDIT_LOG=/data/tems_audit.jsonl \
    TEMS_BLOCKLIST=/app/config/blocklist.txt     TEMS_BEHAVIOR_RULES=/app/config/behavior_rules.yaml \
    TEMS_MODEL_DIR=/data/models

# iptables and iproute2 (tc) back the isolate_network and throttle_network executors.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Dependencies first, so code changes don't invalidate this layer.
COPY requirements.lock ./
# Every downloaded file is checked against its pinned SHA-256 (supply-chain protection).
RUN pip install --require-hashes -r requirements.lock

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY config ./config
RUN pip install --no-deps .

RUN useradd --system --create-home --uid 10001 tems \
    && mkdir -p /data /plugins \
    && chown tems:tems /data

USER tems
WORKDIR /data
VOLUME ["/data"]

# Commander's Dashboard: docker run -p 8080:8080 -v tems-data:/data tems dashboard --host 0.0.0.0
EXPOSE 8080

LABEL org.opencontainers.image.title="TEMS" \
      org.opencontainers.image.description="Tactical Edge Mission-Aware Sentinel" \
      org.opencontainers.image.licenses="Apache-2.0"

ENTRYPOINT ["tems"]
CMD ["run", "--synthetic", "--phase", "emcon", "--iterations", "30"]
