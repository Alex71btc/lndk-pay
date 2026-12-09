ARG LNDK_IMAGE=alex71btc/lndk:bolt12-pay-0.4.3-multiarch@sha256:d6d032f646ed3296017b1456dba121017fbff61168c64e4ced2d894c1ed463aa
FROM ${LNDK_IMAGE} AS lndkstage

FROM python:3.12-slim

WORKDIR /app

RUN apt-get update -o Acquire::Retries=2 -o APT::Update::Error-Mode=any && \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
    pkg-config \
    build-essential \
    libsecp256k1-dev \
    libunbound8 \
    dns-root-data \
    autoconf \
    automake \
    libtool \
    && rm -rf /var/lib/apt/lists/*



# Require the audited minimum glibc security revision or newer.
RUN dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc6)" ge '2.41-12+deb13u6'

COPY --from=lndkstage /usr/local/bin/lndk /usr/local/bin/lndk
COPY --from=lndkstage /usr/local/bin/lndk-cli /usr/local/bin/lndk-cli

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY VERSION /app/VERSION
COPY backend ./backend
# Offline build-time check: require the packaged root anchor and native validator.
RUN python -c "from backend.bip353_dnssec import NativeResolver, ROOT_ANCHOR; NativeResolver(ROOT_ANCHOR).close()"
COPY frontend ./frontend
COPY assets /app/assets
COPY defaults /app/defaults
COPY entrypoint.sh /app/entrypoint.sh

RUN chmod +x /app/entrypoint.sh /usr/local/bin/lndk /usr/local/bin/lndk-cli

EXPOSE 8081

CMD ["/app/entrypoint.sh"]
