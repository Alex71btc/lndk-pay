ARG LNDK_IMAGE=alex71btc/lndk:bolt12-pay-0.4.3-multiarch@sha256:d6d032f646ed3296017b1456dba121017fbff61168c64e4ced2d894c1ed463aa
FROM ${LNDK_IMAGE} AS lndkstage

FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS relay-build
ARG TARGETOS
ARG TARGETARCH
ENV GOTOOLCHAIN=local
WORKDIR /src/relay
COPY relay/go.mod relay/go.sum ./
RUN go mod download
COPY relay/*.go ./
RUN test "$(go env GOVERSION)" = go1.26.12 && \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -mod=readonly -trimpath -buildvcs=false -o /out/bolt12-pay-nwc-relay .

FROM python:3.12-slim-trixie AS runtime

WORKDIR /app

RUN apt-get update -o Acquire::Retries=2 -o APT::Update::Error-Mode=any && \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y && \
    apt-get install -y --no-install-recommends libunbound8 dns-root-data \
    && rm -rf /var/lib/apt/lists/*

# Fail the build if the Debian security updates are unavailable.
RUN dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc6)" ge '2.41-12+deb13u6' && \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libunbound8)" ge '1.26.3-0+deb13u1'

COPY --from=lndkstage /usr/local/bin/lndk /usr/local/bin/lndk
COPY --from=lndkstage /usr/local/bin/lndk-cli /usr/local/bin/lndk-cli
COPY --from=relay-build /out/bolt12-pay-nwc-relay /usr/local/bin/bolt12-pay-nwc-relay

COPY requirements.txt .
# pip vendors setuptools' pkg_resources. The service needs neither installer.
RUN python -m pip install --no-cache-dir --upgrade pip==26.3.1 && \
    python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt && \
    python -m pip uninstall -y setuptools wheel && \
    python -m pip check && \
    python -m pip uninstall -y pip && \
    rm -f "$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')/ensurepip/_bundled/"*.whl && \
    python -c "from importlib.util import find_spec; assert all(find_spec(name) is None for name in ('pip', 'setuptools', 'pkg_resources', 'wheel'))"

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
