# Build with BOLT12_PAY_APP_IMAGE set to the tested multiarch tag@sha256 index.
ARG BOLT12_PAY_APP_IMAGE
FROM ${BOLT12_PAY_APP_IMAGE}

COPY --chmod=755 assets/docker_entrypoint.sh /usr/local/bin/docker_entrypoint.sh
COPY --chmod=755 assets/start.sh /usr/local/bin/start.sh
COPY assets/startos_config.py /app/startos_config.py

ENTRYPOINT ["/usr/local/bin/docker_entrypoint.sh"]
CMD []
