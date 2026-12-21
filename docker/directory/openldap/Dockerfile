# OpenLDAP for Keystead's directory integration tests only.
FROM debian:trixie-slim
RUN set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends slapd ldap-utils; \
    apt-get clean
COPY slapd.ldif seed.ldif entrypoint.sh /opt/keystead/
RUN chmod +x /opt/keystead/entrypoint.sh
EXPOSE 389 636
ENTRYPOINT ["/opt/keystead/entrypoint.sh"]
