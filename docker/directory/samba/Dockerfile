# Samba Active Directory domain controller for Keystead's directory
# integration tests only (domain ACME, realm ACME.TEST, test passwords).
FROM debian:trixie-slim
RUN set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends samba samba-ad-dc samba-ad-provision ldb-tools winbind; \
    apt-get clean
COPY entrypoint.sh /opt/keystead/
RUN chmod +x /opt/keystead/entrypoint.sh
EXPOSE 389 636
ENTRYPOINT ["/opt/keystead/entrypoint.sh"]
