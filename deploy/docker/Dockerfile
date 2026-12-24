# syntax=docker/dockerfile:1
#
# Production image of Keystead, built from a release package so that the
# image contains exactly the signed files.
#
#   tools/release/build-package.sh 1.2.3
#   docker build -f deploy/docker/Dockerfile --build-arg VERSION=1.2.3 -t keystead:1.2.3 build/
#
# The build context is the build/ directory with keystead-<VERSION>.tar.gz.

# Pinned by digest (supply chain); Dependabot proposes updates.
ARG PHP_IMAGE=php:8.5-fpm-trixie@sha256:e4a0ce80fc551507e3cd4181d23bb29f6fcc7dd1e03421126abe57a5603320a2

FROM ${PHP_IMAGE}

ARG VERSION
ARG REVISION=unknown
ARG PG_CLIENT_MAJOR=19

LABEL org.opencontainers.image.title="Keystead" \
      org.opencontainers.image.description="Self-hosted, multi-tenant enterprise password manager" \
      org.opencontainers.image.source="https://github.com/k3rmit-ai/keystead" \
      org.opencontainers.image.documentation="https://github.com/k3rmit-ai/keystead/blob/main/docs/ops/docker.md" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends libicu-dev libldap2-dev libpq-dev libzip-dev nginx tini; \
    docker-php-ext-install -j"$(nproc)" intl ldap pdo_mysql pdo_pgsql zip; \
    apt-get purge -y --auto-remove libicu-dev libldap2-dev libpq-dev libzip-dev; \
    apt-get install -y --no-install-recommends libicu76 libldap2 libpq5 libzip5; \
    rm -rf /var/lib/apt/lists/* /etc/nginx/sites-enabled /etc/nginx/conf.d/* /usr/local/etc/php-fpm.d/*; \
    php -m | grep -qi '^sodium$'; \
    php -m | grep -qi '^posix$'; \
    # Database clients for the pre-migration backup of the migrate service.
    # pg_dump must be at least as new as the server: PGDG client, whose
    # signing key ships with postgresql-common.
    apt-get update; \
    apt-get install -y --no-install-recommends mariadb-client postgresql-common; \
    /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y; \
    apt-get install -y --no-install-recommends "postgresql-client-${PG_CLIENT_MAJOR}"; \
    rm -rf /var/lib/apt/lists/*; \
    mariadb-dump --version; pg_dump --version; \
    groupadd --system --gid 10001 keystead; \
    useradd --system --uid 10001 --gid 10001 --home-dir /app --no-create-home --shell /usr/sbin/nologin keystead

COPY keystead-${VERSION}.tar.gz /tmp/keystead.tar.gz

RUN set -eux; \
    test -n "${VERSION}"; \
    mkdir /app; \
    tar -xzf /tmp/keystead.tar.gz -C /app --strip-components=1 --no-same-owner; \
    rm /tmp/keystead.tar.gz; \
    test "$(cat /app/VERSION)" = "${VERSION}"; \
    cp /app/deploy/php/keystead.ini "$PHP_INI_DIR/conf.d/zz-keystead.ini"; \
    install -d /etc/keystead; \
    cp /app/deploy/docker/nginx.conf /app/deploy/docker/php-fpm.conf /etc/keystead/; \
    install -m 0755 /app/deploy/docker/entrypoint.sh /usr/local/bin/keystead-entrypoint; \
    # Runtime data lives in the /data volume; var/share and var/log point there.
    install -d -o keystead -g keystead -m 0750 /data /data/share /data/log /data/sessions; \
    install -d /app/var; \
    ln -s /data/share /app/var/share; \
    ln -s /data/log /app/var/log; \
    cd /app && APP_ENV=prod APP_DEBUG=0 APP_SECRET=build-only-not-used KEYSTEAD_DEPLOYMENT=docker \
        php bin/console cache:warmup --no-interaction; \
    # Seal the code and the warm cache: owned by root, not writable for keystead.
    chown -R root:root /app; \
    find /app ! -type l -perm /022 -exec chmod go-w {} +; \
    # Start every container with an empty /data (no build leftovers).
    find /data -mindepth 1 -delete; \
    install -d -o keystead -g keystead -m 0750 /data

ENV APP_ENV=prod \
    APP_DEBUG=0 \
    KEYSTEAD_DEPLOYMENT=docker \
    KEYSTEAD_ROOT_KEY_FILE=/run/secrets/root_key

WORKDIR /app
USER keystead
VOLUME ["/data"]
EXPOSE 8080

# The php-fpm base image uses SIGQUIT; the entrypoint expects SIGTERM and
# shuts both processes down gracefully.
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["php", "-r", "exit(@file_get_contents('http://127.0.0.1:8080/health') === '{\"status\":\"ok\"}' ? 0 : 1);"]

ENTRYPOINT ["tini", "--", "keystead-entrypoint"]
