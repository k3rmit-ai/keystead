# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# base: PHP-FPM with every extension Keystead needs at runtime
# ---------------------------------------------------------------------------
# Pinned by digest (supply chain); Dependabot proposes updates.
FROM php:8.5-fpm-trixie@sha256:e4a0ce80fc551507e3cd4181d23bb29f6fcc7dd1e03421126abe57a5603320a2 AS base

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        libicu-dev libldap2-dev libpq-dev libzip-dev unzip; \
    docker-php-ext-install -j"$(nproc)" intl ldap pdo_mysql pdo_pgsql zip; \
    apt-get purge -y --auto-remove libicu-dev libldap2-dev libpq-dev libzip-dev; \
    apt-get install -y --no-install-recommends libicu76 libldap2 libpq5 libzip5; \
    rm -rf /var/lib/apt/lists/*; \
    php -m | grep -qi '^sodium$'

# Database clients for the updater's pre-migration backup. pg_dump must be at
# least as new as the server, so the client comes from the PostgreSQL
# project's repository (PGDG); its signing key ships with postgresql-common.
ARG PG_CLIENT_MAJOR=19
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends mariadb-client postgresql-common; \
    /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y; \
    apt-get install -y --no-install-recommends "postgresql-client-${PG_CLIENT_MAJOR}"; \
    rm -rf /var/lib/apt/lists/*; \
    mariadb-dump --version; pg_dump --version

COPY deploy/php/keystead.ini "$PHP_INI_DIR/conf.d/zz-keystead.ini"

WORKDIR /app

# ---------------------------------------------------------------------------
# dev: adds Composer, git and pcov for coverage; source is bind-mounted
# ---------------------------------------------------------------------------
FROM base AS dev

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends git jq $PHPIZE_DEPS; \
    pecl install pcov; \
    docker-php-ext-enable pcov; \
    apt-get purge -y --auto-remove $PHPIZE_DEPS; \
    rm -rf /var/lib/apt/lists/* /tmp/pear

COPY --from=composer:2.11.4@sha256:e9b7acaf51666397cca0df2e570b7e1bf01a3bb8154737244025b6e215baaa0e /usr/bin/composer /usr/local/bin/composer
COPY docker/php/conf.d/keystead-dev.ini "$PHP_INI_DIR/conf.d/zz-keystead-dev.ini"
