# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# base: PHP-FPM with every extension Keystead needs at runtime
# ---------------------------------------------------------------------------
FROM php:8.5-fpm-trixie AS base

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        libicu-dev libldap2-dev libpq-dev libzip-dev unzip; \
    docker-php-ext-install -j"$(nproc)" intl ldap pdo_mysql pdo_pgsql zip; \
    apt-get purge -y --auto-remove libicu-dev libldap2-dev libpq-dev libzip-dev; \
    apt-get install -y --no-install-recommends libicu76 libldap2 libpq5 libzip5; \
    rm -rf /var/lib/apt/lists/*; \
    php -m | grep -qi '^sodium$'

COPY docker/php/conf.d/keystead.ini "$PHP_INI_DIR/conf.d/zz-keystead.ini"

WORKDIR /app

# ---------------------------------------------------------------------------
# dev: adds Composer, git and pcov for coverage; source is bind-mounted
# ---------------------------------------------------------------------------
FROM base AS dev

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends git $PHPIZE_DEPS; \
    pecl install pcov; \
    docker-php-ext-enable pcov; \
    apt-get purge -y --auto-remove $PHPIZE_DEPS; \
    rm -rf /var/lib/apt/lists/* /tmp/pear

COPY --from=composer:2.11.4 /usr/bin/composer /usr/local/bin/composer
COPY docker/php/conf.d/keystead-dev.ini "$PHP_INI_DIR/conf.d/zz-keystead-dev.ini"
