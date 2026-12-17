# Developer shortcuts. Everything runs inside Docker; no local PHP needed.
COMPOSE ?= docker compose
PHP     := $(COMPOSE) run --rm php

.PHONY: up down build install test coverage console shell

build:      ## Build the development image
	$(COMPOSE) build php

up:         ## Start nginx + php on http://127.0.0.1:8180 (override: KEYSTEAD_HTTP_PORT)
	$(COMPOSE) up -d

down:       ## Stop the environment
	$(COMPOSE) down

install:    ## Install Composer dependencies
	$(PHP) composer install

test:       ## Run the PHPUnit test suite
	$(PHP) vendor/bin/phpunit

coverage:   ## Run tests with coverage report in coverage/
	$(PHP) vendor/bin/phpunit --coverage-html coverage --coverage-text

console:    ## Run a Symfony console command: make console c="debug:router"
	$(PHP) bin/console $(c)

shell:      ## Open a shell in the php container
	$(PHP) bash
