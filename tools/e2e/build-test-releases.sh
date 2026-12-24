#!/usr/bin/env bash
# Builds signed test releases for the end-to-end update test.
#
# Usage (inside the development image, from the repository root, after
# `composer install`, with minisign installed):
#   tools/e2e/build-test-releases.sh <output-dir>
#
# All releases are built from a temporary clone of HEAD in which the
# embedded release key is replaced by a throwaway test key. Production code
# is never changed; the real trust anchor is covered by the unit and command
# tests. Each variant is a directory with the four release files.
#
# The base release (9.0.0) carries one migration that creates the table
# e2e_marker with one row; later variants add migrations that succeed or
# fail, so the test can check that the database is restored.
set -euo pipefail

out="${1:?usage: build-test-releases.sh <output-dir>}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
repo="$(git rev-parse --show-toplevel)"
src="$(mktemp -d)"
keys="$(mktemp -d)"

git clone -q "$repo" "$src"
cp -a "$repo/vendor" "$src/vendor"
cd "$src"
git config user.email "e2e@keystead.invalid"
git config user.name "Keystead E2E"

minisign -G -W -p "$keys/test.pub" -s "$keys/test.sec" >/dev/null
minisign -G -W -p "$keys/other.pub" -s "$keys/other.sec" >/dev/null
test_key="$(tail -n 1 "$keys/test.pub")"

sed -i "s|public const string ACTIVE = '[^']*';|public const string ACTIVE = '$test_key';|" src/Update/Verification/TrustedKeys.php
grep -qF "$test_key" src/Update/Verification/TrustedKeys.php
git commit -qam "e2e: trust the test key"

migration() { # version body-statements...
  local version="$1"
  shift
  {
    printf '<?php\n\ndeclare(strict_types=1);\n\nnamespace Keystead\\Migrations;\n\n'
    printf 'use Doctrine\\DBAL\\Schema\\Schema;\nuse Doctrine\\Migrations\\AbstractMigration;\n\n'
    # shellcheck disable=SC2016 # $schema is PHP, not shell
    printf 'final class Version%s extends AbstractMigration\n{\n    public function up(Schema $schema): void\n    {\n' "$version"
    for statement in "$@"; do
      printf "        \$this->addSql('%s');\n" "$statement"
    done
    printf '    }\n}\n'
  } > "migrations/Version$version.php"
}
migration 20990101000001 'CREATE TABLE e2e_marker (note VARCHAR(20) NOT NULL)' "INSERT INTO e2e_marker (note) VALUES (\\'base\\')"
git add migrations
git commit -qm "e2e: base migration"
base_commit="$(git rev-parse HEAD)"

prepend_to_execute() { # file statement
  perl -0pi -e "s/(    protected function execute\\(InputInterface \\\$input, OutputInterface \\\$output\\): int\\n    \\{\\n)/\$1        $2\\n/" "$1"
}
add_good_migration() { migration 20990101000002 'CREATE TABLE e2e_good (id INT NOT NULL)'; git add migrations; }
patch_good() { add_good_migration; }
patch_migrate_fails() {
  # MySQL/MariaDB commit the CREATE TABLE before the second statement fails.
  migration 20990101000002 'CREATE TABLE e2e_partial (id INT NOT NULL)' 'INSERT INTO e2e_missing_table (id) VALUES (1)'
  git add migrations
}
patch_prepare_fails() { prepend_to_execute src/Update/Command/ReleasePrepareCommand.php 'return Command::FAILURE;'; }
# Fails after the migration ran: the rollback must restore the database.
patch_health_fails() { add_good_migration; prepend_to_execute src/Update/Command/ReleaseHealthCommand.php 'return Command::FAILURE;'; }
patch_slow_prepare() { prepend_to_execute src/Update/Command/ReleasePrepareCommand.php 'sleep(300);'; }
patch_http_fails() {
  sed -i "s/new JsonResponse(\['status' => 'ok'\])/new JsonResponse(['status' => 'broken'], 500)/" src/Shared/Http/HealthController.php
}

build() { # name version secret-key [patch-function]
  local name="$1" version="$2" key="$3" patch="${4:-}"
  git checkout -q -B "e2e-$name" "$base_commit"
  if [[ -n "$patch" ]]; then
    "$patch"
    if git diff --quiet HEAD; then
      echo "patch $patch did not change anything" >&2
      exit 1
    fi
    git commit -qam "e2e: $name"
  fi
  tools/release/build-package.sh "$version" >/dev/null 2>&1
  (cd build && minisign -S -W -s "$key" -m SHA256SUMS -t "keystead v$version SHA256SUMS" >/dev/null)
  mkdir -p "$out/$name"
  cp "build/keystead-$version.tar.gz" build/SHA256SUMS build/SHA256SUMS.minisig build/release-manifest.json "$out/$name/"
  echo "built $name ($version)"
}

build base 9.0.0 "$keys/test.sec"
build good 9.0.1 "$keys/test.sec" patch_good
build untrusted 9.0.1 "$keys/other.sec"
build prepare-fails 9.0.1 "$keys/test.sec" patch_prepare_fails
build migrate-fails 9.0.1 "$keys/test.sec" patch_migrate_fails
build health-fails 9.0.1 "$keys/test.sec" patch_health_fails
build http-fails 9.0.1 "$keys/test.sec" patch_http_fails
build slow-prepare 9.0.1 "$keys/test.sec" patch_slow_prepare

# A signed release whose package was modified afterwards.
mkdir -p "$out/tampered"
cp "$out/good/"* "$out/tampered/"
printf '\x00' | dd of="$out/tampered/keystead-9.0.1.tar.gz" bs=1 seek=4096 conv=notrunc status=none
echo "built tampered (9.0.1, modified after signing)"

# Earlier releases rebuilt from their tags with the same test key, for the
# upgrade tests to 9.0.0 (= HEAD):
#   legacy   8.0.0 = v0.1.0-alpha.4, the last release without a database
#   from-0.4 8.4.0 = v0.4.0-alpha.1, the last release before 0.5
#   from-0.5 8.5.0 = v0.5.0-alpha.1, the last release before 0.6
#   from-0.6 8.6.0 = v0.6.0-alpha.1, the last release before 0.7
#   from-0.7 8.7.0 = v0.7.0-alpha.1, the last release before 0.8
#   from-0.8 8.8.0 = v0.8.0-alpha.1, the last release before 0.9
#   from-0.9 8.9.0 = v0.9.0-alpha.1, the last release before 1.0
build_tag() { # tag version name
  local tag="$1" version="$2" name="$3" dir
  dir="$(mktemp -d)"
  git clone -q "$repo" "$dir"
  (
    cd "$dir"
    git checkout -q "$tag"
    git config user.email "e2e@keystead.invalid"
    git config user.name "Keystead E2E"
    sed -i "s|public const string ACTIVE = '[^']*';|public const string ACTIVE = '$test_key';|" src/Update/Verification/TrustedKeys.php
    grep -qF "$test_key" src/Update/Verification/TrustedKeys.php
    git commit -qam "e2e: trust the test key"
    composer install --no-interaction --no-progress -q
    tools/release/build-package.sh "$version" >/dev/null 2>&1
    (cd build && minisign -S -W -s "$keys/test.sec" -m SHA256SUMS -t "keystead v$version SHA256SUMS" >/dev/null)
    mkdir -p "$out/$name"
    cp "build/keystead-$version.tar.gz" build/SHA256SUMS build/SHA256SUMS.minisig build/release-manifest.json "$out/$name/"
  )
  echo "built $name ($version = $tag)"
}
build_tag v0.1.0-alpha.4 8.0.0 legacy
build_tag v0.4.0-alpha.1 8.4.0 from-0.4
build_tag v0.5.0-alpha.1 8.5.0 from-0.5
build_tag v0.6.0-alpha.1 8.6.0 from-0.6
build_tag v0.7.0-alpha.1 8.7.0 from-0.7
build_tag v0.8.0-alpha.1 8.8.0 from-0.8
build_tag v0.9.0-alpha.1 8.9.0 from-0.9
