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
base_commit="$(git rev-parse HEAD)"

prepend_to_execute() { # file statement
  perl -0pi -e "s/(    protected function execute\\(InputInterface \\\$input, OutputInterface \\\$output\\): int\\n    \\{\\n)/\$1        $2\\n/" "$1"
}
patch_prepare_fails() { prepend_to_execute src/Update/Command/ReleasePrepareCommand.php 'return Command::FAILURE;'; }
patch_health_fails() { prepend_to_execute src/Update/Command/ReleaseHealthCommand.php 'return Command::FAILURE;'; }
patch_slow_prepare() { prepend_to_execute src/Update/Command/ReleasePrepareCommand.php 'sleep(300);'; }
patch_http_fails() {
  sed -i "s/new JsonResponse(\['status' => 'ok'\])/new JsonResponse(['status' => 'broken'], 500)/" src/Shared/Http/HealthController.php
}

build() { # name version secret-key [patch-function]
  local name="$1" version="$2" key="$3" patch="${4:-}"
  git checkout -q -B "e2e-$name" "$base_commit"
  if [[ -n "$patch" ]]; then
    "$patch"
    if git diff --quiet; then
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
build good 9.0.1 "$keys/test.sec"
build untrusted 9.0.1 "$keys/other.sec"
build prepare-fails 9.0.1 "$keys/test.sec" patch_prepare_fails
build health-fails 9.0.1 "$keys/test.sec" patch_health_fails
build http-fails 9.0.1 "$keys/test.sec" patch_http_fails
build slow-prepare 9.0.1 "$keys/test.sec" patch_slow_prepare

# A signed release whose package was modified afterwards.
mkdir -p "$out/tampered"
cp "$out/good/"* "$out/tampered/"
printf '\x00' | dd of="$out/tampered/keystead-9.0.1.tar.gz" bs=1 seek=4096 conv=notrunc status=none
echo "built tampered (9.0.1, modified after signing)"
