#!/usr/bin/env bash
# Builds the installable release package from the current git checkout.
#
# Usage: tools/release/build-package.sh <version>
# Output (in build/):
#   keystead-<version>.tar.gz     installable package (vendor without dev)
#   keystead-<version>.sbom.json  CycloneDX SBOM of the runtime dependencies
#   release-manifest.json         metadata the in-app updater checks
#   SHA256SUMS                    checksums of the three files above
#
# The archive is reproducible for a given commit: files are sorted, owners
# are zeroed and all timestamps are set to the commit time.
set -euo pipefail

version="${1:?usage: build-package.sh <version>}"
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$ ]]; then
  echo "invalid version: $version" >&2
  exit 2
fi

root="$(git rev-parse --show-toplevel)"
cd "$root"

commit="$(git rev-parse HEAD)"
epoch="$(git log -1 --format=%ct HEAD)"
released_at="$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ)"
name="keystead-$version"
out="$root/build"
stage="$out/stage/$name"

rm -rf "$out"
mkdir -p "$stage"

# 1. SBOM of runtime dependencies (needs the dev plugin, so before --no-dev).
composer CycloneDX:make-sbom --no-interaction --omit=dev --spec-version=1.6 --output-reproducible \
  --output-format=JSON --mc-version="$version" --output-file="$out/$name.sbom.json"
# Browser modules of the importmap (assets/vendor) are shipped too.
php tools/release/sbom-importmap.php . "$out/$name.sbom.json"

# 2. Source as committed (export-ignore in .gitattributes strips dev files).
git -c tar.umask=0022 archive --format=tar HEAD | tar -x -C "$stage"

# 3. Runtime dependencies only, optimized autoloader.
(
  cd "$stage"
  composer install --no-dev --no-interaction --no-progress \
    --prefer-dist --classmap-authoritative --no-scripts
  # Repository metadata some packages ship (CI workflows, issue templates):
  # not needed at runtime, and the package check refuses .github folders.
  find vendor -type d -name .github -prune -exec rm -rf {} +
  sed -i 's/^APP_ENV=.*/APP_ENV=prod/' .env
  echo "$version" > VERSION
  # Versioned assets in public/assets/ (the compiled JavaScript in
  # assets/build/ is committed; CI checks it matches assets/src/).
  APP_ENV=prod APP_DEBUG=0 APP_SECRET=build-only-not-used \
    php bin/console asset-map:compile --no-interaction >/dev/null
  rm -rf var/cache var/log
  rmdir var 2>/dev/null || true
)

unpacked_bytes="$(du -sb "$stage" | cut -f1)"

# 4. Reproducible archive.
tar --format=posix --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
  --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
  -C "$out/stage" -cf - "$name" | gzip -n -9 > "$out/$name.tar.gz"

rm -rf "$out/stage"

# 5. Release manifest.
php_constraint="$(jq -r '.require.php' composer.json)"
php_min="$(sed -E 's/^>=\s*([0-9]+\.[0-9]+(\.[0-9]+)?).*$/\1/' <<<"$php_constraint")"
[[ "$php_min" =~ ^[0-9]+\.[0-9]+$ ]] && php_min="$php_min.0"
[[ "$php_min" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "cannot parse PHP constraint: $php_constraint" >&2; exit 2; }

channel="stable"
[[ "$version" == *-* ]] && channel="$(sed -E 's/^[^-]+-([a-z]+)\..*$/\1/' <<<"$version")"

sha_of() { sha256sum "$1" | cut -d' ' -f1; }
size_of() { stat -c %s "$1"; }

jq -n \
  --arg version "$version" --arg channel "$channel" --arg commit "$commit" \
  --arg released_at "$released_at" --arg php_min "$php_min" \
  --arg pkg "$name.tar.gz" --arg pkg_sha "$(sha_of "$out/$name.tar.gz")" --argjson pkg_size "$(size_of "$out/$name.tar.gz")" \
  --arg sbom "$name.sbom.json" --arg sbom_sha "$(sha_of "$out/$name.sbom.json")" \
  --argjson unpacked "$unpacked_bytes" \
  --argjson extensions "$(jq '[.require | keys[] | select(startswith("ext-")) | ltrimstr("ext-")] | sort' composer.json)" \
  --slurpfile meta release-meta.json \
  '{
    schema: 1,
    name: "keystead",
    version: $version,
    channel: $channel,
    commit: $commit,
    released_at: $released_at,
    requirements: {
      php: { min: $php_min },
      extensions: $extensions,
      extensions_any_of: $meta[0].extensions_any_of,
      disk_bytes: ($unpacked * 3)
    },
    upgrade: {
      min_from: $meta[0].min_upgrade_from,
      migrations: $meta[0].migrations,
      notes: $meta[0].notes
    },
    artifacts: {
      package: { name: $pkg, sha256: $pkg_sha, size: $pkg_size, unpacked_size: $unpacked },
      sbom: { name: $sbom, sha256: $sbom_sha, format: "CycloneDX 1.6 JSON" }
    }
  }' > "$out/release-manifest.json"

# 6. Checksums (this file is what gets signed).
(cd "$out" && sha256sum "$name.tar.gz" "$name.sbom.json" release-manifest.json > SHA256SUMS)

echo "Built $name in $out:"
(cd "$out" && ls -l && cat SHA256SUMS)
