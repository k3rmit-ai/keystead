# Release manifest (`release-manifest.json`)

Every release ships a `release-manifest.json`. It is covered by
`SHA256SUMS`, so it is authenticated by the release signature. The in-app
updater only trusts it after verifying the signature.

## Example

```json
{
  "schema": 1,
  "name": "keystead",
  "version": "0.1.0",
  "channel": "stable",
  "commit": "<40-character git SHA>",
  "released_at": "2026-12-18T20:59:49Z",
  "requirements": {
    "php": { "min": "8.4.0" },
    "extensions": ["ctype", "dom", "iconv", "intl", "sodium"],
    "extensions_any_of": [["pdo_mysql", "pdo_pgsql"]],
    "disk_bytes": 33547086
  },
  "upgrade": {
    "min_from": "0.1.0",
    "migrations": true,
    "notes": "Free text shown to the administrator before updating."
  },
  "artifacts": {
    "package": { "name": "keystead-0.1.0.tar.gz", "sha256": "<hex>", "size": 2053351, "unpacked_size": 11182362 },
    "sbom": { "name": "keystead-0.1.0.sbom.json", "sha256": "<hex>", "format": "CycloneDX 1.6 JSON" }
  }
}
```

## Fields

| Field | Meaning |
|---|---|
| `schema` | Manifest format version. The updater rejects unknown versions. |
| `version` | SemVer version; must match the tag and the signature's trusted comment. |
| `channel` | `stable`, `beta`, `rc` or `alpha`. Only `stable` is offered by default. |
| `commit` | Git commit the package was built from (reproducible build). |
| `released_at` | Commit time in UTC (ISO 8601). |
| `requirements.php.min` | Lowest supported PHP version. |
| `requirements.extensions` | Extensions that must all be loaded. |
| `requirements.extensions_any_of` | Groups where at least one extension must be loaded. |
| `requirements.disk_bytes` | Free space needed for unpacking plus backup headroom. |
| `upgrade.min_from` | Oldest installed version that may upgrade directly; `null` means fresh installs only. |
| `upgrade.migrations` | Whether the release contains database migrations. |
| `upgrade.notes` | Notes shown before the update. |
| `artifacts.*` | File names, SHA-256 and sizes of the release files. |

Values for `upgrade` and `extensions_any_of` come from `release-meta.json`
in the repository; everything else is derived during the build by
`tools/release/build-package.sh`.
