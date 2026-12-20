# Changelog

## [0.3.0-alpha.1](https://github.com/k3rmit-ai/keystead/compare/v0.2.0-alpha.1...v0.3.0-alpha.1) (2026-12-20)


### Features

* **access:** access control with folder and item ACLs ([#31](https://github.com/k3rmit-ai/keystead/issues/31)) ([2ccf368](https://github.com/k3rmit-ai/keystead/commit/2ccf3681bd8baf123825fdca745ec686e442f8a9))
* **identity:** groups and principal key pairs ([#28](https://github.com/k3rmit-ai/keystead/issues/28)) ([3d256d4](https://github.com/k3rmit-ai/keystead/commit/3d256d4c7e76d539e46c2a3dab7885499c936936))
* **vault:** data model for folders, items, versions and key shares ([#30](https://github.com/k3rmit-ai/keystead/issues/30)) ([25a1254](https://github.com/k3rmit-ai/keystead/commit/25a1254a31d933e9c25157d2b691686a95657134))
* **vault:** search with the access filter in the query ([#33](https://github.com/k3rmit-ai/keystead/issues/33)) ([c10424f](https://github.com/k3rmit-ai/keystead/commit/c10424f41d87a17bd219482929d0caed127a509d))
* **vault:** web interface for folders, items and the password generator ([#32](https://github.com/k3rmit-ai/keystead/issues/32)) ([9c5dfb9](https://github.com/k3rmit-ai/keystead/commit/9c5dfb97e4a465c5aa297af661087df2f34ffb86))


### Miscellaneous

* release 0.3.0-alpha.1 ([#35](https://github.com/k3rmit-ai/keystead/issues/35)) ([031a805](https://github.com/k3rmit-ai/keystead/commit/031a80582823418cb2c5d9ea2542270ca060ea92))

## [0.2.0-alpha.1](https://github.com/k3rmit-ai/keystead/compare/v0.1.0-alpha.4...v0.2.0-alpha.1) (2026-12-19)


### Features

* **admin:** keystead:setup for new installations ([#25](https://github.com/k3rmit-ai/keystead/issues/25)) ([37764ce](https://github.com/k3rmit-ai/keystead/commit/37764ceadefd5d5110bc958bfa6a72ea0800ed1f))
* **audit:** hash-chained audit log per tenant and for the platform ([#23](https://github.com/k3rmit-ai/keystead/issues/23)) ([e132e53](https://github.com/k3rmit-ai/keystead/commit/e132e5342ee565cfd3e4484c262bab009932786f))
* **crypto:** root key file, tenant keys, rotation and ciphertext format ([#22](https://github.com/k3rmit-ai/keystead/issues/22)) ([f6916d9](https://github.com/k3rmit-ai/keystead/commit/f6916d9b0a68f54c8e6f6557b32e4adf48057d65))
* **identity:** local sign-in with TOTP, lockout and platform sign-in ([#24](https://github.com/k3rmit-ai/keystead/issues/24)) ([b52f384](https://github.com/k3rmit-ai/keystead/commit/b52f384a3b387798ee7d2dac09fefab327a3470e))
* **tenancy:** tenants, tenant context and isolation in ORM and worker ([#21](https://github.com/k3rmit-ai/keystead/issues/21)) ([bd69a07](https://github.com/k3rmit-ai/keystead/commit/bd69a076e53fa9a44e714a58ae2107caf51a9350))
* **ui:** frontend foundation with AssetMapper, Stimulus, Turbo and TypeScript ([#19](https://github.com/k3rmit-ai/keystead/issues/19)) ([9c43060](https://github.com/k3rmit-ai/keystead/commit/9c43060d74dcd8564cc9de8a7e7129516fbc3d0a))
* **update:** background jobs with Messenger and a release-aware worker ([#20](https://github.com/k3rmit-ai/keystead/issues/20)) ([000df6d](https://github.com/k3rmit-ai/keystead/commit/000df6d9463f86a521b765f3f150b94dff3e2ec8))
* **update:** database foundation with pre-migration backup and restore ([#17](https://github.com/k3rmit-ai/keystead/issues/17)) ([132cfd8](https://github.com/k3rmit-ai/keystead/commit/132cfd803a8bddcf1edd9d3c0dc68f9631bf6148))


### Miscellaneous

* release 0.2.0-alpha.1 ([#27](https://github.com/k3rmit-ai/keystead/issues/27)) ([a872306](https://github.com/k3rmit-ai/keystead/commit/a8723064892737db9693645c10684bca3d73f738))

## [0.1.0-alpha.4](https://github.com/k3rmit-ai/keystead/compare/v0.1.0-alpha.3...v0.1.0-alpha.4) (2026-12-19)


### Documentation

* update project status after Phase 0 ([#15](https://github.com/k3rmit-ai/keystead/issues/15)) ([0dcd563](https://github.com/k3rmit-ai/keystead/commit/0dcd563602666b5fab017c02069ae67e3bb452ef))

## [0.1.0-alpha.3](https://github.com/k3rmit-ai/keystead/compare/v0.1.0-alpha.2...v0.1.0-alpha.3) (2026-12-19)


### Features

* **deploy:** VM installation with privilege separation and update timer ([#12](https://github.com/k3rmit-ai/keystead/issues/12)) ([78d3af3](https://github.com/k3rmit-ai/keystead/commit/78d3af3086b725130f980dc0525cbc188338ce3e))
* **docker:** signed production image built from the release package ([#13](https://github.com/k3rmit-ai/keystead/issues/13)) ([10c7931](https://github.com/k3rmit-ai/keystead/commit/10c7931e3af69a10e9a47772b60cc37f331ca89d))
* **update:** add keystead:update with verified install and automatic rollback ([#11](https://github.com/k3rmit-ai/keystead/issues/11)) ([89bd9f7](https://github.com/k3rmit-ai/keystead/commit/89bd9f74da65e49031a95c242c984a898d7a295d))
* **update:** verify signed releases and inspect release archives ([#9](https://github.com/k3rmit-ai/keystead/issues/9)) ([fbd5992](https://github.com/k3rmit-ai/keystead/commit/fbd5992a5b0c26cd492823ba4e56e051c1d1219e))


### Bug Fixes

* **update:** never reuse release directories; add end-to-end tests ([#14](https://github.com/k3rmit-ai/keystead/issues/14)) ([6133fc0](https://github.com/k3rmit-ai/keystead/commit/6133fc0193dad937a6fee7f46f80ec8cdcb10392))

## [0.1.0-alpha.2](https://github.com/k3rmit-ai/keystead/compare/v0.1.0-alpha.1...v0.1.0-alpha.2) (2026-12-18)


### Features

* add Symfony 7.4 skeleton with Docker dev environment ([#1](https://github.com/k3rmit-ai/keystead/issues/1)) ([09fc547](https://github.com/k3rmit-ai/keystead/commit/09fc547725ff78813145d42b4d812827bfdb693f))


### CI

* sign and publish releases from the tag push ([#6](https://github.com/k3rmit-ai/keystead/issues/6)) ([bf495d4](https://github.com/k3rmit-ai/keystead/commit/bf495d4a80c97d548473db905bfededb99940fd4))

## 0.1.0-alpha.1 (2026-12-18)


### Features

* add Symfony 7.4 skeleton with Docker dev environment ([#1](https://github.com/k3rmit-ai/keystead/issues/1)) ([09fc547](https://github.com/k3rmit-ai/keystead/commit/09fc547725ff78813145d42b4d812827bfdb693f))
