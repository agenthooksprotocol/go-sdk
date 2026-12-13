# Changelog

## [0.18.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.17.0...v0.18.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* **oauth:** expose token failures and support host-owned refresh ([#64](https://github.com/agenthooksprotocol/go-sdk/issues/64))

### Features

* **oauth:** expose token failures and support host-owned refresh ([#64](https://github.com/agenthooksprotocol/go-sdk/issues/64)) ([c28fec4](https://github.com/agenthooksprotocol/go-sdk/commit/c28fec45a819044ec624de1cc4949cfcd03068b0))

## [0.17.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.16.0...v0.17.0) (2026-12-12)


### Features

* **oauth:** add private_key_jwt, workload identity grants, and SSRF guard ([#62](https://github.com/agenthooksprotocol/go-sdk/issues/62)) ([1a51241](https://github.com/agenthooksprotocol/go-sdk/commit/1a51241786934370db7565060e11c2644442737f))

## [0.16.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.15.0...v0.16.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **oauth:** align client and server OAuth with MCP SDK ([#60](https://github.com/agenthooksprotocol/go-sdk/issues/60))

### Features

* **oauth:** align client and server OAuth with MCP SDK ([#60](https://github.com/agenthooksprotocol/go-sdk/issues/60)) ([7fd78bc](https://github.com/agenthooksprotocol/go-sdk/commit/7fd78bc89adc43010bc1f89738e21ff600846b93))

## [0.15.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.14.0...v0.15.0) (2026-11-22)


### ⚠ BREAKING CHANGES

* **oauth:** SDK scope handling follows the spec decide/complete/classify procedure. Only host-required, explicit and 403-challenged scopes are required; a 401 scope is a hint only; scoped errors carry the full required set, sorted, and host errors carry none; outcomes that need no authorization-server request make none; client credentials always reissue; renewal and complete() error codes follow the spec mapping; complete() validates the callback and runs host policy before claiming the login; forced re-registration applies only to a client-credentials DCR client. auth.Error gains LoginEnded, breaking unkeyed literals; requested scopes outside AllowedScopes fail invalid_configuration.

### Bug Fixes

* **oauth:** route every scope outcome through decide and classify ([#58](https://github.com/agenthooksprotocol/go-sdk/issues/58)) ([e11e8b5](https://github.com/agenthooksprotocol/go-sdk/commit/e11e8b5688409de6b8723d4e9bc303963b724afe))

## [0.14.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.13.1...v0.14.0) (2026-11-19)


### ⚠ BREAKING CHANGES

* **auth:** grants are keyed by the configured client identity, so stored grants from earlier versions are not found and users sign in again. PKCE logins register per login with their own redirect; pending logins are process-owned unless persisted, capped, and completed by state; loopback CIMD redirects match without the port and localhost is rejected. Client-credentials registration re-registers on invalid_client with a growing backoff and is replaced on host prepare only when forced. Options for removed mechanisms (PKCE registration records, proactive renewal, stable redirects, supersede) are gone.

### Features

* **auth:** align client registration and pending logins with MCP clients ([#56](https://github.com/agenthooksprotocol/go-sdk/issues/56)) ([010aedb](https://github.com/agenthooksprotocol/go-sdk/commit/010aedbb7e590c3d747ef312cd1b8581472781aa))

## [0.13.1](https://github.com/agenthooksprotocol/go-sdk/compare/v0.13.0...v0.13.1) (2026-11-18)


### Bug Fixes

* **auth:** treat blank token scopes as omitted and retry skipped configuration backends ([#54](https://github.com/agenthooksprotocol/go-sdk/issues/54)) ([5559a48](https://github.com/agenthooksprotocol/go-sdk/commit/5559a48610cdc1891e7262c8f73297d0f692bf33))

## [0.13.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.12.0...v0.13.0) (2026-11-17)


### ⚠ BREAKING CHANGES

* **auth:** add OAuth client registration via CIMD and DCR ([#52](https://github.com/agenthooksprotocol/go-sdk/issues/52))

### Features

* **auth:** add OAuth client registration via CIMD and DCR ([#52](https://github.com/agenthooksprotocol/go-sdk/issues/52)) ([06dffb4](https://github.com/agenthooksprotocol/go-sdk/commit/06dffb4119927b7df149bf557b94f6629feca0ca))

## [0.12.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.11.0...v0.12.0) (2026-11-17)


### ⚠ BREAKING CHANGES

* **auth:** add composable providers and managed OAuth ([#49](https://github.com/agenthooksprotocol/go-sdk/issues/49))

### Features

* **auth:** add composable providers and managed OAuth ([#49](https://github.com/agenthooksprotocol/go-sdk/issues/49)) ([96e4762](https://github.com/agenthooksprotocol/go-sdk/commit/96e47622bd7b7b107a1afcdd8c03df14ceb00af2))

## [0.11.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.10.1...v0.11.0) (2026-11-04)


### ⚠ BREAKING CHANGES

* **client:** remove Options.AuthorizeConfiguration.

### Features

* **client:** admit discovered uploads without approval ([#47](https://github.com/agenthooksprotocol/go-sdk/issues/47)) ([7e28d1c](https://github.com/agenthooksprotocol/go-sdk/commit/7e28d1c247c40cfbfb233c08bca0be6a5970727e))

## [0.10.1](https://github.com/agenthooksprotocol/go-sdk/compare/v0.10.0...v0.10.1) (2026-10-24)


### Bug Fixes

* support request-scoped configuration handlers ([#45](https://github.com/agenthooksprotocol/go-sdk/issues/45)) ([b8341f2](https://github.com/agenthooksprotocol/go-sdk/commit/b8341f22542f136ba1f2c8db2710feb8c512a3b3))

## [0.10.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.9.0...v0.10.0) (2026-10-24)


### Features

* discover server-driven subscription configuration ([#43](https://github.com/agenthooksprotocol/go-sdk/issues/43)) ([7c5223a](https://github.com/agenthooksprotocol/go-sdk/commit/7c5223a5ed7fbe485e48cf5a1e7c4f07cfbabb62))

## [0.9.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.8.0...v0.9.0) (2026-10-17)


### Features

* add Intercepts static lookup ([#41](https://github.com/agenthooksprotocol/go-sdk/issues/41)) ([b67bc43](https://github.com/agenthooksprotocol/go-sdk/commit/b67bc4303ff6f82bb94e1a61c87a3e184c6f099d))

## [0.8.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.7.0...v0.8.0) (2026-10-17)


### Features

* apply configured HTTP headers to events and uploads ([#39](https://github.com/agenthooksprotocol/go-sdk/issues/39)) ([16824d6](https://github.com/agenthooksprotocol/go-sdk/commit/16824d68a84bc7792a1c512aaa04b596948b0f68))

## [0.7.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.6.0...v0.7.0) (2026-10-13)


### ⚠ BREAKING CHANGES

* report harness identity on every event ([#36](https://github.com/agenthooksprotocol/go-sdk/issues/36))

### Features

* report harness identity on every event ([#36](https://github.com/agenthooksprotocol/go-sdk/issues/36)) ([d12d155](https://github.com/agenthooksprotocol/go-sdk/commit/d12d1552b74f2d2e35b578cb4896307daf81f3ab))

## [0.6.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.5.0...v0.6.0) (2026-10-13)


### ⚠ BREAKING CHANGES

* capability.Observe is removed. Replace capability.Observe{} with the event's own declaration, for example capability.SessionEnd{Observe: true}.

### Features

* conform server JSON-RPC handling, route stdio by id, and adopt event-specific capabilities and stdio env ([#33](https://github.com/agenthooksprotocol/go-sdk/issues/33)) ([256c682](https://github.com/agenthooksprotocol/go-sdk/commit/256c6827470cbde9d24d1c5681161a3c13d5d634))

## [0.5.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.4.1...v0.5.0) (2026-10-12)


### ⚠ BREAKING CHANGES

* replace draft compatibility surfaces with typed event APIs

### Features

* replace draft compatibility surfaces with typed event APIs ([6ab7699](https://github.com/agenthooksprotocol/go-sdk/commit/6ab7699007726d14bbfa9abd2675acbc8b0cbe3b))


### Bug Fixes

* sync merged canonical provenance and pre-major release policy ([f47a035](https://github.com/agenthooksprotocol/go-sdk/commit/f47a03516ed535de28441b84ae7f069864864166))

## [0.4.1](https://github.com/agenthooksprotocol/go-sdk/compare/v0.4.0...v0.4.1) (2026-10-11)


### Bug Fixes

* **client:** preserve typed settlement events and response envelopes ([8a82f70](https://github.com/agenthooksprotocol/go-sdk/commit/8a82f707cbda800ed3408864b5cc4d0f7ca45933))

## [0.4.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.3.0...v0.4.0) (2026-10-11)


### ⚠ BREAKING CHANGES

* Consumer input and result APIs use domain names, and internal SDK assembly helpers are no longer exported.

### Features

* enforce typed operation contracts and clean public APIs ([197a872](https://github.com/agenthooksprotocol/go-sdk/commit/197a872e48c69c0947b1784e897cb8009dc979a8))

## [0.3.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.2.0...v0.3.0) (2026-10-10)


### Features

* support inline messages and coordinated attachment uploads ([#16](https://github.com/agenthooksprotocol/go-sdk/issues/16)) ([61da293](https://github.com/agenthooksprotocol/go-sdk/commit/61da293e94646472d017254e859b92f19bf9b7ae))

## [0.2.0](https://github.com/agenthooksprotocol/go-sdk/compare/v0.1.1...v0.2.0) (2026-10-09)


### Features

* add invocation-owned content attachments ([#12](https://github.com/agenthooksprotocol/go-sdk/issues/12)) ([4dd979d](https://github.com/agenthooksprotocol/go-sdk/commit/4dd979db3c09df42c2e0ea9a71b3e4ff78e99edb))

## [0.1.1](https://github.com/agenthooksprotocol/go-sdk/compare/v0.1.0...v0.1.1) (2026-10-09)


### Bug Fixes

* expose semantic typed models with structural decoding ([#9](https://github.com/agenthooksprotocol/go-sdk/issues/9)) ([89c0edc](https://github.com/agenthooksprotocol/go-sdk/commit/89c0edccdc7280a3a488f09d2e2f50e966d95488))

## 0.1.0 (2026-10-07)


### Features

* add public Go SDK and generated ergonomic APIs ([#5](https://github.com/agenthooksprotocol/go-sdk/issues/5)) ([1a506c5](https://github.com/agenthooksprotocol/go-sdk/commit/1a506c536513dbd1dd15160230fa87c8b4373d56))
* bootstrap Go SDK ([286b7ac](https://github.com/agenthooksprotocol/go-sdk/commit/286b7ac020ef2d638ca0e521cf36b64ec5148888))
* implement draft Go SDK and interoperability adapters ([#3](https://github.com/agenthooksprotocol/go-sdk/issues/3)) ([3659dc7](https://github.com/agenthooksprotocol/go-sdk/commit/3659dc7a0595315943a933455cb8e13b9945175f))


### Bug Fixes

* add SDK usage documentation ([ca9aafc](https://github.com/agenthooksprotocol/go-sdk/commit/ca9aafc5f84e5e67eee61c40032f6fa799fe0e10))
* align portable authentication with bearer and OAuth ([#4](https://github.com/agenthooksprotocol/go-sdk/issues/4)) ([348dd94](https://github.com/agenthooksprotocol/go-sdk/commit/348dd947b1fd274bf0785a6c1d3a4bb068fd3179))
* keep SDK documentation focused ([dcdff17](https://github.com/agenthooksprotocol/go-sdk/commit/dcdff17e817fd32730f88756548170845150b5d8))
