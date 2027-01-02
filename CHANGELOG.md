# Changelog

## [0.8.2](https://github.com/unified-systems-com/anchore-tap/compare/v0.8.1...v0.8.2) (2027-01-02)


### Features

* read several images at once (limits.max_concurrent_requests, default 4) ([10e449c](https://github.com/unified-systems-com/anchore-tap/commit/10e449c6fb895b66befd8511deefa57aaa4e78cd))
* read several images at once (limits.max_concurrent_requests, default 4) ([3883765](https://github.com/unified-systems-com/anchore-tap/commit/3883765357e8a925aed7008b1bde227da76438f3))


### Documentation

* state the memory a run holds when reading ahead correctly ([7b70210](https://github.com/unified-systems-com/anchore-tap/commit/7b70210c37f051912f19df5c5e4a91e758781856))

## [0.8.1](https://github.com/unified-systems-com/anchore-tap/compare/v0.8.0...v0.8.1) (2027-01-02)


### Bug Fixes

* require tap 0.10.0 ([5618c48](https://github.com/unified-systems-com/anchore-tap/commit/5618c48b17c700f98c777a48e50d6a90f92a392f))
* require tap 0.10.0 ([02b7547](https://github.com/unified-systems-com/anchore-tap/commit/02b7547b83863a4136c5ed0a557a2a9d99de5415))

## [0.8.0](https://github.com/unified-systems-com/anchore-tap/compare/v0.7.0...v0.8.0) (2027-01-01)


### ⚠ BREAKING CHANGES

* anchore_scan_run.run_id is removed and the type's natural key is now (scanner_key, tap_run_id). Nothing is migrated: tap 0.10 starts on a fresh grid. requires_tap is >=0.10.0-rc.2.

### Features

* read malware scan results; key the scan run by core's run id ([ddfa98e](https://github.com/unified-systems-com/anchore-tap/commit/ddfa98eefb306f56cdf8777a1aa96e99d9d52d68))


### Bug Fixes

* a malware match more than one scanner asserted keeps no scanner name ([4e0e0ff](https://github.com/unified-systems-com/anchore-tap/commit/4e0e0ffe7657c391c938843e16db8a2c748c8f70))
* a malware match more than one scanner asserted keeps no scanner name ([7a210f7](https://github.com/unified-systems-com/anchore-tap/commit/7a210f70e96deb55f149d14aaf2467998bee56ba))
* never end a malware finding on absence it cannot prove ([12b417c](https://github.com/unified-systems-com/anchore-tap/commit/12b417cd4b955e018f163e7f45d04f9e425fde6e))
* tell malware scanners apart by name, not by entry position ([ebb8572](https://github.com/unified-systems-com/anchore-tap/commit/ebb8572c06e88cf68e50acdda674a125c631c589))

## [0.7.0](https://github.com/unified-systems-com/anchore-tap/compare/v0.6.0...v0.7.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* run on tap 0.10

### Features

* **collector:** withdraw findings when an image stops running or leaves Anchore ([e5d1cc3](https://github.com/unified-systems-com/anchore-tap/commit/e5d1cc3949dd20bf9321c7805535b30cd886efbb))
* declare at_most_one_live_per_source on every edge type ([bd4cb25](https://github.com/unified-systems-com/anchore-tap/commit/bd4cb256f7c197ab7dc8192b2b77e4fa41092413))


### Bug Fixes

* **collector:** a split write that partly lands withdraws nothing early and says what landed ([e9ed7f5](https://github.com/unified-systems-com/anchore-tap/commit/e9ed7f5360980dde5e2fa0974e2a452393188e28))
* **collector:** ask the run's time limit before each not_running withdrawal ([15076df](https://github.com/unified-systems-com/anchore-tap/commit/15076df3c52782f36d7ab1a87fe0572e7eba197e))
* **collector:** read is_kev and epss from nvd_data when the entry's top level carries none ([b9bdbfc](https://github.com/unified-systems-com/anchore-tap/commit/b9bdbfc1b734ca3b2ebe36ab75e50826e146f386))
* index each history table by subject, as tap 0.10 does ([a6f3591](https://github.com/unified-systems-com/anchore-tap/commit/a6f3591d914c87ef0039d3029375472228f0c294))
* pin aws_core 0.12.0, and refresh the CI record's sha256 ([c732fba](https://github.com/unified-systems-com/anchore-tap/commit/c732fbabf0c1a9768a76cb0d09e84a880f93d210))
* pin computing_core 0.17.0 and compliance_core 0.10.0, and state install.offline ([7ae09fb](https://github.com/unified-systems-com/anchore-tap/commit/7ae09fbbe9cd80f79091a7d2e403f5bd5043e135))
* run on tap 0.10 ([acc9864](https://github.com/unified-systems-com/anchore-tap/commit/acc9864aa72fe6610890fe8cd632f1f153cda32e))

## [0.6.0](https://github.com/unified-systems-com/anchore-tap/compare/v0.5.3...v0.6.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* compliance_core 0.9.7 or later is required (withdrawal_reason and withdrawn_at). anchore_finding.state gains the value withdrawn, with two new nullable fields (migration 0003). Rows stored as resolved are left as they are.

### Bug Fixes

* a finding absent from a successful image read is withdrawn, not resolved ([#132](https://github.com/unified-systems-com/anchore-tap/issues/132)) ([0861272](https://github.com/unified-systems-com/anchore-tap/commit/0861272b656466c0a506533e44b44807ce93d442))

## [0.5.3](https://github.com/unified-systems-com/anchore-tap/compare/v0.5.2...v0.5.3) (2026-12-16)


### Bug Fixes

* give the vendor_only tests their own fixtures, not an imported one ([183604e](https://github.com/unified-systems-com/anchore-tap/commit/183604efeb034c2201c0c209bcefa019c33dd0ce))
* require vulnerabilities.vendor_only and send it on every vulnerability read ([bfac5ff](https://github.com/unified-systems-com/anchore-tap/commit/bfac5ffc769b1a05c2ebbddda68fa250eeea3dcd))
* require vulnerabilities.vendor_only and send it on every vulnerability read ([d30a656](https://github.com/unified-systems-com/anchore-tap/commit/d30a65674d96ebe56106a694e286bea83af57424))

## [0.5.2](https://github.com/unified-systems-com/anchore-tap/compare/v0.5.1...v0.5.2) (2026-12-14)


### Bug Fixes

* require computing_core 0.16.2, whose SBOM size cap is 32 MiB ([22eb9cb](https://github.com/unified-systems-com/anchore-tap/commit/22eb9cb7e7530d8065249670b6cf48f4eb0612a9))
* require computing_core 0.16.2, whose SBOM size cap is 32 MiB ([dee0de7](https://github.com/unified-systems-com/anchore-tap/commit/dee0de795f6f501e5441c877e69c9edab0df117b))
* say a size-refused SBOM is this scanner's own record, not a refusal ([266af81](https://github.com/unified-systems-com/anchore-tap/commit/266af81eebb6736b0ad68e145229514b55d7a42c))

## [0.5.1](https://github.com/unified-systems-com/anchore-tap/compare/v0.5.0...v0.5.1) (2026-12-14)


### Bug Fixes

* add anchore_field_check, a values-free report of what a pull left on the grid ([#117](https://github.com/unified-systems-com/anchore-tap/issues/117)) ([2c8edf1](https://github.com/unified-systems-com/anchore-tap/commit/2c8edf1fe4af35ef5fd89163e4b3825bb9e6c533))
* warn about every SBOM recorded and not parsed, and about an ineffective plain-http setting before reading ([#124](https://github.com/unified-systems-com/anchore-tap/issues/124)) ([89ec6f4](https://github.com/unified-systems-com/anchore-tap/commit/89ec6f4e5d4f4b72d4193b1bc3b258ee7c14a849))

## [0.5.0](https://github.com/unified-systems-com/anchore-tap/compare/v0.4.0...v0.5.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* INDEXES_PLATFORM_IMAGE__anchore is removed; a grid holding it is reloaded, not migrated. Requires computing_core >= 0.16.1.

### Features

* write the image-index link as computing_core's INDEXES_PLATFORM_IMAGE ([2a57a82](https://github.com/unified-systems-com/anchore-tap/commit/2a57a823a4bc564e4a7aa028eec3eae9aab053f8))

## [0.4.0](https://github.com/unified-systems-com/anchore-tap/compare/v0.3.5...v0.4.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* every run configuration must state sbom.plaintext_sources (true or false) before it runs again; requires computing_core >= 0.16.0.

### Features

* join findings to packages by the full key, parse plain-http SBOMs where allowed, and link findings to their SBOM ([e9448d6](https://github.com/unified-systems-com/anchore-tap/commit/e9448d656d23fe07650a8a1f32dc61dc86733ee4))


### Documentation

* the field steps for the distro key and plain-http SBOMs, in order ([264096c](https://github.com/unified-systems-com/anchore-tap/commit/264096ca4e84964c95ecf90091353c7993055312))

## [0.3.5](https://github.com/unified-systems-com/anchore-tap/compare/v0.3.4...v0.3.5) (2026-12-13)


### Features

* neutral findings are found on their image host ([43033f1](https://github.com/unified-systems-com/anchore-tap/commit/43033f147f63d5f779e8f4d696dd5184c0be28a0))
* neutral findings are found on their image host ([1b9a543](https://github.com/unified-systems-com/anchore-tap/commit/1b9a543c21679fc4916ec1ebdb3119f2c53876a4))

## [0.3.4](https://github.com/unified-systems-com/anchore-tap/compare/v0.3.3...v0.3.4) (2026-12-08)


### Bug Fixes

* fleet floor tap 0.7.1, boot identity, instance marks and IR4 drift hold ([#111](https://github.com/unified-systems-com/anchore-tap/issues/111)) ([9d0c6e7](https://github.com/unified-systems-com/anchore-tap/commit/9d0c6e7961335bc6f5fbd2d1753f8ed43f24a05a))

## [0.3.3](https://github.com/unified-systems-com/anchore-tap/compare/v0.3.2...v0.3.3) (2026-12-06)


### Bug Fixes

* the instance name lives in the envelope, with the address and the credential ([#109](https://github.com/unified-systems-com/anchore-tap/issues/109)) ([8944c17](https://github.com/unified-systems-com/anchore-tap/commit/8944c17456d12cbe0db992850f6d6a465f460a15))

## [0.3.2](https://github.com/unified-systems-com/anchore-tap/compare/v0.3.1...v0.3.2) (2026-12-06)


### Bug Fixes

* name the Anchore instance in the run configuration, not by its address ([#107](https://github.com/unified-systems-com/anchore-tap/issues/107)) ([feee1f5](https://github.com/unified-systems-com/anchore-tap/commit/feee1f5b43564478a3f63aca144fd55302d4b5de))

## [0.3.1](https://github.com/unified-systems-com/anchore-tap/compare/v0.3.0...v0.3.1) (2026-12-05)


### Features

* write each image as it is read; field-test procedure for A6, A7, A10 ([#104](https://github.com/unified-systems-com/anchore-tap/issues/104)) ([8293198](https://github.com/unified-systems-com/anchore-tap/commit/8293198731c9e033f8f8067778db52ec6306cca9))


### Bug Fixes

* the CI record pins anchore at the v0.3.0 tag commit ([#99](https://github.com/unified-systems-com/anchore-tap/issues/99)) ([da31d98](https://github.com/unified-systems-com/anchore-tap/commit/da31d9844aaa34629196f1297851c25e0d0ff20c))

## [0.3.0](https://github.com/unified-systems-com/anchore-tap/compare/v0.2.0...v0.3.0) (2026-12-03)


### ⚠ BREAKING CHANGES

* settings holding limits.max_run_minutes are refused. Rewrite "max_run_minutes": null as "run_time": {"kind": "unlimited"} and "max_run_minutes": N as "run_time": {"kind": "minutes", "minutes": N}. The limit's values and behaviour are unchanged.
* report each run through core's run report (tap v0.6.4) ([#96](https://github.com/unified-systems-com/anchore-tap/issues/96))

### Features

* report each run through core's run report (tap v0.6.4) ([#96](https://github.com/unified-systems-com/anchore-tap/issues/96)) ([b613269](https://github.com/unified-systems-com/anchore-tap/commit/b6132691f9b773bae69e64162448f12d1efa9af1))
* the run time limit is an explicit choice core's typed form can draw ([#97](https://github.com/unified-systems-com/anchore-tap/issues/97)) ([de1be0f](https://github.com/unified-systems-com/anchore-tap/commit/de1be0f3ac53023933a28dd285e9c9c73e26b7b6))

## [0.2.0](https://github.com/unified-systems-com/anchore-tap/compare/v0.1.11...v0.2.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* an envelope that still holds account or any run setting is refused; move those keys into a run configuration of anchore:anchore whose secret_ref names the envelope. A v0.1.11 grid is reloaded, not upgraded. The observation command needs --settings with --key.

### Features

* run configurations and the migration reset for tap 0.6 ([dc16e48](https://github.com/unified-systems-com/anchore-tap/commit/dc16e48a58336465495888bcb316bc74b3992ff5))


### Bug Fixes

* refuse a run configuration whose secret_ref is outside scope anchore ([6cf8b07](https://github.com/unified-systems-com/anchore-tap/commit/6cf8b07fcfb4f91af21352f7d432edae731e8aea))

## [0.1.11](https://github.com/unified-systems-com/anchore-tap/compare/v0.1.10...v0.1.11) (2026-11-25)


### Bug Fixes

* run on the tap v0.5.0 floor, where history rows carry the event time ([3603910](https://github.com/unified-systems-com/anchore-tap/commit/36039104341a3238ed1d6b716cfc4221dc2f98db))
* run on the tap v0.5.0 floor, where history rows carry the event time ([dd4187b](https://github.com/unified-systems-com/anchore-tap/commit/dd4187bbd055161073a6fbde7722d16dbf2fb224))

## [0.1.10](https://github.com/unified-systems-com/anchore-tap/compare/v0.1.9...v0.1.10) (2026-11-25)


### Features

* **event-time:** each model names its event time; minimum tap 0.4.6 ([85d8bae](https://github.com/unified-systems-com/anchore-tap/commit/85d8baee1cc498383437602bd511e4787ba07500))
* **event-time:** each model names its event time; minimum tap 0.4.6 ([787ec9d](https://github.com/unified-systems-com/anchore-tap/commit/787ec9df503cc0f67a82175855bc38aac6815637))
* **keys:** a host's and a cluster's scheme may be a dimension entry ([e374952](https://github.com/unified-systems-com/anchore-tap/commit/e374952e72f85f325139a63333a4aa6f0e4ddc45))
* **keys:** a host's and a cluster's scheme may be a dimension entry ([5d09ce2](https://github.com/unified-systems-com/anchore-tap/commit/5d09ce293d7556a7d18c7d0b7a3115ce4ff69fb3))


### Documentation

* **spec:** a scanner has no tap.time value ([ab2fa7a](https://github.com/unified-systems-com/anchore-tap/commit/ab2fa7a03324cbb2f7a9c51ac071b95e6a6f562c))
* **spec:** the event-time kind is the tap.time dimension ([b690774](https://github.com/unified-systems-com/anchore-tap/commit/b690774c1ad71e9ba8f463801ef5a156349460e6))
* **spec:** the last realm in the spec ([7204660](https://github.com/unified-systems-com/anchore-tap/commit/72046605a081bc7b5ced4d5272c1bc9d9ed329e5))

## [0.1.9](https://github.com/unified-systems-com/anchore-tap/compare/v0.1.8...v0.1.9) (2026-11-19)


### Features

* **findings:** write compliance_core's neutral finding beside each Anchore finding ([891f682](https://github.com/unified-systems-com/anchore-tap/commit/891f682d4359004eb45ea06c1d38cc9203ed72cd))
* **findings:** write compliance_core's neutral finding beside each Anchore finding ([42c42fb](https://github.com/unified-systems-com/anchore-tap/commit/42c42fb3e8889ca9881dc6d1c6c2b8e7bcec0ce7))
* **pages:** the standard Anchore pages ([0470c4c](https://github.com/unified-systems-com/anchore-tap/commit/0470c4ce32fdd07da46ccd4ab2b98dcd4c955c3b))
* **pages:** the standard Anchore pages ([a0f2493](https://github.com/unified-systems-com/anchore-tap/commit/a0f24939109be3d4eae3e323d8575021d697ccfd))


### Bug Fixes

* **findings:** a later score reaches a record met first without one; a finding has one carrier ([5308a48](https://github.com/unified-systems-com/anchore-tap/commit/5308a48840b7ed616c6505695b8429179db7d878))
* **findings:** CVSS version 3 wins wherever it is found; a fill returns the record's own dimensions; a finding stored before the neutral shape resolves whole ([59a828c](https://github.com/unified-systems-com/anchore-tap/commit/59a828cf5dd95cf9b52b0cd1feda33ca55cf7e4e))
* **pages:** a finding with no fix field is not counted as fixable; the manifest test pins both bundles ([b311093](https://github.com/unified-systems-com/anchore-tap/commit/b3110936617781c8b97cc985c62ba50124d62f34))

## [0.1.8](https://github.com/unified-systems-com/anchore-tap/compare/v0.1.7...v0.1.8) (2026-11-14)


### Features

* **coverage:** account for every Anchore read, and write a large run as several batches ([6479f0a](https://github.com/unified-systems-com/anchore-tap/commit/6479f0a1edb99f85c74c0671e0e6f5cdd1240e38))
* **coverage:** account for every Anchore read, and write a large run as several batches ([613cbf1](https://github.com/unified-systems-com/anchore-tap/commit/613cbf100a37729849e30d1b9365f56af170459b))
* **dimensions:** declare the Dimension node for anchore.area ([0c25199](https://github.com/unified-systems-com/anchore-tap/commit/0c2519936b82cfc7ed00c0544b363fd0d14d44b4))
* **dimensions:** declare the Dimension node for anchore.area ([1a32163](https://github.com/unified-systems-com/anchore-tap/commit/1a32163aab0e5f14a6238075aad96994b12061c6))
* **dimensions:** scope every Anchore-owned node to its instance and account ([8ebc67b](https://github.com/unified-systems-com/anchore-tap/commit/8ebc67b40ffee14f0eb5316c413cb497d92d309c))
* **dimensions:** scope every Anchore-owned node to its instance and account ([98722df](https://github.com/unified-systems-com/anchore-tap/commit/98722df26037be4c2bc96581feb49443c2731b3e))
* **dimensions:** scope nodes to their image, cluster and namespace ([31522d6](https://github.com/unified-systems-com/anchore-tap/commit/31522d64297d0904166fc5453701dca368a8676b))
* **dimensions:** scope nodes to their image, cluster and namespace ([be9a741](https://github.com/unified-systems-com/anchore-tap/commit/be9a741ffd9a5e16920e2921965e97bdce8f1566))
* **image:** Anchore's record of each image, the host's name and operating system, and records kept as returned ([e8fd582](https://github.com/unified-systems-com/anchore-tap/commit/e8fd5826d5788ed541ffe66179db43bfebab6d9e))
* **image:** Anchore's record of each image, the host's name and OS, and records kept as returned ([efeaf7c](https://github.com/unified-systems-com/anchore-tap/commit/efeaf7cbe58fba3f12a7bdc6aefb1fa86ca4a77d))
* **image:** write the image's architecture, size, layers and tags into computing_core's types ([941ecf6](https://github.com/unified-systems-com/anchore-tap/commit/941ecf6b96ae370070bc9a8455db46b58f001ba2))
* **image:** write the image's architecture, size, layers and tags into computing_core's types ([31c9916](https://github.com/unified-systems-com/anchore-tap/commit/31c9916ab53f99abc0c5f6679386d38b97670503))
* **kubernetes:** store annotations, less a short list of excluded keys ([2648af1](https://github.com/unified-systems-com/anchore-tap/commit/2648af115b31ae7837fb0028f498f95e564d1f93))
* **kubernetes:** store annotations, less a short list of excluded keys ([c420a43](https://github.com/unified-systems-com/anchore-tap/commit/c420a431123030bd4c36d1b3e45d14ca30144461))
* **policy:** Anchore's policy evaluation of each image, per tag and policy ([9ea9506](https://github.com/unified-systems-com/anchore-tap/commit/9ea95062c4dc21a63bb66e8c7978e855bbec60ed))
* **policy:** Anchore's policy evaluation of each image, per tag and policy ([096266d](https://github.com/unified-systems-com/anchore-tap/commit/096266d760bbce2665e143d78ac353e24ab09890))
* **vex:** read the VEX annotations Anchore holds on each image ([2f1685a](https://github.com/unified-systems-com/anchore-tap/commit/2f1685a41c56eb05341a1e09667519ba522ba5be))
* **vex:** read the VEX annotations Anchore holds on each image ([3d0395f](https://github.com/unified-systems-com/anchore-tap/commit/3d0395f5ba249a78fe697e4801457bbb90e57111))


### Bug Fixes

* **batching:** a run that fits one batch describes itself exactly as before ([dc18836](https://github.com/unified-systems-com/anchore-tap/commit/dc188367fea44b161352e7a9db9522a6e6f88aba))
* **coverage:** the ruled-out families are named exactly, and the guard covers what sits beneath them ([7132c75](https://github.com/unified-systems-com/anchore-tap/commit/7132c758086618e58885b85e98625a0d681a257b))
* **dimensions:** a resolver that exists but fails to import is an error; the test proves the findings land ([3c626c5](https://github.com/unified-systems-com/anchore-tap/commit/3c626c57e43695adc618ab80e4b0aab68d0b3cb6))
* **dimensions:** an undeclared provider dimension gives up ECS creation, not the whole run ([c691b5e](https://github.com/unified-systems-com/anchore-tap/commit/c691b5e90bc57cdf7f4feadb993a7f56684957cc))
* **dimensions:** an undeclared provider dimension gives up ECS creation, not the whole run ([18abdf6](https://github.com/unified-systems-com/anchore-tap/commit/18abdf67c9961895ba7e930ca19ec09c7e3af837))
* **dimensions:** check the instance scope on the whole document; say what legacy nodes lack ([c39410f](https://github.com/unified-systems-com/anchore-tap/commit/c39410fa9f65228380d26e1124e481531c15e4c6))
* **dimensions:** ownership decides the instance stamp, and an own node without a scanner key is refused ([b9f50b7](https://github.com/unified-systems-com/anchore-tap/commit/b9f50b7ace0264d96af9c5d23da03465d4907063))
* **dimensions:** the document check compares the instance to the node's own scanner key ([0e924d0](https://github.com/unified-systems-com/anchore-tap/commit/0e924d0026bee619bd26d626dc283bbfcbb73968))
* **ecs:** a seed that is present but unreadable stops ECS creation; only an absent one falls back ([559f78b](https://github.com/unified-systems-com/anchore-tap/commit/559f78b4bead6a95ea8620ad89719861e5114fe1))
* **ecs:** every malformed seed shape is the one refusal; the scope is not claimed as read ([955bac1](https://github.com/unified-systems-com/anchore-tap/commit/955bac11a75c74978ec7cc0bdc6815ac9ced1bf2))
* **ecs:** stamp the account and region under the names the installed aws_core declares ([3dd51bb](https://github.com/unified-systems-com/anchore-tap/commit/3dd51bb9f173df1f135c5d10581f83c2cb13032f))
* **ecs:** stamp the account and region under the names the installed aws_core declares ([6f7fcd7](https://github.com/unified-systems-com/anchore-tap/commit/6f7fcd77184c497f0308aece238c6d46020b2e47))
* **ecs:** stop stamping the retired cloud dimension on created ECS nodes ([af32956](https://github.com/unified-systems-com/anchore-tap/commit/af329566812656ad7604e5f62284d43cdc4cdab7))
* **ecs:** stop stamping the retired cloud dimension on created ECS nodes ([ae77001](https://github.com/unified-systems-com/anchore-tap/commit/ae7700118cc7ca18d356ddd9df2538b7e1bca944))
* **image:** one staged row per host per batch, so two scanners can each add a field; an over-long os is not sent ([2637ab5](https://github.com/unified-systems-com/anchore-tap/commit/2637ab535cdfe303fe61af272cac77288bed188e))
* **keys:** read foreign key field names from the owning type ([23ac4e1](https://github.com/unified-systems-com/anchore-tap/commit/23ac4e1d5ee67b86c42df11bde5c90d78bbdb81e))
* **keys:** read foreign key field names from the owning type ([4942ad0](https://github.com/unified-systems-com/anchore-tap/commit/4942ad0440f8f6f20c99ce975e9472ec5e75d94c))
* **policy:** a response that names another image is not stored as this image's verdict ([c31d579](https://github.com/unified-systems-com/anchore-tap/commit/c31d579ca4b576244ae77f42ee4817a344198ffa))
* **policy:** a verdict a later read replaced is marked superseded, not left current ([03bcec9](https://github.com/unified-systems-com/anchore-tap/commit/03bcec9a3ad614f8a03333b96f3d5a273f22134f))
* **policy:** a verdict for another tag is not stored; the run limit holds between tags; the tag in the key is bounded ([d1e8a0c](https://github.com/unified-systems-com/anchore-tap/commit/d1e8a0c8bebb1bf07be66d2575f451ecfd48973f))
* **scopes:** only a whole digest names an image; grid-comparison tests skip where the grid stores no spine key ([ce6b6fa](https://github.com/unified-systems-com/anchore-tap/commit/ce6b6fa4a6b9ada2c4358092cc8edc13db210f4e))
* **scopes:** the stamp is the only source of the scope keys on the nodes it governs ([b11307a](https://github.com/unified-systems-com/anchore-tap/commit/b11307ada1c966a46c4040746b5f08edc60767b8))

## [0.1.7](https://github.com/unified-systems-com/anchore-tap/compare/v0.1.6...v0.1.7) (2026-11-10)


### Bug Fixes

* **contract:** a pod's node_id may be null (an unscheduled pod) ([fba4fba](https://github.com/unified-systems-com/anchore-tap/commit/fba4fba1f2716a3d8fa1d936a2877b643ce8be79))
* **contract:** a pod's node_id may be null, as it is for a pod not yet scheduled ([4ddc10f](https://github.com/unified-systems-com/anchore-tap/commit/4ddc10f2a8d9c2a307a840ebd5810b77a20e5d9d))

## [0.1.6](https://github.com/unified-systems-com/anchore-tap/compare/v0.1.5...v0.1.6) (2026-11-10)


### Features

* **sbom:** parse each image's CycloneDX SBOM into its package inventory and join findings to packages ([f9c3fdd](https://github.com/unified-systems-com/anchore-tap/commit/f9c3fddfc2999969cb066c631f79c136c145d089))
* **sbom:** parse each image's CycloneDX SBOM into package inventory and join findings to packages ([3ca71da](https://github.com/unified-systems-com/anchore-tap/commit/3ca71daa590394e5b26beea8f9a3f03d9784dce5))


### Bug Fixes

* **contract:** accept what a real instance returns: nullable fields, and id where uid is declared ([ff48178](https://github.com/unified-systems-com/anchore-tap/commit/ff48178c922396540d43d018ccbaf5beaf45370f))
* **contract:** accept what a real instance returns: twelve fields that may be null, and id where uid is declared ([3519206](https://github.com/unified-systems-com/anchore-tap/commit/3519206bb8841f5467cbe14a2b0239c7c3e57cbc))
* **contract:** nodes send id and come under nodes; pods come under pods ([76b7b9c](https://github.com/unified-systems-com/anchore-tap/commit/76b7b9c372b42b64c95e85a4be80a4e18c8a20c0))
* **sbom:** a document not parsed is named in the run; a foreign package is joined only under the same purl ([b5da7e1](https://github.com/unified-systems-com/anchore-tap/commit/b5da7e122b489bcc92aa30c42abdf044663b9a9e))
* **sbom:** bytes another scanner only recorded this run are not staged over; a legacy row is ours only if it names this instance ([fb0a987](https://github.com/unified-systems-com/anchore-tap/commit/fb0a9870e34de5b7b152d323c76267fc7a375e79))
* **sbom:** only this scanner's own document row is restaged, and only the placeholder host id is rewritten ([6cf4d76](https://github.com/unified-systems-com/anchore-tap/commit/6cf4d7653ca33bc936a765c6d776180989839e39))


### Documentation

* **contract:** the node override is marked as assumed, not observed; the namespace id is a UUID ([cddbcc2](https://github.com/unified-systems-com/anchore-tap/commit/cddbcc29287e65627667a58a9124541766b05ece))

## [0.1.5](https://github.com/unified-systems-com/anchore-tap/compare/v0.1.4...v0.1.5) (2026-11-10)


### Features

* **base-image:** ask Anchore for the base image, and say on each finding whether it was inherited ([0b6967e](https://github.com/unified-systems-com/anchore-tap/commit/0b6967ea21890d5ce5bcf37e3153c35d39f982e2))
* **base-image:** say on each finding whether it was inherited from the base image ([e6235ba](https://github.com/unified-systems-com/anchore-tap/commit/e6235ba61df6f93a0a73a427b296c9ef6ec00f26))
* **limits:** the envelope sets the response size cap and a run time limit ([80f8fa7](https://github.com/unified-systems-com/anchore-tap/commit/80f8fa70744898ed995e7371f20b44a0b01764b9))
* **limits:** the envelope sets the response size cap and a run time limit ([67136e2](https://github.com/unified-systems-com/anchore-tap/commit/67136e2cf419fa48fb7f82d48535a3dd8e5f0a86))
* **scope:** match a running index digest to the analyzed image through parent_digest ([96c87e1](https://github.com/unified-systems-com/anchore-tap/commit/96c87e19372f728d740ad7884df802127be2a7f5))
* **scope:** match a running index digest to the image Anchore analyzed, through parent_digest ([7650d41](https://github.com/unified-systems-com/anchore-tap/commit/7650d41d0457692299934bd4de5680234c5d87f6))


### Bug Fixes

* **base-image:** only 400 and 422 are a refused parameter; an ancestor obeys repository_prefixes ([7aefe8f](https://github.com/unified-systems-com/anchore-tap/commit/7aefe8f5601cdadf1ef37717f1f0d9531d4d612f))


### Documentation

* **spec:** the parent-digest criterion is req-anchore-scope-16, and the not-in-anchore paragraph agrees with it ([70ba4ec](https://github.com/unified-systems-com/anchore-tap/commit/70ba4eccc3f92c230718898125a57f278b1adcbd))
* the README names computing_core v0.10.4 ([4fadc92](https://github.com/unified-systems-com/anchore-tap/commit/4fadc924e76a5ca01a13bff279d1440465945e8e))
* the README names v0.1.4 ([7ae90a4](https://github.com/unified-systems-com/anchore-tap/commit/7ae90a4310ea9f9d9c06dee00029f06119050983))

## [0.1.4](https://github.com/unified-systems-com/anchore-tap/compare/v0.1.3...v0.1.4) (2026-11-10)


### Features

* **ecs:** join an Anchore ECS container to the aws_core container with its ARN ([6a0dafc](https://github.com/unified-systems-com/anchore-tap/commit/6a0dafc4d920ece53f520eb5ad794537fd9359ac))
* **ecs:** join an Anchore ECS container to the aws_core container with its ARN ([455355a](https://github.com/unified-systems-com/anchore-tap/commit/455355aa0223338ab2d8f6d5e3762ee1e9e92ab0))
* **ecs:** with create.ecs, create the aws_core ECS nodes the grid does not hold ([106fe97](https://github.com/unified-systems-com/anchore-tap/commit/106fe9767d3d53de5e87a7bd5bc9a038c0e2e34b))
* **ecs:** with create.ecs, create the aws_core ECS nodes the grid does not hold ([b229037](https://github.com/unified-systems-com/anchore-tap/commit/b229037a03f71077314ab26ae05e3693f016506e))
* **inventory:** the runtime image node, its edge, and scope fields on the scan run ([bc3aa9d](https://github.com/unified-systems-com/anchore-tap/commit/bc3aa9d262ebff502e2cfa2604116ca11faf6875))
* **kubernetes:** the placement plan, pure ([5c33bb3](https://github.com/unified-systems-com/anchore-tap/commit/5c33bb320e0b9ddd2cab0b5d3b6bd69331da9b04))
* **kubernetes:** write Anchore's Kubernetes inventory into computing_core's types ([9281cee](https://github.com/unified-systems-com/anchore-tap/commit/9281ceecbf32a2f4595d7835968c291923097390))
* **kubernetes:** write the Kubernetes objects Anchore reports into computing_core's types ([dbf8c52](https://github.com/unified-systems-com/anchore-tap/commit/dbf8c52135d1cc9fa921b4bb8a81425d35395288))
* **scope:** envelope settings and the pure scope selection ([d6e827e](https://github.com/unified-systems-com/anchore-tap/commit/d6e827e035969e28f4540c2e8b651b977e09ef34))
* **scope:** read only what the scope selects, and record what Anchore saw running ([89d7c47](https://github.com/unified-systems-com/anchore-tap/commit/89d7c47be5a62b64a81517af3b22a0f1fdf12c07))
* **scope:** repository_prefixes narrows what the runtime inventory writes ([0a6a5ca](https://github.com/unified-systems-com/anchore-tap/commit/0a6a5ca65ec035bad43b80dc90374203df6b5c10))
* **scope:** scope.running_only is required, with no default ([453f55d](https://github.com/unified-systems-com/anchore-tap/commit/453f55d57ebb2ea751c53b8e1ea1acc315d2f429))
* **scope:** the collector reads only what the scope selects, and records what it saw running ([a43531c](https://github.com/unified-systems-com/anchore-tap/commit/a43531c60823ee5466b2c1162336ff458574fee2))


### Bug Fixes

* **ecs:** a later scanner joins its nodes to ancestors an earlier scanner staged ([e80381f](https://github.com/unified-systems-com/anchore-tap/commit/e80381f5b4ad14adc21674fba9ee030dfa382874))
* **ecs:** a later scanner links its image to a container an earlier scanner staged ([452d24f](https://github.com/unified-systems-com/anchore-tap/commit/452d24f636c85b71e43dc9ad93345e5fa6b8f01c))
* **ecs:** an ECS ARN needs a real partition and region shape and a bounded length ([4b6cdd9](https://github.com/unified-systems-com/anchore-tap/commit/4b6cdd9a64264b82e66626c3e43a5c3e2ff2b590))
* **ecs:** reject malformed ARN paths and a task and service that disagree on the cluster ([dce89ac](https://github.com/unified-systems-com/anchore-tap/commit/dce89ac8dd23595b5a66d7b0cba4a8ad1a62930f))
* **kubernetes:** a kube-system uid keys a cluster only when the namespace list confirms it ([aa5c538](https://github.com/unified-systems-com/anchore-tap/commit/aa5c5385bd9d45c130b9b4d863dbc0bbfbb13bb7))
* **scope:** bound the freshness window on both sides; say the create settings write nothing yet ([ab8f5c0](https://github.com/unified-systems-com/anchore-tap/commit/ab8f5c07906216d01a331925a46b1347bc22f83f))
* **scope:** cap inventory_max_age_hours at one year ([aa3d26f](https://github.com/unified-systems-com/anchore-tap/commit/aa3d26ff32c5bb41a57fb9d4bc2b95a77828c438))


### Documentation

* **spec:** an unconfigured collector reads running images only ([69e21b5](https://github.com/unified-systems-com/anchore-tap/commit/69e21b5566214c645719f928216ab197b9176846))
* **spec:** borrowed freshness does not identify a container ([0fab149](https://github.com/unified-systems-com/anchore-tap/commit/0fab149d337c86e49a7407c79d06c2d753211a33))
* **spec:** collection scope from Anchore's inventory, and opt-in node creation ([94063a7](https://github.com/unified-systems-com/anchore-tap/commit/94063a71fb9d4cbe32f45cadd23fed6abab3b104))
* **spec:** collection scope from Anchore's inventory, and opt-in node creation ([c1ff99c](https://github.com/unified-systems-com/anchore-tap/commit/c1ff99c169f2b71881d9977784a8ffa2352d2a72))
* **spec:** make the EKS rule read the same everywhere ([225b4aa](https://github.com/unified-systems-com/anchore-tap/commit/225b4aa175fcc8c39bc5ffd75d1ccff1c849f65d))
* **spec:** no EKS link on a cluster name alone ([8c6b134](https://github.com/unified-systems-com/anchore-tap/commit/8c6b134242418f6d4b8ed823c536af973c143cc8))
* **spec:** region is the ARN's fourth field and account its fifth ([7c29b6f](https://github.com/unified-systems-com/anchore-tap/commit/7c29b6f3c1f31674ea930bf38788bdc3d798db58))
* **spec:** running_only must be stated; list create.ecs concerns by what an operator sees ([eb2e802](https://github.com/unified-systems-com/anchore-tap/commit/eb2e8026367619686814bc85e248a9fb0d889dc7))
* **spec:** runtime inventory shares nodes with provider collectors, provider first ([0e37dc9](https://github.com/unified-systems-com/anchore-tap/commit/0e37dc970abc70cccb0ccb4951e939d82d264d82))
* **spec:** scope the cluster-name fallback to the scanner; validate ECS ARNs before creating ([6384b81](https://github.com/unified-systems-com/anchore-tap/commit/6384b81c35cf088cd5aca307eb82ce9ad9bac205))
* **spec:** share runtime-inventory nodes with the provider collectors ([5bc59d3](https://github.com/unified-systems-com/anchore-tap/commit/5bc59d3ffb51f02ea24cd002f571322e144056de))
* **spec:** shared inventory nodes: provider first, Anchore alone later ([16b1ccc](https://github.com/unified-systems-com/anchore-tap/commit/16b1cccc253d975e3ed5ed4357dc72a8569cfb7d))
* **spec:** shared nodes: say tags are discarded, require the write race as a test ([313cc9c](https://github.com/unified-systems-com/anchore-tap/commit/313cc9c918c409108f7638ae4983df8957a50dc5))
* **spec:** state the create race in the criteria; limit ECS creation to selected containers' ancestors ([1ca6fb9](https://github.com/unified-systems-com/anchore-tap/commit/1ca6fb91b2a20847ad8c19ef1ad787af8f507d2a))
* the ECS link is built ([dcc6243](https://github.com/unified-systems-com/anchore-tap/commit/dcc6243a548ff6330da620fa3881aa9b44ca0c30))
* the Kubernetes requirement as built ([3e54863](https://github.com/unified-systems-com/anchore-tap/commit/3e54863d30e91ef59f5fdd23f781191a92e50a53))
* the scope requirement is in development; README says how to choose what a run reads ([ca54331](https://github.com/unified-systems-com/anchore-tap/commit/ca54331839f5a01fc00ad55d57cbba864005ebc3))

## [0.1.3](https://github.com/unified-systems-com/anchore-tap/compare/v0.1.2...v0.1.3) (2026-11-03)


### Features

* **connection:** the base URL's scheme is the operator's, http or https ([837ce4e](https://github.com/unified-systems-com/anchore-tap/commit/837ce4e261c3c7805f34bc0f03f4d47085b30f6f))
* **connection:** the base URL's scheme is the operator's, http or https ([af7c23e](https://github.com/unified-systems-com/anchore-tap/commit/af7c23ec86c07c36e0e5598fb0e9cd7a338b905e))


### Documentation

* say what v0.1.2 does and how to try the collector ([9316927](https://github.com/unified-systems-com/anchore-tap/commit/9316927f44f6d9a17bf17c584358f276e99fbe93))
* say what v0.1.2 does and how to try the collector ([5862eb6](https://github.com/unified-systems-com/anchore-tap/commit/5862eb611c7ff9f5e085a033b3e11d5cf7a8287b))
* say which of the owned nodes exist yet ([fbe30e6](https://github.com/unified-systems-com/anchore-tap/commit/fbe30e6cb9d7057eb6f4f99459004a07ad4a31fd))

## [0.1.2](https://github.com/unified-systems-com/anchore-tap/compare/v0.1.1...v0.1.2) (2026-11-03)


### Features

* **collector:** fetch the instance's description, apply the previous-run rule, and validate responses ([63066e7](https://github.com/unified-systems-com/anchore-tap/commit/63066e769d20f17a313dc2b05661d63f18ddc917))
* **collector:** fetch the instance's description, apply the previous-run rule, and validate responses [spec-derived, unverified] ([97416cf](https://github.com/unified-systems-com/anchore-tap/commit/97416cfbd5dd004628f9ec612908e36ee290aeed))
* **collector:** image host and vulnerability links; SBOM documents ([5576d06](https://github.com/unified-systems-com/anchore-tap/commit/5576d069c6d6fb50821943c24a6a778645dbc0ba))
* **collector:** link findings to the image host and shared vulnerability; record the three SBOM formats ([4db390a](https://github.com/unified-systems-com/anchore-tap/commit/4db390a19f546f19e6b64142728214c5f7903b61))
* **collector:** the Anchore collector class ([c8d1d45](https://github.com/unified-systems-com/anchore-tap/commit/c8d1d45a7fcb21087d2609f24db41788deef761b))
* **collector:** the Anchore collector class — probe, self-test, image walk, one GRIFT batch ([82913e9](https://github.com/unified-systems-com/anchore-tap/commit/82913e9b1321981dc79348beeca4310e68ad253e))
* **findings:** edge from a finding to the SBOM document it was read from ([0fd60c2](https://github.com/unified-systems-com/anchore-tap/commit/0fd60c2b9a2eb09398c1c76d53c1f1f2a20dcb35))
* **findings:** the source finding's edge to the SBOM document it was read from ([624fc55](https://github.com/unified-systems-com/anchore-tap/commit/624fc555d18dde11051029a7ffff39369df96258))


### Bug Fixes

* **collector:** a repeated digest keeps its analyzed entry ([dc3323c](https://github.com/unified-systems-com/anchore-tap/commit/dc3323cb2e74e36e285ed8e76cea4a32139bafe3))
* **collector:** a required source that cannot be read, or answers in the wrong shape, stops the scanner ([8a408cd](https://github.com/unified-systems-com/anchore-tap/commit/8a408cd208b0327f01bdb8db595093aebd72c9f0))
* **collector:** list an image that left the image list in scopes_not_read; test the self-test error path ([36418ef](https://github.com/unified-systems-com/anchore-tap/commit/36418ef93d26e4ae4e49d10a39b195439f0b71aa))
* **collector:** never store a finding under a nulled identity; list unreadable image-list entries ([ed10b90](https://github.com/unified-systems-com/anchore-tap/commit/ed10b9081778fce1ecacb0712aad88bf23064028))
* **collector:** read a repeated image digest once; prove a hostile digest cannot leave its path ([6bed2ff](https://github.com/unified-systems-com/anchore-tap/commit/6bed2ff614c2af4d50b30eba70232dd92ab51a64))
* **collector:** read the image documents independently of the vulnerability read; refuse non-standard JSON constants ([05a017a](https://github.com/unified-systems-com/anchore-tap/commit/05a017a7cc0ab754a5535eb78afcf46c3a3a2463))
* **collector:** stage a shared host or document once per batch, never rewrite a document the grid holds, list a body too deeply nested ([6c6f67f](https://github.com/unified-systems-com/anchore-tap/commit/6c6f67f801422704ae7d1b20c7f6090258b36c2b))

## [0.1.1](https://github.com/unified-systems-com/anchore-tap/compare/v0.1.0...v0.1.1) (2026-11-03)


### Features

* **collector:** the collector manifest and the per-run self-test comparison ([a24140d](https://github.com/unified-systems-com/anchore-tap/commit/a24140d37d8abff8b2457d70f828b6294cd962f8))
* **collector:** the collector manifest and the per-run self-test comparison [spec-derived, unverified] ([cdd4dfa](https://github.com/unified-systems-com/anchore-tap/commit/cdd4dfae7358481689a60b54a459c32489dddcab))
* **collector:** the probe, with the account checked before anything else is read ([ef48ec6](https://github.com/unified-systems-com/anchore-tap/commit/ef48ec6b442d678008fde2c1eb6a437af97537e4))
* **collector:** the probe, with the account checked before anything else is read [spec-derived, unverified] ([9c4cc25](https://github.com/unified-systems-com/anchore-tap/commit/9c4cc25b59c80aa6a10f54d4b4929a9fda4feabb))
* **findings:** the finding's edge to the shared vulnerability, with no change to compliance_core ([0b8d819](https://github.com/unified-systems-com/anchore-tap/commit/0b8d8192e4adfb664d017503e4942cffe23f2b0f))
* **findings:** the finding's edge to the shared vulnerability, with no change to compliance_core [spec-derived, unverified] ([a404fbb](https://github.com/unified-systems-com/anchore-tap/commit/a404fbb9ec90bb5661bcc287ed483902bc6b423e))
* **findings:** the scanner, scan-run and finding nodes, and three edges ([75b858b](https://github.com/unified-systems-com/anchore-tap/commit/75b858b91e9b538d1689cb1684324e739c6f0d9f))
* **findings:** the scanner, scan-run and finding nodes, and three edges [spec-derived, unverified] ([a83fa27](https://github.com/unified-systems-com/anchore-tap/commit/a83fa2773dd66e628af661b6f883bdc0593c654c))


### Bug Fixes

* **collector:** a needed field that stops being required by its object is a difference ([51d7a90](https://github.com/unified-systems-com/anchore-tap/commit/51d7a90afd97c69aaed16ba00b3e07589b4dc7dc))
* **collector:** a new success response with no described body is a loss ([f115a00](https://github.com/unified-systems-com/anchore-tap/commit/f115a00410e769f524465a85dc0ce90b551431b8))
* **collector:** compare the containers on the way to a field, and every successful response ([4094814](https://github.com/unified-systems-com/anchore-tap/commit/409481416cec05dec2e292eab718b3707c1ea5d1))
* **collector:** enforce the account gate inside the probe, not in the list it is given ([69fe5ba](https://github.com/unified-systems-com/anchore-tap/commit/69fe5ba926fc75484a0ae865dd054a9dae112ef2))
* **collector:** hold needed fields to every success response, and keep every allOf definition ([d5842c7](https://github.com/unified-systems-com/anchore-tap/commit/d5842c72a3ecdb3ade13dc5442d53fdc4e159ca0))
* **collector:** read requiredness along the whole path, and ignore allOf member order ([8c97f02](https://github.com/unified-systems-com/anchore-tap/commit/8c97f02f0fee98cf2a3ac9cca42d5f7de039dda5))
* **collector:** the account source must read /account, and the tests carry no review history ([8423320](https://github.com/unified-systems-com/anchore-tap/commit/8423320ed2955403a3292931509d3524273538b1))
* **collector:** warn when a field the collector reads loses its enum ([5fd8bd9](https://github.com/unified-systems-com/anchore-tap/commit/5fd8bd936935bbed637d016b3ee33c7e6129fe1a))
* **findings:** derive package_key as a digest of its two columns, and keep review talk out of the code ([b64e151](https://github.com/unified-systems-com/anchore-tap/commit/b64e1517f2d4b847f3bb99d665de0f3c613331a4))
* **findings:** refuse a scanner key that disagrees with its columns, and size package_key to its parts ([fae4f43](https://github.com/unified-systems-com/anchore-tap/commit/fae4f43c312f48e9d6cfd3ef515be5a8b3fbbf0c))


### Documentation

* **edge:** say what the edge definition permits and who owns the exact-identifier rule ([4bf37b7](https://github.com/unified-systems-com/anchore-tap/commit/4bf37b78d8ed9ff583741b47e456eeb7ad22845e))
* **spec:** ABOUT_VULNERABILITY is defined and needs no compliance_core change ([fe29790](https://github.com/unified-systems-com/anchore-tap/commit/fe29790cf5322ad28af868d53ed9fc296146a113))

## 0.1.0 (2026-11-02)


### Features

* **contract:** the extract, its bounded reducer and the scheduled drift check ([e5a91f5](https://github.com/unified-systems-com/anchore-tap/commit/e5a91f59f0f4d07ddccd7da00b6b2556335259a6))
* **contract:** the extract, its bounded reducer and the scheduled drift check ([464f9df](https://github.com/unified-systems-com/anchore-tap/commit/464f9df05d44fecfb887b6dcfa8c2be191ccef1e))
* the package scaffold, manifest, CI record and workflows ([bf1aaae](https://github.com/unified-systems-com/anchore-tap/commit/bf1aaae6b532c9449cc87decd9a6e90ac99e34a7))
* the package scaffold, manifest, CI record and workflows ([4a1afa0](https://github.com/unified-systems-com/anchore-tap/commit/4a1afa07d84bbdabcb3d783d26240157e1916289))
* the read-only client, the credential loader and the trial observation command ([451e5ef](https://github.com/unified-systems-com/anchore-tap/commit/451e5ef66d08c880ab081c39a9dfffea34287942))
* the read-only client, the credential loader and the trial observation command ([c61cc6e](https://github.com/unified-systems-com/anchore-tap/commit/c61cc6e0d4aec671d593627e8eb69a146d7d2a30))


### Bug Fixes

* **client,credential:** read the body arrival by arrival, and choose a redaction marker that cannot contain the credential ([23619ef](https://github.com/unified-systems-com/anchore-tap/commit/23619efc094445bc6790d1cee7e7e25efe0cf42d))
* **client,observe:** bind the session to the API root, redact echoed credentials, bound streaming time ([78afc74](https://github.com/unified-systems-com/anchore-tap/commit/78afc747be934e1fc52a2d1ca71560370ad915f3))
* **client,observe:** cap each request by the remaining budget, keep recordings out of repositories ([999bbf9](https://github.com/unified-systems-com/anchore-tap/commit/999bbf97a5a8c5b9dce63d9f6e1966e9689b0ba9))
* **client,observe:** contain malformed streams, and account for every consumed operation ([fb2b598](https://github.com/unified-systems-com/anchore-tap/commit/fb2b5984649d6f7dd567800814070745af238b72))
* **client,observe:** refuse encoded dot segments under the API root, create recordings owner-only ([6b5cf9d](https://github.com/unified-systems-com/anchore-tap/commit/6b5cf9d1f4d8db4f42d41bc247f125bd0d3c81ee))
* **client:** enforce every guard in the session's send, and do not expose the session ([840c510](https://github.com/unified-systems-com/anchore-tap/commit/840c51082b9cd386c85ab39e79948e55e3f25019))
* **client:** refuse non-https by adapter lookup, not by mounting an http prefix ([13c822a](https://github.com/unified-systems-com/anchore-tap/commit/13c822a5e420a5aff9b2e0b92f7fcfefff907d1a))
* **contract:** charge kept schema values by what they hold ([ea68de0](https://github.com/unified-systems-com/anchore-tap/commit/ea68de0c65e5a8193c6b3bb29b6ac86f4a6fdaae))
* **contract:** charge shared schemas per use, track defaults, forbid the files content type ([5460ead](https://github.com/unified-systems-com/anchore-tap/commit/5460eadab6be332a299ee3c9134c2d08ed380348))
* **contract:** report changed unconsumed operations, bound the walk, move the source copy ([c8c04b3](https://github.com/unified-systems-com/anchore-tap/commit/c8c04b343efa5063ffcbc4167153258f129fcd24))
* **contract:** take no path from arguments; read stdin and print to stdout ([6eaa9fe](https://github.com/unified-systems-com/anchore-tap/commit/6eaa9fe91344469f7af7ff14574a97441e05e492))
* **credential,observe:** redact the Basic header exactly as requests encodes it, and mask the account in the report ([19ecc0e](https://github.com/unified-systems-com/anchore-tap/commit/19ecc0e14f1e32a2f5bd3407ab9a76197ba9484e))
* **observe:** clean instance-derived text before printing, and keep the account out of --list ([9bd695d](https://github.com/unified-systems-com/anchore-tap/commit/9bd695de6044cdc51729fae4a13e9be8484221fe))
* **observe:** redact the credential from everything an instance controls, and never build a URL from it ([ad8f4a9](https://github.com/unified-systems-com/anchore-tap/commit/ad8f4a912e112f53a8b38c5169ae1141cf35a837))
* raise the core floor to 0.3.1 and align the requests pin with core's ([064beca](https://github.com/unified-systems-com/anchore-tap/commit/064becaf4e65cffd63270ed562536943474d71cd))


### Documentation

* **spec:** bound the OpenAPI reducer ([020e187](https://github.com/unified-systems-com/anchore-tap/commit/020e187493fe2c2480bb05626f709af316681b07))
* **spec:** bound the plaintext override; align the SBOM wording ([4c6d5c0](https://github.com/unified-systems-com/anchore-tap/commit/4c6d5c01afe3b9e651d796e457e99fc666f37934))
* **spec:** fail closed on an unserved spec; put the scanner in the finding key ([3fdae65](https://github.com/unified-systems-com/anchore-tap/commit/3fdae6519d4dfb15f7bff96b0555bbc1e8a72ce2))
* **spec:** HTTPS only with no override; the account is required ([c632304](https://github.com/unified-systems-com/anchore-tap/commit/c632304699d1b75fe0d0b847b40912c56cd4dbde))
* **spec:** HTTPS only, account in every key, annotations by allowlist ([0c9fec9](https://github.com/unified-systems-com/anchore-tap/commit/0c9fec9433dbe2a18cbb8226ca6958809abfd35a))
* **spec:** key source findings by target kind; bearer tokens are not minted here ([d107347](https://github.com/unified-systems-com/anchore-tap/commit/d1073473f982cdcb70a6427d60e0f1036b8a7709))
* **spec:** order the acceptance criteria numerically ([61a1e80](https://github.com/unified-systems-com/anchore-tap/commit/61a1e80c8bcd2ec8bd6487c3d4aefce7fea3d131))
* **spec:** record the ruling on unredacted VEX free text ([fcbe37a](https://github.com/unified-systems-com/anchore-tap/commit/fcbe37ab0e46fca08e58b8351a288d637e0bf5b2))
* **spec:** refuse redirects outright; cover source SBOMs in the acceptance criteria ([ae5c539](https://github.com/unified-systems-com/anchore-tap/commit/ae5c539e9c80d39c2c19425975765a7ee0ed549f))
* **spec:** runtime nodes are never withdrawn; mark the VEX text decision open ([25c5e28](https://github.com/unified-systems-com/anchore-tap/commit/25c5e28ab01d92e04bccfd2a54f647b683acecf4))
* **spec:** scanner identity is the canonical API root; GET-only at the transport ([a8d7cef](https://github.com/unified-systems-com/anchore-tap/commit/a8d7cef490724c9fad79f13d4873d3aff8a7f4f2))
* **spec:** state rationale in requirement notes, not review or ruling history ([74b4de3](https://github.com/unified-systems-com/anchore-tap/commit/74b4de33c1de3d3dc840221f5ba28b6446087e72))
* **spec:** store Anchore's findings as Anchore-owned nodes, as returned ([62c5ab7](https://github.com/unified-systems-com/anchore-tap/commit/62c5ab7e257034267f4ac614ecc71e03d89c685c))
* **spec:** store Anchore's findings as Anchore-owned nodes, as returned ([a91e7c6](https://github.com/unified-systems-com/anchore-tap/commit/a91e7c65e32da18358226ee7da88203d66672da5))
* **spec:** strict base URL; withdrawn annotations stop asserting ([a5e29b2](https://github.com/unified-systems-com/anchore-tap/commit/a5e29b29cc18f375d9ff61bffe3e799f5681b9ca))
* **spec:** the Anchore credential kind, its data and one envelope per instance ([6025fa7](https://github.com/unified-systems-com/anchore-tap/commit/6025fa739a0739d9fe023bfad3946525e5126311))
* **spec:** the Anchore credential kind, its data and one envelope per instance ([eae5d21](https://github.com/unified-systems-com/anchore-tap/commit/eae5d216636ba6f9582aa1c68e3a145d81751c48))
* **spec:** the Anchore plugin specification, v0 ([e495196](https://github.com/unified-systems-com/anchore-tap/commit/e4951961c172409429bf0577a177bff53dcf9091))
* **spec:** the Anchore plugin specification, v0 ([4749350](https://github.com/unified-systems-com/anchore-tap/commit/4749350746de1642f39b6ecc87b3f81f21425304))
* **spec:** verify the effective account; do not store contact personal data ([b6f560d](https://github.com/unified-systems-com/anchore-tap/commit/b6f560d4cc2fbc44d05af1f982e24010eb33622a))
