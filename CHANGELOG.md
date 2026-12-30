# CHANGELOG

## [0.8.0](https://github.com/AngerHuman/Muzzle/compare/v0.10.6...v0.8.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **versioning:** handshake no longer carries min/max or WELCOME.version; exclave binaries must be rebuilt against the 0.2.0 Hub.

### Features

* add browser file download support ([219fa67](https://github.com/AngerHuman/Muzzle/commit/219fa6769685d80ed8bdef818deef61bb228a1c4))
* add browser file download support ([7834e43](https://github.com/AngerHuman/Muzzle/commit/7834e43e39e42a3e2045f6fab6f5b529b27a7235))
* add Hub-side Navigator browser runtime and MCP browser tools ([09db866](https://github.com/AngerHuman/Muzzle/commit/09db8668aeea07caee4c7531c2aaca65a86bc98b))
* add MCP tools for browser operations ([84950c6](https://github.com/AngerHuman/Muzzle/commit/84950c64f6231f6a6a53fca20ee37ba6f43a0feb))
* add persistent browser sessions Phase 1 engine ([08da315](https://github.com/AngerHuman/Muzzle/commit/08da315c3ae3467296844007269a2ea8828ab35c))
* add POC Camoucat browser-worker in Hub compose ([1a7fa44](https://github.com/AngerHuman/Muzzle/commit/1a7fa44925766c7055b72466997fa6761b477c10))
* **approvals:** unify sudo_requests into operations and add capability approvals ([6f19dc0](https://github.com/AngerHuman/Muzzle/commit/6f19dc01d44a986bfbc33b8773c85d2164af4b7d))
* **approvals:** unify sudo_requests into operations and add capability approvals ([6bbd115](https://github.com/AngerHuman/Muzzle/commit/6bbd115426acf1770604402686b00a7dcbf17daf))
* **browser:** gate browser_fill_secret with capability approvals ([f86d5eb](https://github.com/AngerHuman/Muzzle/commit/f86d5eb04cbf0b5be0bedea6223e2f923ccc5659))
* **browser:** rename rest mode to browser and gate browser_fill_secret with approvals ([0924b57](https://github.com/AngerHuman/Muzzle/commit/0924b57e4c2cfb769b2b4cd13375224142ceee4e))
* **browser:** rename rest secret mode to browser ([500b66a](https://github.com/AngerHuman/Muzzle/commit/500b66afa14e748ac95f41506a03b6a529a6a395))
* **client:** exclave forwarding and MCP mixed [text, image] content for inline screenshots (0.9.3) ([c29376e](https://github.com/AngerHuman/Muzzle/commit/c29376e0907c31fd8e470c8748601dc5f28ab471))
* **client:** thread cancellation end-to-end with capability-gated OP_CANCEL ([6f6413d](https://github.com/AngerHuman/Muzzle/commit/6f6413daa49bc48673ddf5c60ecab2c828768cdf))
* coalesce update.fetch audit into start/finish rows ([fc0879f](https://github.com/AngerHuman/Muzzle/commit/fc0879fe53c55ebe33127ccaf8596a6c86dad78c))
* coalesce update.fetch audit into start/finish rows ([32ee7fe](https://github.com/AngerHuman/Muzzle/commit/32ee7fe7bd8559900519ee7203d32060f4ceedd9))
* direct :9444 binary artifact channel for screenshots (streaming Phase 0) ([deff9c1](https://github.com/AngerHuman/Muzzle/commit/deff9c1f57fa2ce4a3589140e634b12e6c664b05))
* direct :9444 binary artifact channel for screenshots (streaming Phase 0) ([ce25c47](https://github.com/AngerHuman/Muzzle/commit/ce25c47f12c77ea3472e4cbdaf7da760090ba001))
* **execd:** give muzzle-execd its own SemVer and public releases ([3d983d8](https://github.com/AngerHuman/Muzzle/commit/3d983d8ce1bc69011dbe474f7248102aa547266b))
* **execd:** own SemVer and public GitHub Releases ([b012214](https://github.com/AngerHuman/Muzzle/commit/b012214a6c347155b8eb90c9d9924275cd3b83a4))
* **hub,client:** plumb snapshot mode/maxDepth/snapshotMode through Hub ops and exclave MCP tools ([7a1d108](https://github.com/AngerHuman/Muzzle/commit/7a1d108844f342459c5fffff90b17d0315fd229f))
* **inject:** env-map only secrets.inject with a shared reveal core ([bd41145](https://github.com/AngerHuman/Muzzle/commit/bd4114534238dda27d4dd2c5ac9da27544971b04))
* **logs:** unify Ops and Sudo into one activity feed ([3bc33b0](https://github.com/AngerHuman/Muzzle/commit/3bc33b05d6b8618ce2d140ebcf89df6d411a06ed))
* **logs:** unify Ops and Sudo into one activity feed ([6398372](https://github.com/AngerHuman/Muzzle/commit/639837202beffa6db19cb925b749dbd8fb8ba136))
* **navigator:** add pure redacted-snapshot compaction engine (full/compact/interactive) ([17cf21a](https://github.com/AngerHuman/Muzzle/commit/17cf21ae1ee6ed57a1e1490017ca051a0255d886))
* **navigator:** inline screenshot pipeline for navigate/act (0.9.3) ([7f7dfd5](https://github.com/AngerHuman/Muzzle/commit/7f7dfd5899dcaf8e37e17f91fa4ae52572b972f7))
* **navigator:** wire snapshot mode/maxDepth/snapshotMode through the capture pipeline and control API ([2afba41](https://github.com/AngerHuman/Muzzle/commit/2afba41d5517928bbe949a68f96a1ccf69f0963d))
* **ops:** add unified operations table, wire ops, and MCP wait/cancel tools ([5b3342f](https://github.com/AngerHuman/Muzzle/commit/5b3342fd30a7b4984a2cf0728489f610e84aecfa))
* **ops:** add unified operations table, wire ops, and MCP wait/cancel tools ([1688d1c](https://github.com/AngerHuman/Muzzle/commit/1688d1cb1284f3b038d869eff5989173a6499cca))
* persistent browser sessions Phase 1 (0.8.0) ([5ebf19f](https://github.com/AngerHuman/Muzzle/commit/5ebf19f4b3c293fd948d24590c6133bad92583e5))
* **protocol:** add autoScreenshot and includeScreenshot to the shared browser DTOs (0.9.3) ([1242dd5](https://github.com/AngerHuman/Muzzle/commit/1242dd53112d7b889e2b2194145ec23c2d093ce3))
* **protocol:** add shared browser_snapshot mode/maxDepth DTOs and snapshotMode companion rule ([dd8a708](https://github.com/AngerHuman/Muzzle/commit/dd8a70812ba66c92f0505593c7fa20e77aba1bca))
* release 0.9.2 compact interactive-only snapshot mode ([a3785e6](https://github.com/AngerHuman/Muzzle/commit/a3785e6bd436616d5889855f58fca411609b6340))
* release 0.9.3 seamless visual feedback ([dd50c64](https://github.com/AngerHuman/Muzzle/commit/dd50c642085b13ab5231f6cac7b966bed2650ea0))
* **server:** Hub config, forwarding and act URL-policy re-check for inline screenshots (0.9.3) ([8170eae](https://github.com/AngerHuman/Muzzle/commit/8170eaee5fa3d98b0d7b55a9c5a36a211e8b7df5))
* speed up browser iterations and add batched browser actions ([2abc35b](https://github.com/AngerHuman/Muzzle/commit/2abc35bfaf64290d3c87d1fb5006680ef9301142))
* speed up browser iterations and add batched browser actions ([d2c67d7](https://github.com/AngerHuman/Muzzle/commit/d2c67d7cd63b70c68c75f726001d49cc27c26d2d))
* **sudo:** download execd over mTLS without a user token ([c34fd76](https://github.com/AngerHuman/Muzzle/commit/c34fd76bf5fb4cdf96636d91d2e146c53160e8bb))
* **sudo:** download execd over mTLS without a user token ([d7a0d69](https://github.com/AngerHuman/Muzzle/commit/d7a0d6982618065846f05aae1377f8a6b1571ded))
* support external provider secrets in browser.fill_secret ([e2e6c17](https://github.com/AngerHuman/Muzzle/commit/e2e6c1783c94f213596e12da5ae058292b30d526))
* **update:** add fleet self-update for per-exclave muzzle-mcp ([a8fdb7f](https://github.com/AngerHuman/Muzzle/commit/a8fdb7f35c86121e49bffd47cf99a92987d341b8))
* **update:** fleet self-update for per-exclave muzzle-mcp ([9ef2022](https://github.com/AngerHuman/Muzzle/commit/9ef202257873f0ffd698c352b940263d1e41841f))
* **versioning:** add product SemVer and release pipeline ([c3394cc](https://github.com/AngerHuman/Muzzle/commit/c3394ccea50affe9115ff4c1689991b87e6afae2))
* **versioning:** product SemVer and release pipeline ([d79b306](https://github.com/AngerHuman/Muzzle/commit/d79b306f4e053df11ecd33ecd852e982829da3c8))
* **web:** add approval queue, live notifications, and policy toggles ([9d4dce7](https://github.com/AngerHuman/Muzzle/commit/9d4dce72d56c6fb0e7b968172e9ed367fe528e1c))
* **web:** add approval queue, live notifications, and policy toggles ([213092f](https://github.com/AngerHuman/Muzzle/commit/213092f47cecd290941315a94cb9f08f739f27ca))
* **web:** polish Hub UI and add a light theme ([b396d43](https://github.com/AngerHuman/Muzzle/commit/b396d439f8f9f0c53df8d4394021e23d0cdade8e))
* **web:** polish Hub UI and add a light theme ([b6933ce](https://github.com/AngerHuman/Muzzle/commit/b6933ce9eb59655c978c32118cbac23f11a9b0d0))


### Bug Fixes

* 0.9.8 small fixes — versioning docs, HTTP status texts, web behavioral tests ([0791e9d](https://github.com/AngerHuman/Muzzle/commit/0791e9dbc6b37c6509d4bd2d5c9378f187cafe1c))
* accept cancel reason string in execd strict DTO ([47413e9](https://github.com/AngerHuman/Muzzle/commit/47413e9c39da60aa06d00972c7b40b92d3297942))
* add artifact Range, Web UI relay and opt-in video recording (streaming Phase 1) ([96652c9](https://github.com/AngerHuman/Muzzle/commit/96652c940d5e8c00800123c546848de950719e9b))
* add browser_act click_at coordinate fallback for challenge widgets ([c956b5d](https://github.com/AngerHuman/Muzzle/commit/c956b5dc56e04ac0f81e16a4e7da7d907721d6f6))
* add browser_act click_at coordinate fallback for challenge widgets ([063d906](https://github.com/AngerHuman/Muzzle/commit/063d906ea9e4af1315deffb7a6b0c5fa7448e4c1))
* address navigator download review findings ([085328f](https://github.com/AngerHuman/Muzzle/commit/085328f30dc91c00be4a03da82ee66cc944f2452))
* address round-5 browser hardening findings ([a128152](https://github.com/AngerHuman/Muzzle/commit/a128152cc2247143029a88818419f1b7b1c214a0))
* address round-5 browser hardening findings ([d99db9c](https://github.com/AngerHuman/Muzzle/commit/d99db9c118f53b3cca32274253115b702e9b6fa1))
* Antigravity security review MUST-FIX items for screenshot disclosure ([6b70372](https://github.com/AngerHuman/Muzzle/commit/6b70372593c23fdf8bac3eee6d9790cc54ad304e))
* **approvals:** apply PR2 review blockers and should-fix items ([d2b99ca](https://github.com/AngerHuman/Muzzle/commit/d2b99cadc4dd25869a8f2a51994d7fc7c64a0ef3))
* artifact Range, Web UI relay and opt-in video recording (streaming Phase 1) ([772e0cd](https://github.com/AngerHuman/Muzzle/commit/772e0cd951f591a242c203fe21ebf6ccca192541))
* **bench:** move compact snapshot benchmark out of coverage product tree ([34498f7](https://github.com/AngerHuman/Muzzle/commit/34498f7f20f2359d7f8fade453f8008decf10ccc))
* browser error-code/client/protocol findings from 0.7.14 testing ([19e744d](https://github.com/AngerHuman/Muzzle/commit/19e744d090cefa77d77e4d50ada9af2297b7707b))
* **browser:** add drag action to browser_act and a separate browser.reload op (0.9.19) ([bcf7b01](https://github.com/AngerHuman/Muzzle/commit/bcf7b014e585d3d4ed3320576c81c6a19d1738b5))
* **browser:** add drag action to browser_act and a separate browser.reload op (0.9.19) ([24da54e](https://github.com/AngerHuman/Muzzle/commit/24da54e1e69638c4bf59a6fbbd7e355b7bd35bf1))
* **browser:** add opt-in diff snapshot mode with per-session baseline and compact fallback ([fd690ad](https://github.com/AngerHuman/Muzzle/commit/fd690ad89ab3a7f81fe26765a80c9d564543d7bb))
* **browser:** apply PR3 review should-fix items and nits ([b551a5c](https://github.com/AngerHuman/Muzzle/commit/b551a5c8f6c563d5add3bc1db178620e992bfb06))
* **browser:** bound probe stages by one absolute deadline, harden worker teardown and logging ([19be31b](https://github.com/AngerHuman/Muzzle/commit/19be31b9f7f10ca9c6b36bd6985281fa0c9d6a71))
* **browser:** clarify session-cap rate_limited errors ([16e5d57](https://github.com/AngerHuman/Muzzle/commit/16e5d57578f16d1399fcbda50474448bd0f9fed8))
* **browser:** clarify session-cap rate_limited errors (0.9.8) ([d6bfdad](https://github.com/AngerHuman/Muzzle/commit/d6bfdada13cf822394d9d4c98a5fb56276a6ef58))
* **browser:** gate new opens on periodic navigator health probe ([d5b6e11](https://github.com/AngerHuman/Muzzle/commit/d5b6e1100b96dda991b05c8ce2c99c0d935115f5))
* **browser:** gate opens on navigator health and document close policy (F06) ([0920d30](https://github.com/AngerHuman/Muzzle/commit/0920d301fb89b350802f8bb2fac7a73a68753947))
* **browser:** log safe snapshot, screenshot and batch telemetry in ops_log ([fba1ffa](https://github.com/AngerHuman/Muzzle/commit/fba1ffa86b814b7ca343ec3955192f90b00f9496))
* **browser:** log safe snapshot, screenshot and batch telemetry in ops_log ([1ad5148](https://github.com/AngerHuman/Muzzle/commit/1ad5148d0a7fb7a82a3806d8f9c743b7677b0117))
* **browser:** raise default session caps to 2/exclave, 3/global, 8g limit ([a581636](https://github.com/AngerHuman/Muzzle/commit/a58163632d9f1019ca3d89d49c99aa3bd9208d4c))
* **browser:** raise session caps to 2/3/8g, factual close wording and profile_in_use recovery ([248c776](https://github.com/AngerHuman/Muzzle/commit/248c7767d52b9adb1b94df7e1d2f3835ea8f16f4))
* **browser:** resolve egress locale/timezone per session (exclave worker + fallback notice) ([488f298](https://github.com/AngerHuman/Muzzle/commit/488f298f4a81652b2f78e08887cd67009e213715))
* **browser:** resolve egress locale/timezone per session (exclave worker + fallback notice) ([d49a330](https://github.com/AngerHuman/Muzzle/commit/d49a3308c1e362bc0cec15ec3c3727c2e30aeffd))
* **browser:** return caller-owned sessionId on profile_in_use ([8a772f0](https://github.com/AngerHuman/Muzzle/commit/8a772f04f00cdb6bf5bfc96194fa08077d4d2d6b))
* **ci:** align contract bench and console e2e with 0.10.5 banner and strict-CSRF contracts ([86021bc](https://github.com/AngerHuman/Muzzle/commit/86021bc4add817cbd79b94f8d978e26907a945f2))
* **ci:** probe e2e-root capabilities on hosted systemd VM ([42cd0a0](https://github.com/AngerHuman/Muzzle/commit/42cd0a0cfe42860bb618bf68bed228757c4c6c79))
* **ci:** repair control-api lint error and docker smoke env for 0.10.5 startup defaults ([4965948](https://github.com/AngerHuman/Muzzle/commit/4965948eb2f92b18e9b09b5791794db718a4eddf))
* classify Firefox NET_ERROR_RESPONSE and pass navigate httpStatus ([b7da3da](https://github.com/AngerHuman/Muzzle/commit/b7da3daf1a7ad2c6b9d171d4549aef971eaae86d))
* classify Firefox NET_ERROR_RESPONSE and pass navigate httpStatus ([ef40ab5](https://github.com/AngerHuman/Muzzle/commit/ef40ab5fe4a5a7f51e459364ea56bfaf1ea3ea7e))
* clean up navigator followups (HTTP proxy, body reader, insecure gates) ([239ccb4](https://github.com/AngerHuman/Muzzle/commit/239ccb474fff8edd26ee035750e9d47b3896f0c0))
* clean up navigator followups (HTTP proxy, body reader, insecure gates) ([3125665](https://github.com/AngerHuman/Muzzle/commit/312566511191706e7d5c8973694eb8e7254d853c))
* **client,docs:** tool descriptions and docs for the 0.9.15 budget behavior ([5007070](https://github.com/AngerHuman/Muzzle/commit/50070707ff5a878d04af9d754e0993eec261201e))
* **client:** bound id-less MCP calls and harden protocol edges ([3f41ede](https://github.com/AngerHuman/Muzzle/commit/3f41ede57b5a6a82c9920dea21aafd14f5c15c7d))
* **client:** browser_snapshot defaults to compact mode at the MCP tool layer ([7a6bc8c](https://github.com/AngerHuman/Muzzle/commit/7a6bc8c955aec21740f14f1581da23f33991831e))
* **client:** confine browser_download_save to safe download root ([1f93418](https://github.com/AngerHuman/Muzzle/commit/1f934186fded6154df43c59f8949a5157ca6bf9b))
* **client:** default browser_act includeSnapshot to true with compact mode ([f7491be](https://github.com/AngerHuman/Muzzle/commit/f7491bea0ef23343c725c172bde8012948a76d15))
* **client:** guard mixed-version Hub upgrade order and document Hub-first deployment ([c3744eb](https://github.com/AngerHuman/Muzzle/commit/c3744ebdc195a3e87ff7f20e6bec64fc99cbef63))
* **client:** make self-update staging and recovery crash-safe ([207e9c7](https://github.com/AngerHuman/Muzzle/commit/207e9c78dc362e2a56f96a9bfba08e65a88ad2ed))
* **client:** per-method deadlines, late-answer handling and retry contract in TcpApi (F05) ([48b3b7f](https://github.com/AngerHuman/Muzzle/commit/48b3b7f80379716eae5cbcbc3b6e26eee42d5874))
* **client:** replace imperative close wording with factual session lifecycle ([f04aab2](https://github.com/AngerHuman/Muzzle/commit/f04aab2c75a5a05f8539792757df62c09f23a0d8))
* **client:** trim agent tool descriptions, clarify snapshot workflow, and imply snapshot from snapshotMode ([3562989](https://github.com/AngerHuman/Muzzle/commit/3562989d1bd3f613c6cb1ce2ac5e687c098246fb))
* **client:** trim agent tool descriptions, clarify snapshot workflow, imply snapshot from snapshotMode (0.9.7) ([139d09d](https://github.com/AngerHuman/Muzzle/commit/139d09d1a58c75250fa1f084d78fc5b8ebf32761))
* close high-priority audit findings (DTOs, REST docs, browser errors) ([0448235](https://github.com/AngerHuman/Muzzle/commit/044823579137fe1cb07cae4b02b5f1a6046a3beb))
* close high-priority audit findings for descriptors, tool validation, REST docs and browser errors ([f533214](https://github.com/AngerHuman/Muzzle/commit/f533214f0d67208d75ac3b7cd5bf9152af23dab5))
* close navigator final-review blockers ([8d4b29f](https://github.com/AngerHuman/Muzzle/commit/8d4b29fdbe71803b44fbe96c464bd8b535d6d2b3))
* close navigator review blockers ([6a899b1](https://github.com/AngerHuman/Muzzle/commit/6a899b1b18e0fd40f1a4cfbfe2475a83ef47e8fe))
* close Navigator round-2 findings and typing/popup regressions ([29ca7d8](https://github.com/AngerHuman/Muzzle/commit/29ca7d890ae98f135a71b3441d30f00a17792a91))
* close round-3 browser findings for 0.7.17 ([419f1fa](https://github.com/AngerHuman/Muzzle/commit/419f1fa4d8bf720d5504649fd729a93d71290ec0))
* **compose:** address PR4 review — env isolation, hardening asserts, remove tautologies ([d145a3a](https://github.com/AngerHuman/Muzzle/commit/d145a3ac87bac3968527f6667d6e4d954a99d8b0))
* **console:** add headless-Chromium console Sudo gate smoke with CI coverage ([e755719](https://github.com/AngerHuman/Muzzle/commit/e755719e4a68d265fa7a26f5dafe84053e808d20))
* **console:** make Exclaves heading selector exact in console smoke ([6469b5d](https://github.com/AngerHuman/Muzzle/commit/6469b5dbd19067a4375e551063d323473bb18352))
* consolidate SSOT contracts, error catalogs and shared helpers ([a977615](https://github.com/AngerHuman/Muzzle/commit/a977615a5d2522a59c940f8e274c80db0d38d39f))
* consolidate SSOT contracts, error catalogs and shared helpers ([90c55f9](https://github.com/AngerHuman/Muzzle/commit/90c55f9391a4b8f4f8994bbb356f511baa309a05))
* **db:** make migrations non-destructive and persist build metadata ([945dc9a](https://github.com/AngerHuman/Muzzle/commit/945dc9ac02fccd04de497ffcf2182eeb6cee2bf6))
* disable COOP in Camoucat so Turnstile checkbox clicks register ([31226cb](https://github.com/AngerHuman/Muzzle/commit/31226cb6b1afbb2c5c086b414208454dc3cc5ecb))
* disable COOP in Camoucat so Turnstile checkbox clicks register ([eff709c](https://github.com/AngerHuman/Muzzle/commit/eff709cd45e11ba6c0af2d07bd5e70ec26377ff1))
* **docs:** make current-version claims in versioning.md version-agnostic ([edd5d12](https://github.com/AngerHuman/Muzzle/commit/edd5d12caa269b66206c09ecaf0a3e3667b5740f))
* **e2e:** copy grant-file.ts into browser e2e image ([be68c69](https://github.com/AngerHuman/Muzzle/commit/be68c699cc10f1160321f3558698cc97fc4a1ef4))
* **e2e:** copy grant-file.ts into the browser e2e image ([b36918e](https://github.com/AngerHuman/Muzzle/commit/b36918e629e44cf18972f5b565bf6476e7906abc))
* **e2e:** retry 0.9.3 autoScreenshot navigate on structured too_large omission ([d36c800](https://github.com/AngerHuman/Muzzle/commit/d36c800bf8ee698fb13b1dcf364894b139517990))
* **e2e:** socket-scoped pkill teardown (F90), root-run evidence (F89), privileged CI ([332b4ce](https://github.com/AngerHuman/Muzzle/commit/332b4ce20d1fe02385d608ca612ad6416f576cb3))
* **e2e:** use interactive snapshot ref before navigation ([ded187f](https://github.com/AngerHuman/Muzzle/commit/ded187f56a7402bddac12d617304d3ef2796b6cd))
* **e2e:** use interactive-snapshot ref before navigation in snapshot modes test ([ebfc9ff](https://github.com/AngerHuman/Muzzle/commit/ebfc9ffabe19638d87d437592c6f0f43e5c86df9))
* **egress:** derive EgressManager pool counts from canonical registry ([f89b220](https://github.com/AngerHuman/Muzzle/commit/f89b22015736a6b64ab07efb95dbb34f922291a2))
* **egress:** derive EgressManager pool counts from canonical registry ([999c289](https://github.com/AngerHuman/Muzzle/commit/999c289554c06ba2952a627b648e9b8148d5d8b3))
* enable navigator challenge self-click with humanize and safe snapshots ([3487bd4](https://github.com/AngerHuman/Muzzle/commit/3487bd4b82ba0345ce875420690691e7a289c108))
* enable navigator challenge self-click with humanize and safe snapshots ([d1ad352](https://github.com/AngerHuman/Muzzle/commit/d1ad35279ec2c198e98576b9e0b178e571c24230))
* enforce EGRESS_ALLOWED_PORTS at grant boundaries (SSOT F03) ([35715d1](https://github.com/AngerHuman/Muzzle/commit/35715d17c96a02a92a34c17fcdcc48b6a00b347c))
* enforce EGRESS_ALLOWED_PORTS at grant boundaries (SSOT F03) ([a2bf3aa](https://github.com/AngerHuman/Muzzle/commit/a2bf3aa800118f122487dec0e712ef03b46ebac5))
* **execd:** close hash-to-exec TOCTOU and own attempt lifecycle ([67563c3](https://github.com/AngerHuman/Muzzle/commit/67563c38bd78cca6681b8eb2b46928849489608b))
* **execd:** harden shim path and download token validation ([423b4b7](https://github.com/AngerHuman/Muzzle/commit/423b4b7dc119ea5886e898994605c7fd932eb0f7))
* **execd:** harden shim validation and shutdown handling ([846c770](https://github.com/AngerHuman/Muzzle/commit/846c77059c9f51c336f13a454faa8df1ce2a54af))
* **execd:** keep cancelled classification over late timeout ([cabdc0f](https://github.com/AngerHuman/Muzzle/commit/cabdc0f01c8f8604c88a4c7c946745e594a5b4d4))
* **execd:** strengthen and deduplicate lifecycle tests ([943b4ee](https://github.com/AngerHuman/Muzzle/commit/943b4ee82ced8890735a3d93d84c40a5fc7f2f98))
* **execd:** tighten lifecycle invariants after review ([d5e6d73](https://github.com/AngerHuman/Muzzle/commit/d5e6d73c6eaaf0fb9dc305c2f503500cee384d66))
* final review nits and CI smoke/e2e expectations ([01907a6](https://github.com/AngerHuman/Muzzle/commit/01907a6006fbc0a22af9fbff00d17343b4053928))
* handle empty-body HTTP error pages and hidden checkbox clicks ([8b652cd](https://github.com/AngerHuman/Muzzle/commit/8b652cdc5c94b0f0aad75de13d3c3473d94aac8f))
* handle empty-body HTTP error pages and hidden checkbox clicks ([6139f94](https://github.com/AngerHuman/Muzzle/commit/6139f94535e206fea49f60099e5a3ff361307e0e))
* harden navigator browser runtime and fill_secret policy ([7d4ce73](https://github.com/AngerHuman/Muzzle/commit/7d4ce73d444978938a44f2c565be523819392978))
* harden navigator isolation and session lifecycle ([1e0a915](https://github.com/AngerHuman/Muzzle/commit/1e0a9159629a76f1fbfe5401a0d71ae7f36da62e))
* harden navigator per-stream TLS egress ([f09e90d](https://github.com/AngerHuman/Muzzle/commit/f09e90da02e51b00ff1b5b8a68d5397c358b300f))
* harden Navigator snapshots, fill secret, reveal scan and session handling ([d9964c8](https://github.com/AngerHuman/Muzzle/commit/d9964c82a64318b300559a91b23ada74ef3d23e8))
* harden persistent browser profiles against round-4 findings ([cfaa126](https://github.com/AngerHuman/Muzzle/commit/cfaa126f80476c67ddaa3835e77a8018925b2076))
* harden persistent browser profiles against round-4 findings ([061e306](https://github.com/AngerHuman/Muzzle/commit/061e30698e4aff23ef23fe9f9496be8bd7dac27e))
* **hub:** 0.10.6 wire, admission and cancellation hardening ([6f7b40e](https://github.com/AngerHuman/Muzzle/commit/6f7b40e049a6f7244709577f462d4c1eab0fb87c))
* **hub:** centralize frame-budget replies and bound admin websocket delivery ([b3a4820](https://github.com/AngerHuman/Muzzle/commit/b3a48201c062259d4e47ff88664a9a93117bebcc))
* **hub:** close admin websocket channels on session revocation ([0246db5](https://github.com/AngerHuman/Muzzle/commit/0246db57fb14134a15e82a27e1474687644aa2c8))
* **hub:** enforce per-invocation opId ownership and deadlines ([f1e1afc](https://github.com/AngerHuman/Muzzle/commit/f1e1afc8b995b204b51b17a00ed523d8f605362c))
* **hub:** enforce per-method op deadlines with cancellation in ports-v2 (F05) ([7933762](https://github.com/AngerHuman/Muzzle/commit/79337621a522878938703bdc6b728ab4fa232aa6))
* **hub:** make session admission atomic and report op crashes ([42fa7d8](https://github.com/AngerHuman/Muzzle/commit/42fa7d80f5962ffe90e30b9cd843fdedd4f3ccda))
* **hub:** order op_timeout send/mute before abort; clear stale mute on opId reuse (F05 review nits) ([62a8e3c](https://github.com/AngerHuman/Muzzle/commit/62a8e3c6d5b2bad12e8ca7dd67b0c5f707250d0f))
* **hub:** splice cancelled queued ops and index tunnels only on accept ([a26ea7b](https://github.com/AngerHuman/Muzzle/commit/a26ea7bc8bf98cac2936c6d69d87b5953ac82ce2))
* launch navigator browser headed on a per-session virtual display ([864245a](https://github.com/AngerHuman/Muzzle/commit/864245a8dd9aeea31aba1e5bc59eb8baede8b849))
* launch navigator browser headed on a per-session virtual display ([2707f3a](https://github.com/AngerHuman/Muzzle/commit/2707f3afcc28a8f7ed073843ba72b087a438d199))
* **logs:** tag harness and test traffic on ops_log via traffic_tag ([05dfb99](https://github.com/AngerHuman/Muzzle/commit/05dfb9952261ebec4abe12c59cf3347f115f435f))
* **logs:** tag harness and test traffic on ops_log via traffic_tag ([75c9763](https://github.com/AngerHuman/Muzzle/commit/75c97632d75cc8e174bc9d38934a87dfc0c89d0b))
* make Hub admission/attestation transactional (SSOT F01) ([29cfd17](https://github.com/AngerHuman/Muzzle/commit/29cfd17576d04a1adba6b2df9fce0acc3589dbcd))
* make Hub admission/attestation transactional (SSOT F01) ([bd43703](https://github.com/AngerHuman/Muzzle/commit/bd437032331501e53c249ce4c1a56174db6932d0))
* mask screenshots by default and block on password reveal ([6a70084](https://github.com/AngerHuman/Muzzle/commit/6a700843958467717deea733d78a5c058a8fad71))
* mask screenshots by default and block on password reveal ([57df40b](https://github.com/AngerHuman/Muzzle/commit/57df40b74d3f4e24ff9d5c8d938dae6817079cb6))
* MCP tool errors as isError results + Hermes-safe browser error texts ([c672eea](https://github.com/AngerHuman/Muzzle/commit/c672eeaeb53c1138890ead403f6a9455c82b1a1b))
* Navigator findings from 0.7.14 browser MCP testing ([487d123](https://github.com/AngerHuman/Muzzle/commit/487d123cdd6487bdaa63f54e0dcfdf71ece599fe))
* Navigator round-2 findings + typing/popup regressions ([f6e03c1](https://github.com/AngerHuman/Muzzle/commit/f6e03c18987ed3232bd065a7a77bcf40f634f108))
* **navigator:** actionable hint in the pass-3 snapshot truncation footer ([7d89e60](https://github.com/AngerHuman/Muzzle/commit/7d89e606e36961ea379f494f32dd9044b1071f2d))
* **navigator:** add profile_unrestorable diagnostics and commit-time meta validation (R09) ([6a88f9f](https://github.com/AngerHuman/Muzzle/commit/6a88f9f961718adbb3b51d34a97372ac74f74cdf))
* **navigator:** add R09 profile_unrestorable diagnostics and commit-time meta validation ([47cda7a](https://github.com/AngerHuman/Muzzle/commit/47cda7a210199fc9c49c019db3789e5c0238a68c))
* **navigator:** bound the included snapshot with the overall snapshot timeout ([f5c3d1c](https://github.com/AngerHuman/Muzzle/commit/f5c3d1c63b4a29d9797cfe5bb86e6b9ce149b49e))
* **navigator:** budget-aware compact snapshots and per-direction wire limits ([5dfd1fa](https://github.com/AngerHuman/Muzzle/commit/5dfd1fa72a719075ecaee24034d946416babb5c5))
* **navigator:** budget-aware snapshot compact with maxBytes pass ladder ([3814630](https://github.com/AngerHuman/Muzzle/commit/38146306f0534654d1df168b1fb4e9809988b9c8))
* **navigator:** close reveal and fill-origin trust-boundary siblings ([13cc4ec](https://github.com/AngerHuman/Muzzle/commit/13cc4ecd26b712d7a8085af7dfaaa81739c13485))
* **navigator:** derive egress ingress connection counts from canonical registry ([3d9516f](https://github.com/AngerHuman/Muzzle/commit/3d9516f707e041c3887bb0e9c5f330019673edba))
* **navigator:** derive egress ingress connection counts from canonical registry ([9df7803](https://github.com/AngerHuman/Muzzle/commit/9df780337ba3a306fb3c2b200d075fd760bf42c6))
* **navigator:** fail closed on structured errors after 4xx attachment capture ([2d14abf](https://github.com/AngerHuman/Muzzle/commit/2d14abfca0ff5c2fe18e78ef118e41740c7e4284))
* **navigator:** fail fast on stale/missing act refs with act_target_unresolvable ([0c3a8f7](https://github.com/AngerHuman/Muzzle/commit/0c3a8f7c070e48f0eca8c41316686004b58200ec))
* **navigator:** flush active pages to about:blank before persistent profile save ([f9a440c](https://github.com/AngerHuman/Muzzle/commit/f9a440cde3bbae69cdcd8221a8e26cb5fd6ea33f))
* **navigator:** flush active pages to about:blank before persistent profile save ([c3c2434](https://github.com/AngerHuman/Muzzle/commit/c3c2434335097b7af48a15f9f528159bbd3129ac))
* **navigator:** fuse snapshot cycle pre-capture evaluate and fast-path clean pages ([439cbd8](https://github.com/AngerHuman/Muzzle/commit/439cbd8f1eb651e903a4eeb1cb571f79fe85d07a))
* **navigator:** fuse snapshot cycle, add opt-in diff snapshots and default browser_act includeSnapshot (0.9.21) ([c60bb39](https://github.com/AngerHuman/Muzzle/commit/c60bb397de82066bfaa24623585bf2e33059507e))
* **navigator:** harden static paths, uninstall and egress identity opt-in ([0838c6e](https://github.com/AngerHuman/Muzzle/commit/0838c6ece3f1e6aea4ccf140fac0dba77375456b))
* **navigator:** log mode and delivery in snapshot.compacted_to_budget ([80b51ba](https://github.com/AngerHuman/Muzzle/commit/80b51ba1e251d9accbc8ce5fc266c00f712ed252))
* **navigator:** move injected-password lifecycle out of page main world ([ca560a0](https://github.com/AngerHuman/Muzzle/commit/ca560a0a71d883ee4563c5ce6fc951b2e6ad0dbc))
* **navigator:** require wall shape for challenge vendor matches ([49060c6](https://github.com/AngerHuman/Muzzle/commit/49060c65beabeca6c607efce7847f54024b2ada9))
* **navigator:** return HTTP status for 4xx attachment navigations ([bbb14cc](https://github.com/AngerHuman/Muzzle/commit/bbb14cc72b93466349ee2bf361318ae0d9f2d304))
* **navigator:** short-circuit the inline capture when the wire budget is exhausted (review finding) ([3a57f00](https://github.com/AngerHuman/Muzzle/commit/3a57f00cde5204b8706cd021ad557b4acd88b257))
* **navigator:** wire session snapshot budgets, telemetry, 96 KiB inline screenshots ([95726e7](https://github.com/AngerHuman/Muzzle/commit/95726e79e43c9e745bcadcf07dda46f4c0376bc1))
* **ops:** apply 0.10 post-release review follow-ups ([45aab52](https://github.com/AngerHuman/Muzzle/commit/45aab5254bb9383c04eb8d845d369c5adfec4e5c))
* **ops:** apply PR1 review should-fix items and close test gaps ([e2c5520](https://github.com/AngerHuman/Muzzle/commit/e2c5520af6f3f34810c8abee6d21782f5d16174c))
* **ops:** clarify missed approval claim expiry UX and document 60s claim TTL decision ([48937c4](https://github.com/AngerHuman/Muzzle/commit/48937c45fb78680a506e7823c3b5c0ad281756fe))
* preserve browser error codes and harden client/protocol edge cases ([46ae6a1](https://github.com/AngerHuman/Muzzle/commit/46ae6a128d5e316525d996a6d8d62ccfc516367b))
* **protocol:** RFC 5987-encode non-ASCII download filenames (0.9.7) ([c094c85](https://github.com/AngerHuman/Muzzle/commit/c094c852af7160baa67434fa1c608a9f311905e7))
* **protocol:** RFC 5987-encode non-ASCII download filenames in Content-Disposition ([c437287](https://github.com/AngerHuman/Muzzle/commit/c43728767924dc9a93dcabed57673d9702ddd07a))
* **protocol:** share the source-config env name rule via @muzzle/protocol ([a1b0f18](https://github.com/AngerHuman/Muzzle/commit/a1b0f183d19fe64747fccfa3595e72b473be751f))
* reject unknown keys on policy-bearing DTOs (SSOT F02) ([6fbd4d3](https://github.com/AngerHuman/Muzzle/commit/6fbd4d3372ef1be34d8ebf50161a29de5bcd645d))
* reject unknown keys on policy-bearing DTOs (SSOT F02) ([47068e5](https://github.com/AngerHuman/Muzzle/commit/47068e56ac0c4c816c40936e1de044845c307ce7))
* release 0.9.1 stale-ref fail-fast + included snapshot timeout ([e79329d](https://github.com/AngerHuman/Muzzle/commit/e79329ddb3cb02add273761441405ee4e95ad38c))
* release 0.9.5 challenge detector vendor false-positive ([3f2ce75](https://github.com/AngerHuman/Muzzle/commit/3f2ce75bcb34fb2e4c43bcd44d40172de676198b))
* release 0.9.6 4xx attachment navigate HTTP status ([7c381d9](https://github.com/AngerHuman/Muzzle/commit/7c381d9d6678c4f01ac2e73934d82456d50bf3ce))
* **release:** restore pre-major versioning policy ([b5ecec7](https://github.com/AngerHuman/Muzzle/commit/b5ecec785e94d1a187d038c896a31e3f2e271722))
* remove browser allowlist and env duplication ([46a9d51](https://github.com/AngerHuman/Muzzle/commit/46a9d5163be7743004687139300d9c655241722d))
* remove browser allowlist and env duplication ([5303026](https://github.com/AngerHuman/Muzzle/commit/53030264146d4078d85f2b29ab150f3425b3dbcc))
* return MCP tool failures as isError results and avoid transport marker texts ([80afcd1](https://github.com/AngerHuman/Muzzle/commit/80afcd1f5287268d87841d90934581c61f76e6c1))
* round-3 browser findings for 0.7.17 ([5526068](https://github.com/AngerHuman/Muzzle/commit/552606887e4634fb413ba3c4eb45a866a7f09682))
* **security:** 0.10.4 audit wave A (T26a/T9a/T1/T19a/T12a/T8) ([4b5c8df](https://github.com/AngerHuman/Muzzle/commit/4b5c8dff0c9fff1f77cade426cdd7101a21f608c))
* **security:** 0.10.5 edge, auth, migrations, updater hardening ([7ad4e7c](https://github.com/AngerHuman/Muzzle/commit/7ad4e7c345c0c674c6fc68d461b7a37cf52c5f1d))
* **security:** address review follow-ups on jti decorator order and prerelease comparison ([20b9689](https://github.com/AngerHuman/Muzzle/commit/20b9689e40b6a016a736f13cefb5ce9f8a3bfe94))
* **security:** close targeted local secret, execd and ops vulnerabilities ([1b4474c](https://github.com/AngerHuman/Muzzle/commit/1b4474c513ad266dfe3d51b1a483ac44b82a5177))
* **security:** harden DB/artifact permissions and build environment ([32e661b](https://github.com/AngerHuman/Muzzle/commit/32e661be78fc8bc9ddf8c004921d4eaa21ad0e31))
* send Bitwarden client version header to Vaultwarden 1.38 ([b9d067b](https://github.com/AngerHuman/Muzzle/commit/b9d067b7596ce53c2d6c577aac095ca6ae1a7ed8))
* send Bitwarden client version header to Vaultwarden 1.38 ([816d6d9](https://github.com/AngerHuman/Muzzle/commit/816d6d9ce9bfac40fcabcc3b1382cb42c8d2eda6))
* **server:** add unified HTTP edge pipeline and strict cookie auth guards ([0ce5a71](https://github.com/AngerHuman/Muzzle/commit/0ce5a71f0b1863bfc17393a9b98ef6d5bcde21cf))
* **server:** audit browser.act and browser.snapshot metadata-only ([9763a0a](https://github.com/AngerHuman/Muzzle/commit/9763a0a267856f15af63fa4addd181833cbbbfbf))
* **server:** audit browser.act and browser.snapshot metadata-only (0.9.7) ([a534aa0](https://github.com/AngerHuman/Muzzle/commit/a534aa09181fcc9e8afb43449bd97422d3a9e03f))
* **server:** harden act/snapshot audit param sanitization ([fef4169](https://github.com/AngerHuman/Muzzle/commit/fef4169fe52572fe630ef6b547d159c27a09d481))
* **server:** re-check the act URL policy whenever the result carries a URL (review finding) ([243f8c6](https://github.com/AngerHuman/Muzzle/commit/243f8c6de164c9da71bf44d73d9ca49f0fcc534c))
* **server:** refuse databases stamped with a newer schema version ([013ce75](https://github.com/AngerHuman/Muzzle/commit/013ce750208b5dd4ce0207b1eceb90a78a639a87))
* **server:** separate and bound rate limit domains ([2d1aee8](https://github.com/AngerHuman/Muzzle/commit/2d1aee8efc3568d57515b8ae79e02a52b05047ee))
* **server:** stamp x-request-id on raw responses and document 0.10.5 upgrade notes ([cb15a29](https://github.com/AngerHuman/Muzzle/commit/cb15a29aac09cc6098030b306748ce6316a4e5bf))
* **snapshot:** default standalone snapshot to compact, actionable truncation hint and telemetry mode ([b9147b3](https://github.com/AngerHuman/Muzzle/commit/b9147b36770988adefc7a274d34c2bb0ccc1d8b0))
* **sources:** fail closed when redacting no_driver config ([8f7e4c7](https://github.com/AngerHuman/Muzzle/commit/8f7e4c7dfc65925e4fc0815aa2382a8e47c8c985))
* **sources:** fail closed when redacting no_driver config (0.9.8) ([93492cf](https://github.com/AngerHuman/Muzzle/commit/93492cfdcd36e872effd6bfc29d84b1770352233))
* **sudo-gate:** parse every sudoers form that grants the agent user ([f6ba0e9](https://github.com/AngerHuman/Muzzle/commit/f6ba0e98204949ddab646c6e29078f367091393e))
* **sudo-gate:** reuse a current executor and probe as the agent uid ([26b2f5e](https://github.com/AngerHuman/Muzzle/commit/26b2f5e542a7178c2f9f0ca54cd842433f85c33f))
* **sudo-gate:** reuse a current executor and probe as the agent uid ([0baca9f](https://github.com/AngerHuman/Muzzle/commit/0baca9f58a8b6e9d93e32f399ce56c325a50f3e2))
* **sudo-gate:** strip inline sudoers comments and keep ! runs after commas ([d5eac78](https://github.com/AngerHuman/Muzzle/commit/d5eac78bd4f848acf3a752c255787393d6a29883))
* **sudo:** complete v2 test-model evidence, property suites, web migration and privileged root CI ([dce7603](https://github.com/AngerHuman/Muzzle/commit/dce7603c749a9a8403dffb8633a5e8dbcc4b6e79))
* **sudo:** finish Sudo v2 — schema downgrade guard and console Sudo gate browser smoke (0.9.20) ([b123c6e](https://github.com/AngerHuman/Muzzle/commit/b123c6e8bfdcf9ab0c740c2d6f2aea77a68f78ef))
* **sudo:** handle idempotent replay after approve-to-always policy change ([b71a510](https://github.com/AngerHuman/Muzzle/commit/b71a51004a23be398c40bd4ebed5a4597ef4af05))
* **sudo:** reject non-canonical before cursors (padding and injected noise) ([dfd49be](https://github.com/AngerHuman/Muzzle/commit/dfd49befa359c34c33077634606edb2dc6763598))
* support explicit allow-all wildcard in browser allowlist ([b30feab](https://github.com/AngerHuman/Muzzle/commit/b30feabe3a77c0b3db072c418d637e0374af9dd4))
* support explicit allow-all wildcard in browser allowlist ([9e9228f](https://github.com/AngerHuman/Muzzle/commit/9e9228ffc32afc1193b15b266e3136f30bc99581))
* **test:** pin canonical transport counts after refused connections ([8c735b7](https://github.com/AngerHuman/Muzzle/commit/8c735b73764abd074798b00a9ddfb5875c0e5965))
* **test:** pin canonical transport counts after refused connections ([a03e556](https://github.com/AngerHuman/Muzzle/commit/a03e556262188a24a4c8226a9668ebe60e9d0fb7))
* tolerate unevaluable never-committed frames in snapshot redaction ([4fb0360](https://github.com/AngerHuman/Muzzle/commit/4fb03603dec7a2637c6754ff456dfda9cb1df391))
* tolerate unevaluable never-committed frames in snapshot redaction ([731d997](https://github.com/AngerHuman/Muzzle/commit/731d9975791e34dac6a6469de2c7fe6a046ca77f))
* tolerate wedged frames in screenshot masking ([7a13581](https://github.com/AngerHuman/Muzzle/commit/7a13581984497588a45a708b6c8ce5a971564cfb))
* tolerate wedged frames in screenshot masking ([b64cc26](https://github.com/AngerHuman/Muzzle/commit/b64cc2666d0edf1bcee5c1068f26491ef7c28ddb))
* **tools:** refine browser tool descriptions and default navigate to compact snapshot ([5095488](https://github.com/AngerHuman/Muzzle/commit/5095488130334cb8e12abfeb0b77f7b3e528c9ca))
* **tools:** refine browser tool descriptions and default navigate to compact snapshot ([c26e03e](https://github.com/AngerHuman/Muzzle/commit/c26e03e56d9c7c57e8ef2126f291692273a4038e))
* **update:** isolate update.fetch rate limit and retry rate_limited chunks ([9924475](https://github.com/AngerHuman/Muzzle/commit/99244753b450ccf6030633a17040c940f2d10f6d))
* **update:** isolate update.fetch rate limit and retry rate_limited chunks ([9d744ad](https://github.com/AngerHuman/Muzzle/commit/9d744adce1213e19596f9f3faba0ca9d58db4506))
* **validator:** allow function-form nonObjectMessage in IsArrayOf ([5b626dd](https://github.com/AngerHuman/Muzzle/commit/5b626dd837b91a57ce6768b00913c3f1d0941e48))
* **validator:** allow function-form nonObjectMessage in IsArrayOf ([2c9c023](https://github.com/AngerHuman/Muzzle/commit/2c9c023ffaf2b85de24859462904d8e2e1433d42))
* **web:** add cursor pagination to approvals queue ([230e366](https://github.com/AngerHuman/Muzzle/commit/230e3660c977def469d28475f66b3cc687431cfc))
* **web:** apply PR4 review should-fix items and nits ([a83336f](https://github.com/AngerHuman/Muzzle/commit/a83336fec8a66865dc636af9b9ee3b4099424bbf))
* **web:** contain visually-hidden table content on mobile ([15df3f2](https://github.com/AngerHuman/Muzzle/commit/15df3f24ddc876f8be1b1d8a8fc636d9d77cf7d7))
* **web:** enforce descriptor env, enum and maxLength rules on AddSourceDialog submit ([4385449](https://github.com/AngerHuman/Muzzle/commit/4385449db22c44cd28cb69db624293f55fef12ff))
* **web:** initialize secret dialogs from props on first render; format E2E ([0893bc2](https://github.com/AngerHuman/Muzzle/commit/0893bc2ccb2c8a7af8882d4636214d50b786497f))
* **web:** replace REST-mode leftover in secret dialog domains hint with Browser wording ([b0fd48d](https://github.com/AngerHuman/Muzzle/commit/b0fd48dc45dc82dbf4d3506c79885af78baec77f))
* **web:** replace REST-mode leftover in secret dialog domains hint with Browser wording ([c3e1cb7](https://github.com/AngerHuman/Muzzle/commit/c3e1cb70ea5eb024ec9cefbfa8edf0a02257ede6))
* **web:** share source config validation and extract ModesFieldset (DRY [#6](https://github.com/AngerHuman/Muzzle/issues/6)/F17) ([2596dcc](https://github.com/AngerHuman/Muzzle/commit/2596dccdbc98ab5b30a43ead8bea2951765056aa))
* **wire:** split Op request/result body caps (128/256 KiB) with per-direction Hub clamps ([63c7c2a](https://github.com/AngerHuman/Muzzle/commit/63c7c2a510937c384092ab20f75d2ba41bcd381b))


### Miscellaneous Chores

* release 0.7.14 ([bb81378](https://github.com/AngerHuman/Muzzle/commit/bb813784f09ab0551db1e045a5367e3cbff4000c))

## [0.10.6](https://github.com/AngerHuman/Muzzle/compare/v0.10.5...v0.10.6) (2026-12-30)


### Bug Fixes

* **client:** thread cancellation end-to-end with capability-gated OP_CANCEL ([6f6413d](https://github.com/AngerHuman/Muzzle/commit/6f6413daa49bc48673ddf5c60ecab2c828768cdf))
* **hub:** 0.10.6 wire, admission and cancellation hardening ([6f7b40e](https://github.com/AngerHuman/Muzzle/commit/6f7b40e049a6f7244709577f462d4c1eab0fb87c))

* **hub:** centralize frame-budget replies and bound admin websocket delivery ([b3a4820](https://github.com/AngerHuman/Muzzle/commit/b3a48201c062259d4e47ff88664a9a93117bebcc))
* **hub:** enforce per-invocation opId ownership and deadlines ([f1e1afc](https://github.com/AngerHuman/Muzzle/commit/f1e1afc8b995b204b51b17a00ed523d8f605362c))
* **hub:** make session admission atomic and report op crashes ([42fa7d8](https://github.com/AngerHuman/Muzzle/commit/42fa7d80f5962ffe90e30b9cd843fdedd4f3ccda))
* **hub:** splice cancelled queued ops and index tunnels only on accept ([a26ea7b](https://github.com/AngerHuman/Muzzle/commit/a26ea7bc8bf98cac2936c6d69d87b5953ac82ce2))

## [0.10.5](https://github.com/AngerHuman/Muzzle/compare/v0.10.4...v0.10.5) (2026-12-30)


### Bug Fixes

* **ci:** align contract bench and console e2e with 0.10.5 banner and strict-CSRF contracts ([86021bc](https://github.com/AngerHuman/Muzzle/commit/86021bc4add817cbd79b94f8d978e26907a945f2))
* **ci:** repair control-api lint error and docker smoke env for 0.10.5 startup defaults ([4965948](https://github.com/AngerHuman/Muzzle/commit/4965948eb2f92b18e9b09b5791794db718a4eddf))
* **client:** make self-update staging and recovery crash-safe ([207e9c7](https://github.com/AngerHuman/Muzzle/commit/207e9c78dc362e2a56f96a9bfba08e65a88ad2ed))
* **db:** make migrations non-destructive and persist build metadata ([945dc9a](https://github.com/AngerHuman/Muzzle/commit/945dc9ac02fccd04de497ffcf2182eeb6cee2bf6))
* **hub:** close admin websocket channels on session revocation ([0246db5](https://github.com/AngerHuman/Muzzle/commit/0246db57fb14134a15e82a27e1474687644aa2c8))
* **navigator:** harden static paths, uninstall and egress identity opt-in ([0838c6e](https://github.com/AngerHuman/Muzzle/commit/0838c6ece3f1e6aea4ccf140fac0dba77375456b))
* **security:** 0.10.5 edge, auth, migrations, updater hardening ([7ad4e7c](https://github.com/AngerHuman/Muzzle/commit/7ad4e7c345c0c674c6fc68d461b7a37cf52c5f1d))
* **security:** harden DB/artifact permissions and build environment ([32e661b](https://github.com/AngerHuman/Muzzle/commit/32e661be78fc8bc9ddf8c004921d4eaa21ad0e31))
* **server:** add unified HTTP edge pipeline and strict cookie auth guards ([0ce5a71](https://github.com/AngerHuman/Muzzle/commit/0ce5a71f0b1863bfc17393a9b98ef6d5bcde21cf))
* **server:** separate and bound rate limit domains ([2d1aee8](https://github.com/AngerHuman/Muzzle/commit/2d1aee8efc3568d57515b8ae79e02a52b05047ee))
* **server:** stamp x-request-id on raw responses and document 0.10.5 upgrade notes ([cb15a29](https://github.com/AngerHuman/Muzzle/commit/cb15a29aac09cc6098030b306748ce6316a4e5bf))

## [0.10.4](https://github.com/AngerHuman/Muzzle/compare/v0.10.3...v0.10.4) (2026-12-30)


### Bug Fixes

* **client:** bound id-less MCP calls and harden protocol edges ([3f41ede](https://github.com/AngerHuman/Muzzle/commit/3f41ede57b5a6a82c9920dea21aafd14f5c15c7d))
* **client:** confine browser_download_save to safe download root ([1f93418](https://github.com/AngerHuman/Muzzle/commit/1f934186fded6154df43c59f8949a5157ca6bf9b))
* **navigator:** close reveal and fill-origin trust-boundary siblings ([13cc4ec](https://github.com/AngerHuman/Muzzle/commit/13cc4ecd26b712d7a8085af7dfaaa81739c13485))
* **navigator:** move injected-password lifecycle out of page main world ([ca560a0](https://github.com/AngerHuman/Muzzle/commit/ca560a0a71d883ee4563c5ce6fc951b2e6ad0dbc))
* **security:** 0.10.4 audit wave A (T26a/T9a/T1/T19a/T12a/T8) ([4b5c8df](https://github.com/AngerHuman/Muzzle/commit/4b5c8dff0c9fff1f77cade426cdd7101a21f608c))
* **security:** address review follow-ups on jti decorator order and prerelease comparison ([20b9689](https://github.com/AngerHuman/Muzzle/commit/20b9689e40b6a016a736f13cefb5ce9f8a3bfe94))
* **security:** close targeted local secret, execd and ops vulnerabilities ([1b4474c](https://github.com/AngerHuman/Muzzle/commit/1b4474c513ad266dfe3d51b1a483ac44b82a5177))

## [0.10.3](https://github.com/AngerHuman/Muzzle/compare/v0.10.2...v0.10.3) (2026-12-29)


### Bug Fixes

* **client:** guard mixed-version Hub upgrade order and document Hub-first deployment ([c3744eb](https://github.com/AngerHuman/Muzzle/commit/c3744ebdc195a3e87ff7f20e6bec64fc99cbef63))
* **ops:** apply 0.10 post-release review follow-ups ([45aab52](https://github.com/AngerHuman/Muzzle/commit/45aab5254bb9383c04eb8d845d369c5adfec4e5c))
* **ops:** clarify missed approval claim expiry UX and document 60s claim TTL decision ([48937c4](https://github.com/AngerHuman/Muzzle/commit/48937c45fb78680a506e7823c3b5c0ad281756fe))
* **sudo:** handle idempotent replay after approve-to-always policy change ([b71a510](https://github.com/AngerHuman/Muzzle/commit/b71a51004a23be398c40bd4ebed5a4597ef4af05))
* **web:** add cursor pagination to approvals queue ([230e366](https://github.com/AngerHuman/Muzzle/commit/230e3660c977def469d28475f66b3cc687431cfc))

## [0.10.2](https://github.com/AngerHuman/Muzzle/compare/v0.10.1...v0.10.2) (2026-12-29)


### Bug Fixes

* **navigator:** add profile_unrestorable diagnostics and commit-time meta validation (R09) ([6a88f9f](https://github.com/AngerHuman/Muzzle/commit/6a88f9f961718adbb3b51d34a97372ac74f74cdf))
* **navigator:** add R09 profile_unrestorable diagnostics and commit-time meta validation ([47cda7a](https://github.com/AngerHuman/Muzzle/commit/47cda7a210199fc9c49c019db3789e5c0238a68c))

## [0.10.1](https://github.com/AngerHuman/Muzzle/compare/v0.10.0...v0.10.1) (2026-12-29)


### Bug Fixes

* **web:** replace REST-mode leftover in secret dialog domains hint with Browser wording ([b0fd48d](https://github.com/AngerHuman/Muzzle/commit/b0fd48dc45dc82dbf4d3506c79885af78baec77f))
* **web:** replace REST-mode leftover in secret dialog domains hint with Browser wording ([c3e1cb7](https://github.com/AngerHuman/Muzzle/commit/c3e1cb70ea5eb024ec9cefbfa8edf0a02257ede6))

## [0.10.0](https://github.com/AngerHuman/Muzzle/compare/v0.9.22...v0.10.0) (2026-12-29)


### Bug Fixes

* **approvals:** unify sudo_requests into operations and add capability approvals ([6f19dc0](https://github.com/AngerHuman/Muzzle/commit/6f19dc01d44a986bfbc33b8773c85d2164af4b7d))
* **approvals:** unify sudo_requests into operations and add capability approvals ([6bbd115](https://github.com/AngerHuman/Muzzle/commit/6bbd115426acf1770604402686b00a7dcbf17daf))
* **browser:** gate browser_fill_secret with capability approvals ([f86d5eb](https://github.com/AngerHuman/Muzzle/commit/f86d5eb04cbf0b5be0bedea6223e2f923ccc5659))
* **browser:** rename rest mode to browser and gate browser_fill_secret with approvals ([0924b57](https://github.com/AngerHuman/Muzzle/commit/0924b57e4c2cfb769b2b4cd13375224142ceee4e))
* **browser:** rename rest secret mode to browser ([500b66a](https://github.com/AngerHuman/Muzzle/commit/500b66afa14e748ac95f41506a03b6a529a6a395))
* **ops:** add unified operations table, wire ops, and MCP wait/cancel tools ([5b3342f](https://github.com/AngerHuman/Muzzle/commit/5b3342fd30a7b4984a2cf0728489f610e84aecfa))
* **ops:** add unified operations table, wire ops, and MCP wait/cancel tools ([1688d1c](https://github.com/AngerHuman/Muzzle/commit/1688d1cb1284f3b038d869eff5989173a6499cca))
* **web:** add approval queue, live notifications, and policy toggles ([9d4dce7](https://github.com/AngerHuman/Muzzle/commit/9d4dce72d56c6fb0e7b968172e9ed367fe528e1c))
* **web:** add approval queue, live notifications, and policy toggles ([213092f](https://github.com/AngerHuman/Muzzle/commit/213092f47cecd290941315a94cb9f08f739f27ca))


### Bug Fixes

* **approvals:** apply PR2 review blockers and should-fix items ([d2b99ca](https://github.com/AngerHuman/Muzzle/commit/d2b99cadc4dd25869a8f2a51994d7fc7c64a0ef3))
* **browser:** apply PR3 review should-fix items and nits ([b551a5c](https://github.com/AngerHuman/Muzzle/commit/b551a5c8f6c563d5add3bc1db178620e992bfb06))
* **ops:** apply PR1 review should-fix items and close test gaps ([e2c5520](https://github.com/AngerHuman/Muzzle/commit/e2c5520af6f3f34810c8abee6d21782f5d16174c))
* **web:** apply PR4 review should-fix items and nits ([a83336f](https://github.com/AngerHuman/Muzzle/commit/a83336fec8a66865dc636af9b9ee3b4099424bbf))
* **web:** initialize secret dialogs from props on first render; format E2E ([0893bc2](https://github.com/AngerHuman/Muzzle/commit/0893bc2ccb2c8a7af8882d4636214d50b786497f))

## [0.9.22](https://github.com/AngerHuman/Muzzle/compare/v0.9.21...v0.9.22) (2026-12-28)


### Bug Fixes

* **navigator:** flush active pages to about:blank before persistent profile save ([f9a440c](https://github.com/AngerHuman/Muzzle/commit/f9a440cde3bbae69cdcd8221a8e26cb5fd6ea33f))
* **navigator:** flush active pages to about:blank before persistent profile save ([c3c2434](https://github.com/AngerHuman/Muzzle/commit/c3c2434335097b7af48a15f9f528159bbd3129ac))

## [0.9.21](https://github.com/AngerHuman/Muzzle/compare/v0.9.20...v0.9.21) (2026-12-28)


### Bug Fixes

* **browser:** add opt-in diff snapshot mode with per-session baseline and compact fallback ([fd690ad](https://github.com/AngerHuman/Muzzle/commit/fd690ad89ab3a7f81fe26765a80c9d564543d7bb))
* **client:** default browser_act includeSnapshot to true with compact mode ([f7491be](https://github.com/AngerHuman/Muzzle/commit/f7491bea0ef23343c725c172bde8012948a76d15))
* **console:** make Exclaves heading selector exact in console smoke ([6469b5d](https://github.com/AngerHuman/Muzzle/commit/6469b5dbd19067a4375e551063d323473bb18352))
* **navigator:** fuse snapshot cycle pre-capture evaluate and fast-path clean pages ([439cbd8](https://github.com/AngerHuman/Muzzle/commit/439cbd8f1eb651e903a4eeb1cb571f79fe85d07a))
* **navigator:** fuse snapshot cycle, add opt-in diff snapshots and default browser_act includeSnapshot (0.9.21) ([c60bb39](https://github.com/AngerHuman/Muzzle/commit/c60bb397de82066bfaa24623585bf2e33059507e))

## [0.9.20](https://github.com/AngerHuman/Muzzle/compare/v0.9.19...v0.9.20) (2026-12-28)


### Bug Fixes

* **console:** add headless-Chromium console Sudo gate smoke with CI coverage ([e755719](https://github.com/AngerHuman/Muzzle/commit/e755719e4a68d265fa7a26f5dafe84053e808d20))
* **server:** refuse databases stamped with a newer schema version ([013ce75](https://github.com/AngerHuman/Muzzle/commit/013ce750208b5dd4ce0207b1eceb90a78a639a87))
* **sudo:** finish Sudo v2 — schema downgrade guard and console Sudo gate browser smoke (0.9.20) ([b123c6e](https://github.com/AngerHuman/Muzzle/commit/b123c6e8bfdcf9ab0c740c2d6f2aea77a68f78ef))

## [0.9.19](https://github.com/AngerHuman/Muzzle/compare/v0.9.18...v0.9.19) (2026-12-28)


### Bug Fixes

* **browser:** add drag action to browser_act and a separate browser.reload op (0.9.19) ([bcf7b01](https://github.com/AngerHuman/Muzzle/commit/bcf7b014e585d3d4ed3320576c81c6a19d1738b5))
* **browser:** add drag action to browser_act and a separate browser.reload op (0.9.19) ([24da54e](https://github.com/AngerHuman/Muzzle/commit/24da54e1e69638c4bf59a6fbbd7e355b7bd35bf1))

## [0.9.18](https://github.com/AngerHuman/Muzzle/compare/v0.9.17...v0.9.18) (2026-12-28)


### Bug Fixes

* **browser:** bound probe stages by one absolute deadline, harden worker teardown and logging ([19be31b](https://github.com/AngerHuman/Muzzle/commit/19be31b9f7f10ca9c6b36bd6985281fa0c9d6a71))
* **browser:** resolve egress locale/timezone per session (exclave worker + fallback notice) ([488f298](https://github.com/AngerHuman/Muzzle/commit/488f298f4a81652b2f78e08887cd67009e213715))
* **browser:** resolve egress locale/timezone per session (exclave worker + fallback notice) ([d49a330](https://github.com/AngerHuman/Muzzle/commit/d49a3308c1e362bc0cec15ec3c3727c2e30aeffd))

## [0.9.17](https://github.com/AngerHuman/Muzzle/compare/v0.9.16...v0.9.17) (2026-12-27)


### Bug Fixes

* **browser:** raise default session caps to 2/exclave, 3/global, 8g limit ([a581636](https://github.com/AngerHuman/Muzzle/commit/a58163632d9f1019ca3d89d49c99aa3bd9208d4c))
* **browser:** raise session caps to 2/3/8g, factual close wording and profile_in_use recovery ([248c776](https://github.com/AngerHuman/Muzzle/commit/248c7767d52b9adb1b94df7e1d2f3835ea8f16f4))
* **browser:** return caller-owned sessionId on profile_in_use ([8a772f0](https://github.com/AngerHuman/Muzzle/commit/8a772f04f00cdb6bf5bfc96194fa08077d4d2d6b))
* **client:** replace imperative close wording with factual session lifecycle ([f04aab2](https://github.com/AngerHuman/Muzzle/commit/f04aab2c75a5a05f8539792757df62c09f23a0d8))

## [0.9.16](https://github.com/AngerHuman/Muzzle/compare/v0.9.15...v0.9.16) (2026-12-27)


### Bug Fixes

* **client:** browser_snapshot defaults to compact mode at the MCP tool layer ([7a6bc8c](https://github.com/AngerHuman/Muzzle/commit/7a6bc8c955aec21740f14f1581da23f33991831e))
* **navigator:** actionable hint in the pass-3 snapshot truncation footer ([7d89e60](https://github.com/AngerHuman/Muzzle/commit/7d89e606e36961ea379f494f32dd9044b1071f2d))
* **navigator:** log mode and delivery in snapshot.compacted_to_budget ([80b51ba](https://github.com/AngerHuman/Muzzle/commit/80b51ba1e251d9accbc8ce5fc266c00f712ed252))
* **snapshot:** default standalone snapshot to compact, actionable truncation hint and telemetry mode ([b9147b3](https://github.com/AngerHuman/Muzzle/commit/b9147b36770988adefc7a274d34c2bb0ccc1d8b0))

## [0.9.15](https://github.com/AngerHuman/Muzzle/compare/v0.9.14...v0.9.15) (2026-12-27)


### Bug Fixes

* **client,docs:** tool descriptions and docs for the 0.9.15 budget behavior ([5007070](https://github.com/AngerHuman/Muzzle/commit/50070707ff5a878d04af9d754e0993eec261201e))
* **navigator:** budget-aware compact snapshots and per-direction wire limits ([5dfd1fa](https://github.com/AngerHuman/Muzzle/commit/5dfd1fa72a719075ecaee24034d946416babb5c5))
* **navigator:** budget-aware snapshot compact with maxBytes pass ladder ([3814630](https://github.com/AngerHuman/Muzzle/commit/38146306f0534654d1df168b1fb4e9809988b9c8))
* **navigator:** wire session snapshot budgets, telemetry, 96 KiB inline screenshots ([95726e7](https://github.com/AngerHuman/Muzzle/commit/95726e79e43c9e745bcadcf07dda46f4c0376bc1))
* **wire:** split Op request/result body caps (128/256 KiB) with per-direction Hub clamps ([63c7c2a](https://github.com/AngerHuman/Muzzle/commit/63c7c2a510937c384092ab20f75d2ba41bcd381b))

## [0.9.14](https://github.com/AngerHuman/Muzzle/compare/v0.9.13...v0.9.14) (2026-12-27)


### Bug Fixes

* **ci:** probe e2e-root capabilities on hosted systemd VM ([42cd0a0](https://github.com/AngerHuman/Muzzle/commit/42cd0a0cfe42860bb618bf68bed228757c4c6c79))
* **e2e:** socket-scoped pkill teardown (F90), root-run evidence (F89), privileged CI ([332b4ce](https://github.com/AngerHuman/Muzzle/commit/332b4ce20d1fe02385d608ca612ad6416f576cb3))
* **sudo:** complete v2 test-model evidence, property suites, web migration and privileged root CI ([dce7603](https://github.com/AngerHuman/Muzzle/commit/dce7603c749a9a8403dffb8633a5e8dbcc4b6e79))
* **sudo:** reject non-canonical before cursors (padding and injected noise) ([dfd49be](https://github.com/AngerHuman/Muzzle/commit/dfd49befa359c34c33077634606edb2dc6763598))

## [0.9.13](https://github.com/AngerHuman/Muzzle/compare/v0.9.12...v0.9.13) (2026-12-26)


### Bug Fixes

* **browser:** log safe snapshot, screenshot and batch telemetry in ops_log ([fba1ffa](https://github.com/AngerHuman/Muzzle/commit/fba1ffa86b814b7ca343ec3955192f90b00f9496))
* **browser:** log safe snapshot, screenshot and batch telemetry in ops_log ([1ad5148](https://github.com/AngerHuman/Muzzle/commit/1ad5148d0a7fb7a82a3806d8f9c743b7677b0117))
* **logs:** tag harness and test traffic on ops_log via traffic_tag ([05dfb99](https://github.com/AngerHuman/Muzzle/commit/05dfb9952261ebec4abe12c59cf3347f115f435f))
* **logs:** tag harness and test traffic on ops_log via traffic_tag ([75c9763](https://github.com/AngerHuman/Muzzle/commit/75c97632d75cc8e174bc9d38934a87dfc0c89d0b))
* **tools:** refine browser tool descriptions and default navigate to compact snapshot ([5095488](https://github.com/AngerHuman/Muzzle/commit/5095488130334cb8e12abfeb0b77f7b3e528c9ca))
* **tools:** refine browser tool descriptions and default navigate to compact snapshot ([c26e03e](https://github.com/AngerHuman/Muzzle/commit/c26e03e56d9c7c57e8ef2126f291692273a4038e))

## [0.9.12](https://github.com/AngerHuman/Muzzle/compare/v0.9.11...v0.9.12) (2026-12-26)


### Bug Fixes

* **egress:** derive EgressManager pool counts from canonical registry ([f89b220](https://github.com/AngerHuman/Muzzle/commit/f89b22015736a6b64ab07efb95dbb34f922291a2))
* **egress:** derive EgressManager pool counts from canonical registry ([999c289](https://github.com/AngerHuman/Muzzle/commit/999c289554c06ba2952a627b648e9b8148d5d8b3))
* **navigator:** derive egress ingress connection counts from canonical registry ([3d9516f](https://github.com/AngerHuman/Muzzle/commit/3d9516f707e041c3887bb0e9c5f330019673edba))
* **navigator:** derive egress ingress connection counts from canonical registry ([9df7803](https://github.com/AngerHuman/Muzzle/commit/9df780337ba3a306fb3c2b200d075fd760bf42c6))

## [0.9.11](https://github.com/AngerHuman/Muzzle/compare/v0.9.10...v0.9.11) (2026-12-26)


### Bug Fixes

* **test:** pin canonical transport counts after refused connections ([8c735b7](https://github.com/AngerHuman/Muzzle/commit/8c735b73764abd074798b00a9ddfb5875c0e5965))
* **test:** pin canonical transport counts after refused connections ([a03e556](https://github.com/AngerHuman/Muzzle/commit/a03e556262188a24a4c8226a9668ebe60e9d0fb7))

## [0.9.10](https://github.com/AngerHuman/Muzzle/compare/v0.9.9...v0.9.10) (2026-12-26)


### Bug Fixes

* **browser:** gate new opens on periodic navigator health probe ([d5b6e11](https://github.com/AngerHuman/Muzzle/commit/d5b6e1100b96dda991b05c8ce2c99c0d935115f5))
* **browser:** gate opens on navigator health and document close policy (F06) ([0920d30](https://github.com/AngerHuman/Muzzle/commit/0920d301fb89b350802f8bb2fac7a73a68753947))
* **client:** per-method deadlines, late-answer handling and retry contract in TcpApi (F05) ([48b3b7f](https://github.com/AngerHuman/Muzzle/commit/48b3b7f80379716eae5cbcbc3b6e26eee42d5874))
* **hub:** enforce per-method op deadlines with cancellation in ports-v2 (F05) ([7933762](https://github.com/AngerHuman/Muzzle/commit/79337621a522878938703bdc6b728ab4fa232aa6))
* **hub:** order op_timeout send/mute before abort; clear stale mute on opId reuse (F05 review nits) ([62a8e3c](https://github.com/AngerHuman/Muzzle/commit/62a8e3c6d5b2bad12e8ca7dd67b0c5f707250d0f))

## [0.9.9](https://github.com/AngerHuman/Muzzle/compare/v0.9.8...v0.9.9) (2026-12-25)


### Bug Fixes

* **compose:** address PR4 review — env isolation, hardening asserts, remove tautologies ([d145a3a](https://github.com/AngerHuman/Muzzle/commit/d145a3ac87bac3968527f6667d6e4d954a99d8b0))
* **e2e:** copy grant-file.ts into browser e2e image ([be68c69](https://github.com/AngerHuman/Muzzle/commit/be68c699cc10f1160321f3558698cc97fc4a1ef4))
* **e2e:** copy grant-file.ts into the browser e2e image ([b36918e](https://github.com/AngerHuman/Muzzle/commit/b36918e629e44cf18972f5b565bf6476e7906abc))
* **e2e:** retry 0.9.3 autoScreenshot navigate on structured too_large omission ([d36c800](https://github.com/AngerHuman/Muzzle/commit/d36c800bf8ee698fb13b1dcf364894b139517990))
* **e2e:** use interactive snapshot ref before navigation ([ded187f](https://github.com/AngerHuman/Muzzle/commit/ded187f56a7402bddac12d617304d3ef2796b6cd))
* **e2e:** use interactive-snapshot ref before navigation in snapshot modes test ([ebfc9ff](https://github.com/AngerHuman/Muzzle/commit/ebfc9ffabe19638d87d437592c6f0f43e5c86df9))
* **protocol:** share the source-config env name rule via @muzzle/protocol ([a1b0f18](https://github.com/AngerHuman/Muzzle/commit/a1b0f183d19fe64747fccfa3595e72b473be751f))
* **web:** enforce descriptor env, enum and maxLength rules on AddSourceDialog submit ([4385449](https://github.com/AngerHuman/Muzzle/commit/4385449db22c44cd28cb69db624293f55fef12ff))
* **web:** share source config validation and extract ModesFieldset (DRY [#6](https://github.com/AngerHuman/Muzzle/issues/6)/F17) ([2596dcc](https://github.com/AngerHuman/Muzzle/commit/2596dccdbc98ab5b30a43ead8bea2951765056aa))

## [0.9.8](https://github.com/AngerHuman/Muzzle/compare/v0.9.7...v0.9.8) (2026-12-25)


### Bug Fixes

* 0.9.8 small fixes — versioning docs, HTTP status texts, web behavioral tests ([0791e9d](https://github.com/AngerHuman/Muzzle/commit/0791e9dbc6b37c6509d4bd2d5c9378f187cafe1c))
* **browser:** clarify session-cap rate_limited errors ([16e5d57](https://github.com/AngerHuman/Muzzle/commit/16e5d57578f16d1399fcbda50474448bd0f9fed8))
* **browser:** clarify session-cap rate_limited errors (0.9.8) ([d6bfdad](https://github.com/AngerHuman/Muzzle/commit/d6bfdada13cf822394d9d4c98a5fb56276a6ef58))
* **docs:** make current-version claims in versioning.md version-agnostic ([edd5d12](https://github.com/AngerHuman/Muzzle/commit/edd5d12caa269b66206c09ecaf0a3e3667b5740f))
* **sources:** fail closed when redacting no_driver config ([8f7e4c7](https://github.com/AngerHuman/Muzzle/commit/8f7e4c7dfc65925e4fc0815aa2382a8e47c8c985))
* **sources:** fail closed when redacting no_driver config (0.9.8) ([93492cf](https://github.com/AngerHuman/Muzzle/commit/93492cfdcd36e872effd6bfc29d84b1770352233))

## [0.9.7](https://github.com/AngerHuman/Muzzle/compare/v0.9.6...v0.9.7) (2026-12-25)


### Bug Fixes

* **client:** trim agent tool descriptions, clarify snapshot workflow, and imply snapshot from snapshotMode ([3562989](https://github.com/AngerHuman/Muzzle/commit/3562989d1bd3f613c6cb1ce2ac5e687c098246fb))
* **client:** trim agent tool descriptions, clarify snapshot workflow, imply snapshot from snapshotMode (0.9.7) ([139d09d](https://github.com/AngerHuman/Muzzle/commit/139d09d1a58c75250fa1f084d78fc5b8ebf32761))
* **protocol:** RFC 5987-encode non-ASCII download filenames (0.9.7) ([c094c85](https://github.com/AngerHuman/Muzzle/commit/c094c852af7160baa67434fa1c608a9f311905e7))
* **protocol:** RFC 5987-encode non-ASCII download filenames in Content-Disposition ([c437287](https://github.com/AngerHuman/Muzzle/commit/c43728767924dc9a93dcabed57673d9702ddd07a))
* **server:** audit browser.act and browser.snapshot metadata-only ([9763a0a](https://github.com/AngerHuman/Muzzle/commit/9763a0a267856f15af63fa4addd181833cbbbfbf))
* **server:** audit browser.act and browser.snapshot metadata-only (0.9.7) ([a534aa0](https://github.com/AngerHuman/Muzzle/commit/a534aa09181fcc9e8afb43449bd97422d3a9e03f))
* **server:** harden act/snapshot audit param sanitization ([fef4169](https://github.com/AngerHuman/Muzzle/commit/fef4169fe52572fe630ef6b547d159c27a09d481))

## [0.9.6](https://github.com/AngerHuman/Muzzle/compare/v0.9.5...v0.9.6) (2026-12-25)


### Bug Fixes

* **navigator:** fail closed on structured errors after 4xx attachment capture ([2d14abf](https://github.com/AngerHuman/Muzzle/commit/2d14abfca0ff5c2fe18e78ef118e41740c7e4284))
* **navigator:** return HTTP status for 4xx attachment navigations ([bbb14cc](https://github.com/AngerHuman/Muzzle/commit/bbb14cc72b93466349ee2bf361318ae0d9f2d304))
* release 0.9.6 4xx attachment navigate HTTP status ([7c381d9](https://github.com/AngerHuman/Muzzle/commit/7c381d9d6678c4f01ac2e73934d82456d50bf3ce))

## [0.9.5](https://github.com/AngerHuman/Muzzle/compare/v0.9.4...v0.9.5) (2026-12-25)


### Bug Fixes

* **navigator:** require wall shape for challenge vendor matches ([49060c6](https://github.com/AngerHuman/Muzzle/commit/49060c65beabeca6c607efce7847f54024b2ada9))
* release 0.9.5 challenge detector vendor false-positive ([3f2ce75](https://github.com/AngerHuman/Muzzle/commit/3f2ce75bcb34fb2e4c43bcd44d40172de676198b))

## [0.9.4](https://github.com/AngerHuman/Muzzle/compare/v0.9.3...v0.9.4) (2026-12-25)


### Bug Fixes

* add browser file download support ([219fa67](https://github.com/AngerHuman/Muzzle/commit/219fa6769685d80ed8bdef818deef61bb228a1c4))
* add browser file download support ([7834e43](https://github.com/AngerHuman/Muzzle/commit/7834e43e39e42a3e2045f6fab6f5b529b27a7235))


### Bug Fixes

* address navigator download review findings ([085328f](https://github.com/AngerHuman/Muzzle/commit/085328f30dc91c00be4a03da82ee66cc944f2452))

## [0.9.3](https://github.com/AngerHuman/Muzzle/compare/v0.9.2...v0.9.3) (2026-12-25)


### Bug Fixes

* **client:** exclave forwarding and MCP mixed [text, image] content for inline screenshots (0.9.3) ([c29376e](https://github.com/AngerHuman/Muzzle/commit/c29376e0907c31fd8e470c8748601dc5f28ab471))
* **navigator:** inline screenshot pipeline for navigate/act (0.9.3) ([7f7dfd5](https://github.com/AngerHuman/Muzzle/commit/7f7dfd5899dcaf8e37e17f91fa4ae52572b972f7))
* **protocol:** add autoScreenshot and includeScreenshot to the shared browser DTOs (0.9.3) ([1242dd5](https://github.com/AngerHuman/Muzzle/commit/1242dd53112d7b889e2b2194145ec23c2d093ce3))
* release 0.9.3 seamless visual feedback ([dd50c64](https://github.com/AngerHuman/Muzzle/commit/dd50c642085b13ab5231f6cac7b966bed2650ea0))
* **server:** Hub config, forwarding and act URL-policy re-check for inline screenshots (0.9.3) ([8170eae](https://github.com/AngerHuman/Muzzle/commit/8170eaee5fa3d98b0d7b55a9c5a36a211e8b7df5))


### Bug Fixes

* **navigator:** short-circuit the inline capture when the wire budget is exhausted (review finding) ([3a57f00](https://github.com/AngerHuman/Muzzle/commit/3a57f00cde5204b8706cd021ad557b4acd88b257))
* **server:** re-check the act URL policy whenever the result carries a URL (review finding) ([243f8c6](https://github.com/AngerHuman/Muzzle/commit/243f8c6de164c9da71bf44d73d9ca49f0fcc534c))

## [0.9.2](https://github.com/AngerHuman/Muzzle/compare/v0.9.1...v0.9.2) (2026-12-25)


### Bug Fixes

* **hub,client:** plumb snapshot mode/maxDepth/snapshotMode through Hub ops and exclave MCP tools ([7a1d108](https://github.com/AngerHuman/Muzzle/commit/7a1d108844f342459c5fffff90b17d0315fd229f))
* **navigator:** add pure redacted-snapshot compaction engine (full/compact/interactive) ([17cf21a](https://github.com/AngerHuman/Muzzle/commit/17cf21ae1ee6ed57a1e1490017ca051a0255d886))
* **navigator:** wire snapshot mode/maxDepth/snapshotMode through the capture pipeline and control API ([2afba41](https://github.com/AngerHuman/Muzzle/commit/2afba41d5517928bbe949a68f96a1ccf69f0963d))
* **protocol:** add shared browser_snapshot mode/maxDepth DTOs and snapshotMode companion rule ([dd8a708](https://github.com/AngerHuman/Muzzle/commit/dd8a70812ba66c92f0505593c7fa20e77aba1bca))
* release 0.9.2 compact interactive-only snapshot mode ([a3785e6](https://github.com/AngerHuman/Muzzle/commit/a3785e6bd436616d5889855f58fca411609b6340))


### Bug Fixes

* **bench:** move compact snapshot benchmark out of coverage product tree ([34498f7](https://github.com/AngerHuman/Muzzle/commit/34498f7f20f2359d7f8fade453f8008decf10ccc))

## [0.9.1](https://github.com/AngerHuman/Muzzle/compare/v0.9.0...v0.9.1) (2026-12-24)


### Bug Fixes

* **navigator:** bound the included snapshot with the overall snapshot timeout ([f5c3d1c](https://github.com/AngerHuman/Muzzle/commit/f5c3d1c63b4a29d9797cfe5bb86e6b9ce149b49e))
* **navigator:** fail fast on stale/missing act refs with act_target_unresolvable ([0c3a8f7](https://github.com/AngerHuman/Muzzle/commit/0c3a8f7c070e48f0eca8c41316686004b58200ec))
* release 0.9.1 stale-ref fail-fast + included snapshot timeout ([e79329d](https://github.com/AngerHuman/Muzzle/commit/e79329ddb3cb02add273761441405ee4e95ad38c))

## [0.9.0](https://github.com/AngerHuman/Muzzle/compare/v0.8.5...v0.9.0) (2026-12-24)


### Bug Fixes

* speed up browser iterations and add batched browser actions ([2abc35b](https://github.com/AngerHuman/Muzzle/commit/2abc35bfaf64290d3c87d1fb5006680ef9301142))
* speed up browser iterations and add batched browser actions ([d2c67d7](https://github.com/AngerHuman/Muzzle/commit/d2c67d7cd63b70c68c75f726001d49cc27c26d2d))

## [0.8.5](https://github.com/AngerHuman/Muzzle/compare/v0.8.4...v0.8.5) (2026-12-24)


### Bug Fixes

* consolidate SSOT contracts, error catalogs and shared helpers ([a977615](https://github.com/AngerHuman/Muzzle/commit/a977615a5d2522a59c940f8e274c80db0d38d39f))
* consolidate SSOT contracts, error catalogs and shared helpers ([90c55f9](https://github.com/AngerHuman/Muzzle/commit/90c55f9391a4b8f4f8994bbb356f511baa309a05))

## [0.8.4](https://github.com/AngerHuman/Muzzle/compare/v0.8.3...v0.8.4) (2026-12-24)


### Bug Fixes

* classify Firefox NET_ERROR_RESPONSE and pass navigate httpStatus ([b7da3da](https://github.com/AngerHuman/Muzzle/commit/b7da3daf1a7ad2c6b9d171d4549aef971eaae86d))
* classify Firefox NET_ERROR_RESPONSE and pass navigate httpStatus ([ef40ab5](https://github.com/AngerHuman/Muzzle/commit/ef40ab5fe4a5a7f51e459364ea56bfaf1ea3ea7e))

## [0.8.3](https://github.com/AngerHuman/Muzzle/compare/v0.8.2...v0.8.3) (2026-12-24)


### Bug Fixes

* handle empty-body HTTP error pages and hidden checkbox clicks ([8b652cd](https://github.com/AngerHuman/Muzzle/commit/8b652cdc5c94b0f0aad75de13d3c3473d94aac8f))
* handle empty-body HTTP error pages and hidden checkbox clicks ([6139f94](https://github.com/AngerHuman/Muzzle/commit/6139f94535e206fea49f60099e5a3ff361307e0e))

## [0.8.2](https://github.com/AngerHuman/Muzzle/compare/v0.8.1...v0.8.2) (2026-12-24)


### Bug Fixes

* address round-5 browser hardening findings ([a128152](https://github.com/AngerHuman/Muzzle/commit/a128152cc2247143029a88818419f1b7b1c214a0))
* address round-5 browser hardening findings ([d99db9c](https://github.com/AngerHuman/Muzzle/commit/d99db9c118f53b3cca32274253115b702e9b6fa1))

## [0.8.1](https://github.com/AngerHuman/Muzzle/compare/v0.8.0...v0.8.1) (2026-12-24)


### Bug Fixes

* harden persistent browser profiles against round-4 findings ([cfaa126](https://github.com/AngerHuman/Muzzle/commit/cfaa126f80476c67ddaa3835e77a8018925b2076))
* harden persistent browser profiles against round-4 findings ([061e306](https://github.com/AngerHuman/Muzzle/commit/061e30698e4aff23ef23fe9f9496be8bd7dac27e))

## [0.8.0](https://github.com/AngerHuman/Muzzle/compare/v0.7.17...v0.8.0) (2026-12-24)


### Bug Fixes

* add persistent browser sessions Phase 1 engine ([08da315](https://github.com/AngerHuman/Muzzle/commit/08da315c3ae3467296844007269a2ea8828ab35c))
* persistent browser sessions Phase 1 (0.8.0) ([5ebf19f](https://github.com/AngerHuman/Muzzle/commit/5ebf19f4b3c293fd948d24590c6133bad92583e5))

## [0.7.17](https://github.com/AngerHuman/Muzzle/compare/v0.7.16...v0.7.17) (2026-12-23)


### Bug Fixes

* close round-3 browser findings for 0.7.17 ([419f1fa](https://github.com/AngerHuman/Muzzle/commit/419f1fa4d8bf720d5504649fd729a93d71290ec0))
* round-3 browser findings for 0.7.17 ([5526068](https://github.com/AngerHuman/Muzzle/commit/552606887e4634fb413ba3c4eb45a866a7f09682))

## [0.7.16](https://github.com/AngerHuman/Muzzle/compare/v0.7.15...v0.7.16) (2026-12-23)


### Bug Fixes

* close Navigator round-2 findings and typing/popup regressions ([29ca7d8](https://github.com/AngerHuman/Muzzle/commit/29ca7d890ae98f135a71b3441d30f00a17792a91))
* Navigator round-2 findings + typing/popup regressions ([f6e03c1](https://github.com/AngerHuman/Muzzle/commit/f6e03c18987ed3232bd065a7a77bcf40f634f108))

## [0.7.15](https://github.com/AngerHuman/Muzzle/compare/v0.7.14...v0.7.15) (2026-12-23)


### Bug Fixes

* browser error-code/client/protocol findings from 0.7.14 testing ([19e744d](https://github.com/AngerHuman/Muzzle/commit/19e744d090cefa77d77e4d50ada9af2297b7707b))
* harden Navigator snapshots, fill secret, reveal scan and session handling ([d9964c8](https://github.com/AngerHuman/Muzzle/commit/d9964c82a64318b300559a91b23ada74ef3d23e8))
* Navigator findings from 0.7.14 browser MCP testing ([487d123](https://github.com/AngerHuman/Muzzle/commit/487d123cdd6487bdaa63f54e0dcfdf71ece599fe))
* preserve browser error codes and harden client/protocol edge cases ([46ae6a1](https://github.com/AngerHuman/Muzzle/commit/46ae6a128d5e316525d996a6d8d62ccfc516367b))

## [0.7.14](https://github.com/AngerHuman/Muzzle/compare/v0.7.13...v0.7.14) (2026-12-23)


### Miscellaneous Chores

* release 0.7.14 ([bb81378](https://github.com/AngerHuman/Muzzle/commit/bb813784f09ab0551db1e045a5367e3cbff4000c))

## [0.7.13](https://github.com/AngerHuman/Muzzle/compare/v0.7.12...v0.7.13) (2026-12-23)


### Bug Fixes

* MCP tool errors as isError results + Hermes-safe browser error texts ([c672eea](https://github.com/AngerHuman/Muzzle/commit/c672eeaeb53c1138890ead403f6a9455c82b1a1b))
* return MCP tool failures as isError results and avoid transport marker texts ([80afcd1](https://github.com/AngerHuman/Muzzle/commit/80afcd1f5287268d87841d90934581c61f76e6c1))

## [0.7.12](https://github.com/AngerHuman/Muzzle/compare/v0.7.11...v0.7.12) (2026-12-23)


### Bug Fixes

* close high-priority audit findings (DTOs, REST docs, browser errors) ([0448235](https://github.com/AngerHuman/Muzzle/commit/044823579137fe1cb07cae4b02b5f1a6046a3beb))
* close high-priority audit findings for descriptors, tool validation, REST docs and browser errors ([f533214](https://github.com/AngerHuman/Muzzle/commit/f533214f0d67208d75ac3b7cd5bf9152af23dab5))

## [0.7.11](https://github.com/AngerHuman/Muzzle/compare/v0.7.10...v0.7.11) (2026-12-23)


### Bug Fixes

* disable COOP in Camoucat so Turnstile checkbox clicks register ([31226cb](https://github.com/AngerHuman/Muzzle/commit/31226cb6b1afbb2c5c086b414208454dc3cc5ecb))
* disable COOP in Camoucat so Turnstile checkbox clicks register ([eff709c](https://github.com/AngerHuman/Muzzle/commit/eff709cd45e11ba6c0af2d07bd5e70ec26377ff1))

## [0.7.10](https://github.com/AngerHuman/Muzzle/compare/v0.7.9...v0.7.10) (2026-12-23)


### Bug Fixes

* add browser_act click_at coordinate fallback for challenge widgets ([c956b5d](https://github.com/AngerHuman/Muzzle/commit/c956b5dc56e04ac0f81e16a4e7da7d907721d6f6))
* add browser_act click_at coordinate fallback for challenge widgets ([063d906](https://github.com/AngerHuman/Muzzle/commit/063d906ea9e4af1315deffb7a6b0c5fa7448e4c1))

## [0.7.9](https://github.com/AngerHuman/Muzzle/compare/v0.7.8...v0.7.9) (2026-12-23)


### Bug Fixes

* add artifact Range, Web UI relay and opt-in video recording (streaming Phase 1) ([96652c9](https://github.com/AngerHuman/Muzzle/commit/96652c940d5e8c00800123c546848de950719e9b))
* artifact Range, Web UI relay and opt-in video recording (streaming Phase 1) ([772e0cd](https://github.com/AngerHuman/Muzzle/commit/772e0cd951f591a242c203fe21ebf6ccca192541))

## [0.7.8](https://github.com/AngerHuman/Muzzle/compare/v0.7.7...v0.7.8) (2026-12-23)


### Bug Fixes

* tolerate wedged frames in screenshot masking ([7a13581](https://github.com/AngerHuman/Muzzle/commit/7a13581984497588a45a708b6c8ce5a971564cfb))
* tolerate wedged frames in screenshot masking ([b64cc26](https://github.com/AngerHuman/Muzzle/commit/b64cc2666d0edf1bcee5c1068f26491ef7c28ddb))

## [0.7.7](https://github.com/AngerHuman/Muzzle/compare/v0.7.6...v0.7.7) (2026-12-23)


### Bug Fixes

* direct :9444 binary artifact channel for screenshots (streaming Phase 0) ([deff9c1](https://github.com/AngerHuman/Muzzle/commit/deff9c1f57fa2ce4a3589140e634b12e6c664b05))
* direct :9444 binary artifact channel for screenshots (streaming Phase 0) ([ce25c47](https://github.com/AngerHuman/Muzzle/commit/ce25c47f12c77ea3472e4cbdaf7da760090ba001))

## [0.7.6](https://github.com/AngerHuman/Muzzle/compare/v0.7.5...v0.7.6) (2026-12-23)


### Bug Fixes

* accept cancel reason string in execd strict DTO ([47413e9](https://github.com/AngerHuman/Muzzle/commit/47413e9c39da60aa06d00972c7b40b92d3297942))
* reject unknown keys on policy-bearing DTOs (SSOT F02) ([6fbd4d3](https://github.com/AngerHuman/Muzzle/commit/6fbd4d3372ef1be34d8ebf50161a29de5bcd645d))
* reject unknown keys on policy-bearing DTOs (SSOT F02) ([47068e5](https://github.com/AngerHuman/Muzzle/commit/47068e56ac0c4c816c40936e1de044845c307ce7))
* tolerate unevaluable never-committed frames in snapshot redaction ([4fb0360](https://github.com/AngerHuman/Muzzle/commit/4fb03603dec7a2637c6754ff456dfda9cb1df391))
* tolerate unevaluable never-committed frames in snapshot redaction ([731d997](https://github.com/AngerHuman/Muzzle/commit/731d9975791e34dac6a6469de2c7fe6a046ca77f))

## [0.7.5](https://github.com/AngerHuman/Muzzle/compare/v0.7.4...v0.7.5) (2026-12-23)


### Bug Fixes

* Antigravity security review MUST-FIX items for screenshot disclosure ([6b70372](https://github.com/AngerHuman/Muzzle/commit/6b70372593c23fdf8bac3eee6d9790cc54ad304e))
* clean up navigator followups (HTTP proxy, body reader, insecure gates) ([239ccb4](https://github.com/AngerHuman/Muzzle/commit/239ccb474fff8edd26ee035750e9d47b3896f0c0))
* clean up navigator followups (HTTP proxy, body reader, insecure gates) ([3125665](https://github.com/AngerHuman/Muzzle/commit/312566511191706e7d5c8973694eb8e7254d853c))
* enforce EGRESS_ALLOWED_PORTS at grant boundaries (SSOT F03) ([35715d1](https://github.com/AngerHuman/Muzzle/commit/35715d17c96a02a92a34c17fcdcc48b6a00b347c))
* enforce EGRESS_ALLOWED_PORTS at grant boundaries (SSOT F03) ([a2bf3aa](https://github.com/AngerHuman/Muzzle/commit/a2bf3aa800118f122487dec0e712ef03b46ebac5))
* make Hub admission/attestation transactional (SSOT F01) ([29cfd17](https://github.com/AngerHuman/Muzzle/commit/29cfd17576d04a1adba6b2df9fce0acc3589dbcd))
* make Hub admission/attestation transactional (SSOT F01) ([bd43703](https://github.com/AngerHuman/Muzzle/commit/bd437032331501e53c249ce4c1a56174db6932d0))
* mask screenshots by default and block on password reveal ([6a70084](https://github.com/AngerHuman/Muzzle/commit/6a700843958467717deea733d78a5c058a8fad71))
* mask screenshots by default and block on password reveal ([57df40b](https://github.com/AngerHuman/Muzzle/commit/57df40b74d3f4e24ff9d5c8d938dae6817079cb6))

## [0.7.4](https://github.com/AngerHuman/Muzzle/compare/v0.7.3...v0.7.4) (2026-12-23)


### Bug Fixes

* remove browser allowlist and env duplication ([46a9d51](https://github.com/AngerHuman/Muzzle/commit/46a9d5163be7743004687139300d9c655241722d))
* remove browser allowlist and env duplication ([5303026](https://github.com/AngerHuman/Muzzle/commit/53030264146d4078d85f2b29ab150f3425b3dbcc))

## [0.7.3](https://github.com/AngerHuman/Muzzle/compare/v0.7.2...v0.7.3) (2026-12-22)


### Bug Fixes

* launch navigator browser headed on a per-session virtual display ([864245a](https://github.com/AngerHuman/Muzzle/commit/864245a8dd9aeea31aba1e5bc59eb8baede8b849))
* launch navigator browser headed on a per-session virtual display ([2707f3a](https://github.com/AngerHuman/Muzzle/commit/2707f3afcc28a8f7ed073843ba72b087a438d199))

## [0.7.2](https://github.com/AngerHuman/Muzzle/compare/v0.7.1...v0.7.2) (2026-12-22)


### Bug Fixes

* send Bitwarden client version header to Vaultwarden 1.38 ([b9d067b](https://github.com/AngerHuman/Muzzle/commit/b9d067b7596ce53c2d6c577aac095ca6ae1a7ed8))
* send Bitwarden client version header to Vaultwarden 1.38 ([816d6d9](https://github.com/AngerHuman/Muzzle/commit/816d6d9ce9bfac40fcabcc3b1382cb42c8d2eda6))

## [0.7.1](https://github.com/AngerHuman/Muzzle/compare/v0.7.0...v0.7.1) (2026-12-22)


### Bug Fixes

* support explicit allow-all wildcard in browser allowlist ([b30feab](https://github.com/AngerHuman/Muzzle/commit/b30feabe3a77c0b3db072c418d637e0374af9dd4))
* support explicit allow-all wildcard in browser allowlist ([9e9228f](https://github.com/AngerHuman/Muzzle/commit/9e9228ffc32afc1193b15b266e3136f30bc99581))

## [0.7.0](https://github.com/AngerHuman/Muzzle/compare/v0.6.0...v0.7.0) (2026-12-22)


### Bug Fixes

* add Hub-side Navigator browser runtime and MCP browser tools ([09db866](https://github.com/AngerHuman/Muzzle/commit/09db8668aeea07caee4c7531c2aaca65a86bc98b))
* add MCP tools for browser operations ([84950c6](https://github.com/AngerHuman/Muzzle/commit/84950c64f6231f6a6a53fca20ee37ba6f43a0feb))
* add POC Camoucat browser-worker in Hub compose ([1a7fa44](https://github.com/AngerHuman/Muzzle/commit/1a7fa44925766c7055b72466997fa6761b477c10))
* support external provider secrets in browser.fill_secret ([e2e6c17](https://github.com/AngerHuman/Muzzle/commit/e2e6c1783c94f213596e12da5ae058292b30d526))


### Bug Fixes

* close navigator final-review blockers ([8d4b29f](https://github.com/AngerHuman/Muzzle/commit/8d4b29fdbe71803b44fbe96c464bd8b535d6d2b3))
* close navigator review blockers ([6a899b1](https://github.com/AngerHuman/Muzzle/commit/6a899b1b18e0fd40f1a4cfbfe2475a83ef47e8fe))
* final review nits and CI smoke/e2e expectations ([01907a6](https://github.com/AngerHuman/Muzzle/commit/01907a6006fbc0a22af9fbff00d17343b4053928))
* harden navigator browser runtime and fill_secret policy ([7d4ce73](https://github.com/AngerHuman/Muzzle/commit/7d4ce73d444978938a44f2c565be523819392978))
* harden navigator isolation and session lifecycle ([1e0a915](https://github.com/AngerHuman/Muzzle/commit/1e0a9159629a76f1fbfe5401a0d71ae7f36da62e))
* harden navigator per-stream TLS egress ([f09e90d](https://github.com/AngerHuman/Muzzle/commit/f09e90da02e51b00ff1b5b8a68d5397c358b300f))

## [0.6.0](https://github.com/AngerHuman/Muzzle/compare/v0.5.1...v0.6.0) (2026-12-21)


### Bug Fixes

* coalesce update.fetch audit into start/finish rows ([fc0879f](https://github.com/AngerHuman/Muzzle/commit/fc0879fe53c55ebe33127ccaf8596a6c86dad78c))
* coalesce update.fetch audit into start/finish rows ([32ee7fe](https://github.com/AngerHuman/Muzzle/commit/32ee7fe7bd8559900519ee7203d32060f4ceedd9))

## [0.5.1](https://github.com/AngerHuman/Muzzle/compare/v0.5.0...v0.5.1) (2026-12-20)


### Bug Fixes

* **web:** contain visually-hidden table content on mobile ([15df3f2](https://github.com/AngerHuman/Muzzle/commit/15df3f24ddc876f8be1b1d8a8fc636d9d77cf7d7))

## [0.5.0](https://github.com/AngerHuman/Muzzle/compare/v0.4.1...v0.5.0) (2026-12-20)


### Bug Fixes

* **web:** polish Hub UI and add a light theme ([b396d43](https://github.com/AngerHuman/Muzzle/commit/b396d439f8f9f0c53df8d4394021e23d0cdade8e))
* **web:** polish Hub UI and add a light theme ([b6933ce](https://github.com/AngerHuman/Muzzle/commit/b6933ce9eb59655c978c32118cbac23f11a9b0d0))

## [0.4.1](https://github.com/AngerHuman/Muzzle/compare/v0.4.0...v0.4.1) (2026-12-19)


### Bug Fixes

* **logs:** unify Ops and Sudo into one activity feed ([3bc33b0](https://github.com/AngerHuman/Muzzle/commit/3bc33b05d6b8618ce2d140ebcf89df6d411a06ed))
* **logs:** unify Ops and Sudo into one activity feed ([6398372](https://github.com/AngerHuman/Muzzle/commit/639837202beffa6db19cb925b749dbd8fb8ba136))

## [0.4.0](https://github.com/AngerHuman/Muzzle/compare/v0.3.2...v0.4.0) (2026-12-19)


### Bug Fixes

* **sudo:** download execd over mTLS without a user token ([c34fd76](https://github.com/AngerHuman/Muzzle/commit/c34fd76bf5fb4cdf96636d91d2e146c53160e8bb))
* **sudo:** download execd over mTLS without a user token ([d7a0d69](https://github.com/AngerHuman/Muzzle/commit/d7a0d6982618065846f05aae1377f8a6b1571ded))


### Bug Fixes

* **execd:** close hash-to-exec TOCTOU and own attempt lifecycle ([67563c3](https://github.com/AngerHuman/Muzzle/commit/67563c38bd78cca6681b8eb2b46928849489608b))
* **execd:** harden shim path and download token validation ([423b4b7](https://github.com/AngerHuman/Muzzle/commit/423b4b7dc119ea5886e898994605c7fd932eb0f7))
* **execd:** harden shim validation and shutdown handling ([846c770](https://github.com/AngerHuman/Muzzle/commit/846c77059c9f51c336f13a454faa8df1ce2a54af))
* **execd:** keep cancelled classification over late timeout ([cabdc0f](https://github.com/AngerHuman/Muzzle/commit/cabdc0f01c8f8604c88a4c7c946745e594a5b4d4))
* **execd:** strengthen and deduplicate lifecycle tests ([943b4ee](https://github.com/AngerHuman/Muzzle/commit/943b4ee82ced8890735a3d93d84c40a5fc7f2f98))
* **execd:** tighten lifecycle invariants after review ([d5e6d73](https://github.com/AngerHuman/Muzzle/commit/d5e6d73c6eaaf0fb9dc305c2f503500cee384d66))

## [0.3.2](https://github.com/AngerHuman/Muzzle/compare/v0.3.1...v0.3.2) (2026-12-18)


### Bug Fixes

* **update:** isolate update.fetch rate limit and retry rate_limited chunks ([9924475](https://github.com/AngerHuman/Muzzle/commit/99244753b450ccf6030633a17040c940f2d10f6d))
* **update:** isolate update.fetch rate limit and retry rate_limited chunks ([9d744ad](https://github.com/AngerHuman/Muzzle/commit/9d744adce1213e19596f9f3faba0ca9d58db4506))

## [0.3.1](https://github.com/AngerHuman/Muzzle/compare/v0.3.0...v0.3.1) (2026-12-17)


### Bug Fixes

* **validator:** allow function-form nonObjectMessage in IsArrayOf ([5b626dd](https://github.com/AngerHuman/Muzzle/commit/5b626dd837b91a57ce6768b00913c3f1d0941e48))
* **validator:** allow function-form nonObjectMessage in IsArrayOf ([2c9c023](https://github.com/AngerHuman/Muzzle/commit/2c9c023ffaf2b85de24859462904d8e2e1433d42))

## [0.3.0](https://github.com/AngerHuman/Muzzle/compare/v0.2.0...v0.3.0) (2026-12-17)


### Bug Fixes

* **execd:** give muzzle-execd its own SemVer and public releases ([3d983d8](https://github.com/AngerHuman/Muzzle/commit/3d983d8ce1bc69011dbe474f7248102aa547266b))
* **execd:** own SemVer and public GitHub Releases ([b012214](https://github.com/AngerHuman/Muzzle/commit/b012214a6c347155b8eb90c9d9924275cd3b83a4))
* **update:** add fleet self-update for per-exclave muzzle-mcp ([a8fdb7f](https://github.com/AngerHuman/Muzzle/commit/a8fdb7f35c86121e49bffd47cf99a92987d341b8))
* **update:** fleet self-update for per-exclave muzzle-mcp ([9ef2022](https://github.com/AngerHuman/Muzzle/commit/9ef202257873f0ffd698c352b940263d1e41841f))

## [0.2.0](https://github.com/AngerHuman/Muzzle/compare/v0.1.5...v0.2.0) (2026-12-16)


### ⚠ BREAKING CHANGES

* **versioning:** handshake no longer carries min/max or WELCOME.version; exclave binaries must be rebuilt against the 0.2.0 Hub.
* **secrets:** drop the primary-field concept and the identity type
* **secrets:** drop the legacy value column; data is the single source
* **ops:** secrets.list discloses field presence markers, not sizes

### Bug Fixes

* @muzzle/validator, the protocol vocabulary, and the server/web adoption ([70ca95b](https://github.com/AngerHuman/Muzzle/commit/70ca95bbc1ea884ca40767a900cef21e8f128fc5))
* **agents-qol:** secret note field + curl recipe in get/inject descriptions ([d41b8f5](https://github.com/AngerHuman/Muzzle/commit/d41b8f5473f4bb2c5203d089c6e90ed290699ce4))
* cut the exclave channel over to the v2 tunnel ([4f47f20](https://github.com/AngerHuman/Muzzle/commit/4f47f201cda0be2cc51e62f9fd9306434e35feb0))
* **execd,client:** allow-all executor, host.json, --sudo-gate ([478822f](https://github.com/AngerHuman/Muzzle/commit/478822f960bf3471378d03cfe72c63c60a278429))
* **execd,docs:** status, keys set, uninstall, allow-all runbook ([6f884a6](https://github.com/AngerHuman/Muzzle/commit/6f884a6a7564796b2ebb90476d3f9b41e9256053))
* **execd:** phase 2 host root executor ([c85c45d](https://github.com/AngerHuman/Muzzle/commit/c85c45d097b3941afc02eaec4951ba89a35a96bb))
* **hub,web:** allow-all gate, execd download, one-command setup ([18c642d](https://github.com/AngerHuman/Muzzle/commit/18c642d1526f16f86c1114d36360e8f399c9bf68))
* **inject:** env-map only secrets.inject with a shared reveal core ([bd41145](https://github.com/AngerHuman/Muzzle/commit/bd4114534238dda27d4dd2c5ac9da27544971b04))
* **mcp:** MCP 2026-07-28 support — server/discover and pooled connections ([8c39e57](https://github.com/AngerHuman/Muzzle/commit/8c39e57e9204c1ffe4c3fc10c30f2e13d0991a5c))
* **ops:** agent-facing login URIs are stripped to scheme://host[:port]/path ([6e7b64e](https://github.com/AngerHuman/Muzzle/commit/6e7b64ed336bcd7b0b0c32f5f472b1dc8e58db47))
* **ops:** expose login URIs in secrets.list; add "host" match strategy ([c0bf9b3](https://github.com/AngerHuman/Muzzle/commit/c0bf9b316dc75c7c625aeddf2ea757013c76bafc))
* **ops:** fail closed on corrupt data blobs - data_corrupt, no fallback ([bc6d60e](https://github.com/AngerHuman/Muzzle/commit/bc6d60eb5d1e312575578bbd9f2ae0436d0f36fd))
* **ops:** paginate secrets.list with limit/offset + page byte budget ([4a0c98e](https://github.com/AngerHuman/Muzzle/commit/4a0c98e240417bda970f1ab0bd51140f448dfc39))
* **ops:** secrets.list discloses field presence markers, not sizes ([be8db8a](https://github.com/AngerHuman/Muzzle/commit/be8db8a3be62ff005dc63d4573c21d71a6313499))
* **ops:** typed-secret fields in the enclave client; list carries type metadata ([64989a5](https://github.com/AngerHuman/Muzzle/commit/64989a5b61ceb7fb31db44d025f5acae249c499a))
* **pqc:** ML-DSA-65 mTLS by default, SPKI certificate rotation, pre-auth caps ([c74bbfe](https://github.com/AngerHuman/Muzzle/commit/c74bbfe4c0786ec7c8c818e62816fb33a83da0fa))
* **protocol:** bounded socket writer and a raisable frame cap ([8192dc0](https://github.com/AngerHuman/Muzzle/commit/8192dc05d1a361d98da8f7fc3cf900a5809693f5))
* **protocol:** colocated sudo-admin REST contracts, readGrantJti, isExecd*Result guards ([d620669](https://github.com/AngerHuman/Muzzle/commit/d620669c251be3fbfb897ddbf9e63175ebe38015))
* **protocol:** sudo gate 2.0.0 allow-all contract ([d2727bc](https://github.com/AngerHuman/Muzzle/commit/d2727bc493ca406a36a17cc017a8e8becbe91536))
* **secrets:** drop the legacy value column; data is the single source ([a6e9a58](https://github.com/AngerHuman/Muzzle/commit/a6e9a58299dfa292ba37bc2ccc366441248f32bf))
* **secrets:** drop the primary-field concept and the identity type ([361b851](https://github.com/AngerHuman/Muzzle/commit/361b851c8f5bd59891ef26ca56d681df290d37c4))
* **secrets:** null in a patch deletes the field (null-deletion convention) ([cc80089](https://github.com/AngerHuman/Muzzle/commit/cc80089deb8e7d8cdb7574b7773a23522b0652e1))
* **secrets:** typed secrets (login/card/identity/note) like Vaultwarden ciphers ([19066bc](https://github.com/AngerHuman/Muzzle/commit/19066bc65c99fbe165c2899446df3cb9b2837b3c))
* **server,hub:** ops-log tail over the admin socket ([2abf3fb](https://github.com/AngerHuman/Muzzle/commit/2abf3fb22075ef83a31edf9016589893c96f4dc4))
* **server:** exclave.created/deleted events + admin request surface ([f296c98](https://github.com/AngerHuman/Muzzle/commit/f296c98e7d1438db3e716068b1c9df895247f937))
* **server:** slot registry, presence and heartbeat primitives ([bc28975](https://github.com/AngerHuman/Muzzle/commit/bc28975703743eb5410281d409c9d3f2b8cf0070))
* **sources,external,web:** declarative config, bind UI, provider-typed bindings ([5aac614](https://github.com/AngerHuman/Muzzle/commit/5aac614ab37f2a3944065db7b71b9625f0903139))
* **sources,secrets,web:** auto-import provider items with pending state and source modes ([a58bd70](https://github.com/AngerHuman/Muzzle/commit/a58bd7009d1fe2b790109a2601cd220a33551efd))
* **sources,web:** allow direct masterPassword in Vaultwarden config + Add Vaultwarden UI ([b6dab5f](https://github.com/AngerHuman/Muzzle/commit/b6dab5fb1d5931a64fe1064b911b6a7edbbbc17e))
* **sources,web:** rename a source from the console instead of recreating it ([bf65214](https://github.com/AngerHuman/Muzzle/commit/bf65214c469a9f03080193b0a556a36a52c85374))
* **sources:** add direct Vaultwarden HTTP + E2EE driver ([54c7b8b](https://github.com/AngerHuman/Muzzle/commit/54c7b8b3b1bbff0c50dbd290987c46b3113a8af9))
* **sources:** support password grant and per-cipher key in Vaultwarden driver ([f396148](https://github.com/AngerHuman/Muzzle/commit/f39614853cc69a4b0046d02f1444b48d8601bce3))
* **sudo:** phase 0 event plane, posture, concurrent MCP ([11892d2](https://github.com/AngerHuman/Muzzle/commit/11892d295ff866d11a8e6516d166f90dcc385061))
* **sudo:** phase 1 server gate, signing, auto-approve, REST ([923cf7f](https://github.com/AngerHuman/Muzzle/commit/923cf7f6052ed4dc84d71be518678bafd05b5271))
* **sudo:** phase 3 client execd, posture, sudo ops and SudoExecTool ([39c26af](https://github.com/AngerHuman/Muzzle/commit/39c26afd05cb06ae761f868c3d9e023851c85f75))
* **sudo:** structured server-side logging for the sudo domain (F53) ([6a8e8e3](https://github.com/AngerHuman/Muzzle/commit/6a8e8e38c718c78eae2bb56474602487a440087e))
* **tunnel:** add protocol phase and direction tables ([fd59146](https://github.com/AngerHuman/Muzzle/commit/fd59146029eee1034099caec53f2791f3ae98f8e))
* **tunnel:** add TLS/mTLS and certificate pinning to the Bun adapters ([d311bdd](https://github.com/AngerHuman/Muzzle/commit/d311bdd38fed1c0a5022b5c566bbc17664195243))
* **tunnel:** close the Step 6 integration gaps ([b82519c](https://github.com/AngerHuman/Muzzle/commit/b82519c5362042613505b77a00fb35522548dc66))
* **tunnel:** implement the ExclaveSession host ([4d42e62](https://github.com/AngerHuman/Muzzle/commit/4d42e628b7d894aa2dc7b6f8f8745a0729be396f))
* **tunnel:** implement the HubServer host ([0159529](https://github.com/AngerHuman/Muzzle/commit/0159529e01d361462eb9f25fe00744f59b47a1a0))
* **tunnel:** run the hosts over real Bun loopback TCP ([b57098a](https://github.com/AngerHuman/Muzzle/commit/b57098aec77312ccdca7664cef352726ecbe6aaf))
* **tunnel:** step 3 — kernel implementation ([7de9e74](https://github.com/AngerHuman/Muzzle/commit/7de9e74ef75ce6d7f9abf57d1130fbaf847a455a))
* **ui-logs:** ops audit log (ops_log table, GET /api/logs) + Logs tab in web UI ([5c20bc2](https://github.com/AngerHuman/Muzzle/commit/5c20bc2c56fe54b8952d813d0a3a1d57fefa5772))
* **vault,sources:** separate policy from value stores (adapters M-A v4) ([df34bec](https://github.com/AngerHuman/Muzzle/commit/df34becc9811294d883159dcf3582c01fbc1bd64))
* **versioning:** add product SemVer and release pipeline ([c3394cc](https://github.com/AngerHuman/Muzzle/commit/c3394ccea50affe9115ff4c1689991b87e6afae2))
* **versioning:** product SemVer and release pipeline ([d79b306](https://github.com/AngerHuman/Muzzle/commit/d79b306f4e053df11ecd33ecd852e982829da3c8))
* **web,server:** logs key column, method filter; origin-marked secret tiles ([8a496ff](https://github.com/AngerHuman/Muzzle/commit/8a496ff3174f6efa0168d9b24d6ebf9c679c7ed2))
* **web:** add structured sudo history to Logs ([ace895d](https://github.com/AngerHuman/Muzzle/commit/ace895d6096c75e244d5e9e4879b8d8fccd93480))
* **web:** logs page rides the hub tail — REST polling is gone ([6c16c45](https://github.com/AngerHuman/Muzzle/commit/6c16c45ac1cd3f078fdc2f29d307f42a95b75ba0))
* **web:** phase 4 sudo gate section and live updates ([da55524](https://github.com/AngerHuman/Muzzle/commit/da5552430ae0f42bd216d27d26eebe6f879590bd))
* **web:** phase model — hub owns the table, Refresh rides the socket ([3b2470d](https://github.com/AngerHuman/Muzzle/commit/3b2470dc9f01555ba6a73406e44001a6d54abdb7))
* **web:** pong watchdog with honest half-open detection ([3a50965](https://github.com/AngerHuman/Muzzle/commit/3a5096586f83ef8266eeea6ed0d396b79a6fd8c4))
* **web:** real exclave presence in the exclaves list and detail dialog ([2a886eb](https://github.com/AngerHuman/Muzzle/commit/2a886eb71c8b99ed3b843dd25ae0ce0e81111fd6))
* **web:** separate edit dialogs for local and bound secrets ([b50a242](https://github.com/AngerHuman/Muzzle/commit/b50a24263f4f71eb41d524480f499ba636294a0e))
* **web:** session history over the hub socket ([d9e8365](https://github.com/AngerHuman/Muzzle/commit/d9e836565c553c2510b5d1009e0ff26a906a974b))
* **web:** typed secrets in the vault UI ([2a3ac06](https://github.com/AngerHuman/Muzzle/commit/2a3ac06a08ea4e2e06d279bb6818fd3aad2adb84))
* **web:** visually separate secret and sudo activity in Logs ([13505e9](https://github.com/AngerHuman/Muzzle/commit/13505e9d76265fe334ab36499f8175aca5ca45f6))
* **wire:** pong carries its own clock and the ping ts it answers ([954634d](https://github.com/AngerHuman/Muzzle/commit/954634de4399d5575f3af2a86994c6e5821aae11))
* **wire:** step 1 — v2 codec in @muzzle/wire ([b4e288f](https://github.com/AngerHuman/Muzzle/commit/b4e288ffa79f72e5c2dff7f8c114276d7da3cc11))


### Bug Fixes

* **allow-all:** execd cache fingerprint, stale docs, installer parent check ([9c0739c](https://github.com/AngerHuman/Muzzle/commit/9c0739c705f13a53108afcd8faaf86c3229a8366))
* **auth:** device sessions live 30 days, not 12 hours ([9f07a2a](https://github.com/AngerHuman/Muzzle/commit/9f07a2adbba61adeddc66bf870e460ff1777920b))
* **bench:** send sigalgs — the adapter is a second muzzle-tcp-v1 client ([66cade7](https://github.com/AngerHuman/Muzzle/commit/66cade7bd61074950eab4016c240e42a4cabdb9e))
* **client:** list_secrets returns the {secrets,total,truncated} envelope ([4417259](https://github.com/AngerHuman/Muzzle/commit/441725980eb2dcd61096ffad27bf1eacd769dff4))
* **client:** restart a changed execd unit and archive v1 config ([e08ccd3](https://github.com/AngerHuman/Muzzle/commit/e08ccd3390d82da1b6a7d7cc020eafc1dfbc6232))
* **clients/basic:** one encode per op; drop the v1 stale_ms parser ([3dd6bc4](https://github.com/AngerHuman/Muzzle/commit/3dd6bc478d4c58ea81d74e43dcac1c665970f5d2))
* **clients/basic:** reset the duplicate streak on READY, not WELCOME ([a2321ae](https://github.com/AngerHuman/Muzzle/commit/a2321ae8ac1569ac0f9262e3e38f64d6c6211521))
* **clients:** abort during UDS connect() no longer starts the exec (F01) ([9f6ae08](https://github.com/AngerHuman/Muzzle/commit/9f6ae08d4861d2726b184d6d52c93b1534188376))
* **clients:** drain in-flight sudo.report at stdin EOF instead of losing it (F29) ([a57f90a](https://github.com/AngerHuman/Muzzle/commit/a57f90ae98491c69f94d2bbfc582d04483f5ad81))
* **clients:** explicit execd version compatibility with a named mismatch error (F17) ([061677b](https://github.com/AngerHuman/Muzzle/commit/061677b548976116fae30e88ed1e6bc2538d49a7))
* **clients:** waitForReady answers terminal/closed sessions immediately (F30) ([7e0af05](https://github.com/AngerHuman/Muzzle/commit/7e0af0558d2b9c115350176c82fb8a1fdece54ff))
* **config:** whitespace-only MUZZLE_SUDO_SIGNING_*_PATH reads as unset (F62) ([9f706bf](https://github.com/AngerHuman/Muzzle/commit/9f706bfcf584d127d302c4a1027bc8c6fdc7ec81))
* **coverage:** load packages/validator/src/types in the manifest gate ([4474dd3](https://github.com/AngerHuman/Muzzle/commit/4474dd3c6153acf9f18f9109ec1ee21a2c387f46))
* **diet:** ship server/fixtures in Docker image; clear 2 biome warnings ([8363fb5](https://github.com/AngerHuman/Muzzle/commit/8363fb56fcd20e92c6b6d5039438f5d5a2378a77))
* **docker:** copy the protocol source into the web stage ([6809888](https://github.com/AngerHuman/Muzzle/commit/6809888b67d396c3d538b8b2498e267144541c84))
* **docker:** include the validator workspace in the image ([5a9fb7c](https://github.com/AngerHuman/Muzzle/commit/5a9fb7ca9d0943cc2bc4195975d4f410fa4b8dfa))
* **e2e:** kill the root execd through pkill in restart and start timeouts (F90) ([a60f778](https://github.com/AngerHuman/Muzzle/commit/a60f778676a6cc0239e25e3ff44885f27cb56f7c))
* **exclave-naming:** audit fallout — regen bun.lock, Dockerfile env, stale docs ([e647cff](https://github.com/AngerHuman/Muzzle/commit/e647cff593f32a174dcb778d16ecce741790f4d6))
* **execd:** apply phase 2 review fixes ([4665469](https://github.com/AngerHuman/Muzzle/commit/4665469b9d294f1501bd737f04037bde5337396d))
* **execd:** clamp narrow profile caps instead of refusing the grant ([ebbeddc](https://github.com/AngerHuman/Muzzle/commit/ebbeddc556538c99d07c87f9f809bca96750cb92))
* **execd:** close the P1 findings from the P0/P1 re-review ([be0a711](https://github.com/AngerHuman/Muzzle/commit/be0a71159b148872dbca588ed121e1a01be42ed7))
* **execd:** close the phase 2 re-review nits ([83d66bf](https://github.com/AngerHuman/Muzzle/commit/83d66bfa7e0179a5f40c58b3c0f334ada7da8aab))
* **execd:** connection capacity — default 128 and a visible executor_busy verdict (F23) ([454c97f](https://github.com/AngerHuman/Muzzle/commit/454c97f72122c2ba2913b8c619fe2e6012bd9438))
* **execd:** digest the argv in the audit line instead of writing it raw (F24) ([d1c8182](https://github.com/AngerHuman/Muzzle/commit/d1c81828778f24fa5016c6a26f3462d2f49312e8))
* **execd:** keep the oversize-failed connection tracked until close (F13) ([561ff20](https://github.com/AngerHuman/Muzzle/commit/561ff2080e8658709ed6b00aab36ab41994e67c9))
* **execd:** name the caller in the allowedUids refusal (F25) ([cc93e57](https://github.com/AngerHuman/Muzzle/commit/cc93e57d2f4642a6639f9650e3948a758552d084))
* **execd:** one shared output budget so the frame fits the 4 MiB cap (F15) ([fdb21b3](https://github.com/AngerHuman/Muzzle/commit/fdb21b3c67cfed4230c4eb41a93c0ec240df770a))
* **execd:** pin the jti directory and WAL sidecars like the db (F18) ([0789ec0](https://github.com/AngerHuman/Muzzle/commit/0789ec02a9f2a25d44b9b007f5b52cdc2d1ac2e7))
* **execd:** pin the runner test caller to the real uid ([c113fa7](https://github.com/AngerHuman/Muzzle/commit/c113fa71969049c80c6b3b304148bca9392fd4fc))
* **execd:** read the config/policy files through an O_NOFOLLOW fd (F09) ([044d50e](https://github.com/AngerHuman/Muzzle/commit/044d50ebc9aee6cda2aa5f9d94c64412522ee8d9))
* **execd:** refuse setuid/setgid binaries for non-root runs (F08) ([78a904a](https://github.com/AngerHuman/Muzzle/commit/78a904a2e81e33877198f57620bdbeaf2bd43771))
* **execd:** settle cancel/shutdown that land during the binary re-check (F02) ([a212c71](https://github.com/AngerHuman/Muzzle/commit/a212c7175cabe283bbb100e69ddd17ae5d424bfd))
* **execd:** validate the grant jti before it reaches the unit name (F10) ([39d04d8](https://github.com/AngerHuman/Muzzle/commit/39d04d8f342b8edddbab45b6949526ccc52cbcf6))
* **external,web:** keep an upstream deletion as evidence, not as a mirror of the last read ([d5ef4b9](https://github.com/AngerHuman/Muzzle/commit/d5ef4b9a78fb353a59ce3dce351c763e5b073377))
* **external:** inline types-only module for coverage manifest ([7d7fc10](https://github.com/AngerHuman/Muzzle/commit/7d7fc10f8e1321bcac291dd749f75bbbfd3400cd))
* **framing:** report an oversized line the moment it crosses the cap (F14) ([6dca6e9](https://github.com/AngerHuman/Muzzle/commit/6dca6e972cff9c6cc20258422a603b8307c46abf))
* **hub,web:** close the review's open edges — response sends checked, filterRef synchronous ([9ced8ce](https://github.com/AngerHuman/Muzzle/commit/9ced8cefd3668df24a4fa469f24b595a1f5d8856))
* **hub:** kill the zombie channel — failed send now closes, never forgets ([a67ddc9](https://github.com/AngerHuman/Muzzle/commit/a67ddc98ec309cb78ff405939a15a7d295fedf3d))
* **mcp:** keep the in-flight entry until the tool call settles (F28) ([d01a609](https://github.com/AngerHuman/Muzzle/commit/d01a609a99a334b722a8d434ef8c4cd9720546b4))
* **mcp:** queue tools/call past the concurrency cap instead of rejecting (F27) ([739f941](https://github.com/AngerHuman/Muzzle/commit/739f941831a6d509f3a319fc614268896310656a))
* **migration:** make the exclave rename atomic and idempotent ([3901d51](https://github.com/AngerHuman/Muzzle/commit/3901d5188dcad550cd39eecf88c79c03cc68e1b1))
* **review:** P1 review — socket-writer docstring, setMaxFrameBytes seam, WIRE_FRAME_CAP dedup ([e398833](https://github.com/AngerHuman/Muzzle/commit/e3988339f27569df7e8114c1fdb3bbca6375d8f5))
* **secrets:** prototype-safe projections; scope null-deletion to merges ([a53a401](https://github.com/AngerHuman/Muzzle/commit/a53a401f46b98f6f0978c17bb93305d3013fee20))
* **secrets:** strip query/fragment from login URIs before parsing; harden review findings ([8f5b0e7](https://github.com/AngerHuman/Muzzle/commit/8f5b0e7cf5364f8072087976422f1954912215cc))
* **server/tunnel:** align session ids, presence, shutdown and identity ([625f52c](https://github.com/AngerHuman/Muzzle/commit/625f52c1a34ef996464f26d6f84c9f292b709190))
* **server:** budget the vault page to the Op wire cap ([5e0d351](https://github.com/AngerHuman/Muzzle/commit/5e0d351444fee992afadc15a6961e64d26216c14))
* **server:** honor the session timeout and stop faking presence ([25108b9](https://github.com/AngerHuman/Muzzle/commit/25108b9c17db3d0f55a8db5b993552d94651e999))
* **server:** index sudo_requests by created_at (F57) ([9fe2495](https://github.com/AngerHuman/Muzzle/commit/9fe2495b7a68602a45c7cecd0ecb4cfc91dfa5dd))
* **sources,db,web:** close remaining M2/M4/M5/L4 review items ([2820cf1](https://github.com/AngerHuman/Muzzle/commit/2820cf1bd8dbb759e554aaa4505f452527fc9e3b))
* **sources:** close H1/M1-M5/L1-L9 review findings (singleflight unlock, capped stream, redirect guard) ([3230595](https://github.com/AngerHuman/Muzzle/commit/323059539ccfbc8b4ab9926f84f64bb05dfc0cf5))
* **sudo-exec:** drop unit restrictions inherited by the systemd-run scope payload ([5f5b9db](https://github.com/AngerHuman/Muzzle/commit/5f5b9dbc66105ad10cf61cc3c519fb3cff438130))
* **sudo-exec:** let sudo_exec use the network — drop unit restrictions inherited by the scope payload ([193f1fd](https://github.com/AngerHuman/Muzzle/commit/193f1fd90c50e056cf03ad2742d57b605f5c9e93))
* **sudo-gate:** parse every sudoers form that grants the agent user ([f6ba0e9](https://github.com/AngerHuman/Muzzle/commit/f6ba0e98204949ddab646c6e29078f367091393e))
* **sudo-gate:** parse every sudoers form that grants the agent user ([4efb88b](https://github.com/AngerHuman/Muzzle/commit/4efb88b328ca5f601059cb1d242fa77cfce1f825))
* **sudo-gate:** reuse a current executor and probe as the agent uid ([26b2f5e](https://github.com/AngerHuman/Muzzle/commit/26b2f5e542a7178c2f9f0ca54cd842433f85c33f))
* **sudo-gate:** reuse a current executor and probe as the agent uid ([0baca9f](https://github.com/AngerHuman/Muzzle/commit/0baca9f58a8b6e9d93e32f399ce56c325a50f3e2))
* **sudo-gate:** strip inline sudoers comments and keep ! runs after commas ([d5eac78](https://github.com/AngerHuman/Muzzle/commit/d5eac78bd4f848acf3a752c255787393d6a29883))
* **sudo/ops:** bound idempotencyKey length like requestId (F61) ([ecbe9b6](https://github.com/AngerHuman/Muzzle/commit/ecbe9b6624efe70313d138cfef1f62dd9e90b943))
* **sudo:** apply phase 1 review cleanup ([6d5a58a](https://github.com/AngerHuman/Muzzle/commit/6d5a58a4ae5c2ba48a107a08130317bf1ef6822f))
* **sudo:** apply phase 3 review fixes ([0912a7f](https://github.com/AngerHuman/Muzzle/commit/0912a7f6c3495ad77fb270a6eb5f998e631bfcbb))
* **sudo:** bound the audit-list payload and shrink the WS nudge (F63) ([39ba5c4](https://github.com/AngerHuman/Muzzle/commit/39ba5c435bbc89f15db58f783b9cc4ea44d51a85))
* **sudo:** clamp the expiry timer delay to the 32-bit range (F40) ([b8da8dd](https://github.com/AngerHuman/Muzzle/commit/b8da8dd7b78fc9ae92d68197198fdbbfc2494af1))
* **sudo:** close the production P0/P1 review findings ([ddefaab](https://github.com/AngerHuman/Muzzle/commit/ddefaab6e5d39641c2e9c68fe28685638b953bb7))
* **sudo:** compare timeout_ms in the idempotent replay (F49) ([bc77013](https://github.com/AngerHuman/Muzzle/commit/bc77013fac102168007a992dbe1481f5d62eaa9f))
* **sudo:** idempotent 4403 cascade + startup reconcile (F52) ([b55ad9a](https://github.com/AngerHuman/Muzzle/commit/b55ad9af01946f24e3fd31318cf5ce86f2327868))
* **sudo:** mint only when the executor pins the active signing kid (F47) ([d4b76b9](https://github.com/AngerHuman/Muzzle/commit/d4b76b972b84d4f9977f68159a26863e4a7f7322))
* **sudo:** neutral request_id_conflict — no requestId echo (F48) ([5eeb0df](https://github.com/AngerHuman/Muzzle/commit/5eeb0df7d9627ecbea1ef1d5190405979a4e54f5))
* **sudo:** nextBefore only when another page exists (F64) ([4882745](https://github.com/AngerHuman/Muzzle/commit/4882745c7f40e21216afa7a44814555137d6eda7))
* **sudo:** refuse sudo on a revoked exclave; document the audit cursor ([1d8ef46](https://github.com/AngerHuman/Muzzle/commit/1d8ef466a15ca14b768fd5d2fd01e22b8a19e0ba))
* **sudo:** reject a grant whose attested posture does not match the request ([08eeca3](https://github.com/AngerHuman/Muzzle/commit/08eeca389e4f888d65b8a2822bd03f2bcdc7b5ec))
* **sudo:** reject a staged key pair identical to the active pair (F19) ([3bb8796](https://github.com/AngerHuman/Muzzle/commit/3bb87969f85efa694cb888c4af2b07956a4f5349))
* **sudo:** settle connect on close; report execd refusals; terminal closes are not recoverable ([a225ab6](https://github.com/AngerHuman/Muzzle/commit/a225ab680a13e326a27e2f5de3dea4ee69ca519e))
* **sudo:** sudo.status scrubs only its own exclave's grants (F50) ([7b14106](https://github.com/AngerHuman/Muzzle/commit/7b141068f1f59730b2f248c67647d45755f1b5e2))
* **sudo:** the expiry coordinator never re-arms behind the shutdown (F39) ([c06cf91](https://github.com/AngerHuman/Muzzle/commit/c06cf91ca7dd1a87d1777acebe08ef7057127daf))
* **sudo:** verify the attested posture before minting a grant ([ab6cb99](https://github.com/AngerHuman/Muzzle/commit/ab6cb99c853bf540d94e797b15e565543558fd3c))
* **transport:** report short and failed socket writes as failed sends ([1226a88](https://github.com/AngerHuman/Muzzle/commit/1226a88e9dc8aa1f43efd2901790ca58e72390c4))
* **tunnel:** align handler contracts with the approved design ([8e5582a](https://github.com/AngerHuman/Muzzle/commit/8e5582ac564027cc2dc4f85b8e5998f546247e28))
* **tunnel:** close the admission, pin and slowloris gaps ([ed27825](https://github.com/AngerHuman/Muzzle/commit/ed27825c42185bbbf214853d3689c37257392db0))
* **tunnel:** close the remaining Step 4 review gaps ([65a6891](https://github.com/AngerHuman/Muzzle/commit/65a68918683262bf1eb7beb6b20f8754fd37786d))
* **tunnel:** drain the read loop before onDisconnected ([2a41342](https://github.com/AngerHuman/Muzzle/commit/2a41342d1f4d2768f94d9bb9acea33b8c09596b0))
* **tunnel:** finish a drain after in-flight ops; bound the op queue ([94e69f7](https://github.com/AngerHuman/Muzzle/commit/94e69f71cd2d6265378ed2b40254c0f098edaa1d))
* **tunnel:** guard stale attempts and host policy in ExclaveSession ([7bf4d44](https://github.com/AngerHuman/Muzzle/commit/7bf4d44131e3f6a4c282b09184b60efefc2c30d2))
* **tunnel:** handshake timeout is host-owned; phase tables in the wire package ([f2cbaee](https://github.com/AngerHuman/Muzzle/commit/f2cbaee8c97254e75d16cd1990dfa3eecc321613))
* **tunnel:** honour TLS verdicts, preserve close errors, cap the buffer ([ac82507](https://github.com/AngerHuman/Muzzle/commit/ac82507ff5e8bf78389620fe98a8a45b40c68aad))
* **tunnel:** keep acks out of the inflight gate; harden hub edges ([b371e09](https://github.com/AngerHuman/Muzzle/commit/b371e091f2a73d52e7dfdaa5a0c7c1ff9e919474))
* **tunnel:** let policy decide on auth codes; mirror the dialer seam ([995f7e0](https://github.com/AngerHuman/Muzzle/commit/995f7e0028bf98c02bbd32746d4c9c2c2a348768))
* **tunnel:** re-export MESSAGE_TYPE; harden the wire decorator guard ([da9021d](https://github.com/AngerHuman/Muzzle/commit/da9021dc6d6ce1c85752cd83e08c229720d9d512))
* **tunnel:** report a wrong pin on any handshake outcome ([63cbc14](https://github.com/AngerHuman/Muzzle/commit/63cbc14001e73648f1455438843d4fc28f95f1c4))
* **tunnel:** step 3.1 — close escalation, control-frame headroom, option guards ([20cb9b6](https://github.com/AngerHuman/Muzzle/commit/20cb9b6bb16f5f6ab78db60164d99d73c581d7a1))
* **tunnel:** tolerate an in-flight renew while draining ([8498919](https://github.com/AngerHuman/Muzzle/commit/8498919e744683ab3a3f929f7e662080f91f105e))
* **ui-logs:** isolate the audit write, honest window claims, opId pairing ([8dcbc9f](https://github.com/AngerHuman/Muzzle/commit/8dcbc9f0063821806756baa9859d702481e2f8af))
* **v4:** close critic P0/P1 findings, REST/audit parity, and Web UI ([5887d70](https://github.com/AngerHuman/Muzzle/commit/5887d702a596f5503bdf56ed95ec2bde990aa292))
* **web,docker:** ship protocol sources and fixtures; restore icon frames ([2298950](https://github.com/AngerHuman/Muzzle/commit/229895029e3e72bf199a8cff71b678ed84d71097))
* **web,hub:** Argon round — baseline log pages replace, all-shape guards finish, no leak ([352a980](https://github.com/AngerHuman/Muzzle/commit/352a98041c15487e5ef818561fd5af15684fd201))
* **web,server:** close four staleness holes the debate probes found ([eed9485](https://github.com/AngerHuman/Muzzle/commit/eed948522d353d6375331e4af99a7366faa10bf2))
* **web:** address review findings on the Add source dialog ([e8e78e5](https://github.com/AngerHuman/Muzzle/commit/e8e78e52c2a93116680027d6e094f4e9deaa2c72))
* **web:** apply phase 4 review fixes ([62cdf5e](https://github.com/AngerHuman/Muzzle/commit/62cdf5e17f1801b9b039fa27e2e45137f03326ff))
* **web:** biome clean after DialogShell (aria-ignore, fragments, unused import) ([839ba36](https://github.com/AngerHuman/Muzzle/commit/839ba3606d00c8aa3fe1627eeda8f2b2e89a2914))
* **web:** bound dialog review findings ([fac447d](https://github.com/AngerHuman/Muzzle/commit/fac447dd4927481351d9dcecb574307d16abed32))
* **web:** do not trim secret field values before sending ([83a7e2f](https://github.com/AngerHuman/Muzzle/commit/83a7e2f9db69b9ad0c787547410945917ab3a9e1))
* **web:** full-shape record validation, manual refresh bypasses baseline ([f2fef45](https://github.com/AngerHuman/Muzzle/commit/f2fef4549e7de33f35ab7fc470b651e21163deaa))
* **web:** import protocol via the admin/vocabulary subpaths ([383eff0](https://github.com/AngerHuman/Muzzle/commit/383eff07ae0b9ecc649aca0938ad9b1b69299ca8))
* **web:** jittered backoff, subpath-safe ws url, upsert on build ([69f830d](https://github.com/AngerHuman/Muzzle/commit/69f830dd209782511a2839da8677ca33546b3d3c))
* **web:** make the bound-secret URIs field's read-only state explicit ([3755379](https://github.com/AngerHuman/Muzzle/commit/375537965f902a5c9a32c961895c98eec7a4c42c))
* **web:** modal Add source form with an inline kinds-404 error ([69c90ae](https://github.com/AngerHuman/Muzzle/commit/69c90aebd80cae1ba2483c65cd3ea0e393ec2848))
* **web:** preserve URI match strategies and make URI deletion stick ([67b7c1d](https://github.com/AngerHuman/Muzzle/commit/67b7c1d7973d1f970536b595b74450972227e512))
* **web:** roving tabindex and non-dangling aria-controls on the Logs tabs (F78) ([4ddb81a](https://github.com/AngerHuman/Muzzle/commit/4ddb81a18b57e047b76bdb1f816af78db66c88bc))
* **web:** show a bound secret's synced URIs in the edit dialog ([5b193aa](https://github.com/AngerHuman/Muzzle/commit/5b193aa0d84c91661ee908f6b599d50e9b93058f))
* **web:** single-writer presence, guarded ingest, live-path tests ([5864349](https://github.com/AngerHuman/Muzzle/commit/586434902e460fdac13136aaece28e67d2d609f8))
* **web:** skip redundant REST cold-start on ExclavesPage when hub is already live ([44eae53](https://github.com/AngerHuman/Muzzle/commit/44eae53ebd2dd43fc2cfd2f84546b7ed8fa677f5))
* **web:** snapshot outranks stale state, monotonic downloads tally ([5522499](https://github.com/AngerHuman/Muzzle/commit/552249949f7b758b02e89d4ded0f90cec0281882))
* **web:** unlock resync on disconnect, cap Load older at MAX_ROWS, preserve in-flight session upserts ([b5fd218](https://github.com/AngerHuman/Muzzle/commit/b5fd2182bc4ad6ca3f209a0553e6e01f2fb5a359))
* **web:** widen ExclaveDetailDialog, fix session table overflow and LogsPage layout ([4f0ea3b](https://github.com/AngerHuman/Muzzle/commit/4f0ea3b924c31751f5aa272e9d67dcd437b5e8a1))
* **wire:** step 1.1 — union API, seq tracker, reader hardening ([72a2944](https://github.com/AngerHuman/Muzzle/commit/72a294426be684bf76ffebf308d3841293cf97fa))
* **wire:** type welcome.limits as the exported WelcomeLimits ([54163c1](https://github.com/AngerHuman/Muzzle/commit/54163c14e1d68f165e2071b81fbf234b8864723e))


### Performance Improvements

* **execd:** hash the prepare binary last and single-flight it (F03) ([1349a16](https://github.com/AngerHuman/Muzzle/commit/1349a16d953a2229696cbc26d6d39f7e6aeb7b18))

## 0.2.0

The first release of the one-version line (see [`docs/versioning.md`](docs/versioning.md)):
a single product SemVer covers the Hub, the web console and every exclave binary,
and the repository-root `version.txt` is its only source of truth. The sections
below accumulated while the project had no releases; each keeps its own title and
its original order (newest first). Every later release is generated by
release-please from Conventional Commits.

### env-map injection: `secrets.inject` takes `Record<envVar, field>`

**Breaking, on both sides of the wire together.** `secrets.inject` (and the
`inject_secret` MCP tool) replaces the single-variable `envVar` (+ optional
`field`) form and its `{value}` answer with one atomic, multi-field call:

- **Params** are `{key, env, command, args?}`. `env` is a plain object of 1..16
  entries mapping environment variable names to fields of ONE secret, e.g.
  `{USER: "username", PASS: "password"}`; `text`/`note` secrets map
  `{TOKEN: "value"}`. Every env name must be a shell-safe identifier that is not
  on the inject denylist (`LD_*`/`DYLD_*`, runtime/interpreter paths, shell
  startup, the TLS trust store, proxy routing, and the prototype names
  `__proto__`/`constructor`/`prototype`), and every value a field name.
- **Result** is `{values, sensitiveFields}`: one value per requested field plus
  the Hub-computed sensitive subset, so only passwords, TOTPs, card numbers and
  codes are redacted from the child's output while a username or card brand
  stays readable.
- **Atomic:** a missing, denied or empty field fails the whole op with zero
  values, and nothing is spawned. There is no legacy form: an old `{envVar}`
  call (or a missing `env`) is `bad_request` before any vault read.
- The MCP tool takes `{key, env, command, args?, cwd?}` with `env` required; it
  checks presence only and lets the Hub own the name policy.
- Empty field values now answer `field_not_found` on the reveal path, including
  the single-field `secrets.get` wrapper (which previously returned `""`).
- Roll out the Hub and the exclaves **together**: an old exclave against a new
  Hub gets `bad_request`, and a new exclave against an old Hub gets
  `bad_request`.

### Sudo Gate v2: allow-all mediated root channel (`feat/sudo-gate-allow-all`)

The Sudo Gate is now **allow-all**. The Hub is the single switch and source of
truth; there is no local command policy on the host. An exclave requests a
signed one-shot grant from the Hub for a prepared command spec, and
`muzzle-execd` verifies the signature and compiled-in invariants before running
the command as root. The gate ensures all root execution goes through a single
signed, audited, and revocable channel rather than restricting commands locally.

**Breaking:** `EXECD_PROTOCOL_VERSION` is `2.0.0` with no backward
compatibility — older `muzzle-mcp` binaries receive `protocol_mismatch`. Roll
out the Hub first, then upgrade each host with the new `--sudo-gate` command.

- **Removed:** `/etc/muzzle/sudo-policy.json`, `executor.json`, profiles,
  argv matchers, `allowedBins`, `policyHash`, `--print-unit`, `--check-config`,
  and `policy add`. `clients/execd/src/policy.ts` is gone; the interpreter
  denylist moved to `invariants.ts` and is explicitly documented as a sanity
  guard, not a security boundary.
- **`host.json`:** the sole local authorization state (`{v, hostId,
  allowedUids, allowedExclaves}`), typed and validated in
  `@muzzle/protocol/host-state`. `hostId` is immutable (`SIGHUP` refuses a
  change); writes are locked and additive on re-run.
- **`--sudo-gate`:** one-command host activation. Validates source/target
  paths, self-installs to `/opt/muzzle/agents/<exclave>/muzzle-mcp`
  (`0755 root:root`), downloads `muzzle-execd` using a Console token
  (`POST /api/execd/download-token`, `GET /api/execd/download?token=...`,
  `x-execd-sha256` required), writes `grant-keys.json` only when absent,
  creates the `muzzle-sudo` group and systemd unit, and reloads or restarts
  the service. Never creates the agent user; `--allow-uid`/`--agent-user`
  requires an existing non-root, non-sudo account.
- **Upgrade & v1 cleanup (`7be3b86`):** `--sudo-gate` now restarts
  `muzzle-execd.service` when the systemd unit file changes (such as migrating
  a v1 `--config`/`--policy` unit to the v2 `--host`/`--keys` unit), not only
  when the binary version changes. On upgraded hosts it archives legacy
  `/etc/muzzle/executor.json` and `/etc/muzzle/sudo-policy.json` to
  `*.migrated`.
- **Re-run without a token, probe as the agent uid:** `--sudo-gate` with neither
  `--token` nor `--execd-file` now reuses an installed `muzzle-execd` that
  already reports `2.0.0`
  (`muzzle-execd /usr/local/sbin/muzzle-execd — unchanged 2.0.0 (installed; no
  token needed)`), so updating `host.json`/the unit no longer needs a fresh
  single-use Console token. An older, pre-2.0 or missing binary is still
  refused, naming the installed version and pointing at
  `--token`/`--execd-file`; an explicit source still installs those bytes (with
  the downgrade guard). The posture summary no longer probes as root: it runs
  `sudo -n -u #<uid> -- /usr/local/sbin/muzzle-execd --probe --socket …` (or
  `runuser` where sudo is absent), so the check carries an admitted uid and no
  `{"event":"refused","callerUid":0}` audit line lands in journald on every
  install. A probe that cannot answer is informational, and a host with neither
  sudo nor runuser prints `probe skipped (no sudo/runuser)` instead of falling
  back to root.
- **`sudo_exec` network fix:** the generated `muzzle-execd.service` no longer
  sets `RestrictAddressFamilies=AF_UNIX AF_NETLINK` — nor the likewise
  payload-inherited `ProtectHome=read-only` and `UMask=0027`. A
  `systemd-run --scope` child is forked inside the execd unit, so the unit's
  seccomp filter (and mount namespace / umask) is inherited by the payload:
  root commands got `EAFNOSUPPORT` for `AF_INET`/`AF_INET6` and `apt-get update`
  failed with a misleading "Temporary failure resolving". `sudo_exec` commands
  can use the network again (and write `$HOME` / get normal file modes); the
  daemon itself still opens no network listener, and command policy stays
  Hub-only.
- **`execd` CLI:** `status` (read-only, no Hub session), `keys set <path>`
  (atomic rotation + `SIGHUP`), `uninstall [--purge] [--force]`, and
  `--version`/`-v`; global flags `--host`, `--keys`, `--socket`,
  `--socket-group`, `--jti`; `SIGHUP` reloads `host.json` and keys.
- **Hub:** `evaluateSudoGate` checks posture, Linux, and `sudo_enabled`, then
  signs the prepared spec as-is (`runAsUid`/`runAsGid` `0`, TTL ≤ 60 s, `jti`).
  Added `POST /api/execd/download-token` (admin) and `GET /api/execd/download`
  (token-only, single-use, 10 min); `muzzle-execd` is built via `BuildQueue`
  and cached by target + sha256. `allowedBins` was removed from the API and
  validation; the legacy `sudo_allowed_bins` SQLite column remains in the
  schema as `TEXT NOT NULL DEFAULT '[]'` for compatibility and is never written.
- **Hub posture identity check (`posture_mismatch`):** `sudo.request` no longer
  signs whatever `hostId`/`callerUid` the agent claims. Before the idempotency
  replay and before any mint, the stored `Attest.posture` must confirm
  `executor.hostId`, `executor.callerUid` (the execd probe's `SO_PEERCRED` uid)
  and `agentUid`; a null `agentUid` fails closed. A disagreement answers
  `sudo_unavailable` with `details.reason = "posture_mismatch"` and
  `details.field` (409 over REST), logs `[sudo] gate refused` with the
  `exclaveId`, and writes no `sudo_requests` row — so a replay cannot ride a
  posture that has changed since the original request. Residual limit: the
  posture is self-attested and not bound to an execd host key, so this closes
  accidental, stale and inflated claims rather than a fully malicious execd;
  execd's own `host.json`/`SO_PEERCRED` verification is still the boundary.
- **Web console:** one toggle and one copyable command prefilled with
  `--allow-uid` and a one-shot token; the allowlist editor and host-setup
  snippets were removed; the token is re-minted on render/copy.
- **Blast radius (accepted):** a compromised agent or Hub gets root on the host
  within the compiled-in invariants (root-owned binary + `sha256`, interpreter
  denylist, systemd scope, `hostId`/`callerUid`/`exclaveId`/`jti`, ≤ 60 s).
  Preventive command restrictions belong in a separate Hub-side risk engine
  before signing.
- **Tests:** 1932 unit / 18 e2e, clean typecheck.
- **Docs:** `docs/ops/sudo-execd.md` and `docs/design/sudo-gate.md` updated
  for allow-all; `sudo-phase-*.md` and `spike-fexecve-result.md` marked as
  historical.

**Breaking change (docker-compose):** `MUZZLE_WEB_PASSWORD` is now required —
`${MUZZLE_WEB_PASSWORD:?…}` fails `docker compose up` immediately instead of
starting with a random password printed only to container logs; set it in `.env`
or the environment. `secrets.json` (`VAULT_SEED_FILE_PATH`) is now optional:
the seed mount is commented out by default — copy `secrets.example.json` to
`secrets.json` and uncomment both lines to seed on first start.

### PQC mTLS: ML-DSA-65 by default (`pqc-mldsa-mtls`)

**Breaking change:** the default self-signed certificate algorithm is now
`ml-dsa-65` (PQC, RFC 9881) instead of `ed25519`, for both the server
(`MUZZLE_TLS_CERT_ALG`) and client certificates (`MUZZLE_EXCLAVE_CERT_ALG`);
`ed25519` remains a valid explicit value (rollback). The `muzzle-tcp-v1` wire
contract is extended **additively** with the client `pins 0x07` frame (all
other frame types and close codes are unchanged). Previously built Ed25519
binaries without explicit `sigalgs` will not connect to an ML-DSA-65 server —
**client rebuild is required**.

- SPKI pins (RFC 7469, `sha256/<base64>` of DER SPKI) alongside fingerprint256:
  a certificate reissued with the **same key** is accepted by clients via its
  SPKI pin — rotation without rebuilding binaries. The built-in generator
  always creates a new key, so same-key reissue is only possible via external
  certificates (`MUZZLE_TLS_CERT_PATH`/`MUZZLE_TLS_KEY_PATH` or `keyPem` in
  `createSelfSignedCert`).
- Additive client frame `pins 0x07` (`{type:"pins", pinsHash}` — sha256 of the
  normalized fingerprints of the binary's pin set): sent by the client after
  each `welcome`. Older servers silently ignore the unknown frame type; older
  clients do not send it.
- `exclaves.last_seen_at` / `exclaves.last_pins_hash` (+ migration):
  `last_seen_at` is written on successful mTLS handshake, `last_pins_hash` from
  the `pins` attestation frame.
- `GET /api/exclaves/rotation-status` (admin auth): per non-revoked exclave
  `lastSeenAt`/`lastPinsHash`/`stale`, plus `?pinsHash=<hex>` → `upgraded` and
  `safeToRotate` (server certificate rotation gate).
- Pre-auth caps on the exclave TCP listener: `MUZZLE_EXCLAVE_MAX_CONNECTIONS`
  (default 256) and `MUZZLE_EXCLAVE_MAX_PER_IP` (default 128 — all exclaves
  behind one NAT share a `remoteAddress`). The cap runs in `open`, i.e. AFTER
  the completed handshake: it bounds concurrently open sockets and closes the
  gap between handshake and `admit()`, but does NOT count incomplete handshakes
  — **it does not protect against slowloris**. Refusal calls `terminate()`
  without `bye`, logs a throttled `console.warn` naming the env var, and
  increments an in-memory rejection counter.

- On Bun 1.4.5 both sides must pass an explicit `sigalgs` list containing
  `mldsa65` (TCP listener always; exclave session when ML-DSA is in the pins or
  client certificate).
- `MUZZLE_EMBED_SERVER_CERTS` — multi-pin `[current, next]`: any matching
  fingerprint256 is accepted; an invalid list logs `console.warn` with the
  reason and falls back to the single pin (fail-loud). Pins are joined in `ca`
  with newlines: directly concatenated PEM blocks are rejected wholesale by
  BoringSSL (`Invalid CA`).
- Fail-loud config: unknown env algorithm and algorithm drift on disk in
  `server-cert.pem` log `console.warn`; unparseable cert/key abort startup
  before `Bun.listen`.
- The auto-generated certificate (`server-cert.pem`/`server-key.pem` next to
  the DB) serves only the exclave TCP port; HTTPS/WSS is enabled only with
  explicit `MUZZLE_TLS_CERT_PATH`/`MUZZLE_TLS_KEY_PATH`.
- RFC 5280: validity encoded as UTCTime for 1950–2049 and GeneralizedTime for
  > = 2050; IPv6 in `IP:` SAN supports 16 bytes, `::`, IPv4-mapped
  (`::ffff:127.0.0.1`), and `%zone`. `MUZZLE_TLS_CERT_DAYS` applies to both
  server and client certificates.
- Verified live on Bun 1.4.5: all 4 Ed/ML-DSA combinations carry traffic; a
  client without `sigalgs` against an ML-DSA server aborts the handshake before
  any application byte.
- `subjectAltName` is no longer `critical` when subject is non-empty (RFC 5280
  §4.2.1.6), so regenerated certificates have a different fingerprint256; pins
  for certificates already on disk are unaffected.

### sources always enabled, `MUZZLE_SOURCES` removed (`sources-imrpove-ui`)

- Removed the `MUZZLE_SOURCES` toggle: `sourcesEnabled` was removed from
  `ServerConfig` and `loadConfig`; the provider registry, `singleflight`, and
  sync timer are created unconditionally, and
  `registerSourceRoutes`/`registerExternalRoutes` are no longer gated behind
  `if (providers)`. Operators who had the variable set to `0` can simply remove
  it: it is now ignored rather than switching modes.
- Rationale: the shipped `docker-compose.yml` did not set the variable at all,
  so the feature was disabled by default in deployment and the Sources page
  returned 404. One mode means one behavior to maintain and test.
- 404 on `/api/sources` still produces a meaningful message, now indicating a
  version mismatch ("console is newer than gateway") rather than "enable the
  env var". Copy in `SourcesPage` was updated to drop env mentions; the
  disabled-feature test was renamed to test an older gateway.
- Tests: `server/test/sources-api.test.ts` starts a normal test server with no
  overrides — source routes are always present. Run: 684 tests, coverage gate
  passes.

### rename source from console (`sources-imrpove-ui`)

- `PATCH /api/sources/:id` now accepts `name`. Previously the name was
  immutable, and fixing a typo in an alias required recreating the source and
  rebinding all secrets. The name is validated with the same `NAME_RE` as on
  create: renaming cannot produce a string `POST` would reject.
- Duplicate name returns `409` with the same message as create: checked before
  `UPDATE`, and a two-writer race catches `UNIQUE constraint failed` into the
  same `409` instead of `500`.
- Only `name` changes: `id` (referenced by bindings in `external`), `kind`,
  `config_json`, and `credential_ref` are untouched. Renaming is therefore safe
  on a disabled or locked source — the server neither reads nor decrypts
  anything.
- `EditSourceDialog` is a single form with one field. Adding `baseUrl` and
  `config` would duplicate `AddSourceDialog` for fields that require secrets in
  the browser; those remain API-only.
- The `Rename` button in the table row stays enabled even when `enabled=0` or
  `decryptable=0`: the name is independent of driver state.
- Tests: new `server/test/sources-api.test.ts` (rename preserves
  `id`/`kind`/`config` and does not return secrets; `409` on duplicate name;
  `422` on invalid name; reusing own name is not a conflict) and
  `EditSourceDialog.test.tsx` (prefill, patch body, local validation before
  request, server error text, close without request when unchanged). The page
  test verifies the list is re-fetched after rename rather than showing local
  input.

### deletion in source as a fact, not a reflection of the last read (`vibe/vaultwarden-deletion-sync`)

- Bindings now separate two facts: what the source last **reported** about an
  item and when we last **checked**. The first is replaced only by a complete
  read; the second advances on every attempt. Consequently, an undecrypted item
  is not an observation at all — `toBindingObservation` returns `null` rather
  than an empty observation, so a pass cannot wipe the field map, `revision`,
  or trash flag. Previously a single `UPDATE` overwrote everything, and a
  temporarily missing org-key cleared `external_deleted_at`, `presence_json`,
  and `revision` (silently stripping the revision guard from `cache` secrets on
  `reveal`).
- The rule lives in one pure function (`features/external/state.ts`) tested
  without DB or SQL; the repository no longer knows about deletion:
  `writeBindingObservations` writes an observation atomically, and
  `touchBindingChecks` separately records that all bindings of a source were
  checked. Three-valued logic is no longer encoded in a `CASE` expression with
  an implicit fourth "row missing from batch" state.
- Absence of an item from a listing does not become a state. `missing` in
  `syncSourcePresence` is counted but not applied: revoked collection access, a
  locked org-key, and a purge are indistinguishable, so the operator sees age
  (`last_check_at` advances while the observation stays intact). Only an
  explicit `deletedAt` proves deletion.
- Presence reports are no longer discarded: `syncAllSourcesPresence` returns
  `{checked, failed, missing}`, and the composition root logs `failed`/`missing`
  on every pass, not only at boot. The timer itself is unchanged — no `external`
  fact types are introduced into `features/sources`.
- `SourceItemsDialog`: an item in the source's trash gets an `In trash` pill
  next to its ref. Previously the only cue was `disabled` on the Bind button
  (`opacity: 0.5` in dark theme with no label), making trashed Vaultwarden
  items look active.
- Tests: `adapters-v4` runs four passes (trash → undecrypted read → missing
  from listing → restore) and verifies only the first and last update the
  observation; `external/state.test.ts` pins the folding function including
  unknown field stripping and `uris` cap; new `SourceItemsDialog.test.tsx`
  covers the badge and disabled bind.

### second provider without second hardcode (`fix/provider-decoupling`)

- `features/sources/specs.ts`: all facts about a provider kind live in one
  table `SOURCE_SPECS satisfies Record<SourceKind, SourceKindSpec>` — config
  validator, driver factory, secret config keys, env keys to scrub, derived
  `credentialRef`, and `requiresBaseUrl`. `loadProviderSlot`,
  `parseSourceConfig`, `validateSourceCreate`, and `validateSourcePatch` are no
  longer `if` chains with silent fallthrough: a new kind without a table entry
  fails to compile (verified: `TS2741`), and `specFor` checks only own keys of
  the table so an `Object.prototype` name cannot masquerade as a codec. Secret
  key lists are typed against the kind's config so typos fail at compile time.
- `toSourceRecord` redacts secret keys declared by the codec rather than the
  literal `masterPassword`; the wire retains `has<Key>`. A second provider with
  an inline config secret can no longer leak in `GET /api/sources` by
  oversight. `credentialRef` is now derived by the codec from the **validated**
  config, and independent `credentialRef` in PATCH was removed — drift between
  preflight checks and the driver is impossible.
- `authorizePolicy` accepts the binding's field presence map, and the listing
  projection merges it with the type dictionary: a provider with custom field
  names is both revealable and visible in listings (previously it bound but
  showed `EMPTY` despite a live value). Guardrails: `uris` is never revealed; a
  provider cannot expose a field name that already belongs to the type
  dictionary (`totp` on a `text` secret stays unreadable regardless of
  upstream); `Object.prototype` names and non-identifiers are not stored in the
  binding so a source cannot shape ops responses. `fieldPresence` on the port
  is documented as a contract to list every field the provider can return: an
  omitted field appears as `EMPTY`.
- `status` for a row whose `kind` this build cannot serve is `no_driver` (not
  `locked`); `disabled` still takes precedence so manually disabled sources are
  not confused with unsupported ones. `probe`/`items` on such a row return 409
  naming the missing driver instead of "source is disabled or unavailable".
- Sync no longer disables a source when an env var is missing: it writes
  `last_error`, marks the source degraded, and recovers automatically once the
  env var appears. Previously `enabled: 0` forced a manual PATCH to re-enable.
  `SourceSyncReport.disabled` was removed.
- `httpStatusForProvider` moved to `core/providers/http-status.ts`; a pure
  function over core types no longer forces `features/external` to import
  another feature. Removed `ProviderKind` and `provider.kind` from the port —
  core names no providers.
- Web: `SourceSummary` aligned to the wire (`baseUrl`, `freshness`,
  `refreshTtlMs`, `maxConcurrent`, `status`, `createdAt`/`updatedAt`; `config`
  is `Record<string, unknown>`), "Last sync" reads `freshness.syncedAt` instead
  of a nonexistent field, dead `config.cliPath` cell removed, Status column
  added.
- Tests: `server/test/provider-kinds.test.ts` covers own-key codec lookup,
  PATCH on an undriven row, inline secret redaction, `disabled`/`no_driver`
  precedence and 409 text, degradation without credentials, presence-policy
  boundaries, map sanitization on bind, and reveal/listing parity.

- Declarative layer on top: provider config is described declaratively
  (`features/sources/config-schema.ts` + `drivers/vaultwarden-config.ts`),
  deriving the validator, editable keys, and env keys from one definition —
  there is no second "secret fields" list that can go stale.
  `GET /api/sources/kinds` serves this schema to the console, and the web
  create form renders from it: `Add Vaultwarden` became `Add source`, with
  fields, input types, hints, and required flags driven by the server.
- Web gained an `items`/`bind` client: the source dialog shows the items the
  source actually returns (`GET /api/sources/:id/items`) with their types and
  `fieldPresence` fields, and binds the chosen one
  (`POST /api/sources/:id/bind`). The SPA has zero hardcoded provider-field
  knowledge.
- `features/external` no longer imports `features/sources`: the
  `SourceView`/`SourceDirectory` port lives in `core/providers/port.ts`,
  implemented by `createSourceDirectory(db)` in `sources` and injected in the
  composition root.
- `revision` reaches the provider (`ExternalRef.revision`) **only for `cache`
  sources**, and `revision_mismatch` maps to 409 instead of generic 502.
  Revision is a cache guard: `op` sources read fresh values, and requiring a
  token there would make secrets unreadable after any upstream edit until the
  next sync pass.
- `provider_item_type` in `secret_bindings` (`ADD COLUMN` migration) stores the
  type reported by the provider. Items outside the built-in type dictionary
  bind as `custom` (new `SecretType`, fields come solely from binding
  `presence`, no local payload, cannot be created manually), so coercion no
  longer destroys the item's original type. `custom` has no built-in field
  dictionary, so its fields are whatever the provider declares: e.g. `password`
  is readable and listed on a `custom` item even though it belongs to `login`'s
  dictionary.
- `secret_sources.kind` is no longer a `CHECK` constraint listing providers,
  but a foreign key to `source_kinds`: adding a provider is a row, not a table
  rebuild. The migration rebuilds the old table (foreign keys disabled outside
  the transaction, rebuild + rename inside one, then `foreign_key_check`),
  cleans up any leftover partial rebuild, registers existing row kinds so
  legacy rows survive as `no_driver`, and `insertSourceRow` registers the kind
  on write so startup order no longer matters. Added `schema_meta` with schema
  version as groundwork for future irreversible migrations (write-only for now).

- After round-5 review, adding a second provider no longer requires touching
  shared code even at the type level: `SOURCE_SPECS` is typed as
  `Record<SourceKind, SourceKindSpec>`, so indexing by the kind union yields an
  erased codec rather than a union of codecs with differing configs (which
  previously required `A & B` and forced casts in
  `validateSourceCreate`/`validateSourcePatch`). Verified with a prototype
  second kind with its own config: `tsc` clean, 338 server tests green, only
  one spec entry in `specs.ts`, no web changes.
- Schema ↔ config-type parity is now enforced generically for all kinds:
  `defineSpec` takes the schema as its second type argument and fails to
  compile if the schema names a field absent from the config type or vice versa
  (naming the offending field in the error). Manual `AssertNever` alias removed
  from the driver file; verified in both directions on the prototype second
  kind.
- `maxLength` from the schema is now enforced by the server for `string` and
  `secret`, not only `email`.
- `architecture.test.ts` gained the `source-owner-import` rule: the feature
  owning providers cannot be imported by any other feature — neither via barrel
  nor via `import type` (verified: re-adding the import fails the test).
- Enum-field test: values outside `values` are rejected by the server rather
  than stored as raw strings.
- Provider specs now live beside their drivers (`drivers/vaultwarden.ts`
  exports `VAULTWARDEN_SPEC`), the spec contract and `defineSpec` live in
  `driver-spec.ts`, and `specs.ts` is purely the registry (`SOURCE_SPECS`,
  `specFor`, `describeSourceKinds`). This avoids cycles and keeps everything
  for a provider in its own directory.

### ui logs (`feat/ui-logs`)

- Server: new `logs` feature — `ops_log` table (30-day history, up to 250,000
  rows / ~1 GB per exclave). `ExclaveOpsHandler.handle()` returns `OpOutcome`
  (`status`, `errorCode`), and after dispatch the hub writes only the request
  side to `ops_log` (`exclave_id`, `session_id`, `op_id`, `method`, `params`,
  `status`, `error_code`, `duration_ms`) — `result` (containing secret values)
  is never stored. `params` is written as text exactly as sent by the agent
  (any JSON shape, scalars and arrays included), truncated to 4 KiB in bytes
  with a `params_truncated` column instead of an in-body marker; `method` is
  truncated to 64 characters. Audit writes cannot fail an op: inserts are
  best-effort and errors are only logged. There is intentionally no foreign key
  to `exclaves` so logs survive exclave deletion; `seed --force` clears the
  table explicitly. Pruning (`pruneOpLogs`) runs at startup and every 5 minutes
  (deletes rows older than 30 days and trims by rowid for exclaves over 250,000
  rows), off the hot insert path. Because the table is pre-release, databases
  with the older shape are recreated (`migrateOpsLogTable`). REST
  `GET /api/logs?exclaveId=&method=&status=&limit=` (admin, newest first,
  default limit 200 / max 1000, unknown `status` or non-decimal `limit` →
  `400`).
- Transport: `trySendText` (admin WS) checks accepted bytes rather than a
  non-throwing call so the hub cleanly evicts dead admin sockets.
- Web: new Logs tab (`/logs`) — ops request table (time, exclave, method with
  `op_id`, raw `params` in an expandable cell with truncation badge, result),
  filters by exclave and status, 5 s auto-poll only while the tab is visible,
  stale responses never overwrite newer ones, poll errors preserve displayed
  rows, exclave list loads separately.
- Tests: `server/src/features/logs/logs.test.ts` (repository + cap + 30d/row-cap
  prune), `server/test/ops-log.test.ts` (end-to-end: real mTLS TCP op → log →
  `GET /api/logs`, query validation, oversize frame bypassed),
  `web/src/pages/LogsPage.test.tsx`.

### codebase diet (`fixes/codebase-diet`)

- Shared workspace `@muzzle/protocol` (`frame`, `x509`): server, exclave
  client, e2e, and bench no longer keep copies.
- Demo seed data moved to `server/fixtures/demo.json`.
- Web console: shared `DialogShell`, data-driven icons, first unit tests
  (happy-dom + `bun test`).
- `clients/basic`: single close-code policy table.
- Docker: runtime stage copies `packages/protocol` and `server/fixtures`
  (otherwise the image built but failed to start); added a smoke workflow that
  boots the container and checks `/api/health` and artifact builds.

### exclave naming (`fixes/exclave-naming`)

BREAKING: `enclave` renamed to `exclave` everywhere: `exclaves` table,
`sessions.exclave_id`, REST `/api/exclaves/*`, env `MUZZLE_EXCLAVE_TCP_PORT` /
`MUZZLE_EMBED_EXCLAVE_TCP_PORT`, welcome field `exclaveId`, `exclave.*` events,
web page `/exclaves` ("Exclaves" instead of "Clients"), artifact
`muzzle-exclave`.

What breaks: admin REST/WS — event names `enclave.*` → `exclave.*` and snapshot
key `enclaves` → `exclaves`. Previously compiled exclave binaries keep working:
`welcome` only adds `exclaveId`, which older clients ignore; no rebuild is
required. `/api/sessions?enclaveId=` is accepted as a deprecated alias.

- Migration in `openDatabase` renames `enclaves` → `exclaves` and
  `sessions.enclave_id` → `exclave_id` in place in a single transaction; steps
  are idempotent so an interrupted run never leaves a half-migrated DB. If both
  tables already exist (downgrade to an older binary after migration), the
  server refuses to start with recovery instructions.
- Legacy env names `MUZZLE_ENCLAVE_TCP_PORT` / `MUZZLE_ENCLAVE_TCP_HOST` are
  still read with a warning; use `MUZZLE_EXCLAVE_*`.
- New id/token prefixes: `ex_…` and `ex_live_…`. Legacy `cl_…`/`ag_live_…`
  remain valid (baked into cert CNs) and are documented in the glossary.
- Glossary added to README ("Terminology"); doc drift cleaned up (`api/ws.ts` →
  `api/tcp.ts`); obsolete MVP brief `muzzle_mvp.md` removed.

### agents QoL (`fixes/agents-qol`)

- Secrets gained a non-secret `note` field (plaintext, up to 4 KiB) for holding
  host addresses such as `http://192.0.2.10:8096`. Supported on create/PATCH
  REST (`null` in PATCH clears it), returned in REST records and `secrets.list`,
  and editable in the web dialog. Migration adds `note` to existing DBs.
- `get_plain_secret`/`inject_secret` descriptions and
  `docs/archive/protocol-v1.md` now include a `curl` recipe for inject mode:
  args go directly to the process without a shell, so `$VAR` does not expand —
  use `curl --variable %MEDIA_TOKEN --expand-header "X-Media-Token: {{MEDIA_TOKEN}}"`.

### typed secrets (`secret-types`)

Vaultwarden-style typed secrets: `text`/`login`/`card`/`note` with structured
`data` payloads, login URIs with match strategies (including `host`), and
optional `field` in `secrets.get`/`secrets.inject`.

### Post-review fixes

- `stripUriForAgents` strips query/fragment **before** parsing authority/path:
  previously `?`/`#` before the first `/` (or with no path) leaked into
  `secrets.list` along with tokens. Agents now see only
  `scheme://host[:port]/path`.
- REST `maskedFields` masks sensitive fields of any value type (a hand-edited
  blob with a non-string `password` is never returned verbatim).
- PATCH: `value` and `data` are mutually exclusive (as on create);
  `uris[].match: null` is rejected instead of silently defaulting.
- Migration also backfills empty legacy `value` (`{"type":"text","value":""}`),
  so those rows do not become corrupt after `DROP COLUMN value`.
- Page byte budget marks `truncated` even for a single oversized entry.

### Architecture Decision Records (ADR)

**ADR-7. `secrets.list` reports field presence with markers, not byte lengths.**

- _Context:_ typing added per-field metadata to `list`; the draft returned byte
  lengths (`valueBytes`, `fields: {field: bytes}`). Review showed: (a) exposing
  secret lengths adds length-analysis surface with no benefit to the agent;
  (b) the substring bench invariant "no `"value"` in list" false-positived on
  the legitimate `fields.value` key.
- _Decision:_ `fields` is a presence map for string fields: non-empty →
  `"<REDACTED>"`, empty/absent → `"EMPTY"`. `valueBytes` is removed from the
  wire shape; `uris` is excluded from `fields` and shown verbatim alongside.
  The contract bench checks a marker whitelist instead of substrings — strictly
  stronger than before.
- _Consequence:_ SQL projection only computes non-emptiness flags; response
  size no longer depends on value lengths; unknown keys in hand-edited blobs
  are filtered out (only known fields of the type appear in `fields`).

**ADR-8. Legacy column `secrets.value` is dropped: `data` is the single source of truth.**

- _Context:_ typing initially kept `value` as a "mirror of the primary field"
  maintained by every writer. Review highlighted the cost of two sources of
  truth: every writer had to maintain the mirror (`seedDemo` already missed it),
  tampered rows made metadata lie, and `value`+`data` in PATCH needed arbitrary
  precedence rules.
- _Decision:_ drop `value` (migration: ADD `type`/`data` → backfill text rows
  from `value` → `DROP COLUMN value`). The REST `value` parameter remains an
  API-level shortcut (later narrowed by ADR-11 to single-field `text`/`note`).
  Protocol v1 is unchanged: `secrets.get` still returns `{value}` synthesized
  from the blob.
- _Consequence:_ downgrading the server below this migration on a migrated DB
  is unsupported (pre-release, accepted); every writer writes valid `data`
  (including `seedDemo`); corrupt `data` is handled explicitly (ADR-9).

**ADR-9. Corrupt `data` is explicit fail-closed, with no fallback to `value`.**

- _Context:_ `json_each` on an unreadable blob crashed all of `secrets.list`
  with `server_error`, and reveal on a corrupt/`{}` login/card blob returned
  `field_not_found` instead of the promised fallback to `value`.
- _Decision:_ no fallbacks. SQL projection is guarded by `json_valid()` +
  `json_extract(data,'$.type') = type` — corrupt rows are marked
  `corrupt: true` (all fields `EMPTY`) without breaking the list; reveal on a
  corrupt row returns `data_corrupt`, mapped in ops to
  `server_error {reason:"data_corrupt"}` (matching `scope_corrupt`).
- _Consequence:_ one corrupt row no longer takes down `secrets.list`; the
  contract matrix extends corruption coverage to `data`.

**ADR-10. `secrets.list` is paginated (`limit`/`offset`) with a page byte budget.**

- _Context:_ the 512-entry cap assumed tiny `{key,modes}` entries (~80 B);
  typed secrets with verbatim URIs made worst-case responses
  (512 × 16 × 2 KiB ≈ 16 MiB) exceed the 512 KiB client wire cap — a large list
  killed the TCP session (`1009`), violating the invariant that ops never close
  the socket.
- _Decision:_ optional `limit` (1..512, default 512) and `offset` (≥ 0) —
  additive to v1, stable sort by `key`; the server also enforces a page byte
  budget (`maxOpFrameBytes` − 1 KiB envelope reserve). `truncated` is accurate
  for both row count and byte budget. Invalid paging params return
  `bad_request` rather than clamping.
- _Consequence:_ the `list_secrets` MCP tool gains optional `limit`/`offset`;
  agents paginate large stores without risking the session.

**ADR-11. No "primary" field concept; `identity` type removed.**

- _Context:_ the draft introduced a primary field (`password` for `login`,
  `number` for `card`, `username` for `identity`) returned by `secrets.get`
  without `field`, mirrored in `maskedValue`, and targeted by the REST `value`
  shortcut. Review found: (a) implicit defaults cause silent wrong-value reads
  (new client + old server returns password instead of username); (b) `identity`
  holds non-secrets (name/phone/address) unneeded in gateway flows while adding
  the most complexity (18 fields, separate registry); (c) the UI could not
  create `identity` at all (blocker B2).
- _Decision:_ remove primary fields everywhere. `secrets.get`/`secrets.inject`:
  single-field `text`/`note` without `field` return `value`; multi-field
  `login`/`card` require explicit `field` — otherwise `bad_request`
  `{reason:"field_required",type}`. REST `value` shortcut works only for
  `text`/`note`. `maskedValue` is removed from REST records (masks live in
  `maskedFields`); UI renders subtitles from fields. `identity` is removed from
  server, client, and UI; existing rows are marked `corrupt: true`.
- _Consequence:_ agents always name the field they want ("explicit over
  implicit"); new-client + old-server skew remains a documented risk (operators
  rebuild enclaves).

**ADR-12. REST PATCH `data`: `null` deletes a field.**

- _Context:_ the "present = replace, absent = keep" rule had no way to delete a
  field: the server validates fields as non-empty strings, so clearing a visible
  field in the console (username, TOTP, brand) silently restored it on save.
- _Decision:_ `data: {"field": null}` in PATCH removes the field from the
  payload (whole-payload validation guards integrity: deleting a required field
  returns 422). On create, `null` is 422. Secret (hidden) fields keep "empty
  input = unchanged". For URIs, `[]` and `null` are equivalent.
- _Consequence:_ the console sends `null` for visible fields that were shown
  and cleared (tracked via dialog prefill snapshot); placeholder reads
  "erase to delete".

**ADR-13. Login URIs in `secrets.list` are stripped (`scheme://host[:port]/path`).**

- _Context:_ URIs were sent verbatim to agents. URIs map internal
  infrastructure and sometimes contain credentials (`user:pass@`, query tokens),
  and `secrets.list` in M2 is global (any valid enclave cert sees the whole
  catalog). Verbatim URIs had little value since match strategies were not yet
  implemented.
- _Decision:_ two-tier model. The store keeps full URIs (shown verbatim in the
  REST console and available to future server-side matching); the ops
  projection returns `scheme://host[:port]/path`, stripping query, fragment,
  and userinfo deterministically without a URL parser.
- _Consequence:_ M2 trust model documented: an enclave cert holder sees the key
  catalog; credentials embedded in URIs are never exposed to agents.

**ADR-14. `match` strategy semantics locked before a consumer exists.**

- _Context:_ the `default|host|startsWith|exact|regex|never` enum shipped as
  inert metadata. Locking semantics early prevents divergent implementations
  (PSL suffixes like `evilexample.com` vs `example.com`, ports, case, userinfo).
- _Decision:_ specified in `protocol-v1.md`: shared normalization (strip
  userinfo before comparing, case-insensitive scheme/host, case-sensitive path,
  explicit port in entry must match, omitted port matches any), partial
  suffixes never match, PSL/baseDomain intentionally omitted. `default` is a
  synonym for `host`, reserved for future baseDomain semantics. Matching runs
  server-side on full URIs (minus userinfo); the stripped form in `list` is
  display-only.
- _Consequence:_ no consumer yet; the single divergence from Bitwarden
  (`baseDomain`) is documented.

### pairing link replaced by a six-digit pairing code

Web console sign-in no longer uses a one-time `/auth/connect/:code` link;
operators enter a 6-digit code (as in Zeroclaw) on `/login`.

- At startup the server logs a banner `pairing code: 123 456 …`; the code
  rotates every 5 minutes or immediately after redemption (old code revoked).
  Manual rotation via `bun run pair` now prints a code instead of a link.
- `POST /api/auth/pair` returns a 6-digit code; new public
  `POST /api/auth/pair/redeem` sets the browser HttpOnly cookie;
  `POST /api/auth/pair/consume` continues to return a Bearer token for CLI.
- Brute-force protection: 5 failures per IP in 60 s → `429`; 25 failures in a
  60 s sliding window across all IPs → 60 s global lockout (the ban absorbs the
  burst and resets the counter afterwards); success resets only the per-IP
  budget, leaving the global window intact. `Origin` outside `Host` and
  `MUZZLE_CORS_ORIGIN` → `403`. Budgets are separate from `requireAdmin`.
- Removed `GET /auth/connect/:code` and `auth/pairing-link.ts` (link-preview
  protection is no longer needed).

### enclave channel over direct TCP + mTLS (`muzzle-tcp-v1`)

Replaced application-level E2EE (`muzzle-e2ee-v1` over WebSocket, commit
`0992802`) with a dedicated TCP port using mutual TLS and a binary
length-prefixed protocol.

### Architecture Decision Records (ADR)

**ADR-1. Direct TCP between enclave and server; proxies/tunnels out of scope.**

- _Context:_ enclave binary and server have direct reachability (public IP VPS,
  port forward, or shared VPN). Cloudflare Tunnel / L7 proxies are out of scope.
- _Rationale:_ (a) L7 proxies inspect/drop WS traffic, do not support client
  certs, and cannot proxy arbitrary TCP — which was the only reason for
  hand-rolled E2EE; (b) over direct TCP, standard TLS handles channel
  encryption + mutual auth instead of ~900 lines of custom crypto.
- _Consequence:_ `muzzle-e2ee-v1` (hand-rolled STS, HKDF, AES-GCM envelope,
  Ed25519 pinning) is removed.

**ADR-2. Enclave channel moves from `/ws/enclave` (on HTTP `:8081`) to a dedicated TCP+TLS port (`MUZZLE_ENCLAVE_TCP_PORT`, default `8443`).**

- _Rationale:_ plane separation — browser web UI and admin WS stay on `:8081`
  (can sit behind a standard HTTP proxy), while enclaves get a dedicated port
  with `requestCert` enabled and no HTTP/WS artifacts (no upgrade, no client
  frame masking, no proxy idle timeouts).
- _Consequence:_ `/ws/enclave` is removed from the WS handler; admin WS
  (`/ws/admin`) is untouched.

**ADR-3. Mutual auth at the TLS layer (mTLS), not application signatures.**

- Server: self-signed Ed25519 certificate
  (`MUZZLE_TLS_CERT_PATH`/`MUZZLE_TLS_KEY_PATH`; generated at startup for dev
  if unset, fingerprint logged).
- Client (enclave): self-signed Ed25519 certificate with `CN=<enclaveId>`,
  generated during `POST /api/enclaves/build` and embedded in the binary with
  its private key. The server verifies `getPeerX509Certificate().fingerprint256`
  against `enclaves.cert_fingerprint` (normalized hex sha256 DER) and
  `revoked_at` — instant revocation without CRL/OCSP.
- Client pins the server certificate: embedded in the binary and passed as `ca`
  to `Bun.connect({tls})` — MITM/CA substitution is impossible without
  rebuilding.
- _Rationale:_ standard, audited TLS 1.3 (Bun/OpenSSL) instead of a custom
  Noise-like protocol; revocation is a DB check rather than PKI infrastructure.

**ADR-4. Binary framing over TCP: `uint32BE len | uint8 type | payload`, UTF-8 JSON payload.**

- Frame types: `welcome 0x01`, `op 0x02`, `ok 0x03`, `err 0x04`, `ping 0x05`,
  `pong 0x06`, `bye 0x7F` (`{code, reason}` — same close codes:
  4401/4403/4408/4409/4410/1002/1009/1011).
- _Rationale:_ domain messages (JSON) and hub logic (admit/conflict/supersede,
  heartbeat, ops) stay unchanged — only the transport adapter changes; binary
  headers are cheaper than WS and independent of HTTP parsers. Frame size caps
  remain (`MUZZLE_OPS_FRAME_BYTES` + wire cap).
- _Consequence:_ client reconnect/backoff and close-code table stay intact;
  `4402` (untrusted server) is now a terminal TLS pin-verification failure.

**ADR-5. The server stores secrets itself, so E2EE "against the server" added no threat-model value.**

- Muzzle is a gateway over a secrets store (SQLite/`secrets.json`): the server
  by definition knows the values. E2EE over WS only protected against
  intermediaries (proxies, logs); over direct TCP, TLS does that job.
  App-level encryption on top of TLS is redundant work with no gain.

**ADR-6. Dependencies and build.**

- Self-signed Ed25519 X.509 generation is **in-process** (`core/x509.ts`, pure
  DER encoder + `node:crypto`): no dependency on the `openssl` CLI (macOS
  `/usr/bin/openssl` is LibreSSL without Ed25519; slim images may omit
  `openssl`). Zero npm dependencies preserved.
- Runtime: server aborts at startup with a clear error on Bun < 1.4.5
  (`requireBunVersion` in `app.ts`) — on 1.4.0–1.4.4 `Bun.listen({tls})`
  silently failed to enable TLS.
- Docker: `EXPOSE 8081 8443`, compose forwards `8443:8443`.
- Client: pin mismatch is detected via a `pinMismatch` flag (not error text)
  and aborts the socket with `terminate()` (`SO_LINGER=0`) so an untrusted
  server cannot inject `bye`; client replies `pong` to server `ping`; server
  rate-limit terminates sockets via `terminate()`.
- `clients/basic/build.sh`: `--env="MUZZLE_EMBED_*"` embeds `CLIENT_CERT`,
  `CLIENT_KEY`, `SERVER_CERT` (pin), `ENCLAVE_TCP_PORT`, `BASE_URL`; auto
  loading of `.env`/`bunfig.toml` remains disabled.
- Server cert rotation = rebuild client binaries (same as Ed25519 key pin in
  v1); per-enclave client certs are revoked via `revoked_at` without rebuild.

**Runtime note:** `Bun.listen({ tls })` with peer certificates works starting
in Bun 1.4.5 (on 1.4.0 TLS on the TCP listener was silently disabled and
`getPeerX509Certificate()` returned `undefined`). The project pins 1.4.5 in
`.bun-version`, and the server validates `Bun.version` at startup. The client
compares the peer certificate fingerprint against the embedded pin in `open`
because `ca` validation in Bun 1.4.x does not always reject an untrusted cert.

### Removed

- `server/src/core/channel.ts`, `clients/basic/src/enclave/channel.ts`
  (hand-rolled STS/HKDF/AEAD), `server_identity` table, `enclaves.public_key`
  column (replaced by `cert_fingerprint`), E2EE handshake in
  `transport-ws-enclave.ts`, tests `enclave-e2ee.test.ts`/`channel.test.ts`.

### Preserved

- Hub domain semantics: one active session per enclave, `4409 conflict` /
  `4410 supersede`, revoke kill-switch (`4403`), heartbeat/stale, frame limits,
  admin WS and web UI contract, REST API.
