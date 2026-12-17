# CHANGELOG

## [0.3.0](https://github.com/AngerHuman/Muzzle/compare/v0.2.0...v0.3.0) (2026-12-17)


### Features

* **execd:** give muzzle-execd its own SemVer and public releases ([689a50f](https://github.com/AngerHuman/Muzzle/commit/689a50f194bb2a4d6a01b0e401b6cbe203180d64))
* **execd:** own SemVer and public GitHub Releases ([1e7d326](https://github.com/AngerHuman/Muzzle/commit/1e7d3263289154b5368e34d4ce43d3bf4d432f10))
* **update:** add fleet self-update for per-exclave muzzle-mcp ([85daf4a](https://github.com/AngerHuman/Muzzle/commit/85daf4a196ed468bf9dcc4e626588e56a0a1ea82))
* **update:** fleet self-update for per-exclave muzzle-mcp ([b6566d3](https://github.com/AngerHuman/Muzzle/commit/b6566d3e66116963ad2ec6f4ba3bf56dfc0b75fe))

## [0.2.0](https://github.com/AngerHuman/Muzzle/compare/v0.1.5...v0.2.0) (2026-12-16)


### ⚠ BREAKING CHANGES

* **versioning:** handshake no longer carries min/max or WELCOME.version; exclave binaries must be rebuilt against the 0.2.0 Hub.
* **secrets:** drop the primary-field concept and the identity type
* **secrets:** drop the legacy value column; data is the single source
* **ops:** secrets.list discloses field presence markers, not sizes

### Features

* @muzzle/validator, the protocol vocabulary, and the server/web adoption ([4ffd64f](https://github.com/AngerHuman/Muzzle/commit/4ffd64f885e271f0b9b7e87ad1439276155b28c3))
* **agents-qol:** secret note field + curl recipe in get/inject descriptions ([6a3b097](https://github.com/AngerHuman/Muzzle/commit/6a3b097f6dfeaefdda15b174d45de266cd12f359))
* cut the exclave channel over to the v2 tunnel ([e213404](https://github.com/AngerHuman/Muzzle/commit/e213404de09ef3e2869886eadbf2e91275c14ea4))
* **execd,client:** allow-all executor, host.json, --sudo-gate ([3f9bb42](https://github.com/AngerHuman/Muzzle/commit/3f9bb424ddc6e5256b765c2b212098618d5ef505))
* **execd,docs:** status, keys set, uninstall, allow-all runbook ([0c6db62](https://github.com/AngerHuman/Muzzle/commit/0c6db6226da32a6342c92197fc606c23e6b8182e))
* **execd:** phase 2 host root executor ([6fcdced](https://github.com/AngerHuman/Muzzle/commit/6fcdcedde7d8b309960ad4b60b27201fe95ceaed))
* **hub,web:** allow-all gate, execd download, one-command setup ([198c03b](https://github.com/AngerHuman/Muzzle/commit/198c03bda5645f44b1f83328e3e034e5c7e44281))
* **inject:** env-map only secrets.inject with a shared reveal core ([f5ab52b](https://github.com/AngerHuman/Muzzle/commit/f5ab52bbb0952098c0cc489a6e011ac3437ab3d1))
* **mcp:** MCP 2026-07-28 support — server/discover and pooled connections ([105d718](https://github.com/AngerHuman/Muzzle/commit/105d7186b6b48aeaf6e6139e60e1fdab1b3ebce1))
* **ops:** agent-facing login URIs are stripped to scheme://host[:port]/path ([26e1c66](https://github.com/AngerHuman/Muzzle/commit/26e1c66a35533100070218e995263a2d7e41e3b8))
* **ops:** expose login URIs in secrets.list; add "host" match strategy ([66bab35](https://github.com/AngerHuman/Muzzle/commit/66bab351e0c06b073152cc1adfaae28874fe87e8))
* **ops:** fail closed on corrupt data blobs - data_corrupt, no fallback ([992b44f](https://github.com/AngerHuman/Muzzle/commit/992b44f64285717b946eb1f8606b8b93c488f529))
* **ops:** paginate secrets.list with limit/offset + page byte budget ([21cc77c](https://github.com/AngerHuman/Muzzle/commit/21cc77c14c72b4489399802a04edf9f13ff0ace1))
* **ops:** secrets.list discloses field presence markers, not sizes ([85f80af](https://github.com/AngerHuman/Muzzle/commit/85f80af388324a4d47c30f469f397afa5d2d7d75))
* **ops:** typed-secret fields in the enclave client; list carries type metadata ([085e3a5](https://github.com/AngerHuman/Muzzle/commit/085e3a57f3dd6d8d6084de526e275268ec659a4e))
* **pqc:** ML-DSA-65 mTLS by default, SPKI certificate rotation, pre-auth caps ([6c4130e](https://github.com/AngerHuman/Muzzle/commit/6c4130e3fc90f522dba224b54c4572af2482a809))
* **protocol:** bounded socket writer and a raisable frame cap ([e136864](https://github.com/AngerHuman/Muzzle/commit/e136864a1499fe7df6bc0fedef64d0120d35263c))
* **protocol:** colocated sudo-admin REST contracts, readGrantJti, isExecd*Result guards ([00ff62a](https://github.com/AngerHuman/Muzzle/commit/00ff62a87b4194bd4fc5cfd2fa7b28986faa223b))
* **protocol:** sudo gate 2.0.0 allow-all contract ([4b2eba5](https://github.com/AngerHuman/Muzzle/commit/4b2eba559e5517221f3a8a39c1b758e992c32cfc))
* **secrets:** drop the legacy value column; data is the single source ([ce1a853](https://github.com/AngerHuman/Muzzle/commit/ce1a85320b557eead1af9e31b51b3a4f4a1b2c29))
* **secrets:** drop the primary-field concept and the identity type ([2420dba](https://github.com/AngerHuman/Muzzle/commit/2420dba6a7f9f996adb5b8dd57163647bb84ae5e))
* **secrets:** null in a patch deletes the field (null-deletion convention) ([6e5150a](https://github.com/AngerHuman/Muzzle/commit/6e5150ae9752db30d80e51f39b57e4b63b43f476))
* **secrets:** typed secrets (login/card/identity/note) like Vaultwarden ciphers ([2d8052d](https://github.com/AngerHuman/Muzzle/commit/2d8052d0e07f79fcb7ae0b9d74a638bdcef0bd60))
* **server,hub:** ops-log tail over the admin socket ([0e32b5e](https://github.com/AngerHuman/Muzzle/commit/0e32b5e81516df2ba37c9a6e55123978e794000d))
* **server:** exclave.created/deleted events + admin request surface ([1a312be](https://github.com/AngerHuman/Muzzle/commit/1a312be16d526d4d5ed76f02e7fc09fcc3f73346))
* **server:** slot registry, presence and heartbeat primitives ([cd741df](https://github.com/AngerHuman/Muzzle/commit/cd741dfa8e26ed37d7f7e1aa1ae410f02cd0999b))
* **sources,external,web:** declarative config, bind UI, provider-typed bindings ([7f2136d](https://github.com/AngerHuman/Muzzle/commit/7f2136d61cb9e5832481efe33d45566cd5ef908b))
* **sources,secrets,web:** auto-import provider items with pending state and source modes ([20549bf](https://github.com/AngerHuman/Muzzle/commit/20549bf0a10c106255cc96b8b7e77f714f679ea7))
* **sources,web:** allow direct masterPassword in Vaultwarden config + Add Vaultwarden UI ([5b58f51](https://github.com/AngerHuman/Muzzle/commit/5b58f512d27eb5fbc23fc30055e9af6b6c1ee652))
* **sources,web:** rename a source from the console instead of recreating it ([e52202b](https://github.com/AngerHuman/Muzzle/commit/e52202bba757c0cfead6f1893e26e31ea292728d))
* **sources:** add direct Vaultwarden HTTP + E2EE driver ([3e0d0b4](https://github.com/AngerHuman/Muzzle/commit/3e0d0b4680d3f066bc55881de736b116bc65cc79))
* **sources:** support password grant and per-cipher key in Vaultwarden driver ([8efc54f](https://github.com/AngerHuman/Muzzle/commit/8efc54f7d0b1338c1580ec4aa02925627aca7e31))
* **sudo:** phase 0 event plane, posture, concurrent MCP ([6fa985d](https://github.com/AngerHuman/Muzzle/commit/6fa985dadbce8c689d81dee7935a2ab358bbddec))
* **sudo:** phase 1 server gate, signing, auto-approve, REST ([b842d21](https://github.com/AngerHuman/Muzzle/commit/b842d2139d601e5469b125f6afcd48599d82c80c))
* **sudo:** phase 3 client execd, posture, sudo ops and SudoExecTool ([b3f684f](https://github.com/AngerHuman/Muzzle/commit/b3f684ffe273bd7d6ca2dd98621286a7d8c2dcc0))
* **sudo:** structured server-side logging for the sudo domain (F53) ([d05bed8](https://github.com/AngerHuman/Muzzle/commit/d05bed8e6b7fb1d3d355b2ba2c3337696bf0eaf1))
* **tunnel:** add protocol phase and direction tables ([05acbb8](https://github.com/AngerHuman/Muzzle/commit/05acbb88dee42248a63184ca3ad29f8b8f46d3f8))
* **tunnel:** add TLS/mTLS and certificate pinning to the Bun adapters ([927ce02](https://github.com/AngerHuman/Muzzle/commit/927ce02ad6cc8ed5ede3bb08067c4fdf3a8e2aec))
* **tunnel:** close the Step 6 integration gaps ([dbc1d6b](https://github.com/AngerHuman/Muzzle/commit/dbc1d6b8af31d392ad7618de20c45b602bd3d57c))
* **tunnel:** implement the ExclaveSession host ([63ac658](https://github.com/AngerHuman/Muzzle/commit/63ac65862469a3bfe6dd26dd043cace15665198d))
* **tunnel:** implement the HubServer host ([36f413c](https://github.com/AngerHuman/Muzzle/commit/36f413c26760130ce79a43765987874c98fffea9))
* **tunnel:** run the hosts over real Bun loopback TCP ([412950f](https://github.com/AngerHuman/Muzzle/commit/412950f8027915659d0c547a3ce558831df9348b))
* **tunnel:** step 3 — kernel implementation ([b15ec79](https://github.com/AngerHuman/Muzzle/commit/b15ec790fc95ac7a27987ba407ec6e9e4e4b76ad))
* **ui-logs:** ops audit log (ops_log table, GET /api/logs) + Logs tab in web UI ([9d1da3f](https://github.com/AngerHuman/Muzzle/commit/9d1da3f7e0cf26b259ed96e6917be5a26449af50))
* **vault,sources:** separate policy from value stores (adapters M-A v4) ([2a06297](https://github.com/AngerHuman/Muzzle/commit/2a062979c6a3623164266fa93f21ec16db138396))
* **versioning:** add product SemVer and release pipeline ([2652d43](https://github.com/AngerHuman/Muzzle/commit/2652d439c233850c6a6833c9cc1e6a212b50b4c6))
* **versioning:** product SemVer and release pipeline ([e22a760](https://github.com/AngerHuman/Muzzle/commit/e22a760922d3af62edef7874edb1ce26416a4290))
* **web,server:** logs key column, method filter; origin-marked secret tiles ([6ba1e13](https://github.com/AngerHuman/Muzzle/commit/6ba1e1369360d20392b16fdcf1bb9f65d5ee3008))
* **web:** add structured sudo history to Logs ([9707061](https://github.com/AngerHuman/Muzzle/commit/9707061878cd48e0974e13de010b1ceb5509cd7e))
* **web:** logs page rides the hub tail — REST polling is gone ([742ecdd](https://github.com/AngerHuman/Muzzle/commit/742ecdd0ab4f8a2f8f2d4c99ed3bcdcbcfd571ec))
* **web:** phase 4 sudo gate section and live updates ([6a7bd04](https://github.com/AngerHuman/Muzzle/commit/6a7bd041e66359fabeb553ddf6e9f72fb9cc263c))
* **web:** phase model — hub owns the table, Refresh rides the socket ([95ac1a5](https://github.com/AngerHuman/Muzzle/commit/95ac1a5096a2a9567596400882bce0642be1db23))
* **web:** pong watchdog with honest half-open detection ([a887d1e](https://github.com/AngerHuman/Muzzle/commit/a887d1ecd2c02d638067cb49194f03e964473cc3))
* **web:** real exclave presence in the exclaves list and detail dialog ([a88e942](https://github.com/AngerHuman/Muzzle/commit/a88e942ca8fb09eca85690e45950421c4f9cfb2f))
* **web:** separate edit dialogs for local and bound secrets ([5dcb8d0](https://github.com/AngerHuman/Muzzle/commit/5dcb8d0fb22dd482a70d4b51fc9a6eadfb881823))
* **web:** session history over the hub socket ([01f93e8](https://github.com/AngerHuman/Muzzle/commit/01f93e806ecbf50dd59ad5ad259317678e3032d9))
* **web:** typed secrets in the vault UI ([3b702cd](https://github.com/AngerHuman/Muzzle/commit/3b702cd3b1ccc67e7b438de68dd0e6bf9ce93977))
* **web:** visually separate secret and sudo activity in Logs ([00d393e](https://github.com/AngerHuman/Muzzle/commit/00d393eddee472c372e538c3af4866c31fd487cc))
* **wire:** pong carries its own clock and the ping ts it answers ([dc51bad](https://github.com/AngerHuman/Muzzle/commit/dc51bade4e25e489fd5574b1ea28583cbd053c00))
* **wire:** step 1 — v2 codec in @muzzle/wire ([ea6f54f](https://github.com/AngerHuman/Muzzle/commit/ea6f54f929b82dbaa0d19ca19cedc8d003d4808f))


### Bug Fixes

* **allow-all:** execd cache fingerprint, stale docs, installer parent check ([1047092](https://github.com/AngerHuman/Muzzle/commit/10470928a6be3bd3612b550ad1850ea73d2fb77e))
* **auth:** device sessions live 30 days, not 12 hours ([8b57177](https://github.com/AngerHuman/Muzzle/commit/8b571779894a4e0f9b5df930c2b5195c39e40004))
* **bench:** send sigalgs — the adapter is a second muzzle-tcp-v1 client ([7ee1d01](https://github.com/AngerHuman/Muzzle/commit/7ee1d017561fc119ab7cc2e34f65239798b194b8))
* **client:** list_secrets returns the {secrets,total,truncated} envelope ([10f4862](https://github.com/AngerHuman/Muzzle/commit/10f4862848630b47dbb4ae4f38885f96d82f9dd5))
* **client:** restart a changed execd unit and archive v1 config ([7be3b86](https://github.com/AngerHuman/Muzzle/commit/7be3b86d839c6422c4823be97f5b1e4acc8911a1))
* **clients/basic:** one encode per op; drop the v1 stale_ms parser ([b77b467](https://github.com/AngerHuman/Muzzle/commit/b77b4671bd6aaaf836a9e8bd950d0f835f057ea4))
* **clients/basic:** reset the duplicate streak on READY, not WELCOME ([c9585c9](https://github.com/AngerHuman/Muzzle/commit/c9585c9196c7b9a8d884d17e9e509dcb992be637))
* **clients:** abort during UDS connect() no longer starts the exec (F01) ([8655237](https://github.com/AngerHuman/Muzzle/commit/865523707de32d414c830a7ba665f0a68436afba))
* **clients:** drain in-flight sudo.report at stdin EOF instead of losing it (F29) ([6f5d8ae](https://github.com/AngerHuman/Muzzle/commit/6f5d8aedf734d504f417658f9b5841c20364965c))
* **clients:** explicit execd version compatibility with a named mismatch error (F17) ([890110e](https://github.com/AngerHuman/Muzzle/commit/890110e49d40ed16ced110fd41f4a9c1b907dc6e))
* **clients:** waitForReady answers terminal/closed sessions immediately (F30) ([e011624](https://github.com/AngerHuman/Muzzle/commit/e011624507bdc9d6d74650c86dfaeea15fc3d432))
* **config:** whitespace-only MUZZLE_SUDO_SIGNING_*_PATH reads as unset (F62) ([f584a54](https://github.com/AngerHuman/Muzzle/commit/f584a54f413ad9e348097c58a14319a473651f7a))
* **coverage:** load packages/validator/src/types in the manifest gate ([15aa8e3](https://github.com/AngerHuman/Muzzle/commit/15aa8e316c5114319497474c82e4ec5988d2e95c))
* **diet:** ship server/fixtures in Docker image; clear 2 biome warnings ([1e5a9ea](https://github.com/AngerHuman/Muzzle/commit/1e5a9ea62e6efa2984a5095ac861d181cbbc3ce7))
* **docker:** copy the protocol source into the web stage ([5a6a6a8](https://github.com/AngerHuman/Muzzle/commit/5a6a6a89f348cc7deb033afbadd93e18fcc7a2fb))
* **docker:** include the validator workspace in the image ([de1bbed](https://github.com/AngerHuman/Muzzle/commit/de1bbed0d29889f2521cb3b30b0838e5150e7b71))
* **e2e:** kill the root execd through pkill in restart and start timeouts (F90) ([1b5411e](https://github.com/AngerHuman/Muzzle/commit/1b5411e43b60808b5b8b5698fc6f7eabf1c94815))
* **exclave-naming:** audit fallout — regen bun.lock, Dockerfile env, stale docs ([fe6dbd1](https://github.com/AngerHuman/Muzzle/commit/fe6dbd117f6eae83272fe630009196e812e25c86))
* **execd:** apply phase 2 review fixes ([90cead2](https://github.com/AngerHuman/Muzzle/commit/90cead2e3fb86b8a62ccfc57d2cc84cc3324c048))
* **execd:** clamp narrow profile caps instead of refusing the grant ([27df34f](https://github.com/AngerHuman/Muzzle/commit/27df34f941338160acce15bdb95ccb4a578a851c))
* **execd:** close the P1 findings from the P0/P1 re-review ([166b14d](https://github.com/AngerHuman/Muzzle/commit/166b14db95795ede9fe67aa59e1ccc558f45fd4c))
* **execd:** close the phase 2 re-review nits ([61d8498](https://github.com/AngerHuman/Muzzle/commit/61d849855362c8181f9d94cb7fa3071fa11a030e))
* **execd:** connection capacity — default 128 and a visible executor_busy verdict (F23) ([04ea071](https://github.com/AngerHuman/Muzzle/commit/04ea07199380148b1522e2bc4b74c35987f874ce))
* **execd:** digest the argv in the audit line instead of writing it raw (F24) ([f1cda05](https://github.com/AngerHuman/Muzzle/commit/f1cda05224f56400319968a3047ae99fd0e32d48))
* **execd:** keep the oversize-failed connection tracked until close (F13) ([8e52a9f](https://github.com/AngerHuman/Muzzle/commit/8e52a9fd28e6d5ae0adeec71e23e6ae3055d9506))
* **execd:** name the caller in the allowedUids refusal (F25) ([08fd099](https://github.com/AngerHuman/Muzzle/commit/08fd099d9de3012361434ebfc0e975ea7c3c256c))
* **execd:** one shared output budget so the frame fits the 4 MiB cap (F15) ([4482265](https://github.com/AngerHuman/Muzzle/commit/448226580454afa4e4db374dbed235c3576aea7b))
* **execd:** pin the jti directory and WAL sidecars like the db (F18) ([e014ba7](https://github.com/AngerHuman/Muzzle/commit/e014ba73a413408c1ba64109effec154681091ee))
* **execd:** pin the runner test caller to the real uid ([1711080](https://github.com/AngerHuman/Muzzle/commit/17110807ddf57689eb4b14aa2a1dd462f788dcce))
* **execd:** read the config/policy files through an O_NOFOLLOW fd (F09) ([ad6c1e7](https://github.com/AngerHuman/Muzzle/commit/ad6c1e7fd29a05c8071c5b9637d6aa374f4e614b))
* **execd:** refuse setuid/setgid binaries for non-root runs (F08) ([02b1bdd](https://github.com/AngerHuman/Muzzle/commit/02b1bdd0f97c2c700634f16ce8ff3d4a8a14d259))
* **execd:** settle cancel/shutdown that land during the binary re-check (F02) ([209d32e](https://github.com/AngerHuman/Muzzle/commit/209d32ea1266853a47d1c19d53548e16c33e215f))
* **execd:** validate the grant jti before it reaches the unit name (F10) ([dbb1241](https://github.com/AngerHuman/Muzzle/commit/dbb124156004ed0cdb1dc5b454353d7621102e2a))
* **external,web:** keep an upstream deletion as evidence, not as a mirror of the last read ([04d9dfe](https://github.com/AngerHuman/Muzzle/commit/04d9dfef885deaf9ab58ce5267ef642cdcf1703f))
* **external:** inline types-only module for coverage manifest ([6ffa347](https://github.com/AngerHuman/Muzzle/commit/6ffa34722a7432e9a8662c08aa05cad2d0587a8c))
* **framing:** report an oversized line the moment it crosses the cap (F14) ([2708570](https://github.com/AngerHuman/Muzzle/commit/2708570282b279aa0c64429475b7b1b1af66589f))
* **hub,web:** close the review's open edges — response sends checked, filterRef synchronous ([ac963be](https://github.com/AngerHuman/Muzzle/commit/ac963be61a792802a677665b31bf82d8c92fd1b5))
* **hub:** kill the zombie channel — failed send now closes, never forgets ([1ad71e4](https://github.com/AngerHuman/Muzzle/commit/1ad71e4150492376dfb796ac76b9cd70dcd4bf2b))
* **mcp:** keep the in-flight entry until the tool call settles (F28) ([71e33c0](https://github.com/AngerHuman/Muzzle/commit/71e33c03f80b95011f82ade6a1336d2c5573f631))
* **mcp:** queue tools/call past the concurrency cap instead of rejecting (F27) ([a9e8ba1](https://github.com/AngerHuman/Muzzle/commit/a9e8ba12a4b9ada3d1d6f733112fa6948c4a5973))
* **migration:** make the exclave rename atomic and idempotent ([e29cce0](https://github.com/AngerHuman/Muzzle/commit/e29cce0f2c1829ad79bb61e588bb982d93d35476))
* **review:** P1 review — socket-writer docstring, setMaxFrameBytes seam, WIRE_FRAME_CAP dedup ([faa93e0](https://github.com/AngerHuman/Muzzle/commit/faa93e058fe2e35bae1bf378f4107768b98011ba))
* **secrets:** prototype-safe projections; scope null-deletion to merges ([e99b235](https://github.com/AngerHuman/Muzzle/commit/e99b235d365348a81d4ed184a44dbaec2178d10f))
* **secrets:** strip query/fragment from login URIs before parsing; harden review findings ([601cf34](https://github.com/AngerHuman/Muzzle/commit/601cf34179991b733bc5237052f5bb69f50ae28c))
* **server/tunnel:** align session ids, presence, shutdown and identity ([71906d2](https://github.com/AngerHuman/Muzzle/commit/71906d284f896e7c9e20b936d8c34026584d4ea7))
* **server:** budget the vault page to the Op wire cap ([952983e](https://github.com/AngerHuman/Muzzle/commit/952983e069bb0bdfcb1b3ff6d17837b357b65f42))
* **server:** honor the session timeout and stop faking presence ([b93c8f2](https://github.com/AngerHuman/Muzzle/commit/b93c8f2ff579ed81cf2fcaed011b0b1dc70b19e2))
* **server:** index sudo_requests by created_at (F57) ([d07c0d9](https://github.com/AngerHuman/Muzzle/commit/d07c0d9d5f8b1f85248342cc24ab9b6ac36a7ea0))
* **sources,db,web:** close remaining M2/M4/M5/L4 review items ([09dd53b](https://github.com/AngerHuman/Muzzle/commit/09dd53b3ab421c35ab6e4a18ed28a9436c2f005d))
* **sources:** close H1/M1-M5/L1-L9 review findings (singleflight unlock, capped stream, redirect guard) ([347d43f](https://github.com/AngerHuman/Muzzle/commit/347d43f54ea02738b00cc12bcad304f997da179c))
* **sudo-exec:** drop unit restrictions inherited by the systemd-run scope payload ([e49b0cc](https://github.com/AngerHuman/Muzzle/commit/e49b0cc6a93bc39c67c119e7ea6f7adf656f274b))
* **sudo-exec:** let sudo_exec use the network — drop unit restrictions inherited by the scope payload ([62db68b](https://github.com/AngerHuman/Muzzle/commit/62db68b2a5354893aa1799551255abb19549ae60))
* **sudo-gate:** parse every sudoers form that grants the agent user ([c8d6498](https://github.com/AngerHuman/Muzzle/commit/c8d6498b158509efeb77d430796890dfc5033c41))
* **sudo-gate:** parse every sudoers form that grants the agent user ([ca46a4e](https://github.com/AngerHuman/Muzzle/commit/ca46a4e258affcf51081b3bbb3d1bb991b28810b))
* **sudo-gate:** reuse a current executor and probe as the agent uid ([73c7e1d](https://github.com/AngerHuman/Muzzle/commit/73c7e1d7364051cfe2d8ca69f10eef14e64eb86a))
* **sudo-gate:** reuse a current executor and probe as the agent uid ([703be3d](https://github.com/AngerHuman/Muzzle/commit/703be3d6ddfb58adee713a3af9c83715ebc5dbfc))
* **sudo-gate:** strip inline sudoers comments and keep ! runs after commas ([97ec79f](https://github.com/AngerHuman/Muzzle/commit/97ec79f605ce4e5daf8de1f366e66b0a0c50b965))
* **sudo/ops:** bound idempotencyKey length like requestId (F61) ([b55ca38](https://github.com/AngerHuman/Muzzle/commit/b55ca383ad08f108c463e22fff59567c42126af5))
* **sudo:** apply phase 1 review cleanup ([3bfb19b](https://github.com/AngerHuman/Muzzle/commit/3bfb19bbda46cdac61e5d5a6516ecf71d0ce357c))
* **sudo:** apply phase 3 review fixes ([78178f2](https://github.com/AngerHuman/Muzzle/commit/78178f23c315cd2fefade8727ae43de2c9286cc1))
* **sudo:** bound the audit-list payload and shrink the WS nudge (F63) ([65a635f](https://github.com/AngerHuman/Muzzle/commit/65a635f920b5e681a9a63ed7c2f5d55c1c7c97a5))
* **sudo:** clamp the expiry timer delay to the 32-bit range (F40) ([2d0daa8](https://github.com/AngerHuman/Muzzle/commit/2d0daa8d13e68e2045e424125b6ed7a2e459cc7f))
* **sudo:** close the production P0/P1 review findings ([6a2cb8c](https://github.com/AngerHuman/Muzzle/commit/6a2cb8c7a413ffea3a53476cdd62b178a55d2f9b))
* **sudo:** compare timeout_ms in the idempotent replay (F49) ([7b9e455](https://github.com/AngerHuman/Muzzle/commit/7b9e4555ff7bda23edc15e781aaee9e6b409214e))
* **sudo:** idempotent 4403 cascade + startup reconcile (F52) ([eddac02](https://github.com/AngerHuman/Muzzle/commit/eddac02249d19bc6cbf7d4fa3c4c6ec11dfc0af6))
* **sudo:** mint only when the executor pins the active signing kid (F47) ([e717cc1](https://github.com/AngerHuman/Muzzle/commit/e717cc1d00113460cd7224191fa712f6d9e1f2e6))
* **sudo:** neutral request_id_conflict — no requestId echo (F48) ([3a72912](https://github.com/AngerHuman/Muzzle/commit/3a729122940bcd71e355a2de8a812423927bdfce))
* **sudo:** nextBefore only when another page exists (F64) ([e0fcdb5](https://github.com/AngerHuman/Muzzle/commit/e0fcdb5aa566412af423ed855a3c14d4f252be20))
* **sudo:** refuse sudo on a revoked exclave; document the audit cursor ([d0b4919](https://github.com/AngerHuman/Muzzle/commit/d0b4919d8e2576c27bf20a5244cd502f3a79e4e4))
* **sudo:** reject a grant whose attested posture does not match the request ([0053f7e](https://github.com/AngerHuman/Muzzle/commit/0053f7ebe4bf36e088df20c113a43721b49e42ec))
* **sudo:** reject a staged key pair identical to the active pair (F19) ([baaaead](https://github.com/AngerHuman/Muzzle/commit/baaaead00d6095d32c5bb017d55c86663b290bf7))
* **sudo:** settle connect on close; report execd refusals; terminal closes are not recoverable ([b4c97a6](https://github.com/AngerHuman/Muzzle/commit/b4c97a68ac8b609c74bbcb6998c209ab7e3623fc))
* **sudo:** sudo.status scrubs only its own exclave's grants (F50) ([423739d](https://github.com/AngerHuman/Muzzle/commit/423739d30f10a3552230bc785c9dfd4775c95eb9))
* **sudo:** the expiry coordinator never re-arms behind the shutdown (F39) ([1228408](https://github.com/AngerHuman/Muzzle/commit/122840866008f273200d1e87f6cbb00227d8383e))
* **sudo:** verify the attested posture before minting a grant ([367acdf](https://github.com/AngerHuman/Muzzle/commit/367acdf4e77b16bf9b43811496399e6daa4ef0b9))
* **transport:** report short and failed socket writes as failed sends ([17e2672](https://github.com/AngerHuman/Muzzle/commit/17e267255a6d17acf4dbaf42716ba3d75803da55))
* **tunnel:** align handler contracts with the approved design ([f0f4440](https://github.com/AngerHuman/Muzzle/commit/f0f4440680e490b70e5a3dccbb3d084af1ea7ce1))
* **tunnel:** close the admission, pin and slowloris gaps ([cf8dd59](https://github.com/AngerHuman/Muzzle/commit/cf8dd597f2bef0ba59dd1b2a9e823c6453de10ba))
* **tunnel:** close the remaining Step 4 review gaps ([347c632](https://github.com/AngerHuman/Muzzle/commit/347c632be344d53363205fd58006f9259835dba9))
* **tunnel:** drain the read loop before onDisconnected ([322e21c](https://github.com/AngerHuman/Muzzle/commit/322e21c985a9d495da682552f07d46e02176dfab))
* **tunnel:** finish a drain after in-flight ops; bound the op queue ([bf97a9b](https://github.com/AngerHuman/Muzzle/commit/bf97a9b7ca8ab0734f6b79d928473f0f01bd0a2c))
* **tunnel:** guard stale attempts and host policy in ExclaveSession ([f78256f](https://github.com/AngerHuman/Muzzle/commit/f78256f68599afa2b96c34a668327d2409bc9145))
* **tunnel:** handshake timeout is host-owned; phase tables in the wire package ([6cc30bb](https://github.com/AngerHuman/Muzzle/commit/6cc30bb29d8d1ec136c2af290fd69ec107d51601))
* **tunnel:** honour TLS verdicts, preserve close errors, cap the buffer ([52ebf34](https://github.com/AngerHuman/Muzzle/commit/52ebf347524f1d5adca6c2b7318eefd7f432d41e))
* **tunnel:** keep acks out of the inflight gate; harden hub edges ([de5c8c3](https://github.com/AngerHuman/Muzzle/commit/de5c8c323a1133380575dda3d27a1f2c1639a303))
* **tunnel:** let policy decide on auth codes; mirror the dialer seam ([3337c3c](https://github.com/AngerHuman/Muzzle/commit/3337c3c46b72388eb0646e116223633d1ca53a58))
* **tunnel:** re-export MESSAGE_TYPE; harden the wire decorator guard ([9afd840](https://github.com/AngerHuman/Muzzle/commit/9afd840023aadc28f26edaf819e7608eaeadd52f))
* **tunnel:** report a wrong pin on any handshake outcome ([dd187da](https://github.com/AngerHuman/Muzzle/commit/dd187daf509f8ecb233d6ae3f86f2dad0580cee4))
* **tunnel:** step 3.1 — close escalation, control-frame headroom, option guards ([1df5ec0](https://github.com/AngerHuman/Muzzle/commit/1df5ec0c52c0f4f6372b2e66834e46c3518da910))
* **tunnel:** tolerate an in-flight renew while draining ([245bfb9](https://github.com/AngerHuman/Muzzle/commit/245bfb9e9b1c581627c24ae979f78b2aeb72c348))
* **ui-logs:** isolate the audit write, honest window claims, opId pairing ([70c192c](https://github.com/AngerHuman/Muzzle/commit/70c192c98fff2afd08f3e32d943f64841abf1197))
* **v4:** close critic P0/P1 findings, REST/audit parity, and Web UI ([0e13f2b](https://github.com/AngerHuman/Muzzle/commit/0e13f2b34a8066eb1b1530db06bb1e62d75e0de5))
* **web,docker:** ship protocol sources and fixtures; restore icon frames ([0f274ee](https://github.com/AngerHuman/Muzzle/commit/0f274eee4b9dedfa937a6d20765ebb160a3a296d))
* **web,hub:** Argon round — baseline log pages replace, all-shape guards finish, no leak ([17e353f](https://github.com/AngerHuman/Muzzle/commit/17e353f210afa98703d68fc59c5ff1e0212e2dca))
* **web,server:** close four staleness holes the debate probes found ([1da6af7](https://github.com/AngerHuman/Muzzle/commit/1da6af703d06f547c6e21f8726997e01ce3037cf))
* **web:** address review findings on the Add source dialog ([6ee0054](https://github.com/AngerHuman/Muzzle/commit/6ee005457853db3c61de033219fe09c7f2382d87))
* **web:** apply phase 4 review fixes ([8caa261](https://github.com/AngerHuman/Muzzle/commit/8caa2615f3aff921471143f836af00834f1677f1))
* **web:** biome clean after DialogShell (aria-ignore, fragments, unused import) ([e86d11f](https://github.com/AngerHuman/Muzzle/commit/e86d11ffdaa60719207cc37abc977e481593fe82))
* **web:** bound dialog review findings ([1bcfcf2](https://github.com/AngerHuman/Muzzle/commit/1bcfcf2effd9bbd5f58239a624366a7063c3b67c))
* **web:** do not trim secret field values before sending ([bc26a92](https://github.com/AngerHuman/Muzzle/commit/bc26a92c777a86e73a0c42043653b75b967619c7))
* **web:** full-shape record validation, manual refresh bypasses baseline ([287a0b9](https://github.com/AngerHuman/Muzzle/commit/287a0b97dd290bdb17135db953c0227ef6932c00))
* **web:** import protocol via the admin/vocabulary subpaths ([f50e7ef](https://github.com/AngerHuman/Muzzle/commit/f50e7eff34dad46732f23b13a6348f83a3d1a9f9))
* **web:** jittered backoff, subpath-safe ws url, upsert on build ([472fb1f](https://github.com/AngerHuman/Muzzle/commit/472fb1f4bea457ad57962bc4279107a056f4d613))
* **web:** make the bound-secret URIs field's read-only state explicit ([ef6ce56](https://github.com/AngerHuman/Muzzle/commit/ef6ce564175bab3449b913576aa761ae3cf4c84b))
* **web:** modal Add source form with an inline kinds-404 error ([2a2e9ce](https://github.com/AngerHuman/Muzzle/commit/2a2e9ce6db4766ef35e11b11da32b377a80b8ff2))
* **web:** preserve URI match strategies and make URI deletion stick ([824379f](https://github.com/AngerHuman/Muzzle/commit/824379f167778e3971b5ec0e240a69f90c731d26))
* **web:** roving tabindex and non-dangling aria-controls on the Logs tabs (F78) ([8317f79](https://github.com/AngerHuman/Muzzle/commit/8317f794278f1db9ad4e3dc79fd3efba2eaee4cb))
* **web:** show a bound secret's synced URIs in the edit dialog ([0653008](https://github.com/AngerHuman/Muzzle/commit/06530085237a6773a2f58fbe74d6d334cffbcdfc))
* **web:** single-writer presence, guarded ingest, live-path tests ([e1c8ca4](https://github.com/AngerHuman/Muzzle/commit/e1c8ca42a5faa13350425a67f1eef60b1b5103aa))
* **web:** skip redundant REST cold-start on ExclavesPage when hub is already live ([c71be81](https://github.com/AngerHuman/Muzzle/commit/c71be8184c6c5b51e043fd730f1334ada740c119))
* **web:** snapshot outranks stale state, monotonic downloads tally ([3b81b14](https://github.com/AngerHuman/Muzzle/commit/3b81b14eefc1299f5d47d5f2069c2a8148eb0c86))
* **web:** unlock resync on disconnect, cap Load older at MAX_ROWS, preserve in-flight session upserts ([c378062](https://github.com/AngerHuman/Muzzle/commit/c378062beb34df81ba8d01f43e4d05cb0d274cf2))
* **web:** widen ExclaveDetailDialog, fix session table overflow and LogsPage layout ([9f3970b](https://github.com/AngerHuman/Muzzle/commit/9f3970b02c91a3054ba7710dc092430705b12609))
* **wire:** step 1.1 — union API, seq tracker, reader hardening ([b609ca7](https://github.com/AngerHuman/Muzzle/commit/b609ca7b9af03b9fbd0498d133238497d5033fc2))
* **wire:** type welcome.limits as the exported WelcomeLimits ([05d8fa2](https://github.com/AngerHuman/Muzzle/commit/05d8fa264fe67c2b5c0bf151744e801fb7857588))


### Performance Improvements

* **execd:** hash the prepare binary last and single-flight it (F03) ([b434400](https://github.com/AngerHuman/Muzzle/commit/b434400da7f3d6fef0e2dd3fcafd89e95bfd54b5))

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
