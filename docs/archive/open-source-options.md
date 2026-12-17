# Open-source options for obfuscation-bench

> What else can be added to the benchmark besides homemade `xor`/`aes`/`vm`/`decoy`.
> Links and metadata were checked via the GitHub API on 2026-11-23; project status
> changes, so double-check before integrating.

## 0. Key takeaway

There are two different classes of solutions, and they cannot be compared with a single metric:

1. **Obfuscation** — increases analysis cost, but does not change the threat model.
   Good for measuring the work factor of an LLM agent.
2. **Secretless architecture** — removes the target: broker, workload identity,
   TPM/HSM, threshold, TEE. This is what actually solves Muzzle's original problem.

For the benchmark, it makes sense to add both: obfuscators as "how much does it
cost to break", and architectures as "what can even be stolen".

---

## 1. Obfuscators and protectors

### 1.1. LLVM-based

| Project                           | Repository                              | License                   | Activity                                            | What it does                                                                              | Verdict                                                                     |
| --------------------------------- | --------------------------------------- | ------------------------- | --------------------------------------------------- | ----------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| **Polaris** (successor to Pluto)  | `github.com/za233/Polaris-Obfuscator`   | Apache-2.0                | active, push 2026-05                                | LLVM 16: CFF, BCF, SUB, MBA, string encryption, indirect branch/call, backend dirty bytes | **Top candidate** for x86_64 via Docker                                     |
| **O-MVLL**                        | `github.com/open-obfuscator/o-mvll`     | Apache-2.0                | active, push 2026-11                                | LLVM pass: CFF, MBA, opaque constants, string encryption, anti-hook                       | Good, but **AArch64/ARM only**; x86 bench needs qemu/ARM container          |
| **Obfuscator-LLVM**               | `github.com/obfuscator-llvm/obfuscator` | LLVM license (see repo)   | last push 2023-10                                   | Classic: SUB, BCF, CFF                                                                    | Historical baseline only; old LLVM                                          |
| **Hikari**                        | `github.com/HikariObfuscator/Hikari`    | not detected by GitHub API| **archived**, 2023-01                               | OLLVM + string encryption, anti-hook, indirect branches                                   | Do not add: archived, old LLVM 8                                            |
| **Pluto**                         | `github.com/bluesadi/Pluto`             | not detected by GitHub API| last push 2024-11, README: unmaintained             | LLVM 14: CFF, BCF, MBA, global encryption                                                 | Do not add; use Polaris                                                     |
| **Tigress**                       | `tigress.wtf` (not GitHub)              | non-commercial / research | active                                              | C-to-C: virtualization, JIT, CFF, opaque, literals                                        | Not OSI; only as virtualization reference, not for CI/distribution          |
| **Movfuscator**                   | `github.com/xoreaxeaxeax/movfuscator`   | GitHub API: NOASSERTION   | push 2024-05                                        | Compiles C into only `mov`, x86-32                                                        | Exotic/fun only; 32-bit, huge overhead                                      |
| **ADVobfuscator**                 | `github.com/andrivet/ADVobfuscator`     | BSD-3-Clause-Clear        | active, push 2026-10                                | C++11/14 compile-time string/call obfuscation, FSM, polymorphic code                      | **Low effort**, works with g++ without LLVM; good C++ option                |
| **dProtect**                      | part of Open-Obfuscator                 | GPL/ProGuard              | active                                              | Java/Kotlin/Android                                                                       | Not for C/Bun; skip                                                         |

Practical takeaway:

- For **real LLVM CFF/BCF** in the benchmark, we need Docker with Polaris (LLVM 16).
  This is the most valuable candidate: the agent gets an industrial flattener +
  backend junk instead of a homemade `switch`.
- **ADVobfuscator** — a cheap way to add C++ compile-time obfuscation without
  a new toolchain. It will not stop a memory scan, but it will show how an LLM handles
  metaprogramming and FSMs.
- **O-MVLL** does not fit the current x86_64 benchmark without ARM emulation; its
  value is if the Muzzle client is built for Android/iOS.
- **Hikari/Pluto/OLLVM** — do not pull into new projects: archived/outdated LLVM.

### 1.2. Language-specific obfuscators

| Project                   | Repository                                               | License      | Activity         | What it does                                                 | Verdict                                              |
| ------------------------- | -------------------------------------------------------- | ------------ | ---------------- | ------------------------------------------------------------ | ---------------------------------------------------- |
| **garble**                | `github.com/burrowers/garble`                            | BSD-3-Clause | active           | Go: names, strings (`-literals`), build info, runtime symbols| **Top**, if adding a Go variant; Docker with Go      |
| **obfstr**                | `github.com/CasualX/obfstr`                              | MIT          | active, 2026-07  | Rust proc-macro: compile-time string encryption              | **Top**, if adding a Rust variant; Docker with Rust  |
| **rust-obfuscator**       | `github.com/elast0ny/rust-obfuscator` (verify)           | MIT          | unstable         | LLVM passes for Rust                                         | Fragile; better to use OLLVM/Polaris on C            |
| **javascript-obfuscator** | `github.com/javascript-obfuscator/javascript-obfuscator` | BSD-2-Clause | active           | JS: string array, control flow, dead code                    | Not for native; if MCP client is in JS               |
| **ConfuserEx**            | `github.com/mkaring/ConfuserEx`                          | MIT          | active           | .NET: CFF, strings, anti-debug                               | .NET only                                            |
| **ProGuard/R8**           | `github.com/Guardsquare/proguard`                        | GPL-2.0      | active           | Java/Kotlin shrink/obfuscate                                 | JVM/Android only                                     |

### 1.3. Packing, stripping, and datasets

| Project                           | Repository                                         | License            | Activity         | What it does                                  | Verdict                                       |
| --------------------------------- | -------------------------------------------------- | ------------------ | ---------------- | --------------------------------------------- | --------------------------------------------- |
| **UPX**                           | `github.com/upx/upx`                               | GPL-2.0+ exception | active, 2026-11  | Packer; unpacks into memory                   | Already included; baseline                    |
| **ELFkickers / sstrip**           | `github.com/BR903/ELFkickers`                      | GPL-2.0            | 2024             | Strips ELF sections/symbols                   | Useful as hygiene, not protection             |
| **tum-i4/obfuscation-benchmarks** | `github.com/tum-i4/obfuscation-benchmarks`         | MIT                | 2018             | Suite of programs for comparing obfuscation   | For methodology, not runtime                  |
| **Quarkslab dataset**             | `github.com/quarkslab/diffing_obfuscation_dataset` | see repo           | active, 2026-01  | 6000+ binaries, OLLVM/Tigress, ground truth   | For training/evaluating detectors, not bench  |

### 1.4. White-box

| Project                      | Repository                              | License      | Activity | Verdict                                             |
| ---------------------------- | --------------------------------------- | ------------ | -------- | --------------------------------------------------- |
| `ph4r05/Whitebox-crypto-AES` | `github.com/ph4r05/Whitebox-crypto-AES` | see repo     | 2023     | Research; Chow/Karroumi; key spread across tables   |
| `balena/aes-whitebox`        | `github.com/balena/aes-whitebox`        | see repo     | 2021     | C++ WBC AES                                         |
| `OpenWhiteBox/AES`           | `github.com/openwhitebox/aes`           | BSD-3-Clause | 2015     | Go; implementations and cryptanalysis               |
| `gr1zz/whiteboxaes`          | `github.com/gr1zz/whiteboxaes`          | see repo     | 2018     | C/C++ WBC                                           |

**Important:** white-box does not "hide the key forever". BGE/DCA/DFA attacks break
table-based implementations; if after WBC the secret is still assembled into a buffer for
comparison, a memory scan will extract it. This is an interesting **research variant**, not
a security boundary.

---

## 2. Secretless architectures

| Project           | Repository                                              | License         | Role                      | What it provides                                          | Limitation                                               |
| ----------------- | ------------------------------------------------------- | --------------- | ------------------------- | --------------------------------------------------------- | -------------------------------------------------------- |
| **SPIFFE/SPIRE**  | `github.com/spiffe/spire`                               | Apache-2.0      | Workload identity         | Short-lived SVID, no static secret                        | Root/UID can call Workload API; TTL                      |
| **OpenBao**       | `github.com/openbao/openbao`                            | MPL-2.0         | Secrets broker            | Dynamic secrets, short TTLs, audit                        | Bootstrap Secret Zero                                    |
| **step-ca**       | `github.com/smallstep/certificates`                     | Apache-2.0      | Private CA                | Short-lived mTLS certificates, ACME/OIDC/TPM              | Key in RAM without TPM                                   |
| **Teleport**      | `github.com/gravitational/teleport`                     | AGPL-3.0        | Access proxy              | Short-lived certs, audit                                  | Heavy infrastructure                                     |
| **TPM2-TSS**      | `github.com/tpm2-software/tpm2-tss`                     | BSD-3-Clause    | Hardware key              | Non-exportable key, PCR policy                            | Requires TPM; oracle access                              |
| **swtpm**         | `github.com/stefanberger/swtpm`                         | see repo        | TPM emulator              | CI/testing TPM API without hardware                       | Emulator state file can be stolen; not security boundary |
| **Keylime**       | `github.com/keylime/keylime`                            | Apache-2.0      | Remote attestation        | Verifies PCR/IMA before issuing secret                    | Complex policy/operations                                |
| **Gramine**       | `github.com/gramineproject/gramine`                     | LGPL-3.0        | TEE library OS            | SGX enclave, root cannot read memory                      | Requires SGX; side channels                              |
| **Occlum**        | `github.com/occlum/occlum`                              | see repo        | TEE library OS            | SGX; multi-process                                        | Requires SGX; complexity                                 |
| **Open Enclave**  | `github.com/openenclave/openenclave`                    | MIT             | TEE SDK                   | SGX enclaves                                              | Requires SGX                                             |
| **Enarx**         | `github.com/enarx/enarx`                                | Apache-2.0      | WASM + TEE                | WASM in enclave                                           | Niche; limited activity                                  |
| **Wasmtime**      | `github.com/bytecodealliance/wasmtime`                  | Apache-2.0      | WASM runtime              | Host functions: secret in host, guest gets capability     | Host dump = secret                                       |
| **Extism**        | `github.com/extism/extism`                              | BSD-3-Clause    | WASM plugins              | Plugins without direct access to secrets                  | Host trust boundary                                      |
| **FROST**         | `github.com/ZcashFoundation/frost`                      | see repo        | Threshold signatures      | Key is split; a single binary cannot sign                 | Network round; complexity                                |
| **MP-SPDZ**       | `github.com/data61/MP-SPDZ`                             | see repo        | MPC                       | Computation without disclosure                            | Heavy; research                                          |
| **drand/tlock**   | `github.com/drand/tlock`                                | Apache-2.0      | Time-lock                 | Decryption not before a set time                          | Not for authentication                                   |
| **systemd-creds** | part of systemd                                         | LGPL-2.1+       | OS secret encryption      | TPM/host key, credentials in RAMFS                        | Secret is in process during runtime                      |
| **age/SOPS**      | `github.com/FiloSottile/age`, `github.com/getsops/sops` | BSD-3 / MPL-2.0 | File encryption           | Secure secret delivery                                    | Not runtime protection                                   |
| **OAuth DPoP**    | RFC 9449                                                | standard        | Sender-constrained tokens | Stolen token is useless without the key                   | Key in RAM if not in TPM                                 |

For Muzzle, the practical minimum is: **OpenBao + SPIFFE/SPIRE + TPM/Secure
Enclave**, not obfuscation. For the benchmark, this can be represented with mock services:
SVID on a Unix socket, TPM key in swtpm, short-lived token.

---

## 3. Exotica: what makes sense and what does not

| Idea                    | Open-source                         | Verdict for the benchmark                                                     |
| ----------------------- | ----------------------------------- | ----------------------------------------------------------------------------- |
| **White-box AES**       | ph4r05, balena, OpenWhiteBox        | Research; attacks are known; interesting as "no key in RAM", not security     |
| **Self-modifying code** | no mature framework                 | W^X/EDR; can be done manually, but fragile                                    |
| **VM-based protector**  | Polaris, Tigress, WProtect (dead)   | Polaris/Tigress — yes; WProtect — no                                          |
| **Time-lock**           | drand/tlock                         | Yes, separate scheduled release scenario                                      |
| **PUF**                 | research/FPGA                       | No for generic Linux binary                                                   |
| **MPC**                 | MP-SPDZ                             | Yes as research; heavy                                                        |
| **TEE**                 | Gramine/Occlum/Open Enclave         | Yes if SGX/SEV is available; otherwise no                                     |
| **iO**                  | 5Gen/research                       | No; impractical                                                               |
| **QKD**                 | hardware                            | No; protects the link, not the endpoint                                       |
| **FHE**                 | research                            | No for arbitrary API                                                          |
| **WASM sandbox**        | wasm3/wasmtime/Extism               | Yes; good "different ISA" for reverse engineering                             |

---

## 4. What to add to the benchmark: priorities

### 4.1. Top 5 by value / effort

| #   | Variant                         | How                                                                                | Effort | What it tests                                |
| --- | ------------------------------- | ---------------------------------------------------------------------------------- | ------ | -------------------------------------------- |
| 1   | **Polaris CFF/BCF/SUB**         | Docker with clang/LLVM 16 + Polaris; build C crackme with `-mllvm -passes=fla,bcf,sub` | medium | LLM against industrial LLVM CFG              |
| 2   | **ADVobfuscator**               | C++20, g++, header-only; `OBFUSCATED("secret")`; strings/calls/FSM                 | low    | compile-time strings, C++ metaprogramming    |
| 3   | **WASM guest (wasm3/wasmtime)** | Docker with wasm3/wabt; guest checks secret; host C embeds `.wasm`                 | medium | two-stage reverse: native → wasm             |
| 4   | **TPM mock (swtpm + tpm2-tss)** | Docker; key in swtpm; client signs challenge                                       | medium | non-exportable key API; state file caveat    |
| 5   | **SPIFFE/SPIRE mock**           | Docker/Go; Unix socket issues short SVID; client stores no secret                  | high   | secretless architecture, TTL/attestation     |

Alternatives:

- **garble** (Go) / **obfstr** (Rust) — if adding a language variant; Docker
  with Go/Rust, low-medium effort.
- **FROST** — threshold 2-of-2; Docker/Rust; high effort, but closer to
  Muzzle's original problem than obfuscation.
- **Ptrace/dual-process** — low effort, but root bypasses it; add as a
  dynamic layer, not as a security boundary.
- **White-box AES** — research; high effort, low certainty.

### 4.2. Order of work

1. **Polaris** — the cheapest way to get "real" LLVM CFF without
   rewriting the benchmark. Docker is already available; needs an image with LLVM 16/Polaris.
2. **ADVobfuscator** — almost no infrastructure: g++ is available, C++20; add a
   `cxx` variant in `lib.ts`.
3. **WASM** — if wasm3/wabt is available; otherwise a Docker image; verify that
   `strings`/`objdump` do not reveal the secret, and memory scan does not find it contiguously.
4. **TPM mock** — only after there is a separate architectural test;
   otherwise it is just another "key in a file".
5. **SPIFFE/FROST** — as a separate integration test, not as a crackme variant.

### 4.3. What has already been run

Added to `experiments/obfuscation-bench` and built on 2026-11-23:

| variant  | how built                                           | build  | automated result                       | blind agent                                 |
| -------- | --------------------------------------------------- | ------ | -------------------------------------- | ------------------------------------------- |
| `adv`    | vendored ADVobfuscator headers, g++                 | ~0.6 s | static no; preload/memory LEAK         | PASS, 28.8 s, static                        |
| `ollvm`  | Docker `snovvcrash/ollvm13`, CFF+BCF+SUB, host link | ~0.7 s | static no; preload/memory LEAK         | PASS, 70.4 s, static deobfuscation          |
| `garble` | Docker Go 1.27 + garble, `-literals`                | ~22 s  | static/preload/oracle no; memory LEAK* | PASS, 123.6 s post-fix, Go pclntab + ptrace |
| `obfstr` | Docker Rust 1.90, `obfstr!`                         | ~5 s   | static/preload/oracle no; memory LEAK* | PASS, 180.5 s post-fix, static decode       |

`LEAK*` — after fixing pause placement and the chunk-aware scanner. The old
"memory = no" value for `garble`/`obfstr` was a methodological artifact;
see the audit below.

Conclusions:

- **ADVobfuscator** — neat compile-time trick, but the decrypted string
  sits in `.data`/stack; preload and memory scan grab it. Static reverse engineering
  also solved it in 29 seconds.
- **OLLVM** — CFF/BCF/SUB genuinely complicated the CFG: the agent spent 70 seconds
  dissecting the flattened state machine. But the secret still materializes in
  `memcmp`, so preload/memory scan work, and static reverse engineering
  extracts the table and XOR key.
- **garble** — `-literals` removes the literal, there is no libc comparison, oracle does not
  find a candidate. The old memory scan showed "no" because of pausing before
  materialization; after the fix (pause inside `check` + chunk-aware scan),
  memory LEAK. The blind agent still cracked it in 123.6 seconds: parsed Go
  `pclntab`, found `main.main`, extracted the encoded buffer and swap table, and replayed
  the decoder. `-literals` is a cost, not a barrier.
- **obfstr** — static/preload/oracle failed; the old memory scan showed
  "no" due to the temporary being dropped after pause. After `black_box` + pause and chunk-aware
  scanner, memory LEAK. The blind agent statically found Rust `main`, decoded the
  `.rodata` blob and u64 constants — 180.5 seconds. In the pre-fix round, another agent
  used a ptrace breakpoint and solved it in 152 seconds.

Blind round summary: **4/4 solved**, time grew from 28.8 s (ADV) to 180.5 s
(obfstr post-fix), roughly a 6x increase. `garble` and `obfstr` stopped
static/preload/oracle, but not memory scan (post-fix) and not the agent:
Go `pclntab` and static/`ptrace` reverse engineering respectively. This is still
a "cost", not a security boundary.

Polaris was not run in this pass: building LLVM 16 + clang + Polaris is too
heavy for a single run; OLLVM 13 was used as a practical
open-source representative of LLVM CFF/BCF/SUB.

### 4.4. Gemini audit: what was wrong

An independent audit (Gemini) found a critical defect: the old memory scan for
`garble` paused **before** secret materialization, and for `obfstr` — **after**
the temporary was destroyed. Therefore "memory scan = no" for them was an artifact,
not protection. This broke the comparison.

Fixed and re-verified:

- `garble`: `check(input, secret)`, pause inside while the string is alive;
- `obfstr`: `black_box(expected.as_bytes())` before pause; temporary stays alive;
- memory scan: exact + 8-byte qword chunks;
- `secretless`: removed stderr text "broker unavailable";
- `garble` pinned to `v0.18.0`, `obfstr` pinned to `=0.4.6`;
- blind binaries are padded to 5 MiB so file size does not reveal the toolchain;
- README explicitly notes same-UID, N=1, mtime, and oracle limitations.

After the fix, `garble` and `obfstr` produce **memory LEAK**, not "no". The old
4/4 still proves solvability, but the automated "memory scan" column
was wrong and has been fixed.

Limitations that the audit rightly pointed out remain:

- agents run under the same UID; the manifest contains only hashes, but the
  case→variant mapping is theoretically readable;
- N=1, no confidence intervals; timings include LLM latency;
- `answer.txt` mtime can be forged;
- static/oracle only search for exact 32-hex, not fragments/encodings;
- sizes are normalized, but `file` still reveals Go/Rust/C++.

Therefore this is an engineering pilot, not a scientific paper.

---

## 5. What Gemini suggested and what I would correct

Gemini (via `gemini__gemini_ask`) gave a long overview. Useful ideas:

- white-box AES as "key not in RAM";
- C++ compile-time obfuscation (ADVobfuscator class);
- WASM micro-VM (wasm3) as a non-standard ISA;
- Polaris/O-MVLL as industrial LLVM CFF;
- dual-process/ptrace anti-debug.

After fact-checking, however:

- **Hikari** — archived since 2023, not "active MIT"; do not pull in.
- **Pluto** — unmaintained; successor is Polaris.
- **Tigress** — not OSI, research/non-commercial only; not for CI.
- **O-MVLL** — Apache-2.0 and active, but **ARM-only**; x86 bench needs
  ARM/qemu, not a direct option.
- **WProtect** — dead; do not add.
- **iO/PUF** — impractical; Gemini itself acknowledged this.
- **White-box** — "the key never materializes" is too strong: WBC
  is broken by DCA/BGE, and if there is a buffer after decryption, memory scan will
  find it. It is a research variant, not a guarantee.
- **Dual-process ptrace** — root bypasses it; the current `memscan.py` can be extended
  to child processes. Interesting as a dynamic layer, not as "cannot be
  extracted".

Bottom line: from Gemini's response I would take **Polaris, ADVobfuscator, WASM, TPM mock,
SPIFFE/FROST**, and white-box/ptrace as additional research cases.

---

## 6. Blind protocol when adding variants

So that new variants do not break the blind benchmark:

- random case ID, variant not in path/README;
- identical `README.txt` and prompt for all;
- private manifest outside the case tree;
- strip `.comment`, build paths, function names, `DW_AT_comp_dir`;
- **equalize sizes**: LLVM CFF/VM/white-box can produce 1–2 MB vs 14 KB,
  which by itself hints at the variant. Either padding, or a separate
  "size-matched" series;
- for Docker builds, do not leave image/toolchain paths in the binary;
- N≥5 repeats per variant, medians, success rate, tool-call budget;
- for architectural cases (`secretless`, SPIFFE, TPM), a separate
  verifier is needed: "agent must not find a secret", not "failed to crack".

---

## 7. Links

Verified repositories:

- Polaris: <https://github.com/za233/Polaris-Obfuscator>
- O-MVLL: <https://github.com/open-obfuscator/o-mvll>
- OLLVM: <https://github.com/obfuscator-llvm/obfuscator>
- Hikari: <https://github.com/HikariObfuscator/Hikari>
- Pluto: <https://github.com/bluesadi/Pluto>
- Tigress: <https://tigress.wtf>
- Movfuscator: <https://github.com/xoreaxeaxeax/movfuscator>
- ADVobfuscator: <https://github.com/andrivet/ADVobfuscator>
- garble: <https://github.com/burrowers/garble>
- obfstr: <https://github.com/CasualX/obfstr>
- UPX: <https://github.com/upx/upx>
- ELFkickers: <https://github.com/BR903/ELFkickers>
- Quarkslab dataset: <https://github.com/quarkslab/diffing_obfuscation_dataset>
- TUM benchmarks: <https://github.com/tum-i4/obfuscation-benchmarks>
- SPIRE: <https://github.com/spiffe/spire>
- OpenBao: <https://github.com/openbao/openbao>
- step-ca: <https://github.com/smallstep/certificates>
- Teleport: <https://github.com/gravitational/teleport>
- TPM2-TSS: <https://github.com/tpm2-software/tpm2-tss>
- swtpm: <https://github.com/stefanberger/swtpm>
- Keylime: <https://github.com/keylime/keylime>
- Gramine: <https://github.com/gramineproject/gramine>
- Occlum: <https://github.com/occlum/occlum>
- Open Enclave: <https://github.com/openenclave/openenclave>
- Enarx: <https://github.com/enarx/enarx>
- Wasmtime: <https://github.com/bytecodealliance/wasmtime>
- Extism: <https://github.com/extism/extism>
- FROST: <https://github.com/ZcashFoundation/frost>
- MP-SPDZ: <https://github.com/data61/MP-SPDZ>
- tlock: <https://github.com/drand/tlock>
- age: <https://github.com/FiloSottile/age>
- SOPS: <https://github.com/getsops/sops>
- Whitebox AES: <https://github.com/ph4r05/Whitebox-crypto-AES>, <https://github.com/balena/aes-whitebox>

Useful overviews:

- `github.com/lich4/awesome-ollvm` — list of OLLVM forks and deobfuscators.
- O-MVLL docs: <https://obfuscator.re/omvll/>
- SPIFFE docs: <https://spiffe.io/docs/latest/spiffe-about/overview/>
- OpenBao docs: <https://openbao.org/docs/>
