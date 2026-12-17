# Signaling experiment

Proof of concept: the binary contains no runtime secret, only a **public** signaling
URL, the server's public key, and `agent_id`. The client performs ECDH with the signaling
server, receives the secret encrypted with a session key, and validates the input.

```text
client: public URL + server pubkey + agent_id
  -> POST /signal {agentId, clientPub}
server: verifies agent_id -> ECDH -> AES-GCM(secret)
  -> sessionId, expiresAt, serverPub, iv, ciphertext, sig
client: verify sig -> ECDH -> HKDF -> decrypt -> check candidate -> zeroize
```

## Running

```bash
cd docs/archive/experiments/signaling
bun run test.ts
```

`test.ts` automatically builds the client with public `--define` values, starts the server on
a random port, and runs the checks.

## Result

```text
PASS  client binary contains only public signaling data, not the secret
PASS  client obtains the runtime secret via signaling and accepts it
PASS  one-session policy rejects a duplicate signaling request while first is active
PASS  session expires and a fresh client gets a new session

4/4 checks passed
```

- There is **no** secret in the client: a static scan of the binary does not find it.
- The client actually obtains the secret via signaling and checks the candidate.
- While a session is active, a second client with the same `agent_id` receives `409`.
- After the TTL expires, a new session is issued.

## What this does NOT prove

- **The secret still materializes in client memory.** This is signaling, not
  remote execution. Root/ptrace can extract it; our simple `/proc` scanner on
  the Bun client did not catch it due to WebCrypto/JS memory layout, but that is not
  a defense. An honest test requires a ptrace/Frida harness.
- **`agent_id` is public.** Any copy of the binary can call the signaling server.
  The one-session policy creates a race/DoS condition, not authentication.
- **No device/auth attestation.** That is the next layer: TPM/Secure Enclave key,
  challenge-response, PCR policy, pairing/approval.
- **The signaling server is a trust root.** It must be hardened, pinned, and audited;
  otherwise MITM/spoofing is possible.
- **Hiding the address is not confidentiality.** An attacker with control over the host
  will see the address in traffic/memory.

## Conclusion

Signaling is useful as a **control plane**: it removes hardcoded addresses/masters and provides
TTL/revoke/one-session/audit. However, if signaling auth is a public `agent_id` without a
device key, it is not a security boundary. For Muzzle, the next step is a
TPM key + challenge-response + broker-side execution, rather than issuing the secret into
client memory.
