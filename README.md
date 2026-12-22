# Sorosign

Responsible vulnerability disclosure and trust-minimized bug bounty escrow for Stellar / Soroban protocols.

> **Status: v0.1 Pre-Sprint Prototype.** This repository contains the working v0.1 `sorosign-escrow` contract deployed on Stellar Testnet and the initial `sorosign-cli` SHA-256 commitment tool (`hash`, `commit`, `verify`). Storage TTL management, arbiter timeout handling, structured events, encrypted PoC packaging, and deterministic `from_ledger_snapshot` local replay are scoped for the upcoming 30-day Stellar Instawards sprint (v1.0).

## Why Sorosign

Stellar's official HackerOne bug bounty explicitly excludes third-party dApps, and Soroban Audit Bank only covers pre-launch audits. Live Soroban protocols lack a native on-chain layer for:

1. **Timestamped proof of first disclosure** (`SHA-256` commit-reveal on Soroban so researchers prove priority without leaking exploit details).
2. **Anti-ghosting bounty settlement** (isolated, per-program capped **2-of-3 multisig timelocked escrow** among `{protocol, researcher, arbiter}` where protocols cannot pull funds while an active disclosure is open).
3. **Deterministic off-chain PoC verification** (`sorosign-cli` commitment verification + `soroban-sdk` `from_ledger_snapshot` local replay).

Sorosign deliberately avoids autonomous on-chain exploit execution ("auto-drain vaults") to eliminate catastrophic fund-loss risk.

## Live Testnet Deployment

- **Network:** Stellar Testnet (`Test SDF Network ; September 2015`)
- **Contract ID (`sorosign-escrow`):** `CDDAITXLUUUK43YI5AZY2PFU3EQUWJRXROFFUE6VQNXMNL2QHUCFUFJX`
- **Stellar Lab:** https://lab.stellar.org/r/testnet/contract/CDDAITXLUUUK43YI5AZY2PFU3EQUWJRXROFFUE6VQNXMNL2QHUCFUFJX
- **Deploy Transaction:** https://stellar.expert/explorer/testnet/tx/dec97284757fb8509de797f0fa3f322d7c2225d74ffc42a626a30b738eefb10b
- **WASM Hash:** `84a74ed996c1ac689f929b85e8846a5bd75dd7d5936abc3dd8a082f9064cbba3` (12,510 bytes, 9 exported functions)

## Repository Layout

- `contracts/sorosign-escrow/` : Soroban smart contract (`create_program`, `fund_program`, `commit_disclosure`, `reveal_disclosure`, `approve_payout`, `request_withdraw`, `execute_withdraw`) and full Rust unit test suite.
- `cli/` : `sorosign-cli` for computing and verifying `SHA-256(poc_hash || salt)` commitments matching the on-chain contract layout.

## Quickstart

### Run All Unit Tests

```bash
cargo test
```

### Build Soroban WASM Contract

```bash
stellar contract build
```

### Compute & Verify a Disclosure Commitment

```bash
cargo run -p sorosign-cli -- commit README.md 1111111111111111111111111111111111111111111111111111111111111111
```

## Security Model

- **Isolated per-program escrow:** Each protocol has its own capped balance (`max_bounty`). No shared vault pool.
- **2-of-3 settlement:** Payouts require agreement from any 2 distinct authorized roles (`protocol`, `researcher`, `arbiter`) on the exact payout amount.
- **Anti-ghosting timelock:** `request_withdraw` is blocked while `active_disclosures > 0`, and `execute_withdraw` enforces `timelock_ledgers` before unspent funds can be returned.
- **Zero auto-drain:** No cross-contract exploit invocation on-chain.

## License

MIT
