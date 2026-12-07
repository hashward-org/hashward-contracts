# Security

## Status

These contracts are **not independently audited**. They are small, tested (85 Foundry tests plus end-to-end runs against the deployed bytecode) and verified on Sourcify, but no outside firm has reviewed them. Every vault and agent account refuses ETH deposits above 0.1 ETH until an audit is done.

## Reporting a vulnerability

Please report privately through [GitHub's private vulnerability reporting](https://github.com/hashward-org/hashward-contracts/security/advisories/new). Don't open a public issue for anything that could put funds at risk.

Include the contract, the steps to reproduce, and the impact you expect. We'll acknowledge within 72 hours.

## Scope

- Everything in `src/` as deployed at the addresses in [DEPLOYMENTS.md](DEPLOYMENTS.md)
- The signature scheme as specified in [lamport-keccak](https://github.com/hashward-org/lamport-keccak)

Out of scope: the security of an agent's own ECDSA key (agent accounts bound, but don't remove, that risk), and keys or words a user discloses.

## Known limits

Stated plainly at [hashward.org/limitations](https://www.hashward.org/limitations).
