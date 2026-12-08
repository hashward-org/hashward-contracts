# Hashward contracts

Smart contracts for [Hashward](https://www.hashward.org): vaults, admin controllers and agent accounts that answer only to **Lamport one-time signatures** over keccak256. A quantum computer running Shor's algorithm can recover an elliptic-curve private key from its public key; it can't invert a hash function. Nothing here trusts an ECDSA key with funds or authority: whoever relays a transaction only pays gas.

Deployed on Robinhood Chain mainnet (chain id 4663). Every deployed contract is verified on [Sourcify](https://sourcify.dev) with an exact match. See [DEPLOYMENTS.md](DEPLOYMENTS.md).

> **Unaudited.** These contracts have not been reviewed by an outside firm. Every vault and account refuses ETH deposits above a cap (0.1 ETH on mainnet) until they are. Read [SECURITY.md](SECURITY.md).

## Contracts

| Contract | What it does |
| --- | --- |
| [`LamportVerify`](src/LamportVerify.sol) | The signature check every contract uses: rebuilds the 512 public hashes from a signature and compares the key commitment |
| [`HashwardVault`](src/HashwardVault.sol) | A vault owned by a Lamport key. Each signature runs one call and commits to the next key |
| [`HashwardVaultV2`](src/HashwardVaultV2.sol) | Daily allowances per asset, a public queue for everything else, batches, guardians (cancel, lock, vetoable recovery) and ERC-1271 sign-in |
| [`HashwardController`](src/HashwardController.sol) | Holds other contracts' owner or admin rights. Every privileged call waits in public; a backup key can recover, the main key can veto |
| [`HashwardAgentAccount`](src/HashwardAgentAccount.sol) | An account an agent's ordinary key can use only inside an exact allowlist, per-call and daily caps, token budgets and an expiry |
| [`HashwardTripwire`](src/HashwardTripwire.sol) | Moves pre-approved tokens into their owners' vaults when a canary key is seen to move |
| [`DrillToken`](src/DrillToken.sol) | A worthless token for the public Tripwire drill |

Each has a factory that deploys instances with `CREATE2`, so an address can be computed from its first key commitment before it exists.

## How a Lamport key works here

```
sk(n, i, b) = keccak256(seed ‖ uint32 n ‖ uint16 i ‖ uint8 b)     key n, bit i, side b
pub(n, i, b) = keccak256(sk(n, i, b))
pkh(n)       = keccak256(pub(n,0,0) ‖ pub(n,0,1) ‖ … ‖ pub(n,255,1))
```

A signature over a 256-bit digest `m` reveals, for every bit `i` (most significant first), `sk(n, i, m_i)` and `pub(n, i, 1 - m_i)`: 256 pairs, 16 KB. The contract hashes each revealed secret, rebuilds all 512 public hashes and compares the result with the stored commitment.

A key signs once. Every signed digest includes the contract's address, the chain id, a nonce and the **next** key's commitment, and the contract switches to that key as part of the same transaction. A signature that reaches the chain spends its key even when the action it asked for can't apply, so a revealed key is never valid twice.

The full specification, with test vectors, is in [hashward-org/lamport-keccak](https://github.com/hashward-org/lamport-keccak).

## Build and test

Requires [Foundry](https://getfoundry.sh).

```sh
git clone --recurse-submodules https://github.com/hashward-org/hashward-contracts
cd hashward-contracts
forge build
forge test
```

89 tests across five suites, including fuzz tests of the agent account's daily cap and token budgets, and of the EIP-191 message hash. `test/vectors/browser.json` is a signature made by the TypeScript signer; the Solidity tests check it, so the two implementations can't drift apart.

## Deploy

```sh
cp .env.example .env        # set DEPLOYER_KEY
source .env
forge script script/DeployVaultV2.s.sol --rpc-url https://rpc.mainnet.chain.robinhood.com --broadcast
```

The deployer gets no rights over anything the factories create.

## Related

- [hashward-sdk](https://github.com/hashward-org/hashward-sdk): TypeScript library and command line for these contracts
- [lamport-keccak](https://github.com/hashward-org/lamport-keccak): the signature scheme on its own
- [hashward.org/evidence](https://www.hashward.org/evidence): live verification status, test results and gas measured on mainnet

## License

[MIT](LICENSE)
