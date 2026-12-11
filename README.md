# TypedDataVerifier – EIP-712 Typed Structured Data Signing (Foundry)

Complete, production-ready EIP-712 implementation with Foundry.

## Project Structure

```
TypedDataVerifier/
├── src/
│   └── TypedDataVerifier.sol
├── test/
│   └── TypedDataVerifier.t.sol
├── script/
│   └── TypedDataVerifier.s.sol
├── lib/
├── foundry.toml
├── .env.example
└── README.md
```

## What is EIP-712?

EIP-712 defines a standard for hashing and signing **typed structured data**.

### Why not just EIP-191?
- EIP-191 (`personal_sign`) signs a raw hash or a simple string. Wallets show a hex blob → users can be phished.
- EIP-712 lets wallets display human-readable fields (to, amount, nonce, deadline…). Users see exactly what they are signing.

### Core Concepts

| Concept | Description |
|---------|-------------|
| **Domain Separator** | Binds the signature to a specific contract + chain + name/version. Prevents replay across contracts or chains. |
| **Type Hash** | `keccak256` of the type string, e.g. `Message(address to,uint256 amount,...)` |
| **Struct Hash** | `keccak256(abi.encode(typeHash, field1, field2, ...))` |
| **Typed Data Digest** | `keccak256("\x19\x01" \|\| domainSeparator \|\| structHash)` – this is what is signed with ECDSA. |
| **ECDSA** | Elliptic Curve Digital Signature Algorithm – recovers the signer address from the digest + signature. |

### Relationship EIP-191 ↔ EIP-712
- EIP-191 defines the `\x19` prefix scheme.
- EIP-712 uses the specific form `\x19\x01` + domain + struct hash (version 1 of the structured data scheme).

## Features

- Full EIP-712 domain separator (name, version, chainId, verifyingContract)
- Structured `Message` type with `to`, `amount`, `nonce`, `deadline`
- ECDSA signature recovery
- Nonce-based replay protection
- Deadline validation
- Custom errors + events
- View-only verification helper
- Chain-id aware domain (fork protection)

## Build & Test (WSL / Ubuntu)

```bash
cd TypedDataVerifier
forge build
forge test
forge test -vvv
forge test --fuzz-runs 1000
```

## Local Deployment (Anvil)

```bash
anvil   # terminal 1

export PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
forge script script/TypedDataVerifier.s.sol:TypedDataVerifierScript \
  --rpc-url http://127.0.0.1:8545 --broadcast -vvvv
```

## Sepolia Deployment

```bash
cp .env.example .env
# fill PRIVATE_KEY, SEPOLIA_RPC_URL, ETHERSCAN_API_KEY

source .env
forge script script/TypedDataVerifier.s.sol:TypedDataVerifierScript \
  --rpc-url $SEPOLIA_RPC_URL --broadcast --verify \
  --etherscan-api-key $ETHERSCAN_API_KEY -vvvv
```

## How Verification Works

1. Off-chain: wallet signs `getTypedDataHash(message)` using `eth_signTypedData_v4`.
2. On-chain: `verify(message, signature)`:
   - Rebuilds the same digest
   - Recovers signer via `ecrecover`
   - Checks `deadline >= block.timestamp`
   - Checks `message.nonce == nonces[signer]`
   - Increments nonce (replay protection)
   - Emits events

## Security Notes

- Domain separator includes `chainId` and `address(this)` → signatures are not valid on other chains or other contracts.
- Nonce is strictly increasing per signer.
- High `s` values are rejected (malleability protection).
- Zero address `to` is rejected.
- Expired signatures are rejected.

## License

MIT
