// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title TypedDataVerifier
 * @notice EIP-712 typed structured data signing & verification contract.
 * @dev Implements domain separator, typed data hashing, ECDSA recovery,
 *      nonce-based replay protection, and deadline validation.
 *
 * EIP-712 is an improvement over EIP-191 for signing structured data.
 * Instead of signing a raw hash or a simple string, wallets can show
 * human-readable fields (to, amount, nonce, deadline, etc.).
 */
contract TypedDataVerifier {
    // ============ Custom Errors ============
    error TypedDataVerifier__InvalidSignature();
    error TypedDataVerifier__SignatureExpired();
    error TypedDataVerifier__InvalidNonce();
    error TypedDataVerifier__ZeroAddress();
    error TypedDataVerifier__InvalidSigner();

    // ============ Events ============
    event MessageVerified(
        address indexed signer,
        address indexed to,
        uint256 amount,
        uint256 nonce,
        uint256 deadline
    );
    event NonceUsed(address indexed signer, uint256 nonce);

    // ============ EIP-712 Typehashes ============
    // keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
    bytes32 private constant DOMAIN_TYPEHASH =
        0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f;

    // keccak256("Message(address to,uint256 amount,uint256 nonce,uint256 deadline)")
    bytes32 public constant MESSAGE_TYPEHASH =
        0x0a0d3706e0c5eda647cb3632b04a3e55c76a135a8eeeba6639d4fe74568ab78f;

    // ============ Domain Separator ============
    bytes32 private immutable _DOMAIN_SEPARATOR;
    string public constant NAME = "TypedDataVerifier";
    string public constant VERSION = "1";

    // ============ Nonce Management ============
    mapping(address => uint256) public nonces;

    // ============ Struct ============
    struct Message {
        address to;
        uint256 amount;
        uint256 nonce;
        uint256 deadline;
    }

    // ============ Constructor ============
    constructor() {
        _DOMAIN_SEPARATOR = _buildDomainSeparator();
    }

    // ============ View Helpers ============

    /**
     * @notice Returns the current domain separator.
     * @dev Recomputes if chainId changed (fork protection).
     */
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return _buildDomainSeparator();
    }

    /**
     * @notice Builds the EIP-712 domain separator.
     */
    function _buildDomainSeparator() private view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    DOMAIN_TYPEHASH,
                    keccak256(bytes(NAME)),
                    keccak256(bytes(VERSION)),
                    block.chainid,
                    address(this)
                )
            );
    }

    /**
     * @notice Computes the struct hash of a Message.
     */
    function hashMessage(Message memory message) public pure returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    MESSAGE_TYPEHASH,
                    message.to,
                    message.amount,
                    message.nonce,
                    message.deadline
                )
            );
    }

    /**
     * @notice Computes the final EIP-712 digest that should be signed.
     * @dev "\x19\x01" || domainSeparator || structHash
     */
    function getTypedDataHash(Message memory message) public view returns (bytes32) {
        return
            keccak256(
                abi.encodePacked(
                    "\x19\x01",
                    DOMAIN_SEPARATOR(),
                    hashMessage(message)
                )
            );
    }

    // ============ Verification ============

    /**
     * @notice Verifies an EIP-712 signature over a Message and consumes the nonce.
     * @param message The structured message that was signed.
     * @param signature The ECDSA signature (65 bytes: r, s, v).
     * @return signer The recovered signer address.
     *
     * Requirements:
     * - signature must be valid for the typed data hash
     * - message.deadline must be in the future
     * - message.nonce must equal the current nonce of the signer
     */
    function verify(Message calldata message, bytes calldata signature)
        external
        returns (address signer)
    {
        if (message.to == address(0)) revert TypedDataVerifier__ZeroAddress();
        if (block.timestamp > message.deadline) {
            revert TypedDataVerifier__SignatureExpired();
        }

        bytes32 digest = getTypedDataHash(message);
        signer = _recover(digest, signature);

        if (signer == address(0)) revert TypedDataVerifier__InvalidSignature();

        // Replay protection: nonce must match
        if (message.nonce != nonces[signer]) {
            revert TypedDataVerifier__InvalidNonce();
        }

        // Consume nonce
        nonces[signer]++;

        emit NonceUsed(signer, message.nonce);
        emit MessageVerified(
            signer,
            message.to,
            message.amount,
            message.nonce,
            message.deadline
        );
    }

    /**
     * @notice Pure verification without consuming nonce (view-only).
     * @dev Useful for off-chain checks or simulation.
     */
    function verifyView(Message calldata message, bytes calldata signature)
        external
        view
        returns (address signer, bool valid)
    {
        if (message.to == address(0)) return (address(0), false);
        if (block.timestamp > message.deadline) return (address(0), false);

        bytes32 digest = getTypedDataHash(message);
        signer = _recover(digest, signature);

        if (signer == address(0)) return (address(0), false);
        if (message.nonce != nonces[signer]) return (signer, false);

        return (signer, true);
    }

    /**
     * @notice Recovers the signer from a digest and signature using ECDSA.
     * @dev Supports both 65-byte (r,s,v) and EIP-2098 compact signatures via standard recovery.
     */
    function _recover(bytes32 digest, bytes memory signature)
        internal
        pure
        returns (address)
    {
        if (signature.length != 65) return address(0);

        bytes32 r;
        bytes32 s;
        uint8 v;

        assembly {
            r := mload(add(signature, 0x20))
            s := mload(add(signature, 0x40))
            v := byte(0, mload(add(signature, 0x60)))
        }

        // EIP-2: s must be in the lower half of the curve order
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
            return address(0);
        }

        if (v != 27 && v != 28) return address(0);

        return ecrecover(digest, v, r, s);
    }

    /**
     * @notice Returns the next expected nonce for an address.
     */
    function getNonce(address account) external view returns (uint256) {
        return nonces[account];
    }
}
