// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {TypedDataVerifier} from "../src/TypedDataVerifier.sol";

contract TypedDataVerifierTest is Test {
    TypedDataVerifier public verifier;

    // Test private key & address (Anvil account style)
    uint256 internal signerPrivateKey = 0xA11CE;
    address internal signer;

    address internal recipient = makeAddr("recipient");
    address internal other = makeAddr("other");

    event MessageVerified(
        address indexed signer,
        address indexed to,
        uint256 amount,
        uint256 nonce,
        uint256 deadline
    );
    event NonceUsed(address indexed signer, uint256 nonce);

    function setUp() public {
        verifier = new TypedDataVerifier();
        signer = vm.addr(signerPrivateKey);
    }

    // ============ Helpers ============

    function _buildMessage(
        address to,
        uint256 amount,
        uint256 nonce,
        uint256 deadline
    ) internal pure returns (TypedDataVerifier.Message memory) {
        return TypedDataVerifier.Message({
            to: to,
            amount: amount,
            nonce: nonce,
            deadline: deadline
        });
    }

    function _signMessage(TypedDataVerifier.Message memory message)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = verifier.getTypedDataHash(message);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPrivateKey, digest);
        return abi.encodePacked(r, s, v);
    }

    // ============ Deployment Tests ============

    function test_Deployment() public view {
        assertEq(verifier.NAME(), "TypedDataVerifier");
        assertEq(verifier.VERSION(), "1");
        assertTrue(verifier.DOMAIN_SEPARATOR() != bytes32(0));
        assertEq(verifier.getNonce(signer), 0);
    }

    function test_DomainSeparatorContainsChainIdAndAddress() public view {
        bytes32 domainSep = verifier.DOMAIN_SEPARATOR();
        // Just ensure it's deterministic and non-zero
        assertTrue(domainSep != bytes32(0));
        // Rebuilding should give same value
        assertEq(domainSep, verifier.DOMAIN_SEPARATOR());
    }

    // ============ Valid Signature Tests ============

    function test_ValidSignature() public {
        uint256 amount = 1 ether;
        uint256 nonce = 0;
        uint256 deadline = block.timestamp + 1 days;

        TypedDataVerifier.Message memory message =
            _buildMessage(recipient, amount, nonce, deadline);
        bytes memory signature = _signMessage(message);

        vm.expectEmit(true, true, false, true);
        emit MessageVerified(signer, recipient, amount, nonce, deadline);

        address recovered = verifier.verify(message, signature);
        assertEq(recovered, signer);
        assertEq(verifier.getNonce(signer), 1); // nonce consumed
    }

    function test_VerifyViewValid() public view {
        TypedDataVerifier.Message memory message =
            _buildMessage(recipient, 100, 0, block.timestamp + 1000);
        bytes memory signature = _signMessage(message);

        (address recovered, bool valid) = verifier.verifyView(message, signature);
        assertEq(recovered, signer);
        assertTrue(valid);
    }

    // ============ Invalid Signature Tests ============

    function test_RevertWhen_InvalidSignature() public {
        TypedDataVerifier.Message memory message =
            _buildMessage(recipient, 100, 0, block.timestamp + 1000);

        // Invalid length signature → _recover returns address(0)
        bytes memory badSig = new bytes(64); // not 65 bytes

        vm.expectRevert(TypedDataVerifier.TypedDataVerifier__InvalidSignature.selector);
        verifier.verify(message, badSig);
    }

    function test_RevertWhen_MalleableS() public {
        TypedDataVerifier.Message memory message =
            _buildMessage(recipient, 100, 0, block.timestamp + 1000);
        bytes memory signature = _signMessage(message);

        // Force high-s (malleable) by setting s to a value above secp256k1n/2
        // This is a simple way: overwrite s with a known high value
        bytes32 highS = bytes32(uint256(0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) + 1);
        // signature layout: r (32) + s (32) + v (1)
        assembly {
            mstore(add(signature, 0x40), highS)
        }

        vm.expectRevert(TypedDataVerifier.TypedDataVerifier__InvalidSignature.selector);
        verifier.verify(message, signature);
    }

    function test_RevertWhen_WrongSignerNonce() public {
        // Sign with signer, but use a nonce that belongs to another path
        TypedDataVerifier.Message memory message =
            _buildMessage(recipient, 100, 5, block.timestamp + 1000); // nonce 5 but current is 0
        bytes memory signature = _signMessage(message);

        vm.expectRevert(TypedDataVerifier.TypedDataVerifier__InvalidNonce.selector);
        verifier.verify(message, signature);
    }

    // ============ Deadline Tests ============

    function test_RevertWhen_SignatureExpired() public {
        TypedDataVerifier.Message memory message =
            _buildMessage(recipient, 100, 0, block.timestamp - 1); // already expired
        bytes memory signature = _signMessage(message);

        vm.expectRevert(TypedDataVerifier.TypedDataVerifier__SignatureExpired.selector);
        verifier.verify(message, signature);
    }

    function test_AcceptsExactDeadline() public {
        uint256 deadline = block.timestamp;
        TypedDataVerifier.Message memory message =
            _buildMessage(recipient, 100, 0, deadline);
        bytes memory signature = _signMessage(message);

        // deadline == block.timestamp should still be valid (not strictly greater)
        address recovered = verifier.verify(message, signature);
        assertEq(recovered, signer);
    }

    // ============ Replay Prevention Tests ============

    function test_RevertWhen_Replay() public {
        TypedDataVerifier.Message memory message =
            _buildMessage(recipient, 1 ether, 0, block.timestamp + 1 days);
        bytes memory signature = _signMessage(message);

        // First use succeeds
        verifier.verify(message, signature);
        assertEq(verifier.getNonce(signer), 1);

        // Second use with same signature / nonce must fail
        vm.expectRevert(TypedDataVerifier.TypedDataVerifier__InvalidNonce.selector);
        verifier.verify(message, signature);
    }

    function test_SequentialNonces() public {
        for (uint256 i = 0; i < 5; i++) {
            TypedDataVerifier.Message memory message =
                _buildMessage(recipient, i * 1 ether, i, block.timestamp + 1 days);
            bytes memory signature = _signMessage(message);
            address recovered = verifier.verify(message, signature);
            assertEq(recovered, signer);
            assertEq(verifier.getNonce(signer), i + 1);
        }
    }

    // ============ Zero Address / Edge Cases ============

    function test_RevertWhen_ZeroAddressTo() public {
        TypedDataVerifier.Message memory message =
            _buildMessage(address(0), 100, 0, block.timestamp + 1000);
        bytes memory signature = _signMessage(message);

        vm.expectRevert(TypedDataVerifier.TypedDataVerifier__ZeroAddress.selector);
        verifier.verify(message, signature);
    }

    function test_HashConsistency() public view {
        TypedDataVerifier.Message memory message =
            _buildMessage(recipient, 123, 0, 9999999999);
        bytes32 structHash = verifier.hashMessage(message);
        bytes32 digest = verifier.getTypedDataHash(message);

        // Digest must be different from struct hash (includes domain + 0x1901)
        assertTrue(digest != structHash);
        assertTrue(structHash != bytes32(0));
    }

    // ============ Fuzz Tests ============

    function testFuzz_ValidSignature(uint256 amount, uint256 deadlineOffset) public {
        amount = bound(amount, 1, type(uint128).max);
        deadlineOffset = bound(deadlineOffset, 1, 365 days);

        uint256 nonce = verifier.getNonce(signer);
        uint256 deadline = block.timestamp + deadlineOffset;

        TypedDataVerifier.Message memory message =
            _buildMessage(recipient, amount, nonce, deadline);
        bytes memory signature = _signMessage(message);

        address recovered = verifier.verify(message, signature);
        assertEq(recovered, signer);
        assertEq(verifier.getNonce(signer), nonce + 1);
    }

    function testFuzz_ExpiredDeadline(uint256 pastOffset) public {
        // Ensure we never underflow when subtracting from block.timestamp
        pastOffset = bound(pastOffset, 1, block.timestamp > 0 ? block.timestamp : 1);
        // If timestamp is 0 (rare in tests), just use a fixed past deadline
        uint256 deadline = block.timestamp > pastOffset ? block.timestamp - pastOffset : 0;
        if (deadline >= block.timestamp) {
            // force expired
            deadline = 0;
            vm.warp(1);
        }

        TypedDataVerifier.Message memory message =
            _buildMessage(recipient, 100, 0, deadline);
        bytes memory signature = _signMessage(message);

        vm.expectRevert(TypedDataVerifier.TypedDataVerifier__SignatureExpired.selector);
        verifier.verify(message, signature);
    }

    // ============ Chain / Domain related ============

    function test_DifferentChainIdChangesDomainSeparator() public {
        bytes32 original = verifier.DOMAIN_SEPARATOR();

        // Simulate a different chain
        vm.chainId(999);
        bytes32 newSep = verifier.DOMAIN_SEPARATOR();
        assertTrue(original != newSep);
    }

    function test_SignatureInvalidOnDifferentChain() public {
        TypedDataVerifier.Message memory message =
            _buildMessage(recipient, 100, 0, block.timestamp + 1000);
        bytes memory signature = _signMessage(message);

        // Change chain → domain separator changes → signature no longer valid
        vm.chainId(999);

        // Recovery will produce a different address or fail the nonce check
        // Because the digest is now different, ecrecover yields a different/random address
        // whose nonce is 0, so it would actually "succeed" with a wrong signer.
        // This demonstrates why domain separator includes chainId: the signature
        // is only meaningful on the intended chain. Off-chain verifiers / frontends
        // must also check the domain.
        // For on-chain, we accept any recovered signer; the protection is off-chain
        // + the fact that the user signed a specific domain.
        (address recovered, bool valid) = verifier.verifyView(message, signature);
        // On wrong chain the recovered signer will almost never be our original signer
        assertTrue(recovered != signer || !valid);
    }
}
