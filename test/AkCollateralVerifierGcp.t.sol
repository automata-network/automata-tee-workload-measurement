// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {TpmAttestation} from "@automata-network/automata-tpm-attestation/TpmAttestation.sol";
import {LibX509Verify} from "@automata-network/automata-tpm-attestation/lib/LibX509Verify.sol";
import {LeafCertIsCa, CertificateAlreadyRevoked} from "@automata-network/automata-tpm-attestation/types/Errors.sol";
import {GoogleInstanceIdentity} from "../src/lib/GoogleInstanceIdentity.sol";
import {AkCollateralVerifier} from "../src/bases/AkCollateralVerifier.sol";
import {AkPubCollateral, AkPubCollateralType, VerificationBackendType} from "../src/types/Evidence.sol";
import {IMaaKeyRegistry} from "../src/interfaces/registries/IMaaKeyRegistry.sol";
import {ISignatureVerifier} from "../src/interfaces/ISignatureVerifier.sol";
import {IZkVerifierRegistry} from "../src/interfaces/registries/IZkVerifierRegistry.sol";

contract AkCollateralVerifierGcpTest is Test {
    using stdJson for string;
    TpmAttestation internal tpm;
    AkCollateralVerifier internal verifier;
    string internal fixtures;

    function setUp() public {
        fixtures = vm.readFile("lib/automata-tpm-attestation/test/testdata/crl-authentication.json");
        vm.warp(1790251200);
        tpm = new TpmAttestation(address(this), LibX509Verify.P256_VERIFIER);
        tpm.addCA(fixtures.readBytes(".root"));
        verifier = new AkCollateralVerifier(
            IMaaKeyRegistry(address(0)), ISignatureVerifier(address(0)), tpm, IZkVerifierRegistry(address(0))
        );
    }

    function collateral(string memory target) internal view returns (AkPubCollateral memory) {
        bytes[] memory certs = new bytes[](2);
        certs[0] = fixtures.readBytes(string.concat(".", target));
        certs[1] = fixtures.readBytes(".root");
        return AkPubCollateral(AkPubCollateralType.GcpCertChain, VerificationBackendType.Solidity, abi.encode(certs));
    }

    // Synthetic TBSCertificate fields isolate extension parsing from chain verification.
    function _tlv(bytes1 tag, bytes memory contents) private pure returns (bytes memory) {
        require(contents.length < 128);
        return abi.encodePacked(tag, uint8(contents.length), contents);
    }

    function _leafWithExtensions(bytes memory extensions) private pure returns (bytes memory) {
        bytes memory fields = hex"a00302010202010130003000300030003000";
        bytes memory tbs = _tlv(0x30, bytes.concat(fields, _tlv(0xa3, _tlv(0x30, extensions))));
        return _tlv(0x30, bytes.concat(tbs, hex"300003020001"));
    }

    function _identityExtension(bytes memory flags) private pure returns (bytes memory) {
        return _identityExtension(flags, "");
    }

    function _identityExtension(bytes memory flags, bytes memory critical) private pure returns (bytes memory) {
        bytes memory identity =
            _tlv(0x30, bytes.concat(hex"0c017a0201010c01700201010c016e", _tlv(0xa0, _tlv(0x30, flags))));
        return _tlv(0x30, bytes.concat(hex"060a2b06010401d679020115", critical, _tlv(0x04, identity)));
    }

    function testProductionIdentity() public view {
        verifier.requireGcpProductionIdentity(_leafWithExtensions(_identityExtension(hex"a1030101ff")));
    }

    function testIdentityAcceptsOnlyCanonicalCriticalFlag() public {
        bytes memory flags = hex"a1030101ff";
        verifier.requireGcpProductionIdentity(_leafWithExtensions(_identityExtension(flags, hex"0101ff")));
        bytes[3] memory invalid = [bytes(hex"010100"), bytes(hex"010101"), bytes(hex"0102ffff")];
        for (uint256 i; i < invalid.length; ++i) {
            bytes memory leaf = _leafWithExtensions(_identityExtension(flags, invalid[i]));
            vm.expectRevert(GoogleInstanceIdentity.InvalidGoogleInstanceIdentity.selector);
            verifier.requireGcpProductionIdentity(leaf);
        }
    }

    function testProductionIdentityRejectsTrailingCertificateData() public {
        bytes memory leaf = _leafWithExtensions(_identityExtension(hex"a1030101ff"));
        leaf[1] = bytes1(uint8(leaf[1]) + 1);
        leaf = bytes.concat(leaf, hex"00");
        vm.expectRevert(GoogleInstanceIdentity.InvalidGoogleInstanceIdentity.selector);
        verifier.requireGcpProductionIdentity(leaf);
    }

    function testProductionIdentityRejectsMissingDuplicateAndFalse() public {
        bytes memory valid = _identityExtension(hex"a1030101ff");
        bytes[5] memory extensions = [
            bytes(""),
            bytes.concat(valid, valid),
            _identityExtension(hex"a103010100"),
            _identityExtension(hex"a1030101ffa1030101ff"),
            _identityExtension(hex"a1030101ff9f00")
        ];
        for (uint256 i; i < extensions.length; ++i) {
            bytes memory leaf = _leafWithExtensions(extensions[i]);
            vm.expectRevert(GoogleInstanceIdentity.InvalidGoogleInstanceIdentity.selector);
            verifier.requireGcpProductionIdentity(leaf);
        }
    }

    function test_acceptsEndEntityAttestationCertificate() public {
        assertNotEq(verifier.verifyAkCollateral(collateral("leaf")).akPubFingerprint, bytes32(0));
    }

    function test_rejectsIntermediateAsAttestationKey() public {
        AkPubCollateral memory input = collateral("intermediate");
        vm.expectRevert(LeafCertIsCa.selector);
        verifier.verifyAkCollateral(input);
    }

    function test_rejectsRootAsAttestationKey() public {
        bytes[] memory certs = new bytes[](1);
        certs[0] = fixtures.readBytes(".root");
        AkPubCollateral memory input =
            AkPubCollateral(AkPubCollateralType.GcpCertChain, VerificationBackendType.Solidity, abi.encode(certs));
        vm.expectRevert(LeafCertIsCa.selector);
        verifier.verifyAkCollateral(input);
    }

    function test_rejectsRevokedAttestationCertificate() public {
        bytes[] memory roots = new bytes[](1);
        roots[0] = fixtures.readBytes(".root");
        tpm.updateCRL(fixtures.readBytes(".root_revoked"), roots);
        AkPubCollateral memory input = collateral("leaf");
        vm.expectRevert(CertificateAlreadyRevoked.selector);
        verifier.verifyAkCollateral(input);
    }
}
