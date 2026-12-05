// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.27;

import {stdJson} from "forge-std/StdJson.sol";
import {TestSetup} from "./utils/TestSetup.sol";
import {
    SessionRegistry,
    ITeeVerifier,
    TpmVerifier,
    ISignatureVerifier,
    IAkCollateralVerifier,
    IBaseImageRegistry,
    IWorkloadRegistry,
    ITeeSecurityPolicyVerifier
} from "../src/SessionRegistry.sol";
import {AkCollateralVerifier, IMaaKeyRegistry, IZkVerifierRegistry} from "../src/bases/AkCollateralVerifier.sol";
import {
    AkPubCollateral,
    AkPubCollateralType,
    VerificationBackendType,
    TpmReport,
    TpmReportType,
    TpmCertifyEvidence
} from "../src/types/Evidence.sol";
import {PublicIdentity} from "../src/types/Common.sol";
import {TpmSignatureVerificationFailed} from "@automata-network/automata-tpm-attestation/types/Errors.sol";
import {TpmCertifyVerificationResult} from "../src/bases/TpmVerifier.sol";
import {SignatureVerifier} from "../src/SignatureVerifier.sol";
import {LibKey} from "../src/lib/LibKey.sol";
import {ALGO_ID_ES256, ALGO_ID_ES256K, DELEGATION_DOMAIN} from "../src/types/Constants.sol";

contract GcpSevHashHarness is SessionRegistry {
    constructor()
        SessionRegistry(
            ITeeVerifier(address(0)),
            TpmVerifier(address(0)),
            ISignatureVerifier(address(0)),
            IAkCollateralVerifier(address(0)),
            IBaseImageRegistry(address(0)),
            IWorkloadRegistry(address(0)),
            ITeeSecurityPolicyVerifier(address(0))
        )
    {}

    function hashes(bytes calldata verifiedCollateral, bytes calldata signature)
        external
        pure
        returns (bytes32 commitment, bytes32 id)
    {
        bytes[] memory chain = abi.decode(verifiedCollateral, (bytes[]));
        commitment = _gcpSevReportHash(chain[0]);
        id = _computeSessionId(keccak256(signature), commitment);
    }
}

contract GcpSevSavedVectorsTest is TestSetup {
    using stdJson for string;
    string private vectors;
    AkCollateralVerifier private verifier;
    GcpSevHashHarness private registry;

    function setUp() public override {
        string memory path = vm.envOr("GCP_SEV_VECTORS", string(""));
        if (bytes(path).length == 0) {
            vm.skip(true);
            return;
        }
        super.setUp();
        vectors = vm.readFile(path);
        vm.warp(vectors.readUint(".a.time"));
        vm.prank(owner);
        tpmAttestation.addCA(vectors.readBytes(".root"));
        verifier = new AkCollateralVerifier(
            IMaaKeyRegistry(address(0)), ISignatureVerifier(address(0)), tpmAttestation, IZkVerifierRegistry(address(0))
        );
        registry = new GcpSevHashHarness();
    }

    function _chain(string memory prefix) private view returns (bytes[] memory chain) {
        if (keccak256(bytes(prefix)) == keccak256(".session")) {
            return abi.decode(vectors.readBytes(".session.chain"), (bytes[]));
        }
        chain = new bytes[](3);
        chain[0] = vectors.readBytes(string.concat(prefix, ".leaf"));
        chain[1] = vectors.readBytes(string.concat(prefix, ".issuer"));
        chain[2] = vectors.readBytes(".root");
    }

    function _verify(string memory prefix) private returns (bytes32 id) {
        vm.warp(vectors.readUint(string.concat(prefix, ".time")));
        bytes[] memory chain = _chain(prefix);
        AkPubCollateral memory collateral =
            AkPubCollateral(AkPubCollateralType.GcpCertChain, VerificationBackendType.Solidity, abi.encode(chain));
        PublicIdentity memory ak = PublicIdentity(ALGO_ID_ES256, vectors.readBytes(string.concat(prefix, ".ak")));
        assertEq(
            verifier.verifyAkCollateral(collateral).akPubFingerprint,
            verifier.validateAkPub(collateral.akPubCollateralType, ak)
        );
        verifier.requireGcpProductionIdentity(chain[0]);
        bytes memory sig = vectors.readBytes(string.concat(prefix, ".signature"));
        (bool ok,, bytes memory nonce) =
            tpmAttestation.verifyTpmQuote(vectors.readBytes(string.concat(prefix, ".quote")), sig, chain);
        assertTrue(ok);
        assertEq(nonce, vectors.readBytes(string.concat(prefix, ".nonce")));
        bytes32 commitment;
        (commitment, id) = registry.hashes(collateral.data, sig);
        assertEq(commitment, vectors.readBytes32(string.concat(prefix, ".hash")));
    }

    function testSavedVmAAndB() public {
        assertNotEq(_verify(".a"), _verify(".b"));
    }

    function testSavedVmAQuoteRejectsVmBCertificate() public {
        vm.warp(vectors.readUint(".b.time"));
        bytes[] memory chain = _chain(".b");
        bytes memory quote = vectors.readBytes(".a.quote");
        bytes memory signature = vectors.readBytes(".a.signature");
        vm.expectRevert(TpmSignatureVerificationFailed.selector);
        tpmAttestation.verifyTpmQuote(quote, signature, chain);
    }

    function testSavedSession() public {
        assertEq(_verify(".session"), vectors.readBytes32(".session.id"));
        assertEq(keccak256(vectors.readBytes(".session.signature")), vectors.readBytes32(".session.signatureHash"));
        TpmVerifier tpm = new TpmVerifier(tpmAttestation, IZkVerifierRegistry(address(0)));
        TpmCertifyEvidence memory cert = TpmCertifyEvidence(
            vectors.readBytes(".session.certify.tpms_attest"),
            vectors.readBytes(".session.certify.tpm_signature"),
            vectors.readBytes(".session.certify.tpmt_public")
        );
        TpmReport memory report =
            TpmReport(VerificationBackendType.Solidity, TpmReportType.TpmCertify, abi.encode(cert));
        TpmCertifyVerificationResult memory certified =
            tpm.verifyTpmCertify(report, PublicIdentity(ALGO_ID_ES256, vectors.readBytes(".session.ak")));
        assertEq(certified.extraData, vectors.readBytes(".session.nonce"));
        assertEq(certified.certifiedKeyFingerprint, vectors.readBytes32(".session.signingKey"));
        PublicIdentity memory sessionKey = PublicIdentity(ALGO_ID_ES256K, vectors.readBytes(".session.sessionKey"));
        bytes32 fingerprint = LibKey.computeKeyFingerprint(sessionKey);
        assertEq(fingerprint, vectors.readBytes32(".session.sessionKeyFingerprint"));
        // The archived session used registration-off binding (chain 0, registry 0).
        bytes32 digest = keccak256(
            abi.encode(
                DELEGATION_DOMAIN,
                uint256(0),
                address(0),
                vectors.readBytes32(".session.baseImage"),
                vectors.readBytes32(".session.workload"),
                vectors.readBytes32(".session.id"),
                fingerprint
            )
        );
        assertEq(digest, vectors.readBytes32(".session.delegationDigest"));
        SignatureVerifier signatures = new SignatureVerifier(P256_VERIFIER);
        assertTrue(signatures.verify(certified.certifiedKey, digest, vectors.readBytes(".session.delegationSignature")));
        assertTrue(signatures.verify(sessionKey, digest, vectors.readBytes(".session.possessionSignature")));
    }
}
