// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {ITeeVerifier} from "./interfaces/ITeeVerifier.sol";
import {ISignatureVerifier} from "./interfaces/ISignatureVerifier.sol";
import {IAkCollateralVerifier, AkCollateralVerificationResult} from "./interfaces/IAkCollateralVerifier.sol";
import {IBaseImageRegistry} from "./interfaces/registries/IBaseImageRegistry.sol";
import {IWorkloadRegistry} from "./interfaces/registries/IWorkloadRegistry.sol";
import {ITeeSecurityPolicyVerifier, VerifiedTeePolicyInputs} from "./interfaces/ITeeSecurityPolicyVerifier.sol";
import {ISessionRegistry, CVMSessionStorage} from "./interfaces/registries/ISessionRegistry.sol";
import {TpmCertifyVerificationResult, TpmQuoteVerificationResult, TpmVerifier} from "./bases/TpmVerifier.sol";
import {
    Attribute,
    AttributeRequirement,
    CVMSession,
    MeasurementVariant,
    PcrBankSelection,
    PcrCommitment,
    PcrPolicyBlock,
    PcrPolicyBlockMetadata,
    PcrSpec256,
    PcrSpec384,
    PlatformProfile,
    PublicIdentity,
    ResolvedPcrPolicy,
    TpmVerificationRequest,
    WorkloadSpec
} from "./types/Common.sol";
import {
    AkPubCollateralType,
    AttestationEvidence,
    SessionKeyRotationEvidence,
    SessionRenewalAuthorization,
    TpmReport,
    TEEType,
    TeeVerificationResult,
    VerificationBackendType
} from "./types/Evidence.sol";
import {
    DELEGATION_DOMAIN,
    SESSION_DOMAIN,
    SESSION_NONCE_DOMAIN,
    SESSION_RECOVER_MSG,
    SESSION_REGISTER_MSG,
    SESSION_RENEW_DOMAIN,
    SESSION_RENEW_MSG,
    SESSION_REVOKE_MSG,
    SESSION_ROTATE_KEY_DOMAIN,
    SESSION_ROTATE_KEY_MSG
} from "./types/Constants.sol";
import {LibBytes} from "./lib/LibBytes.sol";
import {Bytes48} from "./lib/LibBytes.sol";
import {PlatformKind, PlatformKinds} from "./lib/PlatformKinds.sol";
import {LibKey} from "./lib/LibKey.sol";
import {PcrComparison} from "./lib/PcrComparison.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

contract SessionRegistry is ISessionRegistry, OwnableUpgradeable, UUPSUpgradeable {
    uint64 private constant DEFAULT_CVM_TTL = 30 days;
    uint64 internal constant INITIAL_AWS_DOCUMENT_MAXIMUM_AGE_SECONDS = 1 hours;
    uint64 internal constant INITIAL_AWS_DOCUMENT_ALLOWED_FUTURE_CLOCK_DIFFERENCE_SECONDS = 5 minutes;

    uint256 private constant DCAP_REPORT_DATA_OFFSET = 520;
    uint256 private constant SNP_REPORT_DATA_OFFSET = 0x50;
    uint256 private constant SNP_REPORT_ID_OFFSET = 0x140;
    uint8 private constant PROVIDER_BINDING_PCR_INDEX = 15;

    ITeeVerifier public immutable teeVerifier;
    TpmVerifier public immutable tpmVerifier;
    ISignatureVerifier public immutable signatureVerifier;
    IAkCollateralVerifier public immutable akCollateralVerifier;
    IBaseImageRegistry public immutable baseImageRegistry;
    IWorkloadRegistry public immutable workloadRegistry;
    ITeeSecurityPolicyVerifier public immutable override teeSecurityPolicyVerifier;

    mapping(bytes32 sessionId => CVMSessionStorage session) private _sessions;
    mapping(bytes32 ownerFingerprint => uint256 nonce) private _ownerNonces;
    mapping(bytes32 sessionKeyFingerprint => bytes32 sessionId) private _sessionFingerprintsToIds;
    mapping(bytes32 rootCertHash => bool trusted) public trustedAwsNitroRootCertHashes;

    uint64 public awsDocumentMaximumAgeSeconds;
    uint64 public awsDocumentAllowedFutureClockDifferenceSeconds;

    uint256[45] private __gap;

    event AwsNitroRootCertificateTrustUpdated(bytes32 indexed rootCertHash, bool trusted);
    event AwsDocumentMaximumAgeSecondsUpdated(uint64 oldMaximumAgeSeconds, uint64 newMaximumAgeSeconds);
    event AwsDocumentAllowedFutureClockDifferenceSecondsUpdated(
        uint64 oldAllowedFutureClockDifferenceSeconds, uint64 newAllowedFutureClockDifferenceSeconds
    );

    error InvalidSignature(bytes32 messageHash, bytes32 signerFingerprint);
    error SignatureExpired(uint64 opExpiresAt, uint64 nowTs);
    error SessionAlreadyExists();
    error SessionNotFound();
    error SessionNotActive();
    error SessionAlreadyRevoked();
    error Unauthorized(bytes32 actualFingerprint, bytes32 expectedFingerprint);
    error SessionKeyDelegationFailed(bytes32 messageHash, bytes32 sessionKeyFingerprint);
    error SessionKeyPossessionFailed(bytes32 messageHash, bytes32 sessionKeyFingerprint);
    error SessionFingerprintInUse(bytes32 sessionKeyFingerprint, bytes32 activeSessionId);
    /// @notice A key rotation tried to carry the predecessor's TPM signing key or session key
    ///         over to the successor session. Rotation revokes the predecessor and clears its
    ///         session-key fingerprint mapping, so reused keys would be accepted again.
    error RotationReusedKey(bytes32 fingerprint);
    error WorkloadNotActive(bytes32 workloadId);
    error BaseImageNotActive(bytes32 baseImageId);
    error BaseImageNotAllowed(bytes32 baseImageId);
    error TeeVerificationFailed();
    error InvalidGcpSevEvidence();
    error GcpSevStaticPcr0Required();
    error GcpSevWorkloadPcr23Required();
    error UnsupportedAzureTeeType(TEEType teeType);
    error AzureMaaTeeTypeMismatch(TEEType teeReportType, TEEType maaTeeType);
    error AzureTeeReportDataTooShort(uint256 actualLength, uint256 minRequired);
    error AzureTeeReportDataMismatch(bytes32 actualBindingHash, bytes32 expectedBindingHash, bytes32 actualPadding);
    error GcpSha256PolicyBankRequired(PcrBankSelection actual);
    error AwsSha384PolicyBankRequired();
    error AwsSha384BaseImagePolicyRequired();
    error AwsTeeTypeMismatch(TEEType teeReportType, TEEType collateralTeeType);
    error AwsAmdSevSnpReportHashMismatch(bytes32 teeReportBytesHash, bytes32 collateralReportHash);
    error AwsNitroRootCertificateNotTrusted(bytes32 rootCertHash);
    error AwsDocumentTimestampInFuture(uint64 documentTimestampSeconds, uint256 blockTimestamp);
    error AwsDocumentTooOld(uint64 documentTimestampSeconds, uint256 blockTimestamp);
    error ZeroAwsNitroRootCertificateHash();
    error AttestationKeyFingerprintMismatch(bytes32 measured, bytes32 expected);
    error QualifyingDataMismatch(bytes32 measured, bytes32 expected);
    error AwsPcrCommitmentMismatch(
        bytes32 quotePcrSelect, bytes32 quotePcrDigest, bytes32 nitroPcrSelect, bytes32 nitroPcrDigest
    );

    constructor(
        ITeeVerifier teeVerifier_,
        TpmVerifier tpmVerifier_,
        ISignatureVerifier signatureVerifier_,
        IAkCollateralVerifier akCollateralVerifier_,
        IBaseImageRegistry baseImageRegistry_,
        IWorkloadRegistry workloadRegistry_,
        ITeeSecurityPolicyVerifier teeSecurityPolicyVerifier_
    ) {
        teeVerifier = teeVerifier_;
        tpmVerifier = tpmVerifier_;
        signatureVerifier = signatureVerifier_;
        akCollateralVerifier = akCollateralVerifier_;
        baseImageRegistry = baseImageRegistry_;
        workloadRegistry = workloadRegistry_;
        teeSecurityPolicyVerifier = teeSecurityPolicyVerifier_;
        _disableInitializers();
    }

    function initialize(address initialOwner) external initializer {
        __Ownable_init(initialOwner);
        awsDocumentMaximumAgeSeconds = INITIAL_AWS_DOCUMENT_MAXIMUM_AGE_SECONDS;
        awsDocumentAllowedFutureClockDifferenceSeconds = INITIAL_AWS_DOCUMENT_ALLOWED_FUTURE_CLOCK_DIFFERENCE_SECONDS;
    }

    function setAwsNitroRootCertificateTrust(bytes32 rootCertHash, bool trusted) external onlyOwner {
        if (rootCertHash == bytes32(0)) revert ZeroAwsNitroRootCertificateHash();
        trustedAwsNitroRootCertHashes[rootCertHash] = trusted;
        emit AwsNitroRootCertificateTrustUpdated(rootCertHash, trusted);
    }

    function setAwsDocumentMaximumAgeSeconds(uint64 newMaximumAgeSeconds) external onlyOwner {
        uint64 oldMaximumAgeSeconds = awsDocumentMaximumAgeSeconds;
        awsDocumentMaximumAgeSeconds = newMaximumAgeSeconds;
        emit AwsDocumentMaximumAgeSecondsUpdated(oldMaximumAgeSeconds, newMaximumAgeSeconds);
    }

    function setAwsDocumentAllowedFutureClockDifferenceSeconds(uint64 newAllowedFutureClockDifferenceSeconds)
        external
        onlyOwner
    {
        uint64 oldAllowedFutureClockDifferenceSeconds = awsDocumentAllowedFutureClockDifferenceSeconds;
        awsDocumentAllowedFutureClockDifferenceSeconds = newAllowedFutureClockDifferenceSeconds;
        emit AwsDocumentAllowedFutureClockDifferenceSecondsUpdated(
            oldAllowedFutureClockDifferenceSeconds, newAllowedFutureClockDifferenceSeconds
        );
    }

    function registerSession(
        AttestationEvidence calldata evidence,
        bytes32 workloadId,
        bytes32 baseImageId,
        bytes32 platformProfileId,
        bytes32 variantId,
        uint64 opExpiresAt,
        PublicIdentity calldata ownerIdentity,
        bytes calldata ownerSignature
    ) external returns (bytes32 sessionId) {
        _requireNotExpired(opExpiresAt);
        bytes32 ownerFingerprint = LibKey.computeKeyFingerprint(ownerIdentity);
        FullSessionResult memory result =
            _prepareFullSession(evidence, workloadId, baseImageId, platformProfileId, variantId, ownerFingerprint);
        sessionId = result.sessionId;

        bytes32 message = sha256(
            abi.encode(
                SESSION_REGISTER_MSG,
                block.chainid,
                address(this),
                opExpiresAt,
                sessionId,
                workloadId,
                baseImageId,
                platformProfileId,
                variantId,
                result.sessionKeyFingerprint
            )
        );
        _requireSignature(ownerIdentity, message, ownerSignature);
        _finalizeFullSession(result, workloadId, baseImageId, platformProfileId, variantId, evidence.sessionKey);
    }

    function revokeSession(
        bytes32 sessionId,
        uint64 opExpiresAt,
        PublicIdentity calldata ownerIdentity,
        bytes calldata ownerSignature
    ) external {
        _requireNotExpired(opExpiresAt);
        CVMSessionStorage storage stored = _sessions[sessionId];
        if (!stored.exists) revert SessionNotFound();
        if (stored.isRevoked) revert SessionAlreadyRevoked();
        bytes32 ownerFingerprint = _requireFingerprint(ownerIdentity, stored.owner);
        bytes32 message = sha256(abi.encode(SESSION_REVOKE_MSG, block.chainid, address(this), opExpiresAt, sessionId));
        _requireSignature(ownerIdentity, message, ownerSignature);
        stored.isRevoked = true;
        _clearSessionFingerprint(sessionId, stored.session.sessionKeyFingerprint);
        emit SessionRevoked(sessionId, ownerFingerprint);
    }

    function rotateKey(
        bytes32 oldSessionId,
        bytes32 teeReportBytesHash,
        SessionKeyRotationEvidence calldata rotationEvidence,
        uint64 opExpiresAt,
        PublicIdentity calldata ownerIdentity,
        bytes calldata ownerSignature
    ) external returns (bytes32 newSessionId) {
        return _rotateKey(
            oldSessionId, teeReportBytesHash, rotationEvidence, opExpiresAt, ownerIdentity, ownerSignature
        );
    }

    function renewSession(
        bytes32 oldSessionId,
        AttestationEvidence calldata newEvidence,
        bytes32 workloadId,
        bytes32 baseImageId,
        bytes32 platformProfileId,
        bytes32 measurementVariantId,
        SessionRenewalAuthorization calldata renewalAuthorization,
        uint64 opExpiresAt,
        PublicIdentity calldata ownerIdentity,
        bytes calldata ownerSignature
    ) external returns (bytes32 newSessionId) {
        _requireNotExpired(opExpiresAt);
        CVMSessionStorage storage predecessor = _sessions[oldSessionId];
        if (!predecessor.exists) revert SessionNotFound();
        if (!_isSessionActive(predecessor)) revert SessionNotActive();

        bytes32 ownerFingerprint = _requireFingerprint(ownerIdentity, predecessor.owner);
        _requireFingerprint(renewalAuthorization.oldTpmSigningKey, predecessor.session.tpmSigningKeyFingerprint);
        FullSessionResult memory result = _prepareFullSession(
            newEvidence, workloadId, baseImageId, platformProfileId, measurementVariantId, ownerFingerprint
        );
        newSessionId = result.sessionId;

        bytes32 renewalMessage = keccak256(
            abi.encode(
                SESSION_RENEW_DOMAIN,
                block.chainid,
                address(this),
                oldSessionId,
                newSessionId,
                keccak256(abi.encode(newEvidence))
            )
        );
        _requireSignature(renewalAuthorization.oldTpmSigningKey, renewalMessage, renewalAuthorization.signature);
        _requireLifecycleOwnerSignature(
            SESSION_RENEW_MSG,
            oldSessionId,
            newSessionId,
            workloadId,
            baseImageId,
            platformProfileId,
            measurementVariantId,
            result.sessionKeyFingerprint,
            opExpiresAt,
            ownerIdentity,
            ownerSignature
        );

        predecessor.isRevoked = true;
        _clearSessionFingerprint(oldSessionId, predecessor.session.sessionKeyFingerprint);
        emit SessionRevoked(oldSessionId, ownerFingerprint);
        _finalizeFullSession(
            result, workloadId, baseImageId, platformProfileId, measurementVariantId, newEvidence.sessionKey
        );
        emit SessionRenewed(oldSessionId, newSessionId, ownerFingerprint);
    }

    function recoverSession(
        bytes32 oldSessionId,
        AttestationEvidence calldata newEvidence,
        bytes32 workloadId,
        bytes32 baseImageId,
        bytes32 platformProfileId,
        bytes32 measurementVariantId,
        uint64 opExpiresAt,
        PublicIdentity calldata ownerIdentity,
        bytes calldata ownerSignature
    ) external returns (bytes32 newSessionId) {
        _requireNotExpired(opExpiresAt);
        CVMSessionStorage storage predecessor = _sessions[oldSessionId];
        if (!predecessor.exists) revert SessionNotFound();
        if (predecessor.isRevoked) revert SessionAlreadyRevoked();
        bytes32 ownerFingerprint = _requireFingerprint(ownerIdentity, predecessor.owner);

        FullSessionResult memory result = _prepareFullSession(
            newEvidence, workloadId, baseImageId, platformProfileId, measurementVariantId, ownerFingerprint
        );
        newSessionId = result.sessionId;
        _requireLifecycleOwnerSignature(
            SESSION_RECOVER_MSG,
            oldSessionId,
            newSessionId,
            workloadId,
            baseImageId,
            platformProfileId,
            measurementVariantId,
            result.sessionKeyFingerprint,
            opExpiresAt,
            ownerIdentity,
            ownerSignature
        );

        predecessor.isRevoked = true;
        _clearSessionFingerprint(oldSessionId, predecessor.session.sessionKeyFingerprint);
        emit SessionRevoked(oldSessionId, ownerFingerprint);
        _finalizeFullSession(
            result, workloadId, baseImageId, platformProfileId, measurementVariantId, newEvidence.sessionKey
        );
        emit SessionRecovered(oldSessionId, newSessionId, ownerFingerprint);
    }

    function getSession(bytes32 sessionId) external view returns (CVMSession memory session) {
        CVMSessionStorage storage stored = _sessions[sessionId];
        if (!stored.exists) revert SessionNotFound();
        return stored.session;
    }

    function getSessionId(bytes32 sessionFingerprint) external view returns (bytes32 sessionId) {
        sessionId = _sessionFingerprintsToIds[sessionFingerprint];
        if (sessionId == bytes32(0) || !_isSessionActive(_sessions[sessionId])) return bytes32(0);
    }

    function getSessionOwner(bytes32 sessionId) external view returns (bytes32 ownerFingerprint) {
        CVMSessionStorage storage stored = _sessions[sessionId];
        if (!stored.exists) revert SessionNotFound();
        return stored.owner;
    }

    function isSessionActive(bytes32 sessionId) external view returns (bool) {
        return _isSessionActive(_sessions[sessionId]);
    }

    function isSessionExpired(bytes32 sessionId) external view returns (bool) {
        CVMSessionStorage storage stored = _sessions[sessionId];
        if (!stored.exists) revert SessionNotFound();
        return block.timestamp > stored.session.sessionExpiresAt;
    }

    function getNonce(bytes32 ownerFingerprint) external view returns (uint256 nonce) {
        return _ownerNonces[ownerFingerprint];
    }

    function getPcrPolicy(
        bytes32 workloadId,
        bytes32 baseImageId,
        bytes32 platformProfileId,
        bytes32 measurementVariantId
    ) external view returns (ResolvedPcrPolicy memory policy) {
        _lookupPolicyContext(workloadId, baseImageId, platformProfileId, measurementVariantId);
        return _loadResolvedPcrPolicy(workloadId, baseImageId, platformProfileId, measurementVariantId);
    }

    function verifySessionSignature(
        bytes32 sessionId,
        PublicIdentity calldata sessionKey,
        bytes32 message,
        bytes calldata signature
    ) external view returns (bool valid) {
        CVMSessionStorage storage stored = _sessions[sessionId];
        if (!_isSessionActive(stored)) return false;
        if (LibKey.computeKeyFingerprint(sessionKey) != stored.session.sessionKeyFingerprint) return false;
        return signatureVerifier.verify(sessionKey, message, signature);
    }

    struct PolicyContext {
        bytes32 workloadId;
        bytes32 baseImageId;
        bytes32 platformProfileId;
        bytes32 measurementVariantId;
        PcrBankSelection pcrBankSelection;
        Attribute[] platformAttributes;
        Attribute[] variantAttributes;
        AttributeRequirement[] workloadRequirements;
        uint64 sessionTtl;
        PcrPolicyBlockMetadata invariantPcrPolicyMetadata;
        PcrPolicyBlockMetadata variantPcrPolicyMetadata;
        PcrPolicyBlockMetadata workloadPcrPolicyMetadata;
    }

    struct SessionParams {
        bytes32 sessionId;
        bytes32 ownerFingerprint;
        bytes32 akPubKeyFingerprint;
        bytes32 tpmSigningKeyFingerprint;
        bytes32 sessionKeyFingerprint;
        bytes32 baseImageId;
        bytes32 workloadId;
        bytes32 platformProfileId;
        bytes32 measurementVariantId;
        uint64 sessionExpiresAt;
    }

    struct AttestationResult {
        PublicIdentity akPub;
        PublicIdentity certifiedKey;
        bytes32 ownerFingerprint;
        bytes32 akPubFingerprint;
        bytes32 tpmSigningKeyFingerprint;
        bytes32 teeReportBytesHash;
        bytes32 tpmSignatureHash;
    }

    struct FullSessionResult {
        AttestationResult attestation;
        bytes32 sessionId;
        bytes32 sessionKeyFingerprint;
        uint64 sessionExpiresAt;
    }

    struct RotationContext {
        bytes32 ownerFingerprint;
        bytes32 baseImageId;
        bytes32 workloadId;
        bytes32 platformProfileId;
        bytes32 measurementVariantId;
        uint64 sessionExpiresAt;
    }

    function _prepareFullSession(
        AttestationEvidence calldata evidence,
        bytes32 workloadId,
        bytes32 baseImageId,
        bytes32 platformProfileId,
        bytes32 measurementVariantId,
        bytes32 ownerFingerprint
    ) private returns (FullSessionResult memory result) {
        PolicyContext memory policyContext = _lookupPolicyContext(
            workloadId, baseImageId, platformProfileId, measurementVariantId
        );
        result.attestation = _verifyAttestation(evidence, ownerFingerprint, policyContext);
        result.sessionId = _computeSessionId(result.attestation.tpmSignatureHash, result.attestation.teeReportBytesHash);
        if (_sessions[result.sessionId].exists) revert SessionAlreadyExists();

        result.sessionKeyFingerprint = _verifySessionKeyDelegation(
            result.attestation.certifiedKey,
            evidence.sessionKeySignature,
            evidence.sessionKey,
            baseImageId,
            workloadId,
            result.sessionId
        );
        result.sessionExpiresAt = policyContext.sessionTtl == 0
            ? uint64(block.timestamp) + DEFAULT_CVM_TTL
            : uint64(block.timestamp) + policyContext.sessionTtl;
    }

    function _verifyAttestation(
        AttestationEvidence calldata evidence,
        bytes32 ownerFingerprint,
        PolicyContext memory policyContext
    ) private returns (AttestationResult memory result) {
        PlatformKind kind = _resolvePlatformKind(policyContext, evidence);
        bytes32 expectedQualifyingData = _expectedQualifyingData(ownerFingerprint);
        bytes32 akPubFingerprint =
            akCollateralVerifier.validateAkPub(evidence.akPubCollateral.akPubCollateralType, evidence.akPub);
        AkCollateralVerificationResult memory collateralResult =
            akCollateralVerifier.verifyAkCollateral(evidence.akPubCollateral);
        if (collateralResult.akPubFingerprint != akPubFingerprint) {
            revert AttestationKeyFingerprintMismatch(collateralResult.akPubFingerprint, akPubFingerprint);
        }

        TeeVerificationResult memory teeResult;
        PcrPolicyBlock memory providerPcrPolicy;
        if (kind == PlatformKind.GcpSev) {
            (teeResult, providerPcrPolicy) = _verifyGcpSev(evidence, policyContext);
        } else if (kind == PlatformKind.GcpTdx) {
            (teeResult, providerPcrPolicy) = _verifyGcpTdx(evidence, policyContext);
        } else if (kind == PlatformKind.GcpSevSnp) {
            (teeResult, providerPcrPolicy) = _verifyGcpSevSnp(evidence, policyContext);
        } else if (kind == PlatformKind.AzureTdx) {
            (teeResult, providerPcrPolicy) = _verifyAzureTdx(evidence, collateralResult);
        } else if (kind == PlatformKind.AzureSevSnp) {
            (teeResult, providerPcrPolicy) = _verifyAzureSevSnp(evidence, collateralResult);
        } else {
            (teeResult, providerPcrPolicy) =
                _verifyAwsSevSnp(evidence, collateralResult, policyContext, expectedQualifyingData);
        }

        _verifyTeeSecurityPolicy(kind, teeResult, policyContext);
        return _finalizeAttestation(
            evidence,
            ownerFingerprint,
            policyContext,
            kind,
            teeResult.teeReportBytesHash,
            providerPcrPolicy,
            collateralResult,
            expectedQualifyingData
        );
    }

    function _resolvePlatformKind(PolicyContext memory context, AttestationEvidence calldata evidence)
        private
        view
        returns (PlatformKind)
    {
        (bool found, PlatformKind selected) =
            teeSecurityPolicyVerifier.publishedPlatformKind(context.platformAttributes, context.variantAttributes);
        PlatformKind measured =
            PlatformKinds.evidenceKind(evidence.akPubCollateral.akPubCollateralType, evidence.teeReport.teeType);
        if (found) {
            if (selected != measured) revert PlatformKinds.PlatformEvidenceMismatch();
            return selected;
        }
        if (measured == PlatformKind.GcpSev) revert PlatformKinds.PlatformEvidenceMismatch();
        return measured;
    }

    function _finalizeAttestation(
        AttestationEvidence calldata evidence,
        bytes32 ownerFingerprint,
        PolicyContext memory policyContext,
        PlatformKind kind,
        bytes32 reportHash,
        PcrPolicyBlock memory providerPcrPolicy,
        AkCollateralVerificationResult memory collateralResult,
        bytes32 expectedQualifyingData
    ) private returns (AttestationResult memory) {
        (TpmQuoteVerificationResult memory quoteResult, TpmCertifyVerificationResult memory certifyResult) = _verifySessionTpm(
            evidence.tpmQuoteReport,
            evidence.tpmCertifyReport,
            evidence.akPub,
            expectedQualifyingData,
            policyContext,
            providerPcrPolicy,
            kind == PlatformKind.GcpSev
        );
        if (kind == PlatformKind.AwsSevSnp) {
            if (
                quoteResult.pcrCommitment.pcrSelect != collateralResult.pcrCommitment.pcrSelect
                    || quoteResult.pcrCommitment.pcrDigest != collateralResult.pcrCommitment.pcrDigest
            ) {
                revert AwsPcrCommitmentMismatch(
                    quoteResult.pcrCommitment.pcrSelect,
                    quoteResult.pcrCommitment.pcrDigest,
                    collateralResult.pcrCommitment.pcrSelect,
                    collateralResult.pcrCommitment.pcrDigest
                );
            }
        }

        _advanceOwnerNonce(ownerFingerprint);
        return AttestationResult({
            akPub: evidence.akPub,
            certifiedKey: certifyResult.certifiedKey,
            ownerFingerprint: ownerFingerprint,
            akPubFingerprint: collateralResult.akPubFingerprint,
            tpmSigningKeyFingerprint: certifyResult.certifiedKeyFingerprint,
            teeReportBytesHash: reportHash,
            tpmSignatureHash: quoteResult.tpmSignatureHash
        });
    }

    function _verifyTeeSecurityPolicy(
        PlatformKind kind,
        TeeVerificationResult memory teeResult,
        PolicyContext memory policyContext
    ) private view {
        teeSecurityPolicyVerifier.verifyTeePolicy(
            VerifiedTeePolicyInputs({
                platformKind: kind,
                teeType: teeResult.teeType,
                enabledTeeAttributes: teeResult.enabledTeeAttributes,
                intelTdxTcbStatusBit: teeResult.intelTdxTcbStatusBit,
                amdSevSnpTcbValues: teeResult.amdSevSnpTcbValues,
                amdSevSnpPlatformInfo: teeResult.amdSevSnpPlatformInfo,
                amdSevSnpCpuid: teeResult.amdSevSnpCpuid,
                amdSevSnpReportVersion: teeResult.amdSevSnpReportVersion,
                amdSevSnpLaunchMitigationVector: teeResult.amdSevSnpLaunchMitigationVector,
                amdSevSnpCurrentMitigationVector: teeResult.amdSevSnpCurrentMitigationVector
            }),
            policyContext.platformAttributes,
            policyContext.variantAttributes,
            policyContext.workloadRequirements
        );
    }

    function _verifyCpuReport(AttestationEvidence calldata evidence)
        private
        returns (TeeVerificationResult memory result)
    {
        result = teeVerifier.verifyTeeReport(evidence.teeReport);
        if (!result.valid || result.teeType != evidence.teeReport.teeType) revert TeeVerificationFailed();
    }

    function _requireGcpBank(PolicyContext memory context) private pure {
        if (context.pcrBankSelection == PcrBankSelection.Sha384) {
            revert GcpSha256PolicyBankRequired(context.pcrBankSelection);
        }
    }

    function _verifyGcpSev(AttestationEvidence calldata evidence, PolicyContext memory context)
        private
        view
        returns (TeeVerificationResult memory result, PcrPolicyBlock memory)
    {
        _requireGcpBank(context);
        if (
            evidence.teeReport.verificationBackendType != VerificationBackendType.Solidity
                || evidence.teeReport.data.length != 0
        ) {
            revert InvalidGcpSevEvidence();
        }
        bytes[] memory chain = abi.decode(evidence.akPubCollateral.data, (bytes[]));
        akCollateralVerifier.requireGcpProductionIdentity(chain[0]);
        result.valid = true;
        result.teeType = TEEType.AmdSev;
        result.teeReportBytesHash = _gcpSevReportHash(chain[0]);
        return (result, _emptyProviderPcrPolicy());
    }

    function _verifyGcpTdx(AttestationEvidence calldata evidence, PolicyContext memory context)
        private
        returns (TeeVerificationResult memory result, PcrPolicyBlock memory)
    {
        return _verifyGcpCpu(evidence, context);
    }

    function _verifyGcpSevSnp(AttestationEvidence calldata evidence, PolicyContext memory context)
        private
        returns (TeeVerificationResult memory result, PcrPolicyBlock memory)
    {
        return _verifyGcpCpu(evidence, context);
    }

    function _verifyGcpCpu(AttestationEvidence calldata evidence, PolicyContext memory context)
        private
        returns (TeeVerificationResult memory result, PcrPolicyBlock memory)
    {
        _requireGcpBank(context);
        result = _verifyCpuReport(evidence);
        return (result, _gcpProviderPcrPolicy(teeVerifier.deriveGcpPcr15ExtendValue(result)));
    }

    function _verifyAzureTdx(AttestationEvidence calldata evidence, AkCollateralVerificationResult memory collateral)
        private
        returns (TeeVerificationResult memory result, PcrPolicyBlock memory)
    {
        result = _verifyCpuReport(evidence);
        if (collateral.teeType != result.teeType) revert AzureMaaTeeTypeMismatch(result.teeType, collateral.teeType);
        _verifyAzureBinding(result, collateral.bindingHash, DCAP_REPORT_DATA_OFFSET);
        return (result, _emptyProviderPcrPolicy());
    }

    function _verifyAzureSevSnp(AttestationEvidence calldata evidence, AkCollateralVerificationResult memory collateral)
        private
        returns (TeeVerificationResult memory result, PcrPolicyBlock memory)
    {
        result = _verifyCpuReport(evidence);
        if (collateral.teeType != result.teeType) revert AzureMaaTeeTypeMismatch(result.teeType, collateral.teeType);
        _verifyAzureBinding(result, collateral.bindingHash, SNP_REPORT_DATA_OFFSET);
        return (result, _emptyProviderPcrPolicy());
    }

    function _verifyAwsSevSnp(
        AttestationEvidence calldata evidence,
        AkCollateralVerificationResult memory collateralResult,
        PolicyContext memory policyContext,
        bytes32 expectedQualifyingData
    ) private returns (TeeVerificationResult memory teeResult, PcrPolicyBlock memory) {
        teeResult = _verifyCpuReport(evidence);
        if (policyContext.pcrBankSelection == PcrBankSelection.Sha256) {
            revert AwsSha384PolicyBankRequired();
        }
        if (
            policyContext.invariantPcrPolicyMetadata.pcrSelectBitmap384 == bytes3(0)
                && policyContext.variantPcrPolicyMetadata.pcrSelectBitmap384 == bytes3(0)
        ) {
            revert AwsSha384BaseImagePolicyRequired();
        }
        if (teeResult.teeType != TEEType.AmdSevSnp || collateralResult.teeType != TEEType.AmdSevSnp) {
            revert AwsTeeTypeMismatch(teeResult.teeType, collateralResult.teeType);
        }
        if (collateralResult.amdSevSnpReportHash != teeResult.teeReportBytesHash) {
            revert AwsAmdSevSnpReportHashMismatch(teeResult.teeReportBytesHash, collateralResult.amdSevSnpReportHash);
        }
        if (!trustedAwsNitroRootCertHashes[collateralResult.awsNitroRootCertHash]) {
            revert AwsNitroRootCertificateNotTrusted(collateralResult.awsNitroRootCertHash);
        }
        if (collateralResult.qualifyingData != expectedQualifyingData) {
            revert QualifyingDataMismatch(collateralResult.qualifyingData, expectedQualifyingData);
        }
        _verifyAwsDocumentFreshness(collateralResult.documentTimestampSeconds);

        bytes32 reportId = LibBytes.readBytes32(teeResult.reportData, SNP_REPORT_ID_OFFSET);
        return (teeResult, _awsProviderPcrPolicy(reportId, policyContext.pcrBankSelection));
    }

    function _gcpProviderPcrPolicy(bytes32 extendValue) internal pure returns (PcrPolicyBlock memory policyBlock) {
        policyBlock.pcrSpecs256 = new PcrSpec256[](1);
        policyBlock.pcrSpecs256[0] = PcrSpec256({
            pcrIndex: PROVIDER_BINDING_PCR_INDEX, comparison: PcrComparison.encodeExtendFromZero256(extendValue)
        });
        policyBlock.pcrSpecs384 = new PcrSpec384[](0);
    }

    function _awsProviderPcrPolicy(bytes32 reportId, PcrBankSelection bankSelection)
        internal
        pure
        returns (PcrPolicyBlock memory policyBlock)
    {
        policyBlock.pcrSpecs256 = new PcrSpec256[](0);
        Bytes48 memory extendValue384 = LibBytes.toBytes48(abi.encodePacked(bytes16(0), reportId));
        policyBlock.pcrSpecs384 = new PcrSpec384[](1);
        policyBlock.pcrSpecs384[0] = PcrSpec384({
            pcrIndex: PROVIDER_BINDING_PCR_INDEX, comparison: PcrComparison.encodeExtendFromZero384(extendValue384)
        });
        if (bankSelection == PcrBankSelection.Sha256AndSha384) {
            policyBlock.pcrSpecs256 = new PcrSpec256[](1);
            policyBlock.pcrSpecs256[0] = PcrSpec256({
                pcrIndex: PROVIDER_BINDING_PCR_INDEX, comparison: PcrComparison.encodeExtendFromZero256(reportId)
            });
        }
    }

    function _rotateKey(
        bytes32 oldSessionId,
        bytes32 teeReportBytesHash,
        SessionKeyRotationEvidence calldata evidence,
        uint64 opExpiresAt,
        PublicIdentity calldata ownerIdentity,
        bytes calldata ownerSignature
    ) private returns (bytes32 newSessionId) {
        RotationContext memory context = _loadRotationContext(
            oldSessionId, evidence.oldTpmSigningKey, evidence.akPub, ownerIdentity
        );
        PolicyContext memory policyContext = _lookupPolicyContext(
            context.workloadId, context.baseImageId, context.platformProfileId, context.measurementVariantId
        );
        (bool named, PlatformKind kind) = teeSecurityPolicyVerifier.publishedPlatformKind(
            policyContext.platformAttributes, policyContext.variantAttributes
        );
        (TpmQuoteVerificationResult memory quoteResult, TpmCertifyVerificationResult memory certifyResult) = _verifySessionTpm(
            evidence.tpmQuoteReport,
            evidence.tpmCertifyReport,
            evidence.akPub,
            _expectedQualifyingData(context.ownerFingerprint),
            policyContext,
            _emptyProviderPcrPolicy(),
            named && kind == PlatformKind.GcpSev
        );
        _advanceOwnerNonce(context.ownerFingerprint);
        bytes32 sessionKeyFingerprint = LibKey.computeKeyFingerprint(evidence.sessionKey);

        // The successor must not reuse the predecessor's TPM signing key or session key:
        // _finalizeRotation revokes the predecessor and clears its session-key fingerprint
        // mapping, so carried-over keys would be accepted again. The AK intentionally
        // carries over.
        CVMSessionStorage storage predecessor = _sessions[oldSessionId];
        if (certifyResult.certifiedKeyFingerprint == predecessor.session.tpmSigningKeyFingerprint) {
            revert RotationReusedKey(certifyResult.certifiedKeyFingerprint);
        }
        if (sessionKeyFingerprint == predecessor.session.sessionKeyFingerprint) {
            revert RotationReusedKey(sessionKeyFingerprint);
        }

        _verifyRotationAuthorization(
            oldSessionId,
            certifyResult.certifiedKeyFingerprint,
            sessionKeyFingerprint,
            teeReportBytesHash,
            evidence.rotationSignature,
            evidence.oldTpmSigningKey
        );

        newSessionId = _computeSessionId(quoteResult.tpmSignatureHash, teeReportBytesHash);
        if (_sessions[newSessionId].exists) revert SessionAlreadyExists();
        sessionKeyFingerprint = _verifySessionKeyDelegation(
            certifyResult.certifiedKey,
            evidence.sessionKeySignature,
            evidence.sessionKey,
            context.baseImageId,
            context.workloadId,
            newSessionId
        );
        _finalizeRotation(
            oldSessionId,
            newSessionId,
            certifyResult.certifiedKeyFingerprint,
            sessionKeyFingerprint,
            certifyResult.certifiedKey,
            context,
            opExpiresAt,
            ownerIdentity,
            ownerSignature,
            evidence.akPub,
            evidence.sessionKey
        );
    }

    function _lookupPolicyContext(bytes32 workloadId, bytes32 baseImageId, bytes32 platformProfileId, bytes32 variantId)
        private
        view
        returns (PolicyContext memory context)
    {
        if (workloadRegistry.isWorkloadRevoked(workloadId)) revert WorkloadNotActive(workloadId);
        if (baseImageRegistry.isBaseImageRevoked(baseImageId)) revert BaseImageNotActive(baseImageId);
        if (!workloadRegistry.isBaseImageAllowed(workloadId, baseImageId)) revert BaseImageNotAllowed(baseImageId);

        context.workloadId = workloadId;
        context.baseImageId = baseImageId;
        context.platformProfileId = platformProfileId;
        context.measurementVariantId = variantId;
        (
            context.pcrBankSelection,
            context.platformAttributes,
            context.variantAttributes,
            context.invariantPcrPolicyMetadata,
            context.variantPcrPolicyMetadata
        ) = baseImageRegistry.getVariantPolicyMetadata(baseImageId, platformProfileId, variantId);
        (context.sessionTtl, context.workloadRequirements, context.workloadPcrPolicyMetadata) =
            workloadRegistry.getWorkloadPolicyMetadata(workloadId);
    }

    function _loadResolvedPcrPolicy(
        bytes32 workloadId,
        bytes32 baseImageId,
        bytes32 platformProfileId,
        bytes32 variantId
    ) private view returns (ResolvedPcrPolicy memory policy) {
        (, PlatformProfile memory platformProfile, MeasurementVariant memory variant) =
            baseImageRegistry.getVariant(baseImageId, platformProfileId, variantId);
        WorkloadSpec memory workloadSpec = workloadRegistry.getWorkload(workloadId);
        return ResolvedPcrPolicy({
            workloadId: workloadId,
            baseImageId: baseImageId,
            platformProfileId: platformProfileId,
            measurementVariantId: variantId,
            pcrBankSelection: platformProfile.pcrBankSelection,
            invariantPcrPolicy: platformProfile.invariantPcrPolicy,
            variantPcrPolicy: variant.variantPcrPolicy,
            workloadPcrPolicy: workloadSpec.workloadPcrPolicy
        });
    }

    function _verifySessionTpm(
        TpmReport calldata quote,
        TpmReport calldata certify,
        PublicIdentity calldata ak,
        bytes32 nonce,
        PolicyContext memory context,
        PcrPolicyBlock memory providerPolicy,
        bool requireGcpSevPins
    ) private returns (TpmQuoteVerificationResult memory, TpmCertifyVerificationResult memory) {
        TpmVerificationRequest memory request;
        request.pcrBankSelection = context.pcrBankSelection;
        request.providerPcrPolicy = providerPolicy;
        if (quote.verificationBackendType == VerificationBackendType.Solidity || requireGcpSevPins) {
            ResolvedPcrPolicy memory policy = _loadResolvedPcrPolicy(
                context.workloadId, context.baseImageId, context.platformProfileId, context.measurementVariantId
            );
            request.invariantPcrPolicy = policy.invariantPcrPolicy;
            request.variantPcrPolicy = policy.variantPcrPolicy;
            request.workloadPcrPolicy = policy.workloadPcrPolicy;
        }
        return tpmVerifier.verifySessionTpm(
            quote,
            certify,
            ak,
            nonce,
            request,
            context.invariantPcrPolicyMetadata,
            context.variantPcrPolicyMetadata,
            context.workloadPcrPolicyMetadata,
            requireGcpSevPins
        );
    }

    function _verifyAzureBinding(TeeVerificationResult memory teeResult, bytes32 bindingHash, uint256 reportDataOffset)
        private
        pure
    {
        uint256 minRequired = reportDataOffset + 64;
        if (teeResult.reportData.length < minRequired) {
            revert AzureTeeReportDataTooShort(teeResult.reportData.length, minRequired);
        }
        bytes32 measuredBindingHash = LibBytes.readBytes32(teeResult.reportData, reportDataOffset);
        bytes32 padding = LibBytes.readBytes32(teeResult.reportData, reportDataOffset + 32);
        if (measuredBindingHash != bindingHash || padding != bytes32(0)) {
            revert AzureTeeReportDataMismatch(measuredBindingHash, bindingHash, padding);
        }
    }

    function _verifyAwsDocumentFreshness(uint64 documentTimestampSeconds) internal view {
        uint256 documentTimestamp = uint256(documentTimestampSeconds);
        uint256 currentTimestamp = block.timestamp;
        if (documentTimestamp > currentTimestamp + uint256(awsDocumentAllowedFutureClockDifferenceSeconds)) {
            revert AwsDocumentTimestampInFuture(documentTimestampSeconds, currentTimestamp);
        }
        if (currentTimestamp > documentTimestamp + uint256(awsDocumentMaximumAgeSeconds)) {
            revert AwsDocumentTooOld(documentTimestampSeconds, currentTimestamp);
        }
    }

    function _emptyProviderPcrPolicy() private pure returns (PcrPolicyBlock memory policyBlock) {
        policyBlock.pcrSpecs256 = new PcrSpec256[](0);
        policyBlock.pcrSpecs384 = new PcrSpec384[](0);
    }

    function _expectedQualifyingData(bytes32 ownerFingerprint) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                SESSION_NONCE_DOMAIN, block.chainid, address(this), ownerFingerprint, _ownerNonces[ownerFingerprint]
            )
        );
    }

    function _advanceOwnerNonce(bytes32 ownerFingerprint) private {
        unchecked {
            _ownerNonces[ownerFingerprint] += 1;
        }
    }

    function _loadRotationContext(
        bytes32 oldSessionId,
        PublicIdentity calldata oldTpmSigningKey,
        PublicIdentity calldata akPub,
        PublicIdentity calldata ownerIdentity
    ) private view returns (RotationContext memory context) {
        CVMSessionStorage storage stored = _sessions[oldSessionId];
        if (!stored.exists) revert SessionNotFound();
        if (stored.isRevoked) revert SessionAlreadyRevoked();
        if (block.timestamp > stored.session.sessionExpiresAt) revert SessionNotActive();
        _requireFingerprint(oldTpmSigningKey, stored.session.tpmSigningKeyFingerprint);
        _requireFingerprint(akPub, stored.session.akPubKeyFingerprint);
        return RotationContext({
            ownerFingerprint: _requireFingerprint(ownerIdentity, stored.owner),
            baseImageId: stored.session.baseImageId,
            workloadId: stored.session.workloadId,
            platformProfileId: stored.session.platformProfileId,
            measurementVariantId: stored.session.measurementVariantId,
            sessionExpiresAt: stored.session.sessionExpiresAt
        });
    }

    function _verifySessionKeyDelegation(
        PublicIdentity memory certifiedKey,
        bytes memory sessionKeySignature,
        PublicIdentity memory sessionKey,
        bytes32 baseImageId,
        bytes32 workloadId,
        bytes32 sessionId
    ) private view returns (bytes32 sessionKeyFingerprint) {
        sessionKeyFingerprint = LibKey.computeKeyFingerprint(sessionKey);
        (bytes memory delegationSignature, bytes memory possessionSignature) =
            abi.decode(sessionKeySignature, (bytes, bytes));
        bytes32 message = keccak256(
            abi.encode(
                DELEGATION_DOMAIN,
                block.chainid,
                address(this),
                baseImageId,
                workloadId,
                sessionId,
                sessionKeyFingerprint
            )
        );
        if (!signatureVerifier.verify(certifiedKey, message, delegationSignature)) {
            revert SessionKeyDelegationFailed(message, sessionKeyFingerprint);
        }
        if (!signatureVerifier.verify(sessionKey, message, possessionSignature)) {
            revert SessionKeyPossessionFailed(message, sessionKeyFingerprint);
        }
    }

    function _verifyRotationAuthorization(
        bytes32 oldSessionId,
        bytes32 certifiedKeyFingerprint,
        bytes32 sessionKeyFingerprint,
        bytes32 teeReportBytesHash,
        bytes calldata rotationSignature,
        PublicIdentity calldata oldTpmSigningKey
    ) private view {
        bytes32 message = keccak256(
            abi.encode(
                SESSION_ROTATE_KEY_DOMAIN,
                block.chainid,
                address(this),
                oldSessionId,
                certifiedKeyFingerprint,
                sessionKeyFingerprint,
                teeReportBytesHash
            )
        );
        _requireSignature(oldTpmSigningKey, message, rotationSignature);
    }

    function _finalizeFullSession(
        FullSessionResult memory result,
        bytes32 workloadId,
        bytes32 baseImageId,
        bytes32 platformProfileId,
        bytes32 measurementVariantId,
        PublicIdentity calldata sessionKey
    ) private {
        _createSession(
            SessionParams({
                sessionId: result.sessionId,
                ownerFingerprint: result.attestation.ownerFingerprint,
                akPubKeyFingerprint: result.attestation.akPubFingerprint,
                tpmSigningKeyFingerprint: result.attestation.tpmSigningKeyFingerprint,
                sessionKeyFingerprint: result.sessionKeyFingerprint,
                baseImageId: baseImageId,
                workloadId: workloadId,
                platformProfileId: platformProfileId,
                measurementVariantId: measurementVariantId,
                sessionExpiresAt: result.sessionExpiresAt
            })
        );
        emit SessionRegistered(
            result.sessionId,
            result.attestation.ownerFingerprint,
            workloadId,
            baseImageId,
            result.attestation.akPubFingerprint,
            result.attestation.tpmSigningKeyFingerprint,
            result.sessionKeyFingerprint
        );
        emit AttestationKeysRevealed(
            result.sessionId, result.attestation.akPub, result.attestation.certifiedKey, sessionKey
        );
    }

    function _finalizeRotation(
        bytes32 oldSessionId,
        bytes32 newSessionId,
        bytes32 newTpmSigningKeyFingerprint,
        bytes32 sessionKeyFingerprint,
        PublicIdentity memory newTpmSigningKey,
        RotationContext memory context,
        uint64 opExpiresAt,
        PublicIdentity calldata ownerIdentity,
        bytes calldata ownerSignature,
        PublicIdentity calldata akPub,
        PublicIdentity calldata sessionKey
    ) private {
        _requireNotExpired(opExpiresAt);
        bytes32 message = sha256(
            abi.encode(SESSION_ROTATE_KEY_MSG, block.chainid, address(this), opExpiresAt, oldSessionId, newSessionId)
        );
        _requireSignature(ownerIdentity, message, ownerSignature);

        _sessions[oldSessionId].isRevoked = true;
        _clearSessionFingerprint(oldSessionId, _sessions[oldSessionId].session.sessionKeyFingerprint);
        emit SessionRevoked(oldSessionId, context.ownerFingerprint);
        _createSession(
            SessionParams({
                sessionId: newSessionId,
                ownerFingerprint: context.ownerFingerprint,
                akPubKeyFingerprint: _sessions[oldSessionId].session.akPubKeyFingerprint,
                tpmSigningKeyFingerprint: newTpmSigningKeyFingerprint,
                sessionKeyFingerprint: sessionKeyFingerprint,
                baseImageId: context.baseImageId,
                workloadId: context.workloadId,
                platformProfileId: context.platformProfileId,
                measurementVariantId: context.measurementVariantId,
                sessionExpiresAt: context.sessionExpiresAt
            })
        );
        emit SessionKeyRotated(
            oldSessionId, newSessionId, context.ownerFingerprint, newTpmSigningKeyFingerprint, sessionKeyFingerprint
        );
        emit AttestationKeysRevealed(newSessionId, akPub, newTpmSigningKey, sessionKey);
    }

    function _createSession(SessionParams memory params) private {
        bytes32 mappedSessionId = _sessionFingerprintsToIds[params.sessionKeyFingerprint];
        if (mappedSessionId != bytes32(0) && _isSessionActive(_sessions[mappedSessionId])) {
            revert SessionFingerprintInUse(params.sessionKeyFingerprint, mappedSessionId);
        }
        _sessions[params.sessionId] = CVMSessionStorage({
            exists: true,
            isRevoked: false,
            owner: params.ownerFingerprint,
            session: CVMSession({
                akPubKeyFingerprint: params.akPubKeyFingerprint,
                tpmSigningKeyFingerprint: params.tpmSigningKeyFingerprint,
                sessionKeyFingerprint: params.sessionKeyFingerprint,
                baseImageId: params.baseImageId,
                workloadId: params.workloadId,
                platformProfileId: params.platformProfileId,
                measurementVariantId: params.measurementVariantId,
                registeredAt: uint64(block.timestamp),
                sessionExpiresAt: params.sessionExpiresAt
            })
        });
        _sessionFingerprintsToIds[params.sessionKeyFingerprint] = params.sessionId;
    }

    function _requireLifecycleOwnerSignature(
        bytes32 domain,
        bytes32 oldSessionId,
        bytes32 newSessionId,
        bytes32 workloadId,
        bytes32 baseImageId,
        bytes32 platformProfileId,
        bytes32 measurementVariantId,
        bytes32 sessionKeyFingerprint,
        uint64 opExpiresAt,
        PublicIdentity calldata ownerIdentity,
        bytes calldata ownerSignature
    ) private view {
        bytes32 message = sha256(
            abi.encode(
                domain,
                block.chainid,
                address(this),
                opExpiresAt,
                oldSessionId,
                newSessionId,
                workloadId,
                baseImageId,
                platformProfileId,
                measurementVariantId,
                sessionKeyFingerprint
            )
        );
        _requireSignature(ownerIdentity, message, ownerSignature);
    }

    /// @dev The caller must first verify this exact GcpCertChain and match its leaf key to the quote AK.
    function _gcpSevReportHash(bytes memory verifiedLeaf) internal pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("CVM_GCP_SEV_AK_CERT_V1"), keccak256(verifiedLeaf)));
    }

    function _computeSessionId(bytes32 tpmSignatureHash, bytes32 teeReportBytesHash) internal pure returns (bytes32) {
        return keccak256(abi.encode(SESSION_DOMAIN, tpmSignatureHash, teeReportBytesHash));
    }

    function _requireFingerprint(PublicIdentity calldata identity, bytes32 expected)
        private
        pure
        returns (bytes32 fingerprint)
    {
        fingerprint = LibKey.computeKeyFingerprint(identity);
        if (fingerprint != expected) revert Unauthorized(fingerprint, expected);
    }

    function _requireSignature(PublicIdentity calldata signer, bytes32 message, bytes calldata signature) private view {
        if (!signatureVerifier.verify(signer, message, signature)) {
            revert InvalidSignature(message, LibKey.computeKeyFingerprint(signer));
        }
    }

    function _requireNotExpired(uint64 opExpiresAt) private view {
        if (block.timestamp > opExpiresAt) revert SignatureExpired(opExpiresAt, uint64(block.timestamp));
    }

    function _isSessionActive(CVMSessionStorage storage stored) private view returns (bool) {
        if (!stored.exists || stored.isRevoked || block.timestamp > stored.session.sessionExpiresAt) return false;
        if (workloadRegistry.isWorkloadRevoked(stored.session.workloadId)) return false;
        if (baseImageRegistry.isBaseImageRevoked(stored.session.baseImageId)) return false;
        return true;
    }

    function _clearSessionFingerprint(bytes32 sessionId, bytes32 sessionKeyFingerprint) private {
        if (_sessionFingerprintsToIds[sessionKeyFingerprint] == sessionId) {
            delete _sessionFingerprintsToIds[sessionKeyFingerprint];
        }
    }

    function _authorizeUpgrade(address newImplementation) internal override onlyOwner {}
}
