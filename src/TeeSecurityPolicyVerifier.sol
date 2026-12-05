// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {ITeeSecurityPolicyVerifier, VerifiedTeePolicyInputs} from "./interfaces/ITeeSecurityPolicyVerifier.sol";
import {
    IAmdSnpSecurityPolicyRegistry,
    AmdSnpSecurityPolicy
} from "./interfaces/registries/IAmdSnpSecurityPolicyRegistry.sol";
import {Attribute, AttributeRequirement} from "./types/Common.sol";
import {
    PLATFORM_PROFILES_ALLOWED,
    TEE_ATTRIBUTE_AMD_SEV_SNP_DEBUG,
    TEE_ATTRIBUTE_AMD_SEV_SNP_MIGRATE_MA,
    TEE_ATTRIBUTE_AMD_SEV_SNP_TCB_MINIMUM,
    TEE_ATTRIBUTE_AMD_SEV_SNP_TCB_MINIMUM_BY_CPUID,
    TEE_ATTRIBUTE_AMD_SEV_SNP_PLATFORM_INFO_POLICY,
    TEE_ATTRIBUTE_AMD_SEV_SNP_DEBUG_BIT,
    TEE_ATTRIBUTE_AMD_SEV_SNP_MIGRATE_MA_BIT,
    TEE_ATTRIBUTE_INTEL_TDX_DEBUG,
    TEE_ATTRIBUTE_INTEL_TDX_TCB_STATUS_ALLOWED,
    TEE_ATTRIBUTE_INTEL_TDX_DEBUG_BIT,
    TDX_TCB_STATUS_OK,
    TEE_ATTRIBUTE_TRUE,
    TEE_ATTRIBUTE_FALSE
} from "./types/Constants.sol";
import {PlatformKind, PlatformKinds} from "./lib/PlatformKinds.sol";
import {TEEType} from "./types/Evidence.sol";
import {AmdSnpPolicy} from "./lib/AmdSnpPolicy.sol";

/// @title TeeSecurityPolicyVerifier
/// @notice Evaluates ordinary attributes and reserved security policy for the verified TEE type.
contract TeeSecurityPolicyVerifier is ITeeSecurityPolicyVerifier {
    IAmdSnpSecurityPolicyRegistry public immutable override amdSnpSecurityPolicyRegistry;

    error SnpMitigationPolicyRequiresReportVersion(uint32 actualVersion, uint32 requiredVersion);
    error SnpLaunchMitigationVectorMissing(uint64 requiredMask, uint64 actual);
    error SnpCurrentMitigationVectorMissing(uint64 requiredMask, uint64 actual);
    error TeeAttributeBaseImageMismatch(bytes32 key, bytes32 declaredValue, bytes32 verifiedValue);
    error TeeAttributeValueNotAllowed(bytes32 key, bytes32 actualValue);
    error TeeAttributePolicyConflict(bytes32 key, bytes32 baseValue, bytes32 workloadValue);
    error AttributeNotFound(bytes32 key);
    error AttributeValueNotAllowed(bytes32 key, bytes32 actualValue);
    error EmptyTeeAttributeRequirement(bytes32 key);
    error InvalidPackedTeeAttributeRequirementLength(bytes32 key, uint256 actualLength);
    error InvalidCpuidTcbPolicyMarker(bytes32 actualValue);
    error ConflictingCpuidTcbPolicy();
    error GcpSevRequiresWorkloadOptIn();
    error BaseImageOnlyAttributeRequirement(bytes32 key);

    bytes16 private constant HEX_DIGITS = "0123456789abcdef";
    string private constant SNP_TCB_CPUID_PREFIX = "atakit.attestation.v1.tee.amd-sev-snp.tcb.minimum.cpuid.";

    constructor(IAmdSnpSecurityPolicyRegistry amdSnpSecurityPolicyRegistry_) {
        amdSnpSecurityPolicyRegistry = amdSnpSecurityPolicyRegistry_;
    }

    function publishedPlatformKind(Attribute[] calldata profile, Attribute[] calldata variant)
        public
        pure
        returns (bool found, PlatformKind kind)
    {
        bytes32 name;
        (found, name) = _findEffectiveAttribute(profile, variant, PLATFORM_PROFILES_ALLOWED);
        if (found) kind = PlatformKinds.named(name);
    }

    /// @inheritdoc ITeeSecurityPolicyVerifier
    function verifyTeePolicy(
        VerifiedTeePolicyInputs calldata inputs,
        Attribute[] calldata profileAttributes,
        Attribute[] calldata variantAttributes,
        AttributeRequirement[] calldata requirements
    ) external view {
        for (uint256 i = 0; i < requirements.length; i++) {
            if (requirements[i].key == TEE_ATTRIBUTE_AMD_SEV_SNP_TCB_MINIMUM_BY_CPUID) {
                revert BaseImageOnlyAttributeRequirement(requirements[i].key);
            }
        }
        bytes32 name = PlatformKinds.nameOf(inputs.platformKind);
        (bool published, bytes32 platformValue) =
            _findEffectiveAttribute(profileAttributes, variantAttributes, PLATFORM_PROFILES_ALLOWED);
        if (
            PlatformKinds.tee(inputs.platformKind) != inputs.teeType
                || (published ? platformValue != name : inputs.platformKind == PlatformKind.GcpSev)
        ) {
            revert PlatformKinds.PlatformEvidenceMismatch();
        }
        if (inputs.platformKind == PlatformKind.GcpSev) _requireGcpSevWorkloadOptIn(requirements, name);
        _verifyGenericAttributes(profileAttributes, variantAttributes, requirements, name, published);

        if (inputs.teeType == TEEType.IntelTDX) {
            _verifyIntelTdxPolicy(inputs, profileAttributes, variantAttributes, requirements);
            return;
        }

        if (inputs.teeType == TEEType.AmdSevSnp) {
            _verifyAmdSevSnpPolicy(inputs, profileAttributes, variantAttributes, requirements);
        }
    }

    function _requireGcpSevWorkloadOptIn(AttributeRequirement[] calldata requirements, bytes32 platformName)
        private
        pure
    {
        for (uint256 i; i < requirements.length; ++i) {
            if (requirements[i].key != PLATFORM_PROFILES_ALLOWED) continue;
            bytes32[] calldata values = requirements[i].allowedValues;
            for (uint256 j; j < values.length; ++j) {
                if (values[j] == platformName) return;
            }
        }
        revert GcpSevRequiresWorkloadOptIn();
    }

    function _verifyIntelTdxPolicy(
        VerifiedTeePolicyInputs calldata inputs,
        Attribute[] calldata profileAttributes,
        Attribute[] calldata variantAttributes,
        AttributeRequirement[] calldata requirements
    ) private pure {
        _verifyBooleanAttribute(
            TEE_ATTRIBUTE_INTEL_TDX_DEBUG,
            (inputs.enabledTeeAttributes & TEE_ATTRIBUTE_INTEL_TDX_DEBUG_BIT) != 0,
            profileAttributes,
            variantAttributes,
            requirements
        );
        bytes32 baseMask = _effectiveAttribute(
            profileAttributes, variantAttributes, TEE_ATTRIBUTE_INTEL_TDX_TCB_STATUS_ALLOWED, bytes32(TDX_TCB_STATUS_OK)
        );
        if ((uint256(baseMask) & inputs.intelTdxTcbStatusBit) == 0) {
            revert TeeAttributeBaseImageMismatch(
                TEE_ATTRIBUTE_INTEL_TDX_TCB_STATUS_ALLOWED, baseMask, bytes32(inputs.intelTdxTcbStatusBit)
            );
        }
        bytes32 workloadMask =
            _requirementOrDefault(requirements, TEE_ATTRIBUTE_INTEL_TDX_TCB_STATUS_ALLOWED, bytes32(TDX_TCB_STATUS_OK));
        if ((uint256(workloadMask) & inputs.intelTdxTcbStatusBit) == 0) {
            revert TeeAttributeValueNotAllowed(
                TEE_ATTRIBUTE_INTEL_TDX_TCB_STATUS_ALLOWED, bytes32(inputs.intelTdxTcbStatusBit)
            );
        }
    }

    function _verifyAmdSevSnpPolicy(
        VerifiedTeePolicyInputs calldata inputs,
        Attribute[] calldata profileAttributes,
        Attribute[] calldata variantAttributes,
        AttributeRequirement[] calldata requirements
    ) private view {
        AmdSnpSecurityPolicy memory policy = amdSnpSecurityPolicyRegistry.getActivePolicy(inputs.amdSevSnpCpuid);
        if (
            (policy.requiredLaunchMitigationVector != 0 || policy.requiredCurrentMitigationVector != 0)
                && inputs.amdSevSnpReportVersion != 5
        ) {
            revert SnpMitigationPolicyRequiresReportVersion(inputs.amdSevSnpReportVersion, 5);
        }
        if (
            inputs.amdSevSnpLaunchMitigationVector & policy.requiredLaunchMitigationVector
                != policy.requiredLaunchMitigationVector
        ) {
            revert SnpLaunchMitigationVectorMissing(
                policy.requiredLaunchMitigationVector, inputs.amdSevSnpLaunchMitigationVector
            );
        }
        if (
            inputs.amdSevSnpCurrentMitigationVector & policy.requiredCurrentMitigationVector
                != policy.requiredCurrentMitigationVector
        ) {
            revert SnpCurrentMitigationVectorMissing(
                policy.requiredCurrentMitigationVector, inputs.amdSevSnpCurrentMitigationVector
            );
        }

        _verifyBooleanAttribute(
            TEE_ATTRIBUTE_AMD_SEV_SNP_DEBUG,
            (inputs.enabledTeeAttributes & TEE_ATTRIBUTE_AMD_SEV_SNP_DEBUG_BIT) != 0,
            profileAttributes,
            variantAttributes,
            requirements
        );
        _verifyBooleanAttribute(
            TEE_ATTRIBUTE_AMD_SEV_SNP_MIGRATE_MA,
            (inputs.enabledTeeAttributes & TEE_ATTRIBUTE_AMD_SEV_SNP_MIGRATE_MA_BIT) != 0,
            profileAttributes,
            variantAttributes,
            requirements
        );

        bytes32 baseTcb;
        (bool cpuidScoped, bytes32 marker) = _findEffectiveAttribute(
            profileAttributes, variantAttributes, TEE_ATTRIBUTE_AMD_SEV_SNP_TCB_MINIMUM_BY_CPUID
        );
        if (cpuidScoped) {
            if (marker != TEE_ATTRIBUTE_TRUE) revert InvalidCpuidTcbPolicyMarker(marker);
            (bool hasGlobal,) =
                _findEffectiveAttribute(profileAttributes, variantAttributes, TEE_ATTRIBUTE_AMD_SEV_SNP_TCB_MINIMUM);
            if (hasGlobal) revert ConflictingCpuidTcbPolicy();
            bytes32 key = _cpuidTcbMinimumKey(inputs.amdSevSnpCpuid);
            (bool found, bytes32 selectedTcb) = _findEffectiveAttribute(profileAttributes, variantAttributes, key);
            if (!found) revert AttributeNotFound(key);
            AmdSnpPolicy.validateTcb(selectedTcb);
            baseTcb = selectedTcb;
        } else {
            baseTcb = _effectiveAttribute(
                profileAttributes, variantAttributes, TEE_ATTRIBUTE_AMD_SEV_SNP_TCB_MINIMUM, policy.minimumTcb
            );
        }
        bytes32 workloadTcb =
            _requirementOrDefault(requirements, TEE_ATTRIBUTE_AMD_SEV_SNP_TCB_MINIMUM, policy.minimumTcb);
        if (!AmdSnpPolicy.tcbMeetsMinimum(inputs.amdSevSnpTcbValues, baseTcb)) {
            revert TeeAttributeBaseImageMismatch(
                TEE_ATTRIBUTE_AMD_SEV_SNP_TCB_MINIMUM, baseTcb, inputs.amdSevSnpTcbValues
            );
        }
        if (!AmdSnpPolicy.tcbMeetsMinimum(inputs.amdSevSnpTcbValues, workloadTcb)) {
            revert TeeAttributeValueNotAllowed(TEE_ATTRIBUTE_AMD_SEV_SNP_TCB_MINIMUM, inputs.amdSevSnpTcbValues);
        }

        bytes32 basePlatformInfo = _effectiveAttribute(
            profileAttributes,
            variantAttributes,
            TEE_ATTRIBUTE_AMD_SEV_SNP_PLATFORM_INFO_POLICY,
            policy.platformInfoPolicy
        );
        bytes32 workloadPlatformInfo = _requirementOrDefault(
            requirements, TEE_ATTRIBUTE_AMD_SEV_SNP_PLATFORM_INFO_POLICY, policy.platformInfoPolicy
        );
        if (!AmdSnpPolicy.platformInfoMatches(inputs.amdSevSnpPlatformInfo, basePlatformInfo)) {
            revert TeeAttributeBaseImageMismatch(
                TEE_ATTRIBUTE_AMD_SEV_SNP_PLATFORM_INFO_POLICY,
                basePlatformInfo,
                bytes32(uint256(inputs.amdSevSnpPlatformInfo))
            );
        }
        (bool merged, bytes32 effectiveWorkloadPlatformInfo) =
            AmdSnpPolicy.tryMergePlatformInfoPolicies(basePlatformInfo, workloadPlatformInfo);
        if (!merged) {
            revert TeeAttributePolicyConflict(
                TEE_ATTRIBUTE_AMD_SEV_SNP_PLATFORM_INFO_POLICY, basePlatformInfo, workloadPlatformInfo
            );
        }
        if (!AmdSnpPolicy.platformInfoMatches(inputs.amdSevSnpPlatformInfo, effectiveWorkloadPlatformInfo)) {
            revert TeeAttributeValueNotAllowed(
                TEE_ATTRIBUTE_AMD_SEV_SNP_PLATFORM_INFO_POLICY, bytes32(uint256(inputs.amdSevSnpPlatformInfo))
            );
        }
    }

    /// @dev Both legs must accept the verified state. The base image declares it exactly; the
    ///      workload must list it among the requirement's allowed values. The allowed values are
    ///      compared by value rather than inferred from the array's length, so the result does
    ///      not depend on WorkloadRegistry's canonical `[false]` / `[false, true]` encoding.
    function _verifyBooleanAttribute(
        bytes32 key,
        bool enabled,
        Attribute[] calldata profileAttributes,
        Attribute[] calldata variantAttributes,
        AttributeRequirement[] calldata requirements
    ) private pure {
        bytes32 verifiedValue = enabled ? TEE_ATTRIBUTE_TRUE : TEE_ATTRIBUTE_FALSE;
        bytes32 declaredValue = _effectiveAttribute(profileAttributes, variantAttributes, key, TEE_ATTRIBUTE_FALSE);
        if (declaredValue != verifiedValue) {
            revert TeeAttributeBaseImageMismatch(key, declaredValue, verifiedValue);
        }
        for (uint256 i = 0; i < requirements.length; i++) {
            if (requirements[i].key != key) continue;
            bytes32[] calldata allowedValues = requirements[i].allowedValues;
            if (allowedValues.length == 0) revert EmptyTeeAttributeRequirement(key);
            for (uint256 j = 0; j < allowedValues.length; j++) {
                if (allowedValues[j] == verifiedValue) return;
            }
            revert TeeAttributeValueNotAllowed(key, verifiedValue);
        }
        // No explicit requirement. The workload opted into nothing, so only the disabled
        // state is acceptable.
        if (enabled) revert TeeAttributeValueNotAllowed(key, verifiedValue);
    }

    function _effectiveAttribute(
        Attribute[] calldata profileAttributes,
        Attribute[] calldata variantAttributes,
        bytes32 key,
        bytes32 defaultValue
    ) private pure returns (bytes32) {
        for (uint256 i = 0; i < variantAttributes.length; i++) {
            if (variantAttributes[i].key == key) return variantAttributes[i].value;
        }
        for (uint256 i = 0; i < profileAttributes.length; i++) {
            if (profileAttributes[i].key == key) return profileAttributes[i].value;
        }
        return defaultValue;
    }

    /// @dev Resolves the workload's explicit value for a packed reserved attribute. A workload
    ///      that states a requirement on one of these keys must name the value it requires, so an
    ///      allowed set must contain exactly one value rather than silently selecting or
    ///      substituting a value. The "empty array = any value accepted" convention on
    ///      `AttributeRequirement` applies to ordinary metadata keys only. Omitting the requirement
    ///      entirely is how a workload defers to the TEE-specific default.
    function _requirementOrDefault(AttributeRequirement[] calldata requirements, bytes32 key, bytes32 defaultValue)
        private
        pure
        returns (bytes32)
    {
        for (uint256 i = 0; i < requirements.length; i++) {
            if (requirements[i].key != key) continue;
            bytes32[] calldata allowedValues = requirements[i].allowedValues;
            if (allowedValues.length == 0) revert EmptyTeeAttributeRequirement(key);
            if (allowedValues.length != 1) {
                revert InvalidPackedTeeAttributeRequirementLength(key, allowedValues.length);
            }
            return allowedValues[0];
        }
        return defaultValue;
    }

    function _verifyGenericAttributes(
        Attribute[] calldata profileAttributes,
        Attribute[] calldata variantAttributes,
        AttributeRequirement[] calldata requirements,
        bytes32 platformName,
        bool published
    ) private pure {
        for (uint256 i = 0; i < requirements.length; i++) {
            bytes32 key = requirements[i].key;
            if (_isTeeAttributeKey(key)) continue;

            bytes32 actualValue = platformName;
            if (key == PLATFORM_PROFILES_ALLOWED) {
                if (!published) revert AttributeNotFound(key);
            } else {
                bool found;
                (found, actualValue) = _findEffectiveAttribute(profileAttributes, variantAttributes, key);
                if (!found) revert AttributeNotFound(key);
            }

            bytes32[] calldata allowedValues = requirements[i].allowedValues;
            if (allowedValues.length == 0) continue;

            bool allowed;
            for (uint256 j = 0; j < allowedValues.length; j++) {
                if (actualValue == allowedValues[j]) {
                    allowed = true;
                    break;
                }
            }
            if (!allowed) revert AttributeValueNotAllowed(key, actualValue);
        }
    }

    function _findEffectiveAttribute(
        Attribute[] calldata profileAttributes,
        Attribute[] calldata variantAttributes,
        bytes32 key
    ) private pure returns (bool found, bytes32 value) {
        for (uint256 i = 0; i < variantAttributes.length; i++) {
            if (variantAttributes[i].key == key) {
                return (true, variantAttributes[i].value);
            }
        }
        for (uint256 i = 0; i < profileAttributes.length; i++) {
            if (profileAttributes[i].key == key) return (true, profileAttributes[i].value);
        }
    }

    function _cpuidTcbMinimumKey(uint24 cpuid) private pure returns (bytes32) {
        bytes memory digits = new bytes(6);
        for (uint256 i = 0; i < 6; i++) {
            digits[i] = HEX_DIGITS[(uint256(cpuid) >> ((5 - i) * 4)) & 0x0f];
        }
        return keccak256(abi.encodePacked(SNP_TCB_CPUID_PREFIX, digits));
    }

    function _isTeeAttributeKey(bytes32 key) private pure returns (bool) {
        return key == TEE_ATTRIBUTE_INTEL_TDX_DEBUG || key == TEE_ATTRIBUTE_AMD_SEV_SNP_DEBUG
            || key == TEE_ATTRIBUTE_AMD_SEV_SNP_MIGRATE_MA || key == TEE_ATTRIBUTE_INTEL_TDX_TCB_STATUS_ALLOWED
            || key == TEE_ATTRIBUTE_AMD_SEV_SNP_TCB_MINIMUM || key == TEE_ATTRIBUTE_AMD_SEV_SNP_TCB_MINIMUM_BY_CPUID
            || key == TEE_ATTRIBUTE_AMD_SEV_SNP_PLATFORM_INFO_POLICY;
    }
}
