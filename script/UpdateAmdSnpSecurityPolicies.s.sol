// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Script} from "forge-std/Script.sol";
import {
    IAmdSnpSecurityPolicyRegistry,
    AmdSnpSecurityPolicyUpdate
} from "../src/interfaces/registries/IAmdSnpSecurityPolicyRegistry.sol";

/// @notice Loads a reviewed AMD SEV-SNP security-policy file into the registry.
/// @dev The JSON file has a top-level `policies` array whose entries use the
///      AmdSnpSecurityPolicyUpdate field names. Entries must be sorted by CPUID.
contract UpdateAmdSnpSecurityPolicies is Script {
    function _parsePolicyUpdates(string memory policyJson)
        internal
        pure
        returns (AmdSnpSecurityPolicyUpdate[] memory policies)
    {
        bytes memory encoded = vm.parseJsonTypeArray(
            policyJson,
            ".policies",
            "AmdSnpSecurityPolicyUpdate(uint24 cpuid,uint64 expectedRevision,uint64 revision,bool active,bytes32 minimumTcb,bytes32 platformInfoPolicy,uint64 requiredLaunchMitigationVector,uint64 requiredCurrentMitigationVector)"
        );
        policies = abi.decode(encoded, (AmdSnpSecurityPolicyUpdate[]));
    }

    function run() external {
        address registryAddress = vm.envAddress("AMD_SNP_SECURITY_POLICY_REGISTRY");
        string memory policyPath = vm.envString("AMD_SNP_SECURITY_POLICY_FILE");
        string memory policyJson = vm.readFile(policyPath);
        AmdSnpSecurityPolicyUpdate[] memory policies = _parsePolicyUpdates(policyJson);

        vm.startBroadcast();
        IAmdSnpSecurityPolicyRegistry(registryAddress).updatePolicies(policies, keccak256(bytes(policyJson)));
        vm.stopBroadcast();
    }
}
