// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {AkPubCollateralType, TEEType} from "../types/Evidence.sol";

enum PlatformKind {
    GcpSev,
    GcpTdx,
    GcpSevSnp,
    AzureTdx,
    AzureSevSnp,
    AwsSevSnp
}

library PlatformKinds {
    error UnknownPlatform(bytes32 name);
    error PlatformEvidenceMismatch();

    function nameOf(PlatformKind kind) internal pure returns (bytes32) {
        if (kind == PlatformKind.GcpSev) return keccak256("gcp-sev");
        if (kind == PlatformKind.GcpTdx) return keccak256("gcp-tdx");
        if (kind == PlatformKind.GcpSevSnp) return keccak256("gcp-sev-snp");
        if (kind == PlatformKind.AzureTdx) return keccak256("azure-tdx");
        if (kind == PlatformKind.AzureSevSnp) return keccak256("azure-sev-snp");
        return keccak256("aws-sev-snp");
    }

    function named(bytes32 name) internal pure returns (PlatformKind) {
        for (uint256 i; i <= uint256(type(PlatformKind).max); ++i) {
            PlatformKind kind = PlatformKind(i);
            if (nameOf(kind) == name) return kind;
        }
        revert UnknownPlatform(name);
    }

    function tee(PlatformKind kind) internal pure returns (TEEType) {
        if (kind == PlatformKind.GcpSev) return TEEType.AmdSev;
        if (kind == PlatformKind.GcpTdx || kind == PlatformKind.AzureTdx) return TEEType.IntelTDX;
        return TEEType.AmdSevSnp;
    }

    function evidenceKind(AkPubCollateralType collateral, TEEType technology) internal pure returns (PlatformKind) {
        if (collateral == AkPubCollateralType.GcpCertChain) {
            if (technology == TEEType.AmdSev) return PlatformKind.GcpSev;
            if (technology == TEEType.IntelTDX) return PlatformKind.GcpTdx;
            if (technology == TEEType.AmdSevSnp) return PlatformKind.GcpSevSnp;
        }
        if (collateral == AkPubCollateralType.AzureMaaJwt) {
            if (technology == TEEType.IntelTDX) return PlatformKind.AzureTdx;
            if (technology == TEEType.AmdSevSnp) return PlatformKind.AzureSevSnp;
        } else if (collateral == AkPubCollateralType.AwsNitroTpmProof && technology == TEEType.AmdSevSnp) {
            return PlatformKind.AwsSevSnp;
        }
        revert PlatformEvidenceMismatch();
    }
}
