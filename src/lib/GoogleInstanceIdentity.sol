// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

/// @dev Parse the signed TBSCertificate of an already authenticated Google AK leaf.
library GoogleInstanceIdentity {
    error InvalidGoogleInstanceIdentity();

    function requireProduction(bytes calldata leaf) internal pure {
        bytes calldata cert = only(leaf, 0x30);
        (bytes calldata tbs, bytes calldata rest) = take(cert, 0x30);
        (, rest) = take(rest, 0x30); // signatureAlgorithm
        only(rest, 0x03); // signatureValue
        bytes calldata version;
        (version, tbs) = take(tbs, 0xa0);
        if (keccak256(version) != keccak256(hex"020102")) revert InvalidGoogleInstanceIdentity(); // v3
        (, tbs) = take(tbs, 0x02); // serial
        // Signature algorithm, issuer, validity, subject and subjectPublicKeyInfo.
        for (uint256 i; i < 5; ++i) {
            (, tbs) = take(tbs, 0x30);
        }
        if (tbs.length != 0 && tbs[0] == 0x81) (, tbs) = take(tbs, 0x81);
        if (tbs.length != 0 && tbs[0] == 0x82) (, tbs) = take(tbs, 0x82);
        bytes calldata extensions = only(only(tbs, 0xa3), 0x30);
        bool found;
        while (extensions.length != 0) {
            bytes calldata ext;
            (ext, extensions) = take(extensions, 0x30);
            (bytes calldata oid, bytes calldata value) = take(ext, 0x06);
            if (keccak256(oid) != keccak256(hex"2b06010401d679020115")) continue;
            if (found) revert InvalidGoogleInstanceIdentity();
            found = true;
            if (value.length != 0 && value[0] == 0x01) {
                bytes calldata critical;
                (critical, value) = take(value, 0x01);
                if (critical.length != 1 || critical[0] != 0xff) revert InvalidGoogleInstanceIdentity();
            }
            checkIdentity(only(only(value, 0x04), 0x30));
        }
        if (!found) revert InvalidGoogleInstanceIdentity();
    }

    function checkIdentity(bytes calldata fields) private pure {
        fields = afterUtf8String(fields); // zone
        fields = afterUint64(fields); // project number
        fields = afterUtf8String(fields); // project ID
        fields = afterUint64(fields); // instance ID
        fields = afterUtf8String(fields); // instance name
        bytes calldata properties = only(only(fields, 0xa0), 0x30);
        bool production;
        while (properties.length != 0) {
            bytes1 tag = properties[0];
            bytes calldata value;
            (value, properties) = take(properties, tag);
            if (tag != 0xa1) continue;
            bytes calldata flag = only(value, 0x01);
            if (production || flag.length != 1 || flag[0] != 0xff) revert InvalidGoogleInstanceIdentity();
            production = true;
        }
        if (!production) revert InvalidGoogleInstanceIdentity();
    }

    // Match the UTF8String fields accepted by the off-chain DER decoder.
    function afterUtf8String(bytes calldata fields) private pure returns (bytes calldata) {
        (bytes calldata value, bytes calldata rest) = take(fields, 0x0c);
        uint256 i;
        while (i < value.length) {
            uint8 lead = uint8(value[i++]);
            if (lead < 0x80) continue;
            if (lead < 0xc2 || lead > 0xf4) revert InvalidGoogleInstanceIdentity();
            uint256 count = lead < 0xe0 ? 1 : (lead < 0xf0 ? 2 : 3);
            if (i + count > value.length) revert InvalidGoogleInstanceIdentity();
            uint8 second = uint8(value[i]);
            // Reject overlong forms, surrogate code points and values above U+10FFFF.
            if (
                (lead == 0xe0 && second < 0xa0) || (lead == 0xed && second >= 0xa0) || (lead == 0xf0 && second < 0x90)
                    || (lead == 0xf4 && second >= 0x90)
            ) revert InvalidGoogleInstanceIdentity();
            for (uint256 j; j < count; ++j) {
                if (uint8(value[i++]) & 0xc0 != 0x80) revert InvalidGoogleInstanceIdentity();
            }
        }
        return rest;
    }

    function afterUint64(bytes calldata fields) private pure returns (bytes calldata) {
        (bytes calldata n, bytes calldata rest) = take(fields, 0x02);
        if (
            n.length == 0 || n.length > 9 || n[0] >= 0x80 || (n.length == 9 && n[0] != 0)
                || (n.length > 1 && n[0] == 0 && n[1] < 0x80)
        ) revert InvalidGoogleInstanceIdentity();
        return rest;
    }

    function only(bytes calldata der, bytes1 tag) private pure returns (bytes calldata value) {
        bytes calldata rest;
        (value, rest) = take(der, tag);
        if (rest.length != 0) revert InvalidGoogleInstanceIdentity();
    }

    /// @dev Limit each child to its parent's contents and require definite, minimal DER lengths.
    function take(bytes calldata der, bytes1 tag) private pure returns (bytes calldata, bytes calldata) {
        if (der.length < 2 || der[0] != tag || (uint8(tag) & 0x1f) == 0x1f) revert InvalidGoogleInstanceIdentity();
        uint256 start = 2;
        uint256 size = uint8(der[1]);
        if (size >= 128) {
            uint256 count = size - 128;
            start += count;
            if (count == 0 || count > 4 || start > der.length || der[2] == 0) revert InvalidGoogleInstanceIdentity();
            size = 0;
            for (uint256 i = 2; i < start; ++i) {
                size = (size << 8) | uint8(der[i]);
            }
            if (size < 128) revert InvalidGoogleInstanceIdentity();
        }
        if (start + size > der.length) revert InvalidGoogleInstanceIdentity();
        return (der[start:start + size], der[start + size:]);
    }
}
