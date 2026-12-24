// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @notice Pure external FIPS 205 SLH-DSA-SHA2-128s verifier interface (empty context).
interface ISLHDSAVerifier {
    /// @notice Verify a 7,856-byte FIPS 205 pure external SLH-DSA-SHA2-128s signature
    ///         with empty context over raw canonical bytes `message` (length <= 514).
    /// @param pk 32-byte public key (PK.seed || PK.root).
    /// @param message Raw canonical bytes (framed internally as 0x00 || 0x00 || message).
    /// @param signature Exact 7,856-byte SLH-DSA-SHA2-128s signature.
    function verify(bytes32 pk, bytes calldata message, bytes calldata signature) external view returns (bool);
}
