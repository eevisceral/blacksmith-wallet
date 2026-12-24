// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ISLHDSAVerifier} from "./ISLHDSAVerifier.sol";

/// @title SLHDSASHA2128sSimple
/// @notice Reference-close pure external FIPS 205 SLH-DSA-SHA2-128s verifier (W03 baseline).
///         Fixed profile: n=16, h=63, d=7, h'=9, a=12, k=14, lg_w=4, m=30, empty context.
///         Rejects wrong lengths before hashing and verifies SHA-256 precompile (0x02)
///         return status and 32-byte return size on every call.
contract SLHDSASHA2128sSimple is ISLHDSAVerifier {
    uint256 private constant SIG_LEN = 7856;
    uint256 private constant MAX_MSG_LEN = 514;
    uint256 private constant MASK128 = 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000;

    function verify(bytes32 pk, bytes calldata message, bytes calldata signature) external view returns (bool valid) {
        if (signature.length != SIG_LEN || message.length > MAX_MSG_LEN) {
            return false;
        }

        assembly {
            function sha256Call(inPtr, inLen, outPtr) -> res {
                let ok := staticcall(gas(), 2, inPtr, inLen, outPtr, 32)
                if iszero(and(ok, eq(returndatasize(), 32))) {
                    revert(0, 0)
                }
                res := mload(outPtr)
            }

            let pkSeed := and(pk, MASK128)
            let pkRoot := shl(128, pk)

            // Scratch layout:
            // outPtr  = 0x00 (32B SHA-256 output)
            // buf     = 0x80
            //   buf+0x00..0x40 : pkSeed (16B) || 48 zero bytes
            //   buf+0x40..0x56 : ADRS^c (22B): layer(1) || tree(8) || type(1) || kp(4) || w2(4) || w3(4)
            //   buf+0x56..     : hash payload (16B, 32B, 224B, or 560B)
            // hmsgBuf = 0x400 (temporary buffer for H_msg)
            let outPtr := 0x00
            let buf := 0x80
            let hmsgBuf := 0x400

            // --- 1. H_msg(R, pkSeed, pkRoot, 0x00 || 0x00 || message) ---
            let sigOff := signature.offset
            let rWord := and(calldataload(sigOff), MASK128)

            // inner = SHA-256(R(16) || pkSeed(16) || pkRoot(16) || 0x0000(2) || message)
            mstore(hmsgBuf, or(rWord, shr(128, pkSeed)))
            mstore(add(hmsgBuf, 0x20), pkRoot) // bytes 0x30..0x32 are already 0x0000
            calldatacopy(add(hmsgBuf, 50), message.offset, message.length)
            let innerDigest := sha256Call(hmsgBuf, add(50, message.length), outPtr)

            // digest = SHA-256(R(16) || pkSeed(16) || innerDigest(32) || 0x00000000(4))
            mstore(add(hmsgBuf, 0x20), innerDigest)
            mstore(add(hmsgBuf, 0x40), 0)
            let digest := sha256Call(hmsgBuf, 68, outPtr)

            let idxTree := and(shr(32, digest), 0x3fffffffffffff)
            let idxLeaf := and(shr(16, digest), 0x1ff)

            // Initialize fixed pkSeed || 48 zero bytes at buf
            mstore(buf, pkSeed)
            mstore(add(buf, 0x20), 0)

            // --- 2. FORS: pkFromSig (k=14, a=12) ---
            // Store 14 FORS roots temporarily at hmsgBuf (224 bytes)
            let forsOff := add(sigOff, 16)
            for { let i := 0 } lt(i, 14) { i := add(i, 1) } {
                let idx := and(shr(sub(244, mul(i, 12)), digest), 0xfff)
                let treeIdx := add(shl(12, i), idx)

                // ADRS: layer=0, tree=idxTree, type=FORS_TREE(3), kp=idxLeaf, height=0, index=treeIdx
                mstore(add(buf, 0x40), or(or(shl(184, idxTree), shl(176, 3)), shl(144, idxLeaf)))
                mstore(add(buf, 0x52), shl(224, treeIdx))
                mstore(add(buf, 0x56), and(calldataload(forsOff), MASK128))
                forsOff := add(forsOff, 16)

                let node := and(sha256Call(buf, 102, outPtr), MASK128)

                for { let j := 0 } lt(j, 12) { j := add(j, 1) } {
                    let auth := and(calldataload(forsOff), MASK128)
                    forsOff := add(forsOff, 16)
                    let bit := and(shr(j, idx), 1)
                    if iszero(bit) {
                        treeIdx := shr(1, treeIdx)
                        mstore(add(buf, 0x4e), or(shl(224, add(j, 1)), shl(192, treeIdx)))
                        mstore(add(buf, 0x56), or(node, shr(128, auth)))
                    }
                    if bit {
                        treeIdx := shr(1, sub(treeIdx, 1))
                        mstore(add(buf, 0x4e), or(shl(224, add(j, 1)), shl(192, treeIdx)))
                        mstore(add(buf, 0x56), or(auth, shr(128, node)))
                    }
                    node := and(sha256Call(buf, 118, outPtr), MASK128)
                }
                mstore(add(hmsgBuf, mul(i, 16)), node)
            }

            // Copy 14 roots (224B = 7 * 32B) to buf+0x56 and hash with type=FORS_ROOTS(4)
            mstore(add(buf, 0x40), or(or(shl(184, idxTree), shl(176, 4)), shl(144, idxLeaf)))
            mstore(add(buf, 0x4e), 0)
            for { let w := 0 } lt(w, 224) { w := add(w, 32) } {
                mstore(add(add(buf, 0x56), w), mload(add(hmsgBuf, w)))
            }
            let curNode := and(sha256Call(buf, 310, outPtr), MASK128)

            // --- 3. Hypertree: d=7 layers, WOTS+ (len=35, w=16) + XMSS (h'=9) ---
            let htOff := add(sigOff, 2928) // 16 + 14*13*16
            for { let layer := 0 } lt(layer, 7) { layer := add(layer, 1) } {
                // Compute WOTS+ checksum over 32 nibbles of curNode (top 16 bytes)
                let csum := 0
                for { let b := 0 } lt(b, 32) { b := add(b, 1) } {
                    let nib := and(shr(sub(252, mul(b, 4)), curNode), 0xf)
                    csum := add(csum, sub(15, nib))
                }

                // Prefix for WOTS_HASH (type=0): layer(1) || tree(8) || type(0) || kp(4)
                let adrsPrefix := or(or(shl(248, layer), shl(184, idxTree)), shl(144, idxLeaf))

                // 35 WOTS+ chains -> store results in hmsgBuf (560 bytes)
                for { let i := 0 } lt(i, 35) { i := add(i, 1) } {
                    let digit := 0
                    switch lt(i, 32)
                    case 1 {
                        digit := and(shr(sub(252, mul(i, 4)), curNode), 0xf)
                    }
                    default {
                        digit := and(shr(mul(sub(34, i), 4), csum), 0xf)
                    }

                    let tmp := and(calldataload(htOff), MASK128)
                    htOff := add(htOff, 16)

                    mstore(add(buf, 0x40), adrsPrefix)
                    mstore(add(buf, 0x4e), shl(224, i))

                    for { let step := digit } lt(step, 15) { step := add(step, 1) } {
                        mstore(add(buf, 0x52), shl(224, step))
                        mstore(add(buf, 0x56), tmp)
                        tmp := and(sha256Call(buf, 102, outPtr), MASK128)
                    }
                    mstore(add(hmsgBuf, mul(i, 16)), tmp)
                }

                // Compress 35 WOTS+ public key parts (560B = 17.5 words -> 18 words) with type=WOTS_PK(1)
                mstore(add(buf, 0x40), or(adrsPrefix, shl(176, 1)))
                mstore(add(buf, 0x4e), 0)
                for { let w := 0 } lt(w, 576) { w := add(w, 32) } {
                    mstore(add(add(buf, 0x56), w), mload(add(hmsgBuf, w)))
                }
                let node := and(sha256Call(buf, 646, outPtr), MASK128)

                // XMSS auth path (h'=9), type=TREE(2), kp=0
                let treeAdrs := or(or(shl(248, layer), shl(184, idxTree)), shl(176, 2))
                mstore(add(buf, 0x40), treeAdrs)
                let treeIdx := idxLeaf
                for { let k := 0 } lt(k, 9) { k := add(k, 1) } {
                    let auth := and(calldataload(htOff), MASK128)
                    htOff := add(htOff, 16)
                    let bit := and(shr(k, idxLeaf), 1)
                    if iszero(bit) {
                        treeIdx := shr(1, treeIdx)
                        mstore(add(buf, 0x4e), or(shl(224, add(k, 1)), shl(192, treeIdx)))
                        mstore(add(buf, 0x56), or(node, shr(128, auth)))
                    }
                    if bit {
                        treeIdx := shr(1, sub(treeIdx, 1))
                        mstore(add(buf, 0x4e), or(shl(224, add(k, 1)), shl(192, treeIdx)))
                        mstore(add(buf, 0x56), or(auth, shr(128, node)))
                    }
                    node := and(sha256Call(buf, 118, outPtr), MASK128)
                }

                curNode := node
                idxLeaf := and(idxTree, 0x1ff)
                idxTree := shr(9, idxTree)
            }

            valid := eq(curNode, pkRoot)
        }
    }
}
