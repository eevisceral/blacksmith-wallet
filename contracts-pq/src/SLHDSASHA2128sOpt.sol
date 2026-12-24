// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ISLHDSAVerifier} from "./ISLHDSAVerifier.sol";

/// @title SLHDSASHA2128sOpt
/// @notice Pure external FIPS 205 SLH-DSA-SHA2-128s verifier candidate with 8/4/2/1
///         WOTS+ hash-chain unrolling (W03 optimization candidate).
///         All unrolled blocks invoke the single `wotsStep` helper to guarantee identical
///         address bytes, hash ordering, and SHA-256 precompile return checks.
contract SLHDSASHA2128sOpt is ISLHDSAVerifier {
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

            function wotsStep(buf, outPtr, stepIdx, val) -> nextVal {
                mstore(add(buf, 0x52), shl(224, stepIdx))
                mstore(add(buf, 0x56), val)
                let ok := staticcall(gas(), 2, buf, 102, outPtr, 32)
                if iszero(and(ok, eq(returndatasize(), 32))) {
                    revert(0, 0)
                }
                nextVal := and(mload(outPtr), MASK128)
            }

            let pkSeed := and(pk, MASK128)
            let pkRoot := shl(128, pk)

            let outPtr := 0x00
            let buf := 0x80
            let hmsgBuf := 0x400

            // --- 1. H_msg(R, pkSeed, pkRoot, 0x00 || 0x00 || message) ---
            let sigOff := signature.offset
            let rWord := and(calldataload(sigOff), MASK128)

            mstore(hmsgBuf, or(rWord, shr(128, pkSeed)))
            mstore(add(hmsgBuf, 0x20), pkRoot)
            calldatacopy(add(hmsgBuf, 50), message.offset, message.length)
            let innerDigest := sha256Call(hmsgBuf, add(50, message.length), outPtr)

            mstore(add(hmsgBuf, 0x20), innerDigest)
            mstore(add(hmsgBuf, 0x40), 0)
            let digest := sha256Call(hmsgBuf, 68, outPtr)

            let idxTree := and(shr(32, digest), 0x3fffffffffffff)
            let idxLeaf := and(shr(16, digest), 0x1ff)

            mstore(buf, pkSeed)
            mstore(add(buf, 0x20), 0)

            // --- 2. FORS: pkFromSig (k=14, a=12) ---
            let forsOff := add(sigOff, 16)
            for { let i := 0 } lt(i, 14) { i := add(i, 1) } {
                let idx := and(shr(sub(244, mul(i, 12)), digest), 0xfff)
                let treeIdx := add(shl(12, i), idx)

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

            mstore(add(buf, 0x40), or(or(shl(184, idxTree), shl(176, 4)), shl(144, idxLeaf)))
            mstore(add(buf, 0x4e), 0)
            for { let w := 0 } lt(w, 224) { w := add(w, 32) } {
                mstore(add(add(buf, 0x56), w), mload(add(hmsgBuf, w)))
            }
            let curNode := and(sha256Call(buf, 310, outPtr), MASK128)

            // --- 3. Hypertree: d=7 layers, 8/4/2/1 unrolled WOTS+ + XMSS ---
            let htOff := add(sigOff, 2928)
            for { let layer := 0 } lt(layer, 7) { layer := add(layer, 1) } {
                let csum := 0
                for { let b := 0 } lt(b, 32) { b := add(b, 1) } {
                    let nib := and(shr(sub(252, mul(b, 4)), curNode), 0xf)
                    csum := add(csum, sub(15, nib))
                }

                let adrsPrefix := or(or(shl(248, layer), shl(184, idxTree)), shl(144, idxLeaf))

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

                    let rem := sub(15, digit)
                    if rem {
                        mstore(add(buf, 0x40), adrsPrefix)
                        mstore(add(buf, 0x4e), shl(224, i))
                        let step := digit

                        // 8-step block
                        if and(rem, 8) {
                            tmp := wotsStep(buf, outPtr, step, tmp)
                            tmp := wotsStep(buf, outPtr, add(step, 1), tmp)
                            tmp := wotsStep(buf, outPtr, add(step, 2), tmp)
                            tmp := wotsStep(buf, outPtr, add(step, 3), tmp)
                            tmp := wotsStep(buf, outPtr, add(step, 4), tmp)
                            tmp := wotsStep(buf, outPtr, add(step, 5), tmp)
                            tmp := wotsStep(buf, outPtr, add(step, 6), tmp)
                            tmp := wotsStep(buf, outPtr, add(step, 7), tmp)
                            step := add(step, 8)
                        }
                        // 4-step block
                        if and(rem, 4) {
                            tmp := wotsStep(buf, outPtr, step, tmp)
                            tmp := wotsStep(buf, outPtr, add(step, 1), tmp)
                            tmp := wotsStep(buf, outPtr, add(step, 2), tmp)
                            tmp := wotsStep(buf, outPtr, add(step, 3), tmp)
                            step := add(step, 4)
                        }
                        // 2-step block
                        if and(rem, 2) {
                            tmp := wotsStep(buf, outPtr, step, tmp)
                            tmp := wotsStep(buf, outPtr, add(step, 1), tmp)
                            step := add(step, 2)
                        }
                        // 1-step block
                        if and(rem, 1) {
                            tmp := wotsStep(buf, outPtr, step, tmp)
                        }
                    }
                    mstore(add(hmsgBuf, mul(i, 16)), tmp)
                }

                mstore(add(buf, 0x40), or(adrsPrefix, shl(176, 1)))
                mstore(add(buf, 0x4e), 0)
                for { let w := 0 } lt(w, 576) { w := add(w, 32) } {
                    mstore(add(add(buf, 0x56), w), mload(add(hmsgBuf, w)))
                }
                let node := and(sha256Call(buf, 646, outPtr), MASK128)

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
