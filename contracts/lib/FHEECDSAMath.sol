// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.24;

import { FHE, euint64, ebool, euint128 } from "@fhevm/solidity/lib/FHE.sol";
import { FHEECDSAData } from "./FHEECDSAData.sol";

/**
 * @title FHEECDSAMath
 * @notice Basic arithmetic operations for FHE ECDSA.
 */
library FHEECDSAMath {
    using FHEECDSAData for FHEECDSAData.EncUint256;

    /// @notice Conditional multiplexer (cmux) for single limbs.
    /// @dev If bit is true, returns a, else returns b.
    function _cmux(ebool bit, euint64 a, euint64 b) internal returns (euint64) {
        return FHE.select(bit, a, b);
    }

    /// @notice Conditional multiplexer for EncUint256.
    function _cmuxUint256(
        ebool bit,
        FHEECDSAData.EncUint256 memory a,
        FHEECDSAData.EncUint256 memory b
    ) internal returns (FHEECDSAData.EncUint256 memory) {
        FHEECDSAData.EncUint256 memory result;
        for (uint i = 0; i < FHEECDSAData.NUM_LIMBS; i++) {
            result.limbs[i] = _cmux(bit, a.limbs[i], b.limbs[i]);
        }
        return result;
    }

    /// @notice Basic subtraction of limbs (with borrow).
    function _subLimbsRaw(
        FHEECDSAData.EncUint256 memory a,
        FHEECDSAData.EncUint256 memory b
    ) internal returns (FHEECDSAData.EncUint256 memory, ebool) {
        FHEECDSAData.EncUint256 memory result;
        ebool currentBorrow = FHE.asEbool(false);

        for (uint i = 0; i < FHEECDSAData.NUM_LIMBS; i++) {
            // Calculate a[i] - b[i] - borrow
            euint64 temp = FHE.sub(a.limbs[i], b.limbs[i]);
            temp = FHE.sub(temp, FHE.asEuint64(currentBorrow));

            // Check if we need a borrow for next limb
            ebool needBorrow = FHE.gt(temp, a.limbs[i]);
            
            // If borrowed, add 2^52 back to temp (conceptually)
            // But since we are working with euint64, and limbs are 52 bits,
            // we can just add 1 << 52.
            euint64 borrowedTemp = FHE.add(temp, FHE.asEuint64(uint64(1) << FHEECDSAData.LIMB_BITS));

            currentBorrow = needBorrow;

            result.limbs[i] = FHE.select(needBorrow, borrowedTemp, temp);
        }

        return (result, currentBorrow);
    }

    /// @notice Basic addition of limbs (with carry).
    function _addLimbsRaw(
        FHEECDSAData.EncUint256 memory a,
        FHEECDSAData.EncUint256 memory b
    ) internal returns (FHEECDSAData.EncUint256 memory, ebool) {
        FHEECDSAData.EncUint256 memory result;
        ebool currentCarry = FHE.asEbool(false);

        for (uint i = 0; i < FHEECDSAData.NUM_LIMBS; i++) {
            euint64 temp = FHE.add(a.limbs[i], b.limbs[i]);
            temp = FHE.add(temp, FHE.asEuint64(currentCarry));
            
            currentCarry = FHE.gt(temp, FHE.asEuint64(FHEECDSAData.MASK_52));
            temp = FHE.and(temp, FHE.asEuint64(FHEECDSAData.MASK_52));

            result.limbs[i] = temp;
        }

        return (result, currentCarry);
    }

    /// @notice Modular Addition: (a + b) % P
    function modAdd(
        FHEECDSAData.EncUint256 memory a,
        FHEECDSAData.EncUint256 memory b,
        euint64[5] memory pLimbs
    ) internal returns (FHEECDSAData.EncUint256 memory) {
        (FHEECDSAData.EncUint256 memory sumLimbs, ) = _addLimbsRaw(a, b);

        FHEECDSAData.EncUint256 memory p;
        p.limbs = pLimbs;

        (FHEECDSAData.EncUint256 memory reducedLimbs, ebool borrow) = _subLimbsRaw(sumLimbs, p);

        // If borrow is true, it means sum < P, so we shouldn't have reduced.
        // If borrow is false, it means sum >= P, so we should use the reduced value.
        // wait, _subLimbsRaw(sum, p). If sum < p, borrow = true.
        // So if borrow=true, sum < p. Result is sum.
        // If borrow=false, sum >= p. Result is reducedLimbs.
        
        ebool shouldReduce = FHE.not(borrow);

        return _cmuxUint256(shouldReduce, reducedLimbs, sumLimbs);
    }

    /// @notice Modular Subtraction: (a - b) % P
    function modSub(
        FHEECDSAData.EncUint256 memory a,
        FHEECDSAData.EncUint256 memory b,
        euint64[5] memory pLimbs
    ) internal returns (FHEECDSAData.EncUint256 memory) {
        (FHEECDSAData.EncUint256 memory diff, ebool borrow) = _subLimbsRaw(a, b);

        FHEECDSAData.EncUint256 memory p;
        p.limbs = pLimbs;

        (FHEECDSAData.EncUint256 memory plusLimbs, ) = _addLimbsRaw(diff, p);

        // If borrow is true, it means a < b, so we have a negative result (wrapped).
        // We need to add P back.
        
        return _cmuxUint256(borrow, plusLimbs, diff);
    }
}
