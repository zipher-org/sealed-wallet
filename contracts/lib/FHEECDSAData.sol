// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.24;

import { euint64, euint128, ebool } from "@fhevm/solidity/lib/FHE.sol";

/**
 * @title FHEECDSAData
 * @notice Data structures and constants for FHE ECDSA operations.
 */
library FHEECDSAData {
    // ==========================================
    // Constants
    // ==========================================
    
    uint64 constant MASK_52 = 0xFFFFFFFFFFFFF; // 52-bit mask
    uint8 constant LIMB_BITS = 52;
    uint8 constant NUM_LIMBS = 5;

    // ==========================================
    // Structure Definitions
    // ==========================================

    /// @notice Encrypted 256-bit integer represented by 5 limbs of 52 bits each.
    struct EncUint256 {
        euint64[5] limbs;
    }

    /// @notice Jacobian Projective Point (X, Y, Z).
    struct JacobianPoint {
        EncUint256 X;
        EncUint256 Y;
        EncUint256 Z;
    }

    // ==========================================
    // State Machine Structures
    // ==========================================

    struct ModMulState {
        // Inputs
        euint64[5] aLimbs;
        euint64[5] bLimbs;
        uint64[5] bLimbsScalar;
        bool bIsScalar;

        // Internal State
        uint8 step; // Current deterministic step
        
        // Accumulators
        euint128[9] tmp128; // To accumulate sums for multiplication
        euint64[10] tempResult; // To store result of multiplication

        // Intermediate Values
        euint64[10] t;
        euint64[5] tShiftHalf;
        euint64[10] qFull;
        euint64[5] qHigh;
        euint64[10] qmFull;
        
        EncUint256 finalResult;
        bool isFinished;
    }

    struct PointAddGState {
        // Inputs
        JacobianPoint P1;
        
        // Intermediate Results
        EncUint256 Z1_2;
        EncUint256 U2;
        EncUint256 Z1_3;
        EncUint256 S2;
        EncUint256 H;
        EncUint256 R;
        EncUint256 H2;
        EncUint256 H3;
        EncUint256 R2;
        EncUint256 U1H2;
        EncUint256 t4; // Z3
        EncUint256 t3;
        EncUint256 X3;
        EncUint256 t1;
        EncUint256 t2;
        EncUint256 Y3;
        
        // Control
        uint8 step; 
        uint256 subTaskId;
        bool isFinished;
        bool waitingForSubtask;
        JacobianPoint result;
    }

    struct PointDoubleState {
        // Input
        JacobianPoint P;

        // Intermediate vars
        EncUint256 A;
        EncUint256 B;
        EncUint256 C;
        EncUint256 t1;
        EncUint256 t2;
        EncUint256 t3;
        EncUint256 t4;
        EncUint256 D;
        EncUint256 E;
        EncUint256 F;
        EncUint256 D2;
        EncUint256 X3;
        EncUint256 t5;
        EncUint256 t6;
        EncUint256 C8;
        EncUint256 Y3;
        EncUint256 t7;
        EncUint256 Z3;
        
        EncUint256 temp1;
        EncUint256 temp2;

        // Control
        uint8 step;
        uint256 subTaskId;
        bool isFinished;
        bool waitingForSubtask;
        JacobianPoint result;
    }

    struct ScalarMulState {
        // Input
        EncUint256 k;
        uint16 bitLength;

        // State
        JacobianPoint R;
        JacobianPoint R_doubled;
        JacobianPoint R_added;
        uint16 currentBitIndex;
        uint256 subTaskId;
        
        // Control
        uint8 step; 
        bool isFinished;
        ebool hasStarted; // Use ebool for encrypted 'has started' flag
    }
}
