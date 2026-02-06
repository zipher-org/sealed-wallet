// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.24;

import {FHE, euint64, euint128, ebool, eaddress} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaEthereumConfig} from "@fhevm/solidity/config/ZamaConfig.sol";
import {FHEECDSAData} from "./lib/FHEECDSAData.sol";
import {FHEECDSAMath} from "./lib/FHEECDSAMath.sol";

/**
 * @title FHEECDSACore
 * @notice Core logic for FHE ECDSA operations using state machines to handle gas limits.
 * @dev Implements elliptic curve operations (Point Addition, Point Doubling, Scalar Multiplication)
 *      on encrypted data using a 5-limb representation for 256-bit integers.
 */
contract FHEECDSACore is ZamaEthereumConfig {
    using FHEECDSAData for FHEECDSAData.EncUint256;
    using FHEECDSAData for FHEECDSAData.JacobianPoint;

    // ==========================================
    // Constants & Configuration
    // ==========================================

    // SECP256k1 Curve Parameters
    // P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f
    euint64[5] public P_LIMBS;
    uint64[5] public P_LIMBS_PLAIN;

    // Barrett Reduction Parameter MU = floor(2^520 / P)
    euint64[5] public MUL_LIMBS;
    uint64[5] public MUL_LIMBS_PLAIN;

    // Generator Point G
    uint64[5] public GX_LIMBS;
    uint64[5] public GY_LIMBS;
    FHEECDSAData.JacobianPoint public G;

    // ==========================================
    // State Mappings
    // ==========================================

    mapping(uint256 => FHEECDSAData.ModMulState) public modMulStates;
    uint256 public modMulCounter;

    mapping(uint256 => FHEECDSAData.PointAddGState) public pointAddGStates;
    uint256 public pointAddGCounter;

    mapping(uint256 => FHEECDSAData.PointDoubleState) public pointDoubleStates;
    uint256 public pointDoubleCounter;

    mapping(uint256 => FHEECDSAData.ScalarMulState) public scalarMulStates;
    uint256 public scalarMulCounter;

    // ==========================================
    // Events
    // ==========================================

    // event ModMulRequested(uint256 indexed id);
    // event PointAddGRequested(uint256 indexed id);
    // event PointDoubleRequested(uint256 indexed id);
    // event ScalarMulRequested(uint256 indexed id);

    // ==========================================
    // Constructor
    // ==========================================

    constructor() {
        _initConstants();
    }

    function _initConstants() internal {
        // Initialize P (Modulus)
        P_LIMBS_PLAIN = [uint64(0xffffefffffc2f), 0xfffffffffffff, 0xfffffffffffff, 0xfffffffffffff, 0x0ffffffffffff];

        for (uint i = 0; i < FHEECDSAData.NUM_LIMBS; i++) {
            P_LIMBS[i] = FHE.asEuint64(P_LIMBS_PLAIN[i]);
            FHE.allowThis(P_LIMBS[i]);
        }

        // Initialize MU (Barrett Parameter)
        MUL_LIMBS_PLAIN = [uint64(0x00002000007a2), 0, 0, 0, 0x2000000000000];

        for (uint i = 0; i < FHEECDSAData.NUM_LIMBS; i++) {
            MUL_LIMBS[i] = FHE.asEuint64(MUL_LIMBS_PLAIN[i]);
            FHE.allowThis(MUL_LIMBS[i]);
        }

        // Initialize Generator Point G
        GX_LIMBS = [uint64(0x2815b16f81798), 0xdb2dce28d959f, 0xe870b07029bfc, 0xbbac55a06295c, 0x079be667ef9dc];
        GY_LIMBS = [uint64(0x7d08ffb10d4b8), 0x48a68554199c4, 0xe1108a8fd17b4, 0xc4655da4fbfc0, 0x0483ada7726a3];

        for (uint i = 0; i < FHEECDSAData.NUM_LIMBS; i++) {
            G.X.limbs[i] = FHE.asEuint64(GX_LIMBS[i]);
            G.Y.limbs[i] = FHE.asEuint64(GY_LIMBS[i]);
            // Z is 1 if index 0, else 0
            G.Z.limbs[i] = FHE.asEuint64(i == 0 ? 1 : 0);

            FHE.allowThis(G.X.limbs[i]);
            FHE.allowThis(G.Y.limbs[i]);
            FHE.allowThis(G.Z.limbs[i]);
        }
    }

    // ==========================================
    // Helpers
    // ==========================================

    /// @notice Allow this contract to use the encrypted value
    function _allow(FHEECDSAData.EncUint256 memory v) internal {
        for (uint i = 0; i < FHEECDSAData.NUM_LIMBS; i++) {
            FHE.allowThis(v.limbs[i]);
        }
    }

    /// @notice Create an encrypted constant from plain limbs
    function _createEncConst(uint64[5] memory plainLimbs) internal returns (FHEECDSAData.EncUint256 memory) {
        FHEECDSAData.EncUint256 memory result;
        for (uint i = 0; i < FHEECDSAData.NUM_LIMBS; i++) {
            result.limbs[i] = FHE.asEuint64(plainLimbs[i]);
            FHE.allowThis(result.limbs[i]);
        }
        return result;
    }

    // ==========================================
    // Modular Multiplication (Stateful)
    // ==========================================

    function requestModMul(
        FHEECDSAData.EncUint256 memory a,
        FHEECDSAData.EncUint256 memory b
    ) internal returns (uint256) {
        uint256 id = modMulCounter++;
        FHEECDSAData.ModMulState storage state = modMulStates[id];

        state.aLimbs = a.limbs;
        state.bLimbs = b.limbs;
        state.bIsScalar = false;
        state.step = 0;
        state.isFinished = false;

        // emit ModMulRequested(id);
        return id;
    }

    function requestModMulScalar(FHEECDSAData.EncUint256 memory a, uint64[5] memory b) internal returns (uint256) {
        uint256 id = modMulCounter++;
        FHEECDSAData.ModMulState storage state = modMulStates[id];

        state.aLimbs = a.limbs;
        state.bLimbsScalar = b;
        state.bIsScalar = true;
        state.step = 0;
        state.isFinished = false;

        // emit ModMulRequested(id);
        return id;
    }

    function modMulStep(uint256 id) internal returns (bool) {
        FHEECDSAData.ModMulState storage state = modMulStates[id];
        require(!state.isFinished);

        if (state.step == 0) {
            // Step 0: Input Mul Part 1 (0-9)
            _initTmp128(state);
            if (state.bIsScalar) {
                _runMulLimbsBatchScalar(state, state.aLimbs, state.bLimbsScalar, 0, 9);
            } else {
                _runMulLimbsBatch(state, state.aLimbs, state.bLimbs, 0, 10);
            }
            state.step = 1;
        } else if (state.step == 1) {
            // Step 1: Input Mul Part 2
            if (state.bIsScalar) {
                _runMulLimbsBatchScalar(state, state.aLimbs, state.bLimbsScalar, 9, 17);
            } else {
                _runMulLimbsBatch(state, state.aLimbs, state.bLimbs, 10, 20);
            }
            state.step = 2;
        } else if (state.step == 2) {
            // Step 2: Input Mul Part 3 + Shift
            if (state.bIsScalar) {
                _runMulLimbsBatchScalar(state, state.aLimbs, state.bLimbsScalar, 17, 25);
            } else {
                _runMulLimbsBatch(state, state.aLimbs, state.bLimbs, 20, 25);
            }
            _performShift(state);
            state.step = 3;
        } else if (state.step == 3) {
            // Step 3: Barrett Mul 1 Part 1
            _initTmp128(state);
            _runMulLimbsBatchScalar(state, state.tShiftHalf, MUL_LIMBS_PLAIN, 0, 9);
            state.step = 4;
        } else if (state.step == 4) {
            // Step 4: Barrett Mul 1 Part 2
            _runMulLimbsBatchScalar(state, state.tShiftHalf, MUL_LIMBS_PLAIN, 9, 17);
            state.step = 5;
        } else if (state.step == 5) {
            // Step 5: Barrett Mul 1 Part 3 + Extract
            _runMulLimbsBatchScalar(state, state.tShiftHalf, MUL_LIMBS_PLAIN, 17, 25);

            state.qFull = state.tempResult;
            for (uint i = 0; i < 5; i++) {
                state.qHigh[i] = state.qFull[i + 5];
            }
            state.step = 6;
        } else if (state.step == 6) {
            // Step 6: Barrett Mul 2 Part 1
            _initTmp128(state);
            _runMulLimbsBatchScalar(state, state.qHigh, P_LIMBS_PLAIN, 0, 9);
            state.step = 7;
        } else if (state.step == 7) {
            // Step 7: Barrett Mul 2 Part 2
            _runMulLimbsBatchScalar(state, state.qHigh, P_LIMBS_PLAIN, 9, 17);
            state.step = 8;
        } else if (state.step == 8) {
            // Step 8: Barrett Mul 2 Part 3 + Finish
            _runMulLimbsBatchScalar(state, state.qHigh, P_LIMBS_PLAIN, 17, 25);
            state.qmFull = state.tempResult;

            _performFinalSub(state);
            state.isFinished = true;
            return true;
        }

        return false;
    }

    function getModMulResult(uint256 id) internal view returns (FHEECDSAData.EncUint256 memory) {
        require(modMulStates[id].isFinished);
        return modMulStates[id].finalResult;
    }

    // --- Internal Helpers for ModMul ---

    function _initTmp128(FHEECDSAData.ModMulState storage state) internal {
        for (uint k = 0; k < 9; k++) {
            state.tmp128[k] = FHE.asEuint128(0);
            FHE.allowThis(state.tmp128[k]);
        }
    }

    function _performShift(FHEECDSAData.ModMulState storage state) internal {
        state.t = state.tempResult;

        uint8 BIT_SHIFT = 253;
        uint8 NEAT_SHIFT = BIT_SHIFT % FHEECDSAData.LIMB_BITS;
        uint8 START_LIMB = BIT_SHIFT / FHEECDSAData.LIMB_BITS;

        for (uint i = START_LIMB; i < START_LIMB + FHEECDSAData.NUM_LIMBS; i++) {
            euint64 tmp1 = FHE.shr(state.t[i], NEAT_SHIFT);
            euint64 tmp2 = FHE.shl(state.t[i + 1], FHEECDSAData.LIMB_BITS - NEAT_SHIFT);
            tmp2 = FHE.and(tmp2, FHE.asEuint64(FHEECDSAData.MASK_52));
            state.tShiftHalf[i - START_LIMB] = FHE.or(tmp1, tmp2);
            FHE.allowThis(state.tShiftHalf[i - START_LIMB]);
        }
    }

    function _performFinalSub(FHEECDSAData.ModMulState storage state) internal {
        FHEECDSAData.EncUint256 memory qmLow;
        FHEECDSAData.EncUint256 memory tLow;
        for (uint i = 0; i < 5; i++) {
            qmLow.limbs[i] = state.qmFull[i];
            tLow.limbs[i] = state.t[i];
        }

        (FHEECDSAData.EncUint256 memory z, ) = FHEECDSAMath._subLimbsRaw(tLow, qmLow);

        FHEECDSAData.EncUint256 memory p;
        p.limbs = P_LIMBS;
        (FHEECDSAData.EncUint256 memory z_sub, ebool borrow) = FHEECDSAMath._subLimbsRaw(z, p);

        state.finalResult = FHEECDSAMath._cmuxUint256(borrow, z, z_sub);
        _allow(state.finalResult);
    }

    function _runMulLimbsBatch(
        FHEECDSAData.ModMulState storage state,
        euint64[5] memory a,
        euint64[5] memory b,
        uint start,
        uint end
    ) internal {
        for (uint k = start; k < end; k++) {
            uint i = k / 5;
            uint j = k % 5;
            euint128 product = FHE.mul(FHE.asEuint128(a[i]), b[j]);
            state.tmp128[i + j] = FHE.add(state.tmp128[i + j], product);
            FHE.allowThis(state.tmp128[i + j]);
        }

        if (end == 25) {
            _propagateCarry(state);
        }
    }

    function _runMulLimbsBatchScalar(
        FHEECDSAData.ModMulState storage state,
        euint64[5] memory a,
        uint64[5] memory b,
        uint start,
        uint end
    ) internal {
        for (uint k = start; k < end; k++) {
            uint i = k / 5;
            uint j = k % 5;
            euint128 product = FHE.mul(FHE.asEuint128(a[i]), uint128(b[j]));
            state.tmp128[i + j] = FHE.add(state.tmp128[i + j], product);
            FHE.allowThis(state.tmp128[i + j]);
        }

        if (end == 25) {
            _propagateCarry(state);
        }
    }

    function _propagateCarry(FHEECDSAData.ModMulState storage state) internal {
        euint64[10] memory res;
        for (uint i = 0; i < 10; i++) res[i] = FHE.asEuint64(0);

        euint128 currentVal = state.tmp128[0];
        res[0] = FHE.asEuint64(FHE.and(currentVal, FHE.asEuint128(FHEECDSAData.MASK_52)));
        euint64 carry = FHE.asEuint64(FHE.shr(currentVal, FHEECDSAData.LIMB_BITS));

        for (uint i = 1; i < 2 * FHEECDSAData.NUM_LIMBS - 1; i++) {
            euint128 val = FHE.add(state.tmp128[i], carry);
            res[i] = FHE.asEuint64(FHE.and(val, FHE.asEuint128(FHEECDSAData.MASK_52)));
            carry = FHE.asEuint64(FHE.shr(val, FHEECDSAData.LIMB_BITS));
        }
        res[2 * FHEECDSAData.NUM_LIMBS - 1] = carry;

        state.tempResult = res;
        for (uint i = 0; i < 10; i++) {
            FHE.allowThis(state.tempResult[i]);
        }
    }

    // ==========================================
    // Point Addition (Stateful)
    // ==========================================

    function requestPointAddG(FHEECDSAData.JacobianPoint memory P1) internal returns (uint256) {
        uint256 id = pointAddGCounter++;
        FHEECDSAData.PointAddGState storage state = pointAddGStates[id];
        state.P1 = P1;
        state.step = 0;
        state.isFinished = false;

        // Start Step 0: Z1_2 = Z1 * Z1
        state.subTaskId = requestModMul(P1.Z, P1.Z);
        state.waitingForSubtask = true;

        // emit PointAddGRequested(id);
        return id;
    }

    function pointAddGStep(uint256 id) internal {
        FHEECDSAData.PointAddGState storage state = pointAddGStates[id];
        require(!state.isFinished);

        if (state.waitingForSubtask) {
            bool subFinished = modMulStep(state.subTaskId);
            if (subFinished) {
                state.waitingForSubtask = false;
            }
            return;
        }

        if (state.step < 6) {
            _pointAddGStep_Part1(state);
        } else {
            _pointAddGStep_Part2(state);
        }
    }

    function _pointAddGStep_Part1(FHEECDSAData.PointAddGState storage state) internal {
        if (state.step == 0) {
            // Finished Z1_2
            state.Z1_2 = getModMulResult(state.subTaskId);

            // Start Step 1: U2 = Z1_2 * GX (Scalar)
            state.subTaskId = requestModMulScalar(state.Z1_2, GX_LIMBS);
            state.step = 1;
            state.waitingForSubtask = true;
        } else if (state.step == 1) {
            // Finished U2
            state.U2 = getModMulResult(state.subTaskId);

            // Start Step 2: Z1_3 = Z1_2 * Z1
            state.subTaskId = requestModMul(state.Z1_2, state.P1.Z);
            state.step = 2;
            state.waitingForSubtask = true;
        } else if (state.step == 2) {
            // Finished Z1_3
            state.Z1_3 = getModMulResult(state.subTaskId);

            // Start Step 3: S2 = Z1_3 * GY (Scalar)
            state.subTaskId = requestModMulScalar(state.Z1_3, GY_LIMBS);
            state.step = 3;
            state.waitingForSubtask = true;
        } else if (state.step == 3) {
            // Finished S2
            state.S2 = getModMulResult(state.subTaskId);

            // Step 4: Calc H, R. Start H2.

            // H = U2 - U1
            state.H = FHEECDSAMath.modSub(state.U2, state.P1.X, P_LIMBS);
            _allow(state.H);

            // R = S2 - S1
            state.R = FHEECDSAMath.modSub(state.S2, state.P1.Y, P_LIMBS);
            _allow(state.R);

            // Start H2 = H * H
            state.subTaskId = requestModMul(state.H, state.H);
            state.step = 4;
            state.waitingForSubtask = true;
        } else if (state.step == 4) {
            // Finished H2
            state.H2 = getModMulResult(state.subTaskId);

            // Step 5: Start t4 = H * Z1
            state.subTaskId = requestModMul(state.H, state.P1.Z);
            state.step = 5;
            state.waitingForSubtask = true;
        } else if (state.step == 5) {
            // Finished t4
            state.t4 = getModMulResult(state.subTaskId);

            // Step 6: Start R2 = R * R
            state.subTaskId = requestModMul(state.R, state.R);
            state.step = 6;
            state.waitingForSubtask = true;
        }
    }

    function _pointAddGStep_Part2(FHEECDSAData.PointAddGState storage state) internal {
        if (state.step == 6) {
            // Finished R2
            state.R2 = getModMulResult(state.subTaskId);

            // Step 7: Start H3 = H2 * H
            state.subTaskId = requestModMul(state.H2, state.H);
            state.step = 7;
            state.waitingForSubtask = true;
        } else if (state.step == 7) {
            // Finished H3
            state.H3 = getModMulResult(state.subTaskId);

            // Step 8: Start U1H2 = U1 * H2
            state.subTaskId = requestModMul(state.P1.X, state.H2);
            state.step = 8;
            state.waitingForSubtask = true;
        } else if (state.step == 8) {
            // Finished U1H2
            state.U1H2 = getModMulResult(state.subTaskId);

            // Step 9: Start t3 = S1 * H3
            state.subTaskId = requestModMul(state.P1.Y, state.H3);
            state.step = 9;
            state.waitingForSubtask = true;
        } else if (state.step == 9) {
            // Finished t3
            state.t3 = getModMulResult(state.subTaskId);

            // Step 10: Calc X3
            FHEECDSAData.EncUint256 memory U1H2_2 = FHEECDSAMath.modAdd(state.U1H2, state.U1H2, P_LIMBS);
            FHEECDSAData.EncUint256 memory diff = FHEECDSAMath.modSub(state.R2, state.H3, P_LIMBS);

            state.X3 = FHEECDSAMath.modSub(diff, U1H2_2, P_LIMBS);
            _allow(state.X3);

            state.step = 10;
            state.waitingForSubtask = false;
        } else if (state.step == 10) {
            // Step 10b: Calc t1. Start t2.
            state.t1 = FHEECDSAMath.modSub(state.U1H2, state.X3, P_LIMBS);
            _allow(state.t1);

            // Start t2 = R * t1
            state.subTaskId = requestModMul(state.R, state.t1);
            state.step = 11;
            state.waitingForSubtask = true;
        } else if (state.step == 11) {
            // Finished t2
            state.t2 = getModMulResult(state.subTaskId);

            // Step 12: Calc Y3. Finish.
            state.Y3 = FHEECDSAMath.modSub(state.t2, state.t3, P_LIMBS);
            _allow(state.Y3);

            state.result = FHEECDSAData.JacobianPoint(state.X3, state.Y3, state.t4);
            state.isFinished = true;
        }
    }

    function getPointAddGResult(uint256 id) internal view returns (FHEECDSAData.JacobianPoint memory) {
        require(pointAddGStates[id].isFinished);
        return pointAddGStates[id].result;
    }

    // ==========================================
    // Point Doubling (Stateful)
    // ==========================================

    function requestPointDouble(FHEECDSAData.JacobianPoint memory P) internal returns (uint256) {
        uint256 id = pointDoubleCounter++;
        FHEECDSAData.PointDoubleState storage state = pointDoubleStates[id];
        state.P = P;
        state.step = 0;
        state.isFinished = false;

        // Step 0: Start A = X1 * X1
        state.subTaskId = requestModMul(P.X, P.X);
        state.waitingForSubtask = true;

        // emit PointDoubleRequested(id);
        return id;
    }

    function pointDoubleStep(uint256 id) internal {
        FHEECDSAData.PointDoubleState storage state = pointDoubleStates[id];
        require(!state.isFinished);

        if (state.waitingForSubtask) {
            bool subFinished = modMulStep(state.subTaskId);
            if (subFinished) {
                state.waitingForSubtask = false;
            }
            return;
        }

        if (state.step < 6) {
            _pointDoubleStep_Part1(state);
        } else {
            _pointDoubleStep_Part2(state);
        }
    }

    function _pointDoubleStep_Part1(FHEECDSAData.PointDoubleState storage state) internal {
        if (state.step == 0) {
            // Finished A
            state.A = getModMulResult(state.subTaskId);

            // Calc E = 3 * A
            FHEECDSAData.EncUint256 memory A2 = FHEECDSAMath.modAdd(state.A, state.A, P_LIMBS);
            state.E = FHEECDSAMath.modAdd(A2, state.A, P_LIMBS);
            _allow(state.E);

            // Step 1: Start B
            state.subTaskId = requestModMul(state.P.Y, state.P.Y);
            state.step = 1;
            state.waitingForSubtask = true;
        } else if (state.step == 1) {
            // Finished B
            state.B = getModMulResult(state.subTaskId);

            // Calc t1 = X1 + B
            state.t1 = FHEECDSAMath.modAdd(state.P.X, state.B, P_LIMBS);
            _allow(state.t1);

            // Step 2: Start C
            state.subTaskId = requestModMul(state.B, state.B);
            state.step = 2;
            state.waitingForSubtask = true;
        } else if (state.step == 2) {
            // Finished C
            state.C = getModMulResult(state.subTaskId);

            // Step 3: Calc C2 (temp1)
            state.temp1 = FHEECDSAMath.modAdd(state.C, state.C, P_LIMBS);
            _allow(state.temp1);
            state.step = 3;
            state.waitingForSubtask = false;
        } else if (state.step == 3) {
            // Step 4: Calc C4 (temp2)
            state.temp2 = FHEECDSAMath.modAdd(state.temp1, state.temp1, P_LIMBS);
            _allow(state.temp2);
            state.step = 4;
            state.waitingForSubtask = false;
        } else if (state.step == 4) {
            // Calc C8
            state.C8 = FHEECDSAMath.modAdd(state.temp2, state.temp2, P_LIMBS);
            _allow(state.C8);

            // Step 5: Start t2 = t1 * t1
            state.subTaskId = requestModMul(state.t1, state.t1);
            state.step = 5;
            state.waitingForSubtask = true;
        } else if (state.step == 5) {
            // Finished t2
            state.t2 = getModMulResult(state.subTaskId);

            // Calc t3 = t2 - A
            state.t3 = FHEECDSAMath.modSub(state.t2, state.A, P_LIMBS);

            // Calc t4 = t3 - C
            state.t4 = FHEECDSAMath.modSub(state.t3, state.C, P_LIMBS);
            _allow(state.t4);

            state.step = 6;
            state.waitingForSubtask = false;
        }
    }

    function _pointDoubleStep_Part2(FHEECDSAData.PointDoubleState storage state) internal {
        if (state.step == 6) {
            // Calc D = t4 + t4
            state.D = FHEECDSAMath.modAdd(state.t4, state.t4, P_LIMBS);
            _allow(state.D);

            // Start F = E * E
            state.subTaskId = requestModMul(state.E, state.E);
            state.step = 7;
            state.waitingForSubtask = true;
        } else if (state.step == 7) {
            // Finished F
            state.F = getModMulResult(state.subTaskId);

            // Calc D2 = D + D
            state.D2 = FHEECDSAMath.modAdd(state.D, state.D, P_LIMBS);

            // Calc X3 = F - D2
            state.X3 = FHEECDSAMath.modSub(state.F, state.D2, P_LIMBS);
            _allow(state.X3);

            state.step = 8;
            state.waitingForSubtask = false;
        } else if (state.step == 8) {
            // Calc t5 = D - X3
            state.t5 = FHEECDSAMath.modSub(state.D, state.X3, P_LIMBS);
            _allow(state.t5);

            // Start t6 = E * t5
            state.subTaskId = requestModMul(state.E, state.t5);
            state.step = 9;
            state.waitingForSubtask = true;
        } else if (state.step == 9) {
            // Finished t6
            state.t6 = getModMulResult(state.subTaskId);

            // Calc Y3 = t6 - C8
            state.Y3 = FHEECDSAMath.modSub(state.t6, state.C8, P_LIMBS);
            _allow(state.Y3);

            // Start t7 = Y1 * Z1
            state.subTaskId = requestModMul(state.P.Y, state.P.Z);
            state.step = 10;
            state.waitingForSubtask = true;
        } else if (state.step == 10) {
            // Finished t7
            state.t7 = getModMulResult(state.subTaskId);

            // Calc Z3 = t7 + t7
            state.Z3 = FHEECDSAMath.modAdd(state.t7, state.t7, P_LIMBS);
            _allow(state.Z3);

            state.result = FHEECDSAData.JacobianPoint(state.X3, state.Y3, state.Z3);
            state.isFinished = true;
        }
    }

    function getPointDoubleResult(uint256 id) internal view returns (FHEECDSAData.JacobianPoint memory) {
        require(pointDoubleStates[id].isFinished);
        return pointDoubleStates[id].result;
    }

    // ==========================================
    // Scalar Multiplication (Stateful)
    // ==========================================

    /// @notice Request Scalar Multiplication: P = k * G
    /// @param k Encrypted scalar
    /// @param bitLength Number of bits to process. Assumes MSB (bitLength-1) is 1.
    function requestScalarMul(FHEECDSAData.EncUint256 memory k, uint16 bitLength) internal returns (uint256) {
        require(bitLength > 0);
        uint256 id = scalarMulCounter++;
        FHEECDSAData.ScalarMulState storage state = scalarMulStates[id];

        state.k = k;
        state.bitLength = bitLength;

        // Initialize R = G.
        state.R = G;
        state.hasStarted = FHE.asEbool(false);
        FHE.allowThis(state.hasStarted);

        state.currentBitIndex = bitLength - 1;
        state.step = 1; // Start loop directly at Double

        // emit ScalarMulRequested(id);
        return id;
    }

    function scalarMulStep(uint256 id) internal {
        FHEECDSAData.ScalarMulState storage state = scalarMulStates[id];
        require(!state.isFinished);

        if (state.step == 1) {
            // Request Double
            state.subTaskId = requestPointDouble(state.R);
            state.step = 2;
        } else if (state.step == 2) {
            // Wait Double
            pointDoubleStep(state.subTaskId); // Drive subtask
            if (pointDoubleStates[state.subTaskId].isFinished) {
                state.R_doubled = getPointDoubleResult(state.subTaskId);
                state.R = state.R_doubled; // Update R with doubled value

                // Next: Request Add
                state.step = 3;
            }
        } else if (state.step == 3) {
            // Request Add
            state.subTaskId = requestPointAddG(state.R);
            state.step = 4;
        } else if (state.step == 4) {
            // Wait Add
            pointAddGStep(state.subTaskId); // Drive subtask
            if (pointAddGStates[state.subTaskId].isFinished) {
                state.R_added = getPointAddGResult(state.subTaskId);

                // Next: Cmux
                state.step = 5;
            }
        } else if (state.step == 5) {
            // CMUX & Loop
            _scalarMulStep_CmuxAndLoop(state);
        }
    }

    function _scalarMulStep_CmuxAndLoop(FHEECDSAData.ScalarMulState storage state) internal {
        // Extract bit at currentBitIndex
        ebool bit = _getBitEnc(state.k, state.currentBitIndex);

        // R_calculated = cmux(bit, R_added, R_doubled)
        // Note: state.R currently holds R_doubled
        FHEECDSAData.EncUint256 memory Rx_calc = FHEECDSAMath._cmuxUint256(bit, state.R_added.X, state.R.X);
        FHEECDSAData.EncUint256 memory Ry_calc = FHEECDSAMath._cmuxUint256(bit, state.R_added.Y, state.R.Y);
        FHEECDSAData.EncUint256 memory Rz_calc = FHEECDSAMath._cmuxUint256(bit, state.R_added.Z, state.R.Z);

        // R_final = cmux(hasStarted, R_calculated, G)
        state.R.X = FHEECDSAMath._cmuxUint256(state.hasStarted, Rx_calc, G.X);
        state.R.Y = FHEECDSAMath._cmuxUint256(state.hasStarted, Ry_calc, G.Y);
        state.R.Z = FHEECDSAMath._cmuxUint256(state.hasStarted, Rz_calc, G.Z);

        // Update hasStarted = hasStarted | bit
        state.hasStarted = FHE.or(state.hasStarted, bit);

        _allow(state.R.X);
        _allow(state.R.Y);
        _allow(state.R.Z);
        FHE.allowThis(state.hasStarted);

        if (state.currentBitIndex == 0) {
            state.isFinished = true;
        } else {
            state.currentBitIndex--;
            state.step = 1; // Loop back to Double
        }
    }

    function _getBitEnc(FHEECDSAData.EncUint256 memory k, uint16 index) internal returns (ebool) {
        uint limbIndex = index / FHEECDSAData.LIMB_BITS;
        uint bitOffset = index % FHEECDSAData.LIMB_BITS;

        if (limbIndex >= FHEECDSAData.NUM_LIMBS) {
            return FHE.asEbool(false);
        }

        euint64 limb = k.limbs[limbIndex];
        euint64 shifted = FHE.shr(limb, uint8(bitOffset));
        euint64 bitVal = FHE.and(shifted, FHE.asEuint64(1));
        return FHE.ne(bitVal, FHE.asEuint64(0));
    }

    function getScalarMulResult(uint256 id) internal view returns (FHEECDSAData.JacobianPoint memory) {
        require(scalarMulStates[id].isFinished);
        return scalarMulStates[id].R;
    }
}
