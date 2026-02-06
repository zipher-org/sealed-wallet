// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.24;

import {FHE, euint64} from "@fhevm/solidity/lib/FHE.sol";
import "./FHEECDSACore.sol";
import {FHEECDSAData} from "./lib/FHEECDSAData.sol";
import {FHEECDSANFT} from "./FHEECDSANFT.sol";
import {FHEECDSAUtils} from "./FHEECDSAUtils.sol";

/**
 * @title FHEECDSAFactory
 * @notice Factory contract to manage FHE ECDSA key assets and calculations.
 * @dev Handles creation of private keys, orchestrating the calculation of public keys,
 *      and secure revealing of keys.
 */
contract FHEECDSAFactory is FHEECDSACore {
    using FHEECDSAData for FHEECDSAData.EncUint256;
    using FHEECDSAData for FHEECDSAData.JacobianPoint;

    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }

    // Safety against reorgs
    uint256 public constant REORG_CONFIRMATIONS = 95;

    struct KeyAsset {
        // Data
        FHEECDSAData.EncUint256 privateKey; // The encrypted random number (5 limbs)
        FHEECDSAData.JacobianPoint publicKey; // Result storage
        // Calculation Status
        bool isCalculationStarted;
        uint256 calculationId; // ID in FHEECDSACore state machine
        bool isCalculationFinished;
        // Decrypted Views Status
        bool isPublicKeyRevealed;
        // Security / Transferability
        bool isPrivateKeyRevealed;
        uint256 privateKeyRevealBlock; // Block number when reveal was requested
        // Progress Tracking
        uint256 currentStep; // Current step of the calculation
        // Decrypted Public Key Storage
        uint256 decryptedX;
        uint256 decryptedY;
        uint256 decryptedZ;
        bool isPublicKeyDecrypted;
    }

    // Asset ID => Asset Data
    mapping(uint256 => KeyAsset) public assets;
    // Asset ID => Owner Address (Used before NFT minting)
    mapping(uint256 => address) public assetOwner;
    // Global Counter
    uint256 public assetCount;

    // NFT Contract
    FHEECDSANFT public nft;
    // Utils Contract
    FHEECDSAUtils public utils;

    // Configuration for testing
    uint16 public calculationBitLength;

    // ==========================================
    // Events
    // ==========================================

    event AssetCreated(address indexed user, uint256 assetId);
    event CalculationStarted(address indexed user, uint256 assetId, uint256 calculationId);
    // event CalculationStep(address indexed user, uint256 assetId, uint256 calculationId, uint8 step);
    event CalculationFinished(address indexed user, uint256 assetId);

    // Two-step events
    event PublicKeyRevealMarked(address indexed user, uint256 assetId);
    event PublicKeyDecrypted(address indexed user, uint256 assetId, uint256 x, uint256 y, uint256 z);

    event PrivateKeyRevealMarked(address indexed user, uint256 assetId);
    event PrivateKeyAccessed(address indexed user, uint256 assetId);

    constructor(uint16 _bitLength, address _utils) FHEECDSACore() {
        owner = msg.sender;
        utils = FHEECDSAUtils(_utils);
        if (_bitLength == 0) {
            calculationBitLength = 255;
        } else {
            calculationBitLength = _bitLength;
        }
    }

    function setNFT(address _nft) external onlyOwner {
        require(address(nft) == address(0));
        nft = FHEECDSANFT(_nft);
    }

    modifier onlyAssetOwner(uint256 assetId) {
        if (address(nft) != address(0) && nft.exists(assetId)) {
            require(nft.ownerOf(assetId) == msg.sender);
        } else {
            require(assetOwner[assetId] == msg.sender);
        }
        _;
    }

    // ==========================================
    // 1. Create Random Private Key
    // ==========================================

    /// @notice Create a new random private key asset.
    function createPrivateKey() public {
        uint256 assetId = assetCount++;

        KeyAsset storage asset = assets[assetId];
        assetOwner[assetId] = msg.sender;

        // Limbs 0-3: 52 bits
        for (uint i = 0; i < 4; i++) {
            euint64 rand = FHE.randEuint64();
            asset.privateKey.limbs[i] = FHE.and(rand, FHE.asEuint64(FHEECDSAData.MASK_52));
            FHE.allowThis(asset.privateKey.limbs[i]);
        }

        // Limb 4: 47 bits (0x7FFFFFFFFFFF) to ensure it fits in secp256k1 scalar field (mostly)
        uint64 MASK_47 = 0x7FFFFFFFFFFF;
        euint64 randTop = FHE.randEuint64();
        asset.privateKey.limbs[4] = FHE.and(randTop, FHE.asEuint64(MASK_47));
        FHE.allowThis(asset.privateKey.limbs[4]);

        emit AssetCreated(msg.sender, assetId);
    }

    // ==========================================
    // 2. Calculation Logic
    // ==========================================

    /// @notice Start the calculation of the public key from the private key.
    function startCalculation(uint256 assetId) public onlyAssetOwner(assetId) {
        KeyAsset storage asset = assets[assetId];
        require(!asset.isCalculationStarted);

        asset.calculationId = requestScalarMul(asset.privateKey, calculationBitLength);
        asset.isCalculationStarted = true;

        // Initialize progress tracking
        // Each bit takes 188 steps (1 + 74 + 1 + 111 + 1)
        asset.currentStep = 0;

        emit CalculationStarted(msg.sender, assetId, asset.calculationId);
    }

    /// @notice Execute one step of the calculation state machine.
    /// @dev Can be called by anyone (Keeper/Relayer friendly).
    function stepCalculation(uint256 assetId) public {
        KeyAsset storage asset = assets[assetId];
        require(asset.isCalculationStarted);
        require(!asset.isCalculationFinished);
        require(address(nft) != address(0));

        scalarMulStep(asset.calculationId);

        // Track progress
        asset.currentStep++;

        (, bool isFinished, ) = getScalarMulStateStatus(asset.calculationId);

        if (isFinished) {
            asset.isCalculationFinished = true;
            asset.publicKey = getScalarMulResult(asset.calculationId);
            nft.mint(assetOwner[assetId], assetId);
            emit CalculationFinished(msg.sender, assetId);
        } else {
            // (uint8 step, , ) = getScalarMulStateStatus(asset.calculationId);
            // emit CalculationStep(msg.sender, assetId, asset.calculationId, step);
        }
    }

    function getScalarMulStateStatus(uint256 id) internal view returns (uint8, bool, uint16) {
        FHEECDSAData.ScalarMulState storage state = scalarMulStates[id];
        return (state.step, state.isFinished, state.currentBitIndex);
    }

    // ==========================================
    // 3. Reveal / Decrypt (Public Decryption)
    // ==========================================

    // --- Public Key ---

    /// @notice Step 1: Permanently mark the public key as publicly decryptable.
    /// @dev Can be called by anyone once calculation is finished.
    function markPublicKeyAsRevealed(uint256 assetId) public {
        KeyAsset storage asset = assets[assetId];
        require(asset.isCalculationFinished);
        require(!asset.isPublicKeyRevealed);

        for (uint i = 0; i < FHEECDSAData.NUM_LIMBS; i++) {
            FHE.makePubliclyDecryptable(asset.publicKey.X.limbs[i]);
            FHE.makePubliclyDecryptable(asset.publicKey.Y.limbs[i]);
            FHE.makePubliclyDecryptable(asset.publicKey.Z.limbs[i]);
        }

        asset.isPublicKeyRevealed = true;
        emit PublicKeyRevealMarked(msg.sender, assetId);
    }

    /// @notice Step 2: Save the decrypted public key to state.
    /// @dev Verifies the decryption proof and stores the result.
    function saveDecryptedPublicKey(uint256 assetId, bytes memory abiEncodedPublicKey, bytes memory proof) public {
        KeyAsset storage asset = assets[assetId];
        require(asset.isPublicKeyRevealed);
        require(!asset.isPublicKeyDecrypted);

        // Collect handles in the same order as expected by the cleartext array
        bytes32[] memory handles = new bytes32[](15);
        uint idx = 0;
        for (uint i = 0; i < 5; i++) handles[idx++] = FHE.toBytes32(asset.publicKey.X.limbs[i]);
        for (uint i = 0; i < 5; i++) handles[idx++] = FHE.toBytes32(asset.publicKey.Y.limbs[i]);
        for (uint i = 0; i < 5; i++) handles[idx++] = FHE.toBytes32(asset.publicKey.Z.limbs[i]);

        FHE.checkSignatures(handles, abiEncodedPublicKey, proof);
        uint64[15] memory decryptedLimbs = abi.decode(abiEncodedPublicKey, (uint64[15]));

        // Reconstruct and save
        asset.decryptedX = _reconstruct(decryptedLimbs, 0);
        asset.decryptedY = _reconstruct(decryptedLimbs, 5);
        asset.decryptedZ = _reconstruct(decryptedLimbs, 10);
        asset.isPublicKeyDecrypted = true;

        emit PublicKeyDecrypted(msg.sender, assetId, asset.decryptedX, asset.decryptedY, asset.decryptedZ);
    }

    function _reconstruct(uint64[15] memory limbs, uint offset) internal pure returns (uint256) {
        uint256 val = 0;
        for (uint i = 0; i < 5; i++) {
            val += uint256(limbs[offset + i]) << (52 * i);
        }
        return val;
    }

    // --- Private Key ---

    /// @notice Step 1: Permanently mark the private key as revealed (Taint the asset).
    /// @dev This prevents future transfers. Must be committed before access.
    function markPrivateKeyAsRevealed(uint256 assetId) public onlyAssetOwner(assetId) {
        KeyAsset storage asset = assets[assetId];
        require(!asset.isPrivateKeyRevealed);
        require(address(nft) != address(0));

        asset.isPrivateKeyRevealed = true;
        asset.privateKeyRevealBlock = block.number;

        nft.lock(assetId);

        emit PrivateKeyRevealMarked(msg.sender, assetId);
    }

    /// @notice Step 2: Grant FHE access to the private key.
    /// @dev Includes Timelock against reorg attacks.
    function viewPrivateKey(uint256 assetId) public onlyAssetOwner(assetId) {
        KeyAsset storage asset = assets[assetId];
        require(asset.isPrivateKeyRevealed);
        require(block.number > asset.privateKeyRevealBlock + REORG_CONFIRMATIONS);

        for (uint i = 0; i < FHEECDSAData.NUM_LIMBS; i++) {
            FHE.allow(asset.privateKey.limbs[i], msg.sender);
        }

        emit PrivateKeyAccessed(msg.sender, assetId);
    }

    // ==========================================
    // 4. Transfer (Delegated to NFT)
    // ==========================================

    // Test helpers
    function getAssetPublicKey(uint256 assetId) public view returns (FHEECDSAData.JacobianPoint memory) {
        return assets[assetId].publicKey;
    }

    function getAssetPrivateKeyHandles(uint256 assetId) public view returns (euint64[5] memory) {
        return assets[assetId].privateKey.limbs;
    }

    /// @notice Compute the ETH address from the decrypted Jacobian public key
    function getDerivedEthAddress(uint256 assetId) public view returns (address) {
        KeyAsset storage asset = assets[assetId];
        require(asset.isPublicKeyDecrypted);

        return utils.getDerivedEthAddress(asset.decryptedX, asset.decryptedY, asset.decryptedZ);
    }
}
