# FHE Encrypted Wallet (FHE-ECDSA)

This project implements a fully on-chain ECDSA key generation and public key calculation system using **Fully Homomorphic Encryption (FHE)**. It allows users to create private keys, calculate public keys, and manage these assets securely, all while keeping the private key encrypted throughout its lifecycle.

## Core Features

*   **Privacy First:** Private keys are generated on-chain and remain encrypted. They are never exposed in plaintext to the contract or the blockchain.
*   **Homomorphic Calculation:** The public key ($P = k \times G$) is derived from the encrypted private key using homomorphic operations on the SECP256k1 curve.
*   **Asset Management:** Key pairs are encapsulated as NFT assets, supporting secure ownership transfer.
*   **Secure Reveal:** Implements a "Two-Stage Reveal" mechanism with timelocks to prevent Reorg/Sandwich attacks during asset handover.

---

## Technical Implementation

To perform complex Elliptic Curve Scalar Multiplication ($P = k \times G$) within the constraints of FHEVM (Gas and HCU limits), we designed a specialized architecture involving custom data representation, coordinate systems, and state machines.

### 1. Data Representation (5x52-bit Limbs)

Directly multiplying 256-bit integers in FHE is not feasible due to overflow risks and type limitations. To handle 256-bit operations for the SECP256k1 curve, we use a **Limb-based** representation.

*   **Structure:** `FHEECDSAData.EncUint256`
*   **Split Logic:**
    $$ Value = \sum_{i=0}^{4} limb[i] \times 2^{52 \times i} $$
*   **Why 52-bit?**
    *   Multiplying two 52-bit limbs results in a 104-bit product.
    *   The `euint128` type in FHEVM can safely hold this product (and even accumulate sums of products) without overflowing.
    *   $5 \times 52 = 260$ bits, which is sufficient to cover the entire 256-bit private key space.

### 2. Coordinate System (Jacobian Projective)

Standard elliptic curve points use affine coordinates $(x, y)$. However, Point Addition and Point Doubling formulas in affine coordinates require **Modular Inversion**, which is prohibitively expensive in FHE (requiring Fermat's Little Theorem or Extended Euclidean Algorithm).

We use **Jacobian Projective Coordinates** $(X, Y, Z)$ to bypass this.

*   **Mapping:**
    $$ x = X / Z^2 \pmod P $$
    $$ y = Y / Z^3 \pmod P $$
*   **Advantage:** In this coordinate system, point operations only require addition, subtraction, and multiplication. Division (inversion) is completely avoided.

### 3. State Machine Architecture

Since FHE operations are computationally intensive, a full Scalar Multiplication ($P = k \times G$) cannot fit into a single block or FHEVM execution limit. We decompose the calculation into a multi-layered **State Machine**.

*   **Layer 1: Scalar Multiplication:** Iterates through the bits of the private key using the "Double-and-Add" algorithm.
*   **Layer 2: Point Operations:** Handles Point Addition and Point Doubling logic using algebraic formulas.
*   **Layer 3: Modular Multiplication:** Performs $r = (a \times b) \pmod P$ using **Barrett Reduction**. This layer breaks the multiplication down into sub-steps:
    1.  **Input Mul:** Polynomial multiplication of limbs.
    2.  **Shift:** Bitwise shifting.
    3.  **Barrett Reduction:** Estimating the quotient using precomputed parameters.
    4.  **Final Sub:** Subtraction to get the modulus result.

Users drive this process by repeatedly calling the `stepCalculation` function.

---

## Interaction Flow

### 1. Asset Creation
Users generate a new random private key. The key is encrypted immediately upon generation.
*   **Function:** `createPrivateKey()`
*   **Outcome:** A new Asset ID is created. The caller becomes the owner.

### 2. Homomorphic Calculation
The calculation is an interactive process driven by the user (or a keeper/relayer).
1.  **Start:** Call `startCalculation(assetId)` to initialize the state machine.
2.  **Step:** Repeatedly call `stepCalculation(assetId)`. For a 256-bit key, this requires ~48,000 transactions to complete.
3.  **Finish:** The contract emits `CalculationFinished` when the process is complete. The encrypted public key is now stored in the asset.

### 3. Public Key Reveal
Once calculated, the public key is not sensitive (it's public, after all). It can be decrypted and stored on-chain for easy access.
1.  **Mark as Revealed:** Call `markPublicKeyAsRevealed(assetId)`. This authorizes the FHE KMS to decrypt the public key.
2.  **Save Decrypted Key:** Call `saveDecryptedPublicKey(assetId, ...)` with the decryption result and signature. The contract validates the signature and stores the plaintext (X, Y, Z) coordinates.

### 4. Asset Transfer
Ownership of the key pair is managed via an NFT.
*   **Action:** Transfer the NFT using standard ERC721 `transferFrom`.
*   **Constraint:** Transfers are **blocked** if the private key has been revealed (see below).

### 5. Private Key Reveal (Danger Zone)
Revealing the private key is irreversible. Once revealed, the asset is considered "tainted" and can no longer be transferred. This process includes a **Timelock** to prevent attacks where a seller reveals the key and simultaneously sells the asset (Front-running/Reorg).

1.  **Commit (Mark):** Call `markPrivateKeyAsRevealed(assetId)`.
    *   **Effect:** The asset is permanently marked as "revealed". **Transfers are immediately disabled (Locked).**
    *   **Record:** The current block number is recorded.
2.  **Wait (Timelock):** The user must wait for `REORG_CONFIRMATIONS` blocks (e.g., ~100 blocks). This ensures the "Lock" status is finalized on the canonical chain.
3.  **Access (View):** Call `viewPrivateKey(assetId)`.
    *   **Condition:** Block height > Mark Height + Confirmations.
    *   **Effect:** Grants the caller (owner) permission to decrypt and view the private key via `FHE.allow`.

---
## Deployment & First Success

The contract is deployed on the **Sepolia** testnet at:
[0x9FDd4B67c241779dCa4D2eAF3d5946FB699F5D7a](https://sepolia.etherscan.io/address/0x9FDd4B67c241779dCa4D2eAF3d5946FB699F5D7a)

After approximately **48,000 transactions** and more than **80 ETH** consumed in gas, the first-ever "Sealed Wallet" was successfully minted. The final calculation step was completed in this transaction:
[0x7eeb7659ccaf223652b673d571006e7b8377f9270c2c3065b976029caef14a9b](https://sepolia.etherscan.io/tx/0x7eeb7659ccaf223652b673d571006e7b8377f9270c2c3065b976029caef14a9b)

The resulting wallet address for the first asset is:
`0x8B7bAA71e0841b25300Ff7Ed0252B5c288C6260b`, which can be checked through the contract's [getDerivedEthAddress](https://sepolia.etherscan.io/address/0x9fdd4b67c241779dca4d2eaf3d5946fb699f5d7a#readContract#F16) method.

