import { FhevmType } from "@fhevm/hardhat-plugin";
import { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { ethers, fhevm, network } from "hardhat";
import { FHEECDSAFactory, FHEECDSAFactory__factory, FHEECDSANFT, FHEECDSANFT__factory, FHEECDSAUtils, FHEECDSAUtils__factory } from "../types";
import { expect } from "chai";
import { bigint } from "hardhat/internal/core/params/argumentTypes";

type Signers = {
  deployer: HardhatEthersSigner;
  alice: HardhatEthersSigner;
  bob: HardhatEthersSigner;
  charlie: HardhatEthersSigner;
};

async function deployFixture() {
  const utilsFactory = (await ethers.getContractFactory("FHEECDSAUtils")) as FHEECDSAUtils__factory;
  const utils = (await utilsFactory.deploy()) as FHEECDSAUtils;
  await utils.waitForDeployment();
  const utilsAddress = await utils.getAddress();

  const factory = (await ethers.getContractFactory("FHEECDSAFactory")) as FHEECDSAFactory__factory;
  const contract = (await factory.deploy(0, utilsAddress)) as FHEECDSAFactory;
  await contract.waitForDeployment();
  const contractAddress = await contract.getAddress();

  const nftFactory = (await ethers.getContractFactory("FHEECDSANFT")) as FHEECDSANFT__factory;
  const nft = (await nftFactory.deploy(contractAddress)) as FHEECDSANFT;
  await nft.waitForDeployment();
  const nftAddress = await nft.getAddress();

  await contract.setNFT(nftAddress);

  return { contract, contractAddress, nft };
}

async function mineBlocks(count: number) {
  for (let i = 0; i < count; i++) {
    await network.provider.send("evm_mine");
  }
}

const LIMB_BITS = 52n;
const P_PRIME = BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");

function fromLimbs(limbs: bigint[]): bigint {
  let val = 0n;
  for (let i = 0; i < 5; i++) {
    val += limbs[i] << (BigInt(i) * LIMB_BITS);
  }
  return val;
}

function modInverse(a: bigint, m: bigint): bigint {
  let m0 = m;
  let y = 0n;
  let x = 1n;

  if (m === 1n) return 0n;

  while (a > 1n) {
    let q = a / m;
    let t = m;
    m = a % m;
    a = t;
    t = y;
    y = x - q * y;
    x = t;
  }

  if (x < 0n) x += m0;

  return x;
}

function computeEthAddress(x: bigint, y: bigint): string {
  // 1. Convert X and Y to 32-byte hex strings
  let xHex = x.toString(16).padStart(64, "0");
  let yHex = y.toString(16).padStart(64, "0");

  // 2. Concatenate raw bytes (0x04 prefix is not used for Eth addr)
  const publicKeyBytes = "0x" + xHex + yHex;

  // 3. Keccak-256 hash
  const hash = ethers.keccak256(publicKeyBytes);

  // 4. Take last 20 bytes (40 hex chars)
  const address = "0x" + hash.substring(26);

  return ethers.getAddress(address); // Checksum address
}

describe("FHEECDSAFactory Secure Two-Step Reveal", function () {
  let signers: Signers;
  let contract: FHEECDSAFactory;
  let contractAddress: string;

  before(async function () {
    const ethSigners: HardhatEthersSigner[] = await ethers.getSigners();
    signers = {
      deployer: ethSigners[0],
      alice: ethSigners[1],
      bob: ethSigners[2],
      charlie: ethSigners[3],
    };
  });

  beforeEach(async function () {
    if (!fhevm.isMock) {
      console.warn(`This hardhat test suite cannot run on Sepolia Testnet`);
      this.skip();
    }
    ({ contract, contractAddress } = await deployFixture());
  });

  it("should support the full flow with secure two-step reveal and timelock", async function () {
    // 1. Create Asset
    await contract.connect(signers.alice).createPrivateKey();
    const assetId = 0;

    // 2. Start Calculation
    await contract.connect(signers.alice).startCalculation(assetId);

    // 3. Drive Calculation
    let finished = false;
    let step = 0;
    while (!finished) {
      await contract.connect(signers.alice).stepCalculation(assetId);
      const asset = await contract.assets(assetId);
      finished = asset.isCalculationFinished;
      step++;
      if (step % 1000 == 0) {
        console.log(`Step: ${step}`);
      }
    }

    console.log(`Finished in ${step} steps`);

    // 4. Reveal Public Key (Two-Step, no timelock on public key)
    console.log("Marking Public Key...");
    await contract.connect(signers.alice).markPublicKeyAsRevealed(assetId);

    // Check state updated
    let asset = await contract.assets(assetId);
    expect(asset.isPublicKeyRevealed).to.be.true;

    // --- Decrypt and Print Public Key ---
    console.log("\n--- Public Key Info ---");
    const pubKeyStruct = await contract.getAssetPublicKey(assetId);

    const xLimbs: bigint[] = [];
    const yLimbs: bigint[] = [];
    const zLimbs: bigint[] = [];

    const fullDecrypt = await fhevm.publicDecrypt([...pubKeyStruct.X.limbs, ...pubKeyStruct.Y.limbs, ...pubKeyStruct.Z.limbs]);
    const proof = fullDecrypt.decryptionProof;

    for (let i = 0; i < 5; i++) {
      const clearX: ClearValueType = fullDecrypt.clearValues[pubKeyStruct.X.limbs[i]];
      xLimbs[i] = BigInt(clearX);
      const clearY: ClearValueType = fullDecrypt.clearValues[pubKeyStruct.Y.limbs[i]];
      yLimbs[i] = BigInt(clearY);
      const clearZ: ClearValueType = fullDecrypt.clearValues[pubKeyStruct.Z.limbs[i]];
      zLimbs[i] = BigInt(clearZ);
    }

    const X_jac = fromLimbs(xLimbs);
    const Y_jac = fromLimbs(yLimbs);
    const Z_jac = fromLimbs(zLimbs);

    console.log(`Jacobian X: 0x${X_jac.toString(16)}`);
    console.log(`Jacobian Y: 0x${Y_jac.toString(16)}`);
    console.log(`Jacobian Z: 0x${Z_jac.toString(16)}`);

    // Convert Jacobian (X, Y, Z) to Affine (x, y)
    // x = X / Z^2
    // y = Y / Z^3
    const Z_inv = modInverse(Z_jac, P_PRIME);
    const Z_inv_2 = (Z_inv * Z_inv) % P_PRIME;
    const Z_inv_3 = (Z_inv_2 * Z_inv) % P_PRIME;

    const x_affine = (X_jac * Z_inv_2) % P_PRIME;
    const y_affine = (Y_jac * Z_inv_3) % P_PRIME;

    console.log(`Affine x: 0x${x_affine.toString(16)}`);
    console.log(`Affine y: 0x${y_affine.toString(16)}`);

    const ethAddr = computeEthAddress(x_affine, y_affine);
    console.log(`Calculated ETH Address: ${ethAddr}`);

    // Save Decrypted Public Key to Contract (to trigger isPublicKeyDecrypted)
    await contract.connect(signers.alice).saveDecryptedPublicKey(assetId, fullDecrypt.abiEncodedClearValues, proof);

    const expectedEthAddr = await contract.getDerivedEthAddress(assetId);
    console.log(`Derived ETH Address from Contract: ${expectedEthAddr}`)
    expect(expectedEthAddr).to.equal(ethAddr);
    console.log("-----------------------\n");

    // 5. Transfer to Bob
    await contract.nft(); // Ensure we know the address, or use the object `nft` we returned in fixture.
    // In strict TS we need the object. We have it in fixture but it's not in the scope of `it`.
    // We need to move `nft` to outer scope or fetch it.
    const nft = await ethers.getContractAt("FHEECDSANFT", await contract.nft());

    await nft.connect(signers.alice).transferFrom(signers.alice.address, signers.bob.address, assetId);
    expect(await nft.ownerOf(assetId)).to.equal(signers.bob.address);

    // 6. Bob Reveals Private Key (Two-Step with Timelock)
    console.log("Bob Marking Private Key...");
    await contract.connect(signers.bob).markPrivateKeyAsRevealed(assetId);

    // Verify Taint
    asset = await contract.assets(assetId);
    expect(asset.isPrivateKeyRevealed).to.be.true;

    // Bob tries to view immediately (Should Fail due to Timelock)
    console.log("Bob trying to view immediately (expect fail)...");
    await expect(contract.connect(signers.bob).viewPrivateKey(assetId)).to.be.reverted;

    // Mine blocks to pass timelock (REORG_CONFIRMATIONS = 10)
    console.log("Mining blocks...");
    const revealBlock = (await contract.assets(assetId)).privateKeyRevealBlock;
    const currentBlockStart = await ethers.provider.getBlockNumber();
    console.log(`Reveal Block: ${revealBlock}, Current Block: ${currentBlockStart}`);

    await mineBlocks(96); // Increase to be safe

    const currentBlockEnd = await ethers.provider.getBlockNumber();
    console.log(`Current Block After Mine: ${currentBlockEnd}`);

    // Bob views it (Access Grant)
    console.log("Bob Viewing Private Key...");
    await contract.connect(signers.bob).viewPrivateKey(assetId);

    // --- Decrypt and Print Private Key ---
    console.log("\n--- Private Key Info ---");
    // Fetch handles using the new helper
    const privLimbsEnc = await contract.getAssetPrivateKeyHandles(assetId);

    const privLimbs: bigint[] = [];
    for (let i = 0; i < 5; i++) {
      // Bob is the viewer now
      privLimbs.push(await fhevm.userDecryptEuint(FhevmType.euint64, privLimbsEnc[i], contractAddress, signers.bob));
    }

    const privKey = fromLimbs(privLimbs);
    console.log(`Private Key: 0x${privKey.toString(16)}`);

    // Verify Key Pair Locally
    // P_expected = privKey * G
    // (We skip this strict verification as we just want to print flow, 
    //  and we used truncated bit length for testing so it might match mathematically but requires curve math lib)

    console.log("------------------------\n");

    // 7. Bob tries to transfer (Should Fail)
    await expect(nft.connect(signers.bob).transferFrom(signers.bob.address, signers.charlie.address, assetId))
      .to.be.revertedWithCustomError(nft, "TokenLocked");

    console.log("Security Test Passed!");
  });
});
