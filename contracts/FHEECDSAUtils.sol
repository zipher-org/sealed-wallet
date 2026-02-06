// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.24;

import {FHE} from "@fhevm/solidity/lib/FHE.sol";

contract FHEECDSAUtils {
    function getDerivedEthAddress(uint256 x, uint256 y, uint256 z) external view returns (address) {
        uint256 P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

        if (z != 1) {
            uint256 zInv = _modInv(z, P);
            uint256 zInv2 = mulmod(zInv, zInv, P);
            uint256 zInv3 = mulmod(zInv2, zInv, P);

            x = mulmod(x, zInv2, P);
            y = mulmod(y, zInv3, P);
        }

        return address(uint160(uint256(keccak256(abi.encodePacked(x, y)))));
    }

    function _modInv(uint256 base, uint256 p) internal view returns (uint256) {
        uint256 exp = p - 2;
        (bool success, bytes memory ret) = address(0x05).staticcall(abi.encode(32, 32, 32, base, exp, p));
        require(success);
        return abi.decode(ret, (uint256));
    }
}
