// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.24;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

contract FHEECDSANFT is ERC721, Ownable {
    // Mapping from tokenId to locked status (decrypted)
    mapping(uint256 => bool) public locked;

    // The factory contract that is allowed to mint and lock
    address public factory;

    string private _commonURI;

    error NotFactory();
    error TokenLocked();

    modifier onlyFactory() {
        if (msg.sender != factory) revert NotFactory();
        _;
    }

    constructor(address _factory) ERC721("Zipher Sealed Wallet", "ZIPHERSEALEDWALLET") Ownable(msg.sender) {
        factory = _factory;
    }

    function setCommonURI(string memory newURI) external onlyOwner {
        _commonURI = newURI;
    }

    function setFactory(address _factory) external onlyOwner {
        factory = _factory;
    }

    function tokenURI(uint256 tokenId) public view virtual override returns (string memory) {
        require(_ownerOf(tokenId) != address(0));

        return _commonURI;
    }

    function mint(address to, uint256 tokenId) external onlyFactory {
        _mint(to, tokenId);
    }

    function lock(uint256 tokenId) external onlyFactory {
        locked[tokenId] = true;
    }

    function exists(uint256 tokenId) external view returns (bool) {
        return _ownerOf(tokenId) != address(0);
    }

    // Override for OpenZeppelin v5
    function _update(address to, uint256 tokenId, address auth) internal virtual override returns (address) {
        if (locked[tokenId]) revert TokenLocked();
        return super._update(to, tokenId, auth);
    }
}
