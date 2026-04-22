// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract UnprotectedOwner {
    address public owner;
    constructor() { owner = msg.sender; }
    function setOwner(address newOwner) external { // no access control
        owner = newOwner;
    }
    function destroy() external {
        require(msg.sender == owner);
        selfdestruct(payable(owner));
    }
}
