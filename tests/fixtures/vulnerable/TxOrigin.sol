// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract TxOrigin {
    address owner;
    constructor() { owner = msg.sender; }
    function sendFunds(address payable dest, uint amount) external {
        require(tx.origin == owner); // tx.origin instead of msg.sender
        dest.transfer(amount);
    }
}
