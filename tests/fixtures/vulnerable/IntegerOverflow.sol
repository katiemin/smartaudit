// SPDX-License-Identifier: MIT
pragma solidity ^0.7.0;
contract IntegerOverflow {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function transfer(address to, uint256 amount) external {
        // Vulnerable: no overflow check (pre-0.8.0)
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }
}
