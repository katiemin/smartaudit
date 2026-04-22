// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract UncheckedReturn {
    IERC20 public token;

    constructor(address _token) {
        token = IERC20(_token);
    }

    function withdrawTokens(address to, uint256 amount) external {
        // Vulnerable: return value of transfer() not checked
        token.transfer(to, amount);
    }
}
