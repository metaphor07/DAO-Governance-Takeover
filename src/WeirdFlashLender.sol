// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Tiny {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address owner) external view returns (uint256);
}

interface IWeirdFlashReceiver {
    function capitalCallback(uint256 amount, bytes calldata data) external;
}

/// @title WeirdFlashLender
/// @notice Non-standard flash lender using capitalCallback callback.
contract WeirdFlashLender {
    IERC20Tiny public immutable govToken;

    event FlashGiven(address indexed borrower, uint256 amount);

    constructor(address govToken_) {
        require(govToken_ != address(0), "WFL: token=0");
        govToken = IERC20Tiny(govToken_);
    }

    function provideCapital(uint256 amount, bytes calldata data) external {
        uint256 reserveBefore = govToken.balanceOf(address(this));
        require(reserveBefore >= amount, "WFL: insufficient liquidity");

        require(govToken.transfer(msg.sender, amount), "WFL: transfer out failed");
        IWeirdFlashReceiver(msg.sender).capitalCallback(amount, data);

        uint256 reserveAfter = govToken.balanceOf(address(this));
        require(reserveAfter >= reserveBefore, "WFL: not repaid");
        emit FlashGiven(msg.sender, amount);
    }
}
