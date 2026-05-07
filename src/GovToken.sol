// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title GovToken
/// @notice Minimal ERC20-style governance token where votes activate only after delegation.
contract GovToken {
    string public constant name = "Governance Drill Token";
    string public constant symbol = "GDT";
    uint8 public constant decimals = 18;

    uint256 public totalSupply;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    mapping(address => address) public delegates;
    mapping(address => uint256) public votingPower;

    event Transfer(address indexed from, address indexed to, uint256 amount);
    event Approval(address indexed owner, address indexed spender, uint256 amount);
    event DelegateChanged(address indexed account, address indexed oldDelegate, address indexed newDelegate);

    constructor(address initialHolder, uint256 initialSupply) {
        _mint(initialHolder, initialSupply);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "GOV: allowance");
        allowance[from][msg.sender] = allowed - amount;
        _transfer(from, to, amount);
        return true;
    }

    function assignProxy(address newDelegate) external {
        address oldDelegate = delegates[msg.sender];
        delegates[msg.sender] = newDelegate;

        uint256 amount = balanceOf[msg.sender];
        _moveVotingPower(oldDelegate, newDelegate, amount);

        emit DelegateChanged(msg.sender, oldDelegate, newDelegate);
    }

    function getVotes(address account) external view returns (uint256) {
        return votingPower[account];
    }

    function _mint(address to, uint256 amount) internal {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);

        address receiverDelegate = delegates[to];
        if (receiverDelegate != address(0)) {
            votingPower[receiverDelegate] += amount;
        }
    }

    function _transfer(address from, address to, uint256 amount) internal {
        require(to != address(0), "GOV: bad to");
        require(balanceOf[from] >= amount, "GOV: balance");

        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);

        _moveVotingPower(delegates[from], delegates[to], amount);
    }

    function _moveVotingPower(address fromDelegate, address toDelegate, uint256 amount) internal {
        if (fromDelegate == toDelegate || amount == 0) {
            return;
        }
        if (fromDelegate != address(0)) {
            votingPower[fromDelegate] -= amount;
        }
        if (toDelegate != address(0)) {
            votingPower[toDelegate] += amount;
        }
    }
}
