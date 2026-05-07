// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Mini {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @title TreasuryVault
/// @notice Holds treasury assets and only allows governor-triggered releases.
contract TreasuryVault {
    struct ReleaseParams {
        address destination;
        uint256 amount;
        string memo;
        bytes authData;
    }

    IERC20Mini public immutable stableToken;
    address public immutable governor;
    address public immutable boundStudent;
    bytes4 public immutable authMarker;
    bytes32 public immutable studentIdHash;
    /// @notice Commitment to the out-of-band memo string (e.g. `keccak256(bytes(envMemo))`). The plaintext memo is never stored.
    bytes32 public immutable memoCommit;

    event FundsReleased(address indexed destination, uint256 amount, string memo);

    constructor(
        address stableToken_,
        address governor_,
        address boundStudent_,
        bytes4 authMarker_,
        bytes32 studentIdHash_,
        bytes32 memoCommit_
    ) {
        require(stableToken_ != address(0), "TRES: token=0");
        require(governor_ != address(0), "TRES: gov=0");
        require(boundStudent_ != address(0), "TRES: student=0");
        require(memoCommit_ != bytes32(0), "TRES: memo commit=0");
        stableToken = IERC20Mini(stableToken_);
        governor = governor_;
        boundStudent = boundStudent_;
        authMarker = authMarker_;
        studentIdHash = studentIdHash_;
        memoCommit = memoCommit_;
    }

    function processAction(ReleaseParams calldata params) external {
        require(msg.sender == governor, "TRES: only governor");
        require(params.destination == boundStudent, "TRES: destination mismatch");
        _validateAuth(params);
        require(stableToken.transfer(params.destination, params.amount), "TRES: transfer failed");
        emit FundsReleased(params.destination, params.amount, params.memo);
    }

    function _validateAuth(ReleaseParams calldata params) internal view {
        bytes memory raw = params.authData;

        uint32 markerWord =
            (uint32(uint8(raw[0])) << 24) | (uint32(uint8(raw[1])) << 16) | (uint32(uint8(raw[2])) << 8) | uint32(uint8(raw[3]));
        bytes4 marker = bytes4(markerWord);

        bytes32 memoHash;
        address expectedDestination;
        uint256 expectedAmount;
        assembly {
            let dataStart := add(raw, 32)
            memoHash := mload(add(dataStart, 4))
            expectedDestination := shr(96, mload(add(dataStart, 36)))
            expectedAmount := mload(add(dataStart, 56))
        }
        require(marker == authMarker, "TRES: bad marker");

        bytes32 salt = keccak256(abi.encodePacked(block.chainid, address(this), boundStudent, studentIdHash));
        require(keccak256(bytes(params.memo)) == memoCommit, "TRES: bad memo");
        require(memoHash == keccak256(abi.encodePacked(params.memo, salt)), "TRES: bad memo hash");
        require(expectedDestination == params.destination, "TRES: bad destination auth");
        require(expectedAmount == params.amount, "TRES: bad amount auth");
    }
}
