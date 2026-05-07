// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Script.sol";
import "forge-std/console2.sol";

/// @notice Prints derived lab parameters for a given STUDENT_ID + STUDENT_MEMO (same logic as tests).
contract DumpStudentParams is Script {
    function run() external view {
        string memory studentId = vm.envString("STUDENT_ID");
        string memory studentMemo = vm.envString("STUDENT_MEMO");
        bytes32 studentIdHash = keccak256(bytes(studentId));
        bytes32 memoCommit = keccak256(bytes(studentMemo));
        address student = vm.addr(uint256(studentIdHash));
        uint256 flashGov = _deriveFlashGov(studentIdHash);
        bytes4 marker = bytes4(keccak256(abi.encodePacked("AUTH_MARKER", studentIdHash)));

        console2.log("STUDENT_ID (string):");
        console2.log(studentId);
        console2.log("STUDENT_MEMO byte length (not printing plaintext):");
        console2.logUint(bytes(studentMemo).length);
        console2.log("studentIdHash:");
        console2.logBytes32(studentIdHash);
        console2.log("derived recipient (vm.addr(uint256(studentIdHash)))");
        console2.logAddress(student);
        console2.log("flashGov / quorum (wei):");
        console2.logUint(flashGov);
        console2.log("authMarker (bytes4 as uint32):");
        console2.logUint(uint256(uint32(marker)));
        console2.log("memoCommit (bytes32, public commitment; preimage stays off-chain secret):");
        console2.logBytes32(memoCommit);
    }

    function _deriveFlashGov(bytes32 sidHash) internal pure returns (uint256) {
        return (350_000 + (uint256(keccak256(abi.encodePacked(sidHash))) % 150_000)) * 1 ether;
    }
}
