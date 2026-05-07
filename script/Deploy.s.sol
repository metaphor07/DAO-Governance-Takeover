// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Script.sol";
import "forge-std/console2.sol";

import {GovToken} from "../src/GovToken.sol";
import {MockUSDC} from "../src/MockUSDC.sol";
import {TreasuryVault} from "../src/TreasuryVault.sol";
import {WeirdFlashLender} from "../src/WeirdFlashLender.sol";
import {VulnerableGovernor} from "../src/VulnerableGovernor.sol";

/// @notice Deploys and seeds the DAO governance takeover lab on a live local chain.
contract Deploy is Script {
    uint256 internal constant TREASURY_USDC = 1_000_000e6;

    function run() external returns (GovToken, MockUSDC, VulnerableGovernor, TreasuryVault, WeirdFlashLender) {
        uint256 deployerPk = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerPk);
        (bytes32 studentIdHash, bytes32 memoCommit, address student, bytes4 authMarker, uint256 flashGov) = _loadLabParams();
        uint256 quorumGov = flashGov;

        vm.startBroadcast(deployerPk);

        GovToken govToken = new GovToken(deployer, 1_000_000 ether);
        MockUSDC usdc = new MockUSDC(deployer, 2_000_000e6);
        VulnerableGovernor governor = new VulnerableGovernor(address(govToken), quorumGov);
        TreasuryVault treasury =
            new TreasuryVault(address(usdc), address(governor), student, authMarker, studentIdHash, memoCommit);
        WeirdFlashLender lender = new WeirdFlashLender(address(govToken));

        usdc.transfer(address(treasury), TREASURY_USDC);
        govToken.transfer(address(lender), flashGov);

        vm.stopBroadcast();

        console2.log("=== DAO Governance Takeover Lab ===");
        console2.log("Deployer:", deployer);
        console2.log("GovToken:", address(govToken));
        console2.log("MockUSDC:", address(usdc));
        console2.log("Governor:", address(governor));
        console2.log("TreasuryVault:", address(treasury));
        console2.log("WeirdFlashLender:", address(lender));
        console2.log("Student recipient:", student);
        console2.logBytes32(studentIdHash);
        console2.logBytes4(authMarker);
        console2.log("Treasury USDC balance:", usdc.balanceOf(address(treasury)));
        console2.log("Flash lender GOV balance:", govToken.balanceOf(address(lender)));
        console2.log("Governor quorum:", governor.quorumThreshold());
        console2.log("Governor voting delay:", governor.VOTING_DELAY());

        return (govToken, usdc, governor, treasury, lender);
    }

    function _loadLabParams()
        internal
        view
        returns (bytes32 studentIdHash, bytes32 memoCommit, address student, bytes4 authMarker, uint256 flashGov)
    {
        studentIdHash = keccak256(bytes(vm.envString("STUDENT_ID")));
        memoCommit = keccak256(bytes(vm.envString("STUDENT_MEMO")));
        student = vm.addr(uint256(studentIdHash));
        authMarker = bytes4(keccak256(abi.encodePacked("AUTH_MARKER", studentIdHash)));
        flashGov = _deriveFlashGov(studentIdHash);
    }

    function _deriveFlashGov(bytes32 sidHash) internal pure returns (uint256) {
        return (350_000 + (uint256(keccak256(abi.encodePacked(sidHash))) % 150_000)) * 1 ether;
    }
}
