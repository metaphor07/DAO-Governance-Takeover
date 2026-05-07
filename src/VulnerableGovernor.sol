// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IVotingToken {
    function getVotes(address account) external view returns (uint256);
}

/// @title VulnerableGovernor
/// @notice Deliberately stripped-down governance contract with zero voting delay.
contract VulnerableGovernor {
    uint256 public constant VOTING_DELAY = 0;
    uint256 public immutable quorumThreshold;

    IVotingToken public immutable govToken;
    uint256 public proposalCount;

    struct Proposal {
        address proposer;
        address[] targets;
        bytes[] calldatas;
        uint256 forVotes;
        bool executed;
    }

    mapping(uint256 => Proposal) private _proposals;
    mapping(uint256 => mapping(address => bool)) public hasVoted;
    mapping(uint256 => uint256) public proposalCreatedAtBlock;
    mapping(address => uint256) public hasVotedThisBlock;

    event ProposalCreated(uint256 indexed proposalId, address indexed proposer);
    event VoteCast(uint256 indexed proposalId, address indexed voter, uint256 votes);
    event ProposalExecuted(uint256 indexed proposalId);

    constructor(address govToken_, uint256 quorumThreshold_) {
        require(govToken_ != address(0), "GOVR: token=0");
        require(quorumThreshold_ > 0, "GOVR: quorum=0");
        govToken = IVotingToken(govToken_);
        quorumThreshold = quorumThreshold_;
    }

    function propose(address[] memory targets, bytes[] memory calldatas) external returns (uint256 proposalId) {
        require(targets.length > 0, "GOVR: empty proposal");
        require(targets.length == calldatas.length, "GOVR: length mismatch");

        proposalId = ++proposalCount;
        Proposal storage p = _proposals[proposalId];
        p.proposer = msg.sender;
        p.targets = targets;
        p.calldatas = calldatas;
        proposalCreatedAtBlock[proposalId] = block.number;

        emit ProposalCreated(proposalId, msg.sender);
    }

    function registerIntent(uint256 proposalId) external {
        _castVote(proposalId, msg.sender);
    }

    function registerIntentWithTripwire(uint256 proposalId) external {
        require(hasVotedThisBlock[msg.sender] != block.number, "GOVR: one vote per block");
        require(block.number > proposalCreatedAtBlock[proposalId], "GOVR: wait next block");
        hasVotedThisBlock[msg.sender] = block.number;
        _castVote(proposalId, msg.sender);
    }

    function _castVote(uint256 proposalId, address voter) internal {
        Proposal storage p = _proposals[proposalId];
        require(p.proposer != address(0), "GOVR: unknown proposal");
        require(!p.executed, "GOVR: already executed");
        require(!hasVoted[proposalId][voter], "GOVR: already voted");

        uint256 votes = govToken.getVotes(voter);
        require(votes > 0, "GOVR: no votes");

        hasVoted[proposalId][voter] = true;
        p.forVotes += votes;

        emit VoteCast(proposalId, voter, votes);
    }

    function execute(uint256 proposalId) external {
        Proposal storage p = _proposals[proposalId];
        require(p.proposer != address(0), "GOVR: unknown proposal");
        require(!p.executed, "GOVR: already executed");
        require(p.forVotes >= quorumThreshold, "GOVR: quorum not reached");

        p.executed = true;
        for (uint256 i = 0; i < p.targets.length; i++) {
            (bool ok, bytes memory ret) = p.targets[i].call(p.calldatas[i]);
            require(ok, _bubbleReason(ret));
        }

        emit ProposalExecuted(proposalId);
    }

    function getProposal(uint256 proposalId)
        external
        view
        returns (address proposer, uint256 forVotes, bool executed, uint256 actionCount)
    {
        Proposal storage p = _proposals[proposalId];
        proposer = p.proposer;
        forVotes = p.forVotes;
        executed = p.executed;
        actionCount = p.targets.length;
    }

    function _bubbleReason(bytes memory revertData) internal pure returns (string memory) {
        if (revertData.length < 68) {
            return "GOVR: call failed";
        }
        assembly {
            revertData := add(revertData, 0x04)
        }
        return abi.decode(revertData, (string));
    }
}
