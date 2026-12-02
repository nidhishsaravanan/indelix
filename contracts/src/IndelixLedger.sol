// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IndelixLedger — append-only, multi-party witness for forward-secure log epochs.
/// @notice Every node anchors one 32-byte Merkle root per epoch (≈1 s). The contract refuses
///         gaps, forks and rewrites, records tamper receipts in the same transaction, lets
///         ANYONE record a node's silence, and uses consensus time to expose clock attacks.
/// @dev    Units: hostTsSec and block.timestamp are Unix SECONDS. Never milliseconds.
contract IndelixLedger {
    // ───────────────────────────── roles ─────────────────────────────
    address public admin;
    mapping(address => bool) public isWatchtower;
    mapping(address => bool) public isAuditor;

    // ──────────────────────────── storage ────────────────────────────
    struct Node {
        address signer;
        bytes32 genesisCommit;
        bytes32 pqPubKeyHash;
        bytes32 agentHash;
        uint64 lastEpoch;
        bytes32 lastChainHash;
        uint64 lastSeen;
        uint32 maxSilence;
        uint32 maxSkew;
        bool silent;
        uint64 silentSince;
        bool exists;
    }

    struct Epoch {
        bytes32 merkleRoot;
        uint32 count;
        bytes32 chainHash;
        uint64 hostTsSec; // Unix SECONDS (host clock, as claimed by the node)
        uint64 blockTs;   // Unix SECONDS (consensus time)
    }

    mapping(bytes32 => Node) public nodes;
    mapping(bytes32 => mapping(uint64 => Epoch)) public epochs;
    /// @notice First epoch sealed under a given genesis commitment (key era). Lets an
    ///         auditor know which escrowed K0 derives the keys of which epoch.
    mapping(bytes32 => mapping(bytes32 => uint64)) public eraStart;
    bytes32[] public nodeIds;

    uint8 public constant MAX_RECEIPTS = 32;
    uint64 public constant MAX_RANGE = 300;

    // ───────────────────────────── events ────────────────────────────
    event NodeRegistered(bytes32 indexed nodeId, address signer, bytes32 genesisCommit, bytes32 agentHash);
    event Anchored(bytes32 indexed nodeId, uint64 indexed epoch, bytes32 merkleRoot, uint32 count, bytes32 chainHash, uint64 hostTsSec);
    event TamperReceipt(bytes32 indexed nodeId, uint64 indexed epoch, bytes32 receiptLeaf, uint8 kind);
    event ClockSkew(bytes32 indexed nodeId, uint64 indexed epoch, uint64 hostTsSec, uint64 blockTs);
    event SilenceBreach(bytes32 indexed nodeId, uint64 lastSeen, uint64 detectedAt, address reporter);
    event SilenceEnded(bytes32 indexed nodeId, uint64 silentSince, uint64 resumedAt);
    event CorrelationAlert(bytes32 indexed nodeId, uint64 epoch, bytes32 evidenceHash, string kind);
    event PqSealed(bytes32 indexed nodeId, uint64 fromEpoch, uint64 toEpoch, bytes32 sigHash);
    event AuditorAttested(bytes32 indexed nodeId, uint64 epoch, bytes32 chainHash, address auditor);
    event CanaryTripped(bytes32 indexed nodeId, bytes32 canaryId);
    event NodeReset(bytes32 indexed nodeId, bytes32 newGenesisCommit);
    event RoleChanged(address indexed account, string role, bool enabled);

    // ───────────────────────────── errors ────────────────────────────
    error NotAdmin();
    error NotWatchtower();
    error NotAuditor();
    error NotSigner();
    error UnknownNode();
    error NodeExists();
    error BadEpoch(uint64 expected, uint64 got);
    error BadPrevChainHash();
    error BadReceipts();
    error NotSilentYet(uint64 deadline, uint64 nowTs);
    error AlreadySilent();
    error AttestMismatch();
    error BadRange();

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    modifier onlyWatchtower() {
        if (!isWatchtower[msg.sender]) revert NotWatchtower();
        _;
    }

    modifier onlyAuditor() {
        if (!isAuditor[msg.sender]) revert NotAuditor();
        _;
    }

    modifier onlySigner(bytes32 nodeId) {
        Node storage n = nodes[nodeId];
        if (!n.exists) revert UnknownNode();
        if (msg.sender != n.signer) revert NotSigner();
        _;
    }

    constructor() {
        admin = msg.sender;
    }

    // ───────────────────────────── admin ─────────────────────────────
    function setWatchtower(address who, bool enabled) external onlyAdmin {
        isWatchtower[who] = enabled;
        emit RoleChanged(who, "watchtower", enabled);
    }

    function setAuditor(address who, bool enabled) external onlyAdmin {
        isAuditor[who] = enabled;
        emit RoleChanged(who, "auditor", enabled);
    }

    function registerNode(
        bytes32 nodeId,
        address signer,
        bytes32 genesisCommit,
        bytes32 pqPubKeyHash,
        bytes32 agentHash,
        uint32 maxSilence,
        uint32 maxSkew
    ) external onlyAdmin {
        if (nodes[nodeId].exists) revert NodeExists();
        Node storage n = nodes[nodeId];
        n.signer = signer;
        n.genesisCommit = genesisCommit;
        n.pqPubKeyHash = pqPubKeyHash;
        n.agentHash = agentHash;
        n.lastSeen = uint64(block.timestamp);
        n.maxSilence = maxSilence;
        n.maxSkew = maxSkew;
        n.exists = true;
        eraStart[nodeId][genesisCommit] = 1;
        nodeIds.push(nodeId);
        emit NodeRegistered(nodeId, signer, genesisCommit, agentHash);
    }

    /// @notice A node that lost its state starts a new key era. The epoch sequence and the
    ///         chain hash CONTINUE — history is never erased — and the reset is always public.
    function resetNode(bytes32 nodeId, address signer, bytes32 newGenesisCommit, bytes32 pqPubKeyHash, bytes32 agentHash)
        external
        onlyAdmin
    {
        Node storage n = nodes[nodeId];
        if (!n.exists) revert UnknownNode();
        n.signer = signer;
        n.genesisCommit = newGenesisCommit;
        n.pqPubKeyHash = pqPubKeyHash;
        n.agentHash = agentHash;
        eraStart[nodeId][newGenesisCommit] = n.lastEpoch + 1;
        emit NodeReset(nodeId, newGenesisCommit);
    }

    // ───────────────────────────── anchoring ─────────────────────────
    function anchorWithReceipts(
        bytes32 nodeId,
        uint64 epoch,
        bytes32 root,
        uint32 count,
        bytes32 prevChainHash,
        uint64 hostTsSec,
        bytes32[] calldata receiptLeaves,
        uint8[] calldata receiptKinds
    ) external onlySigner(nodeId) {
        Node storage n = nodes[nodeId];
        if (epoch != n.lastEpoch + 1) revert BadEpoch(n.lastEpoch + 1, epoch);
        if (prevChainHash != n.lastChainHash) revert BadPrevChainHash();
        if (receiptLeaves.length != receiptKinds.length || receiptLeaves.length > MAX_RECEIPTS) revert BadReceipts();

        bytes32 chainHash = keccak256(abi.encode(prevChainHash, nodeId, epoch, root, count));
        uint64 nowTs = uint64(block.timestamp);
        epochs[nodeId][epoch] = Epoch(root, count, chainHash, hostTsSec, nowTs);
        n.lastEpoch = epoch;
        n.lastChainHash = chainHash;
        n.lastSeen = nowTs;

        emit Anchored(nodeId, epoch, root, count, chainHash, hostTsSec);
        for (uint256 i = 0; i < receiptLeaves.length; i++) {
            emit TamperReceipt(nodeId, epoch, receiptLeaves[i], receiptKinds[i]);
        }
        if (n.silent) {
            emit SilenceEnded(nodeId, n.silentSince, nowTs);
            n.silent = false;
            n.silentSince = 0;
        }
        uint64 diff = hostTsSec > nowTs ? hostTsSec - nowTs : nowTs - hostTsSec;
        if (diff > n.maxSkew) emit ClockSkew(nodeId, epoch, hostTsSec, nowTs);
    }

    /// @notice PERMISSIONLESS dead-man's switch. Anyone may record that a node went dark.
    function flagSilence(bytes32 nodeId) external {
        Node storage n = nodes[nodeId];
        if (!n.exists) revert UnknownNode();
        if (n.silent) revert AlreadySilent();
        uint64 deadline = n.lastSeen + n.maxSilence;
        if (!(block.timestamp > deadline)) revert NotSilentYet(deadline, uint64(block.timestamp));
        n.silent = true;
        n.silentSince = n.lastSeen;
        emit SilenceBreach(nodeId, n.lastSeen, uint64(block.timestamp), msg.sender);
    }

    function flagCorrelation(bytes32 nodeId, bytes32 evidenceHash, uint64 epoch, string calldata kind)
        external
        onlyWatchtower
    {
        if (!nodes[nodeId].exists) revert UnknownNode();
        emit CorrelationAlert(nodeId, epoch, evidenceHash, kind);
    }

    function submitPqSeal(bytes32 nodeId, uint64 fromEpoch, uint64 toEpoch, bytes32 sigHash) external onlySigner(nodeId) {
        if (fromEpoch > toEpoch || toEpoch > nodes[nodeId].lastEpoch) revert BadRange();
        emit PqSealed(nodeId, fromEpoch, toEpoch, sigHash);
    }

    function attest(bytes32 nodeId, uint64 epoch, bytes32 chainHash) external onlyAuditor {
        if (epochs[nodeId][epoch].chainHash != chainHash || chainHash == bytes32(0)) revert AttestMismatch();
        emit AuditorAttested(nodeId, epoch, chainHash, msg.sender);
    }

    function tripCanary(bytes32 nodeId, bytes32 canaryId) external onlySigner(nodeId) {
        emit CanaryTripped(nodeId, canaryId);
    }

    // ───────────────────────────── views ─────────────────────────────
    function getNode(bytes32 nodeId) external view returns (Node memory) {
        return nodes[nodeId];
    }

    function getEpoch(bytes32 nodeId, uint64 epoch) external view returns (Epoch memory) {
        return epochs[nodeId][epoch];
    }

    function getEpochRange(bytes32 nodeId, uint64 from, uint64 to) external view returns (Epoch[] memory out) {
        if (from > to || to - from + 1 > MAX_RANGE) revert BadRange();
        out = new Epoch[](to - from + 1);
        for (uint64 e = from; e <= to; e++) {
            out[e - from] = epochs[nodeId][e];
        }
    }

    function getNodeIds() external view returns (bytes32[] memory) {
        return nodeIds;
    }
}
