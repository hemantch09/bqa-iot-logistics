// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title LogisticsDPKIRegistry
 * @notice Crypto-agile, hash-anchored Decentralized PKI registry for
 *         Transportation & Logistics IoT networks (vehicles, RSUs,
 *         cold-chain reefers, warehouse gateways, and fleet control centers).
 *
 * Improvements over legacy DPKIRegistry.sol:
 *  1. Anchors SHA-256 hashes (bytes32) of ML-KEM and ML-DSA public keys instead
 *     of storing multi-kilobyte raw keys on-chain (dramatically lower gas).
 *  2. Tracks NIST CryptoProfile for autonomous crypto-agile escalation
 *     (Standard Cat-3 <-> Hybrid X25519+ML-KEM-768 <-> High-Assurance Cat-5).
 *  3. Enforces strict state-machine guards (Unregistered/Active/Suspended/Revoked).
 *  4. Supports permanent revocation after repeated critical compromises.
 *  5. Anchors Merkle roots of encrypted logistics telemetry batches for
 *     tamper-evident chain-of-custody auditing.
 *  6. Allows role-separated owner admin to rotate the AI monitor address.
 */
contract LogisticsDPKIRegistry {
    enum NodeStatus {
        Unregistered,
        Active,
        Suspended,
        Revoked
    }

    enum NodeRole {
        VehicleTracker,
        ColdChainSensor,
        RoadsideUnit,
        WarehouseGateway,
        FleetCenter
    }

    enum CryptoProfile {
        StandardCat3,     // ML-KEM-768 + ML-DSA-65 + AES-256-GCM
        HybridPQCat3,     // X25519+ML-KEM-768 + ML-DSA-65 + AES-256-GCM
        HighAssuranceCat5 // ML-KEM-1024 + ML-DSA-87 + AES-256-GCM
    }

    struct NodeIdentity {
        bytes32 kemKeyHash;      // SHA-256 digest of active ML-KEM public key
        bytes32 sigKeyHash;      // SHA-256 digest of active ML-DSA identity key
        NodeRole role;
        NodeStatus status;
        CryptoProfile profile;
        uint256 epoch;
        uint256 lastUpdated;
        uint8 threatCount;
    }

    struct AuditAnchor {
        bytes32 merkleRoot;
        uint256 batchSize;
        uint256 timestamp;
        address submitter;
    }

    address public admin;
    address public aiMonitorAddress;
    uint8 public immutable maxStrikes;

    mapping(address => NodeIdentity) public nodes;
    mapping(bytes32 => AuditAnchor) public auditAnchors;
    bytes32[] public auditIds;

    event AIMonitorUpdated(address indexed oldMonitor, address indexed newMonitor);
    event NodeRegistered(
        address indexed node,
        NodeRole role,
        CryptoProfile profile,
        bytes32 kemKeyHash,
        bytes32 sigKeyHash
    );
    event KeyRotated(
        address indexed node,
        bytes32 newKemKeyHash,
        bytes32 newSigKeyHash,
        CryptoProfile profile,
        uint256 epoch
    );
    event NodeStatusChanged(
        address indexed node,
        NodeStatus newStatus,
        uint8 severity,
        uint8 threatCount,
        string reason
    );
    event AuditDigestAnchored(
        bytes32 indexed batchId,
        bytes32 merkleRoot,
        uint256 batchSize,
        address indexed submitter
    );

    modifier onlyAdmin() {
        require(msg.sender == admin, "Unauthorized: Caller is not admin");
        _;
    }

    modifier onlyAIMonitor() {
        require(msg.sender == aiMonitorAddress, "Unauthorized: Caller is not AI Monitor");
        _;
    }

    constructor(address _aiMonitor, uint8 _maxStrikes) {
        require(_aiMonitor != address(0), "Invalid AI monitor address");
        require(_maxStrikes > 0, "maxStrikes must be > 0");
        admin = msg.sender;
        aiMonitorAddress = _aiMonitor;
        maxStrikes = _maxStrikes;
    }

    function setAIMonitor(address _newMonitor) external onlyAdmin {
        require(_newMonitor != address(0), "Invalid AI monitor address");
        address prev = aiMonitorAddress;
        aiMonitorAddress = _newMonitor;
        emit AIMonitorUpdated(prev, _newMonitor);
    }

    function registerNode(
        bytes32 _kemKeyHash,
        bytes32 _sigKeyHash,
        NodeRole _role,
        CryptoProfile _profile
    ) external {
        require(nodes[msg.sender].status == NodeStatus.Unregistered, "Node already registered");
        require(_kemKeyHash != bytes32(0) && _sigKeyHash != bytes32(0), "Zero key hash disallowed");

        nodes[msg.sender] = NodeIdentity({
            kemKeyHash: _kemKeyHash,
            sigKeyHash: _sigKeyHash,
            role: _role,
            status: NodeStatus.Active,
            profile: _profile,
            epoch: 1,
            lastUpdated: block.timestamp,
            threatCount: 0
        });

        emit NodeRegistered(msg.sender, _role, _profile, _kemKeyHash, _sigKeyHash);
    }

    function updatePQCKey(
        bytes32 _newKemKeyHash,
        bytes32 _newSigKeyHash,
        CryptoProfile _newProfile
    ) external {
        NodeIdentity storage node = nodes[msg.sender];
        require(node.status == NodeStatus.Active, "Node is not active");
        require(_newKemKeyHash != bytes32(0) && _newSigKeyHash != bytes32(0), "Zero key hash disallowed");

        node.kemKeyHash = _newKemKeyHash;
        node.sigKeyHash = _newSigKeyHash;
        node.profile = _newProfile;
        node.epoch += 1;
        node.lastUpdated = block.timestamp;

        emit KeyRotated(msg.sender, _newKemKeyHash, _newSigKeyHash, _newProfile, node.epoch);
    }

    function flagAnomalyAndSuspend(
        address _node,
        uint8 _severity,
        string calldata _reason
    ) external onlyAIMonitor {
        NodeIdentity storage node = nodes[_node];
        require(node.status == NodeStatus.Active, "Node is not active");

        node.threatCount += 1;
        node.lastUpdated = block.timestamp;

        if (node.threatCount >= maxStrikes) {
            node.status = NodeStatus.Revoked;
            emit NodeStatusChanged(_node, NodeStatus.Revoked, _severity, node.threatCount, "Max strikes reached: permanently revoked");
        } else {
            node.status = NodeStatus.Suspended;
            emit NodeStatusChanged(_node, NodeStatus.Suspended, _severity, node.threatCount, _reason);
        }
    }

    function rekeyAndReactivateNode(
        address _node,
        bytes32 _newKemKeyHash,
        bytes32 _newSigKeyHash,
        CryptoProfile _escalatedProfile
    ) external onlyAIMonitor {
        NodeIdentity storage node = nodes[_node];
        require(node.status == NodeStatus.Suspended, "Only suspended nodes can be reactivated");
        require(_newKemKeyHash != bytes32(0) && _newSigKeyHash != bytes32(0), "Zero key hash disallowed");

        node.kemKeyHash = _newKemKeyHash;
        node.sigKeyHash = _newSigKeyHash;
        node.profile = _escalatedProfile;
        node.status = NodeStatus.Active;
        node.epoch += 1;
        node.lastUpdated = block.timestamp;

        emit KeyRotated(_node, _newKemKeyHash, _newSigKeyHash, _escalatedProfile, node.epoch);
        emit NodeStatusChanged(_node, NodeStatus.Active, 0, node.threatCount, "Rekeyed and reactivated under crypto-agile policy");
    }

    function revokeNode(address _node, string calldata _reason) external {
        require(msg.sender == aiMonitorAddress || msg.sender == admin, "Unauthorized: admin or AI Monitor only");
        NodeIdentity storage node = nodes[_node];
        require(
            node.status == NodeStatus.Active || node.status == NodeStatus.Suspended,
            "Node cannot be revoked from current state"
        );
        node.status = NodeStatus.Revoked;
        node.lastUpdated = block.timestamp;
        emit NodeStatusChanged(_node, NodeStatus.Revoked, 255, node.threatCount, _reason);
    }

    function recordAuditDigest(
        bytes32 _batchId,
        bytes32 _merkleRoot,
        uint256 _batchSize
    ) external {
        require(
            nodes[msg.sender].status == NodeStatus.Active || msg.sender == aiMonitorAddress,
            "Unauthorized submitter"
        );
        require(auditAnchors[_batchId].timestamp == 0, "Batch ID already anchored");
        require(_merkleRoot != bytes32(0) && _batchSize > 0, "Invalid audit anchor");

        auditAnchors[_batchId] = AuditAnchor({
            merkleRoot: _merkleRoot,
            batchSize: _batchSize,
            timestamp: block.timestamp,
            submitter: msg.sender
        });
        auditIds.push(_batchId);

        emit AuditDigestAnchored(_batchId, _merkleRoot, _batchSize, msg.sender);
    }

    function verifyKeyHashes(
        address _node,
        bytes32 _kemKeyHash,
        bytes32 _sigKeyHash
    ) external view returns (bool) {
        NodeIdentity storage node = nodes[_node];
        return (
            node.status == NodeStatus.Active &&
            node.kemKeyHash == _kemKeyHash &&
            node.sigKeyHash == _sigKeyHash
        );
    }

    function getAuditCount() external view returns (uint256) {
        return auditIds.length;
    }
}
