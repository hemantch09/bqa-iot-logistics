// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title LegacyRawKeyRegistry
 * @notice Baseline contract mirroring the original DPKIRegistry.sol pattern
 *         that stores full raw ML-KEM-768 (1184 B) / ML-DSA-65 (1952 B) keys
 *         directly in EVM storage. Used strictly for honest gas comparison
 *         against hash-anchored LogisticsDPKIRegistry.sol.
 */
contract LegacyRawKeyRegistry {
    enum NodeStatus { Active, Suspended, Revoked }

    struct NodeIdentity {
        bytes pqcPublicKey;
        NodeStatus status;
        uint256 epoch;
        uint256 lastUpdated;
    }

    mapping(address => NodeIdentity) public nodes;
    address public aiMonitorAddress;

    event NodeRegistered(address indexed node, bytes pqcPublicKey);
    event KeyRotated(address indexed node, bytes newPqcPublicKey, uint256 epoch);
    event NodeStatusChanged(address indexed node, NodeStatus newStatus, string reason);

    modifier onlyAIMonitor() {
        require(msg.sender == aiMonitorAddress, "Unauthorized");
        _;
    }

    constructor() {
        aiMonitorAddress = msg.sender;
    }

    function registerNode(bytes memory _pqcPublicKey) external {
        require(nodes[msg.sender].epoch == 0, "Node already registered");
        nodes[msg.sender] = NodeIdentity({
            pqcPublicKey: _pqcPublicKey,
            status: NodeStatus.Active,
            epoch: 1,
            lastUpdated: block.timestamp
        });
        emit NodeRegistered(msg.sender, _pqcPublicKey);
    }

    function updatePQCKey(bytes memory _newPqcPublicKey) external {
        require(nodes[msg.sender].status == NodeStatus.Active, "Not active");
        nodes[msg.sender].pqcPublicKey = _newPqcPublicKey;
        nodes[msg.sender].epoch += 1;
        nodes[msg.sender].lastUpdated = block.timestamp;
        emit KeyRotated(msg.sender, _newPqcPublicKey, nodes[msg.sender].epoch);
    }

    function flagAnomalyAndSuspend(address _node, string memory _reason) external onlyAIMonitor {
        require(nodes[_node].status == NodeStatus.Active, "Not active");
        nodes[_node].status = NodeStatus.Suspended;
        emit NodeStatusChanged(_node, NodeStatus.Suspended, _reason);
    }

    function rekeyAndReactivateNode(address _node, bytes memory _newPqcPublicKey) external onlyAIMonitor {
        nodes[_node].pqcPublicKey = _newPqcPublicKey;
        nodes[_node].status = NodeStatus.Active;
        nodes[_node].epoch += 1;
        nodes[_node].lastUpdated = block.timestamp;
        emit KeyRotated(_node, _newPqcPublicKey, nodes[_node].epoch);
        emit NodeStatusChanged(_node, NodeStatus.Active, "Key rotated");
    }
}
