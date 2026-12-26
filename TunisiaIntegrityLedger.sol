// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Tunisia Integrity Ledger
/// @notice Academic prototype for transparent public procurement on Hedera.
/// @dev Bid documents stay off-chain. Only commitments and procurement metadata are stored here.
contract TunisiaIntegrityLedger {
    address public administrator;

    enum Role { None, ContractingAuthority, Supplier, Evaluator, ProcurementRegulator, Auditor }
    enum TenderStatus { Draft, Published, Closed, Evaluating, Awarded }

    struct Tender {
        uint256 id;
        string title;
        string category;
        uint256 estimatedValue;
        bytes32 criteriaHash;
        uint256 deadline;
        TenderStatus status;
        address authority;
        string winningBidId;
        uint256 awardedValue;
    }

    struct Bid {
        string bidId;
        address supplier;
        bytes32 commitment;
        bool revealed;
        string revealedPayload;
        bool evaluated;
        uint256 score;
        bool accepted;
    }

    mapping(address => Role) public roles;
    mapping(uint256 => Tender) private tenders;
    mapping(uint256 => bool) public tenderExists;
    mapping(uint256 => mapping(bytes32 => Bid)) private bids;
    mapping(uint256 => mapping(address => bool)) public supplierSubmitted;
    mapping(uint256 => uint256) public bidCount;

    event RoleAssigned(address indexed account, Role role);
    event TenderCreated(uint256 indexed tenderId, address indexed authority, string title);
    event TenderPublished(uint256 indexed tenderId, uint256 deadline);
    event BidCommitted(uint256 indexed tenderId, bytes32 indexed bidKey, address indexed supplier, bytes32 commitment);
    event TenderClosed(uint256 indexed tenderId);
    event BidRevealed(uint256 indexed tenderId, bytes32 indexed bidKey, address indexed supplier);
    event BidEvaluated(uint256 indexed tenderId, bytes32 indexed bidKey, uint256 score, bool accepted);
    event TenderAwarded(uint256 indexed tenderId, bytes32 indexed bidKey, address indexed supplier, uint256 awardedValue);

    modifier onlyAdmin() {
        require(msg.sender == administrator, "Administrator only");
        _;
    }

    modifier onlyRole(Role requiredRole) {
        require(roles[msg.sender] == requiredRole, "Not authorized for this action");
        _;
    }

    modifier existingTender(uint256 tenderId) {
        require(tenderExists[tenderId], "Tender does not exist");
        _;
    }

    constructor() {
        administrator = msg.sender;
        roles[msg.sender] = Role.ContractingAuthority;
        emit RoleAssigned(msg.sender, Role.ContractingAuthority);
    }

    /// @notice Administrator assigns a participant's role.
    function assignRole(address account, Role role) external onlyAdmin {
        require(account != address(0), "Invalid account");
        require(role != Role.None, "Cannot assign None role");
        roles[account] = role;
        emit RoleAssigned(account, role);
    }

    /// @notice Create a tender in Draft status.
    function createTender(
        uint256 tenderId,
        string calldata title,
        string calldata category,
        uint256 estimatedValue,
        bytes32 criteriaHash,
        uint256 deadline
    ) external onlyRole(Role.ContractingAuthority) {
        require(!tenderExists[tenderId], "Tender ID already exists");
        require(bytes(title).length > 0, "Title required");
        require(estimatedValue > 0, "Estimated value must be positive");
        require(deadline > block.timestamp, "Deadline must be in the future");

        tenders[tenderId] = Tender({
            id: tenderId,
            title: title,
            category: category,
            estimatedValue: estimatedValue,
            criteriaHash: criteriaHash,
            deadline: deadline,
            status: TenderStatus.Draft,
            authority: msg.sender,
            winningBidId: "",
            awardedValue: 0
        });
        tenderExists[tenderId] = true;
        emit TenderCreated(tenderId, msg.sender, title);
    }

    function publishTender(uint256 tenderId)
        external onlyRole(Role.ContractingAuthority) existingTender(tenderId)
    {
        Tender storage tender = tenders[tenderId];
        require(tender.authority == msg.sender, "Only tender authority can publish");
        require(tender.status == TenderStatus.Draft, "Tender is not a draft");
        require(block.timestamp < tender.deadline, "Deadline has passed");
        tender.status = TenderStatus.Published;
        emit TenderPublished(tenderId, tender.deadline);
    }

    /// @notice Supplier submits a commitment, not the full bid document.
    function submitBid(uint256 tenderId, string calldata bidId, bytes32 commitment)
        external onlyRole(Role.Supplier) existingTender(tenderId)
    {
        Tender storage tender = tenders[tenderId];
        require(tender.status == TenderStatus.Published, "Tender is not accepting bids");
        require(block.timestamp < tender.deadline, "Bid deadline has passed");
        require(bytes(bidId).length > 0, "Bid ID required");
        require(commitment != bytes32(0), "Commitment required");
        require(!supplierSubmitted[tenderId][msg.sender], "Supplier already submitted a bid");

        bytes32 bidKey = keccak256(bytes(bidId));
        require(bids[tenderId][bidKey].supplier == address(0), "Bid ID already exists");
        bids[tenderId][bidKey] = Bid({
            bidId: bidId,
            supplier: msg.sender,
            commitment: commitment,
            revealed: false,
            revealedPayload: "",
            evaluated: false,
            score: 0,
            accepted: false
        });
        supplierSubmitted[tenderId][msg.sender] = true;
        bidCount[tenderId]++;
        emit BidCommitted(tenderId, bidKey, msg.sender, commitment);
    }

    /// @notice Close a published tender after its deadline.
    function closeTender(uint256 tenderId) external existingTender(tenderId) {
        require(
            roles[msg.sender] == Role.ContractingAuthority || roles[msg.sender] == Role.ProcurementRegulator,
            "Authority or regulator only"
        );
        Tender storage tender = tenders[tenderId];
        require(tender.status == TenderStatus.Published, "Tender is not published");
        require(block.timestamp >= tender.deadline, "Deadline has not passed");
        tender.status = TenderStatus.Closed;
        emit TenderClosed(tenderId);
    }

    /// @notice Supplier reveals payload and salt; contract verifies the original commitment.
    function revealBid(uint256 tenderId, string calldata bidId, string calldata payload, string calldata salt)
        external onlyRole(Role.Supplier) existingTender(tenderId)
    {
        Tender storage tender = tenders[tenderId];
        require(tender.status == TenderStatus.Closed || tender.status == TenderStatus.Evaluating,
            "Tender is not closed");
        bytes32 bidKey = keccak256(bytes(bidId));
        Bid storage bid = bids[tenderId][bidKey];
        require(bid.supplier == msg.sender, "Only submitting supplier can reveal");
        require(!bid.revealed, "Bid already revealed");
        require(keccak256(abi.encodePacked(payload, ":", salt)) == bid.commitment,
            "Reveal does not match commitment");

        bid.revealed = true;
        bid.revealedPayload = payload;
        emit BidRevealed(tenderId, bidKey, msg.sender);
    }

    /// @notice Evaluator records a score and acceptance decision for a revealed bid.
    function recordEvaluation(uint256 tenderId, string calldata bidId, uint256 score, bool accepted)
        external onlyRole(Role.Evaluator) existingTender(tenderId)
    {
        Tender storage tender = tenders[tenderId];
        require(tender.status == TenderStatus.Closed || tender.status == TenderStatus.Evaluating,
            "Tender is not ready for evaluation");
        require(score <= 100, "Score must be between 0 and 100");
        bytes32 bidKey = keccak256(bytes(bidId));
        Bid storage bid = bids[tenderId][bidKey];
        require(bid.supplier != address(0), "Bid does not exist");
        require(bid.revealed, "Bid has not been revealed");
        require(!bid.evaluated, "Bid already evaluated");

        bid.evaluated = true;
        bid.score = score;
        bid.accepted = accepted;
        tender.status = TenderStatus.Evaluating;
        emit BidEvaluated(tenderId, bidKey, score, accepted);
    }

    /// @notice Authority awards the tender to an evaluated and accepted bid.
    function awardTender(uint256 tenderId, string calldata bidId, uint256 awardedValue)
        external onlyRole(Role.ContractingAuthority) existingTender(tenderId)
    {
        Tender storage tender = tenders[tenderId];
        require(tender.authority == msg.sender, "Only tender authority can award");
        require(tender.status == TenderStatus.Evaluating, "Tender is not being evaluated");
        require(awardedValue > 0, "Awarded value must be positive");
        bytes32 bidKey = keccak256(bytes(bidId));
        Bid storage bid = bids[tenderId][bidKey];
        require(bid.evaluated && bid.accepted, "Bid is not accepted");

        tender.status = TenderStatus.Awarded;
        tender.winningBidId = bidId;
        tender.awardedValue = awardedValue;
        emit TenderAwarded(tenderId, bidKey, bid.supplier, awardedValue);
    }

    /// @notice Helper for suppliers to calculate the commitment before submitting.
    function calculateCommitment(string calldata payload, string calldata salt)
        external pure returns (bytes32)
    {
        return keccak256(abi.encodePacked(payload, ":", salt));
    }

    function getTender(uint256 tenderId) external view existingTender(tenderId) returns (Tender memory) {
        return tenders[tenderId];
    }

    function getBid(uint256 tenderId, string calldata bidId)
        external view existingTender(tenderId) returns (Bid memory)
    {
        return bids[tenderId][keccak256(bytes(bidId))];
    }
}
