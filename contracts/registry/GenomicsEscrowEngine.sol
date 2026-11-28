// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { SafeERC20 } from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import { GenomicNFT } from "../GenomicNFT.sol";
import { IGenomicsMetadataErrors } from "../interfaces/IGenomicsMetadataErrors.sol";

/**
 * @title GenomicsEscrowEngine
 * @author Nguyễn Trọng Khôi (MSSV: 23520783)
 * @notice Non-custodial auxiliary state machine deployed by GenomicsRegistry managing timelocked
 *         escrow deposits, access grants, pause-blackout dispute window accounting, and RSA-OAEP
 *         key capsule storage.
 * @dev Strictly controlled by its deploying GenomicsRegistry via `onlyRegistry`. Holds zero ERC-20
 *      tokens (all $GENO custody and EIP-2981 settlement stay exclusively in GenomicsRegistry) and
 *      uses zero delegatecall.
 */
contract GenomicsEscrowEngine is IGenomicsMetadataErrors {
    using SafeERC20 for IERC20;
    /// @notice Time-bounded researcher decryption license record.
    struct AccessGrant {
        bool isGranted;
        uint256 grantedAt;
        uint256 expiresAt;
    }

    /// @notice Tightly packed timelocked escrow deposit (5 storage slots: buyer+flags packed in slot 0).
    struct EscrowDeposit {
        address buyer;
        bool released;
        bool refunded;
        bool capsuleDelivered;
        address seller;
        uint256 amount;
        uint256 depositTime;
        uint256 disputeWindow;
    }

    /// @notice Active-clock grace bucket (width 300s; 8-slot ring + single-blackout tracking prevent resurrection & snaps).
    struct GraceBucket {
        uint256 bucketId;
        uint256 minPa;
        uint256 minOldTotal;
        uint256 maxA;
        uint256 lastUnpausedAt;
    }

    /// @notice Continuous >= 15m blackout chain anchor (address(0) = global bounded chain; owner = seller chain).
    struct OwnerChain {
        uint256 originA;
        uint256 originOther;
        uint256 originAt;
        uint256 endA;
    }

    /// @notice Per-(bucket, actor) pause duration & single >= 15m blackout anchor (address(0) = global; owner = seller).
    struct ActorBucket {
        uint256 paused;
        uint256 longMinA;
        uint256 originA;
        uint256 originOther;
        uint256 originAt;
    }

    /// @notice Active pause, revocation, and Active-clock 8-bucket grace ring for a dataset.
    struct PauseState {
        uint256 pausedAt;
        uint256 revokedAt;
        address statusActor;
        address revokePauser;
        uint256 revokePauseDur;
        uint256 totalPausedSeconds;
        uint256 latestBucketId;
        mapping(uint256 => GraceBucket) buckets;
        mapping(uint256 => mapping(address => ActorBucket)) actorBuckets;
        mapping(address => OwnerChain) ownerChains;
    }

    /// @notice Single-slot packed seller + global pause baselines recorded at escrow open and capsule delivery.
    struct EscrowPauseBase {
        uint128 sellerPaused;
        uint128 totalPaused;
    }

    /// @notice Maximum buyer-requested manual escrow confirmation hold extension (7 days).
    uint256 private constant MAX_MANUAL_ESCROW_EXTENSION = 7 days;
    /// @notice Maximum arbitration timeout before buyer may claim a unilateral dispute refund (30 days).
    uint256 private constant DISPUTE_ARBITRATION_TIMEOUT = 30 days;
    /// @notice Minimum human-safe post-delivery buyer inspection floor (24 hours, capped by accessDuration).
    uint256 private constant MIN_POST_DELIVERY_INSPECTION = 24 hours;
    /// @notice Bounded grace period per RSA key-rotation capsule re-delivery (15 minutes).
    uint256 private constant ROTATION_EXTENSION_GRACE = 15 minutes;
    /// @notice Maximum number of RSA key-rotation escrow window extensions per pending escrow (2 x 15m = 30m cap).
    uint8 private constant MAX_ROTATION_ESCROW_EXTENSIONS = 2;
    /// @notice Bounded finite buyer refund/dispute window when a delivered dataset is revoked or cross-owner paused.
    uint256 private constant REVOKE_REFUND_GRACE = 24 hours;

    address private immutable REGISTRY;
    GenomicNFT private immutable GENOMIC_NFT;

    /// @notice Dataset ID => researcher => active AccessGrant record.
    mapping(uint256 => mapping(address => AccessGrant)) public accessGrants;
    /// @notice Dataset ID => buyer => timelocked EscrowDeposit record.
    mapping(uint256 => mapping(address => EscrowDeposit)) public escrowDeposits;
    /// @notice Dataset ID => buyer => active dispute freeze flag.
    mapping(uint256 => mapping(address => bool)) public escrowDisputed;
    /// @notice Dataset ID => buyer => timestamp when post-delivery dispute was filed.
    mapping(uint256 => mapping(address => uint256)) public escrowDisputedAt;
    /// @notice Dataset ID => buyer => buyer-requested +7-day manual release hold preference.
    mapping(uint256 => mapping(address => bool)) public manualEscrowRelease;

    mapping(uint256 => mapping(address => string)) private _buyerCapsules;
    mapping(uint256 => mapping(address => bytes32)) private _capsuleDeliveryKeyHash;
    mapping(uint256 => mapping(address => bytes32)) private _buyerCapsuleHash;
    mapping(uint256 => mapping(address => bool)) private _capsuleDeliveredByOwner;
    mapping(uint256 => mapping(address => uint8)) private _escrowRotationExtensions;
    mapping(uint256 => mapping(address => string)) private _ownerHandoffCapsules;
    mapping(uint256 => mapping(address => bool)) private _directGrantCounted;
    mapping(uint256 => PauseState) private _pauseState;
    mapping(uint256 => mapping(address => uint256)) private _ownerPausedSeconds;
    mapping(uint256 => mapping(address => EscrowPauseBase)) private _escrowPausedBase;

    /// @notice Thrown when a caller other than the owning GenomicsRegistry invokes a mutator or restricted view.
    error NotDataOwner();
    /// @notice Thrown when an operation requires DataStatus.Active.
    error DataNotActive();
    /// @notice Thrown when a zero address is passed to rescueTokens or owner handoff.
    error InvalidRecipient();

    modifier onlyRegistry() {
        if (msg.sender != REGISTRY) revert NotDataOwner();
        _;
    }

    /**
     * @notice Bind this escrow & capsule engine permanently to its deploying GenomicsRegistry and GenomicNFT.
     * @param genomicNftAddress Address of the GenomicNFT validator contract.
     */
    constructor(address genomicNftAddress) {
        REGISTRY = msg.sender;
        GENOMIC_NFT = GenomicNFT(genomicNftAddress);
    }

    function _isEscrowPending(EscrowDeposit storage d) internal view returns (bool) {
        return d.amount > 0 && !d.released && !d.refunded;
    }

    function _isGrantActive(AccessGrant storage g) internal view returns (bool) {
        return g.isGranted && block.timestamp < g.expiresAt;
    }

    function _clearBuyerCapsule(uint256 dataId, address user) internal {
        delete _buyerCapsules[dataId][user];
        delete _capsuleDeliveryKeyHash[dataId][user];
        delete _buyerCapsuleHash[dataId][user];
        delete _capsuleDeliveredByOwner[dataId][user];
    }

    function _resetEscrowFlags(uint256 dataId, address user) internal {
        escrowDisputed[dataId][user] = false;
        escrowDisputedAt[dataId][user] = 0;
        manualEscrowRelease[dataId][user] = false;
        delete _escrowRotationExtensions[dataId][user];
    }

    function _setGrant(uint256 dataId, address user, uint256 duration) internal returns (uint256 expires) {
        expires = block.timestamp + duration;
        AccessGrant storage g = accessGrants[dataId][user];
        g.isGranted = true;
        g.grantedAt = block.timestamp;
        g.expiresAt = expires;
    }

    function _baseEscrowLockDeadline(
        EscrowDeposit storage d,
        uint256 dataId,
        address buyer
    ) internal view returns (uint256 baseDl) {
        baseDl = d.depositTime + d.disputeWindow + (manualEscrowRelease[dataId][buyer] ? MAX_MANUAL_ESCROW_EXTENSION : 0);
        if (d.capsuleDelivered) {
            uint256 grantExpiry = accessGrants[dataId][buyer].expiresAt;
            if (grantExpiry > 0 && baseDl > grantExpiry) {
                baseDl = grantExpiry;
            }
        }
    }

    function _actorLongOk(
        ActorBucket storage ab,
        uint256 grantedAt,
        EscrowPauseBase storage pb,
        uint256 maxOtherCredit,
        uint256 rawBase,
        uint256 chainedGraceA,
        bool isGlobal
    ) internal view returns (bool) {
        if (ab.longMinA == 0) return false;
        unchecked {
            if ((ab.longMinA - 1) < chainedGraceA) return true;
            if (!(ab.originAt > grantedAt)) return false;
            uint256 pbTotal = pb.totalPaused;
            if (isGlobal) return ab.originA + pbTotal < rawBase;
            uint256 pbSeller = pb.sellerPaused;
            uint256 pbOther = pbTotal > pbSeller ? pbTotal - pbSeller : 0;
            uint256 oPriorOther = ab.originOther > pbOther ? ab.originOther - pbOther : 0;
            if (oPriorOther > maxOtherCredit) oPriorOther = maxOtherCredit;
            return ab.originA + ab.originOther + pbSeller < rawBase + oPriorOther;
        }
    }

    function _applyActiveGraceBuckets(
        PauseState storage ps,
        uint256 grantedAt,
        EscrowPauseBase storage pb,
        address seller,
        uint256 sellerDelta,
        uint256 maxOtherCredit,
        uint256 rawBase,
        uint256 completedDl
    ) internal view returns (uint256) {
        uint256 remainingSeller = 0;
        uint256 chainedGraceA = 0;
        uint256 pbTotal = pb.totalPaused;
        unchecked {
            uint256 latestBid = ps.latestBucketId;
            uint256 endBid = latestBid + 1;
            uint256 startBid = latestBid > 7 ? latestBid - 7 : 0;
            for (uint256 b = startBid; b < endBid; ++b) {
                remainingSeller += ps.actorBuckets[b][seller].paused;
            }
            for (uint256 bid = startBid; bid < endBid; ++bid) {
                ActorBucket storage sb = ps.actorBuckets[bid][seller];
                uint256 laterSeller = remainingSeller;
                remainingSeller -= sb.paused;
                GraceBucket storage gb = ps.buckets[bid & 7];
                if (!(gb.lastUnpausedAt > grantedAt) || gb.bucketId != bid) continue;
                uint256 priorTotal = gb.minOldTotal > pbTotal ? gb.minOldTotal - pbTotal : 0;
                uint256 priorSeller = sellerDelta > laterSeller ? sellerDelta - laterSeller : 0;
                if (priorSeller > priorTotal) priorSeller = priorTotal;
                uint256 priorOther = priorTotal - priorSeller;
                if (priorOther > maxOtherCredit) priorOther = maxOtherCredit;
                bool ok = gb.minPa < rawBase + priorSeller + priorOther;
                for (uint256 k = (ok ? 2 : (priorOther < maxOtherCredit ? 0 : 1)); k < 2; ++k) {
                    ActorBucket storage ab = k == 0 ? ps.actorBuckets[bid][address(0)] : sb;
                    if (_actorLongOk(ab, grantedAt, pb, maxOtherCredit, rawBase, chainedGraceA, k == 0)) {
                        ok = true;
                        break;
                    }
                }
                if (ok) {
                    uint256 graceA = gb.maxA + 15 minutes;
                    if (graceA > chainedGraceA) chainedGraceA = graceA;
                    uint256 endWall = graceA + ps.totalPausedSeconds;
                    if (endWall > completedDl) completedDl = endWall;
                }
            }
        }
        return completedDl;
    }

    function _escrowDeadlines(
        uint256 dataId,
        address buyer,
        uint256 rawBase
    ) internal view returns (uint256 lockDl, uint256 completedDl) {
        EscrowDeposit storage d = escrowDeposits[dataId][buyer];
        PauseState storage ps = _pauseState[dataId];
        uint256 remOtherCredit;
        {
            EscrowPauseBase storage pb = _escrowPausedBase[dataId][buyer];
            uint256 sellerPaused = _ownerPausedSeconds[dataId][d.seller];
            uint256 sellerDelta = sellerPaused > pb.sellerPaused ? sellerPaused - pb.sellerPaused : 0;
            uint256 totalDelta = ps.totalPausedSeconds > pb.totalPaused ? ps.totalPausedSeconds - pb.totalPaused : 0;
            uint256 otherDelta = totalDelta > sellerDelta ? totalDelta - sellerDelta : 0;

            uint256 grantedAt = d.depositTime;
            if (d.capsuleDelivered) {
                AccessGrant storage g = accessGrants[dataId][buyer];
                grantedAt = g.grantedAt;
                if (g.expiresAt > 0 && rawBase > g.expiresAt) rawBase = g.expiresAt;
            }
            uint256 maxOtherCredit = rawBase > grantedAt ? rawBase - grantedAt : 0;
            uint256 creditedOther = otherDelta > maxOtherCredit ? maxOtherCredit : otherDelta;
            remOtherCredit = maxOtherCredit - creditedOther;
            completedDl = _applyActiveGraceBuckets(
                ps, grantedAt, pb, d.seller, sellerDelta, maxOtherCredit, rawBase,
                rawBase + sellerDelta + creditedOther
            );
        }
        if (ps.revokedAt > 0) {
            if (ps.revokedAt < completedDl) {
                uint256 revBase = completedDl;
                if (ps.revokePauseDur > 0) {
                    uint256 extra = ps.revokePauser == d.seller
                        ? ps.revokePauseDur
                        : (ps.revokePauseDur > remOtherCredit ? remOtherCredit : ps.revokePauseDur);
                    revBase += extra;
                }
                uint256 revokeFloor = ps.revokedAt + ps.revokePauseDur + REVOKE_REFUND_GRACE;
                return (revokeFloor > revBase ? revokeFloor : revBase, completedDl);
            }
            return (completedDl, completedDl);
        }
        if (ps.pausedAt > 0 && ps.pausedAt < completedDl) {
            return (completedDl + (block.timestamp - ps.pausedAt), completedDl);
        }
        lockDl = completedDl;
    }

    function _escrowLockDeadline(
        EscrowDeposit storage d,
        uint256 dataId,
        address buyer,
        bool includeManual
    ) internal view returns (uint256 lockDl) {
        uint256 rawBase = d.depositTime + d.disputeWindow + (includeManual && manualEscrowRelease[dataId][buyer] ? MAX_MANUAL_ESCROW_EXTENSION : 0);
        (lockDl, ) = _escrowDeadlines(dataId, buyer, rawBase);
    }

    function _clearSettledEscrow(uint256 dataId, address user) internal {
        EscrowDeposit storage existing = escrowDeposits[dataId][user];
        if (existing.amount > 0) {
            if (!existing.released && !existing.refunded) revert EscrowAlreadyActive();
            delete escrowDeposits[dataId][user];
        }
        _resetEscrowFlags(dataId, user);
        if (!_isGrantActive(accessGrants[dataId][user])) _clearBuyerCapsule(dataId, user);
    }

    function _requireActiveEscrow(uint256 dataId, address buyer) internal view returns (EscrowDeposit storage dep) {
        dep = escrowDeposits[dataId][buyer];
        if (!_isEscrowPending(dep)) revert EscrowNotActive();
    }

    function _requireDeliveredUndisputed(uint256 dataId, address buyer) internal view returns (EscrowDeposit storage dep) {
        dep = _requireActiveEscrow(dataId, buyer);
        if (!dep.capsuleDelivered) revert CapsuleNotDelivered();
        if (escrowDisputed[dataId][buyer]) revert EscrowDisputedError();
    }

    function _effectiveGrantExpiry(uint256 dataId, address user) internal view returns (uint256 exp) {
        exp = accessGrants[dataId][user].expiresAt;
        EscrowDeposit storage dep = escrowDeposits[dataId][user];
        if (_isEscrowPending(dep) && dep.capsuleDelivered) {
            uint256 lockDl = _escrowLockDeadline(dep, dataId, user, true);
            if (lockDl > exp) exp = lockDl;
        }
    }

    function _requireActiveGrant(uint256 dataId, address researcher) internal view {
        AccessGrant storage g = accessGrants[dataId][researcher];
        if (!g.isGranted) revert AccessNotGranted();
        if (!(block.timestamp < _effectiveGrantExpiry(dataId, researcher))) revert AccessExpired();
    }

    /**
     * @notice Validate purchase eligibility and open a direct non-escrow access grant.
     * @param dataId Dataset identifier.
     * @param buyer Purchasing researcher address.
     * @param duration License duration in seconds.
     * @return expires Grant expiration timestamp.
     */
    function recordDirectPurchaseGrant(
        uint256 dataId,
        address buyer,
        uint256 duration
    ) external onlyRegistry returns (uint256 expires) {
        if (_isGrantActive(accessGrants[dataId][buyer])) revert AccessAlreadyActive();
        _clearSettledEscrow(dataId, buyer);
        return _setGrant(dataId, buyer, duration);
    }

    /**
     * @notice Prepare and record a complimentary owner-issued direct access grant.
     * @param dataId Dataset identifier.
     * @param recipient Granted researcher address.
     * @param duration License duration in seconds.
     * @return expires Grant expiration timestamp.
     * @return shouldCount True if this is the first counted direct grant for an inactive recipient.
     */
    function recordComplimentaryGrant(
        uint256 dataId,
        address recipient,
        uint256 duration
    ) external onlyRegistry returns (uint256 expires, bool shouldCount) {
        bool wasActive = _isGrantActive(accessGrants[dataId][recipient]);
        bool hadValidBuyer = _hasValidBuyerGrant(dataId, recipient);
        if (!wasActive) _clearSettledEscrow(dataId, recipient);
        else if (_isEscrowPending(escrowDeposits[dataId][recipient])) revert EscrowAlreadyActive();
        shouldCount = !_directGrantCounted[dataId][recipient] && !hadValidBuyer;
        if (shouldCount) _directGrantCounted[dataId][recipient] = true;
        expires = _setGrant(dataId, recipient, duration);
    }

    /**
     * @notice Open a new timelocked escrow deposit record.
     * @param dataId Dataset identifier.
     * @param buyer Purchasing buyer address.
     * @param seller Current NFT owner address.
     * @param totalPrice Escrowed price in $GENO wei.
     * @param disputeWindow Seller delivery / buyer dispute window in seconds (`[1h, min(30d, accessDuration)]`).
     * @param accessDuration Dataset access duration in seconds.
     */
    function openEscrow(
        uint256 dataId,
        address buyer,
        address seller,
        uint256 totalPrice,
        uint256 disputeWindow,
        uint256 accessDuration
    ) external onlyRegistry {
        if (_isGrantActive(accessGrants[dataId][buyer])) revert AccessAlreadyActive();
        EscrowDeposit storage dep = escrowDeposits[dataId][buyer];
        if (_isEscrowPending(dep)) {
            if (dep.capsuleDelivered && block.timestamp < dep.depositTime + accessDuration) {
                revert AccessAlreadyActive();
            }
            revert EscrowAlreadyActive();
        }
        uint256 maxDispute = accessDuration < 30 days ? accessDuration : 30 days;
        if (disputeWindow < 1 hours || disputeWindow > maxDispute) revert InvalidDisputeWindow();

        _clearBuyerCapsule(dataId, buyer);
        delete accessGrants[dataId][buyer];

        dep.buyer = buyer;
        dep.seller = seller;
        dep.amount = totalPrice;
        dep.depositTime = block.timestamp;
        dep.disputeWindow = disputeWindow;
        dep.released = false;
        dep.refunded = false;
        dep.capsuleDelivered = false;
        _escrowPausedBase[dataId][buyer] = EscrowPauseBase({
            sellerPaused: uint128(_ownerPausedSeconds[dataId][seller]),
            totalPaused: uint128(_pauseState[dataId].totalPausedSeconds)
        });
        _resetEscrowFlags(dataId, buyer);
    }

    /**
     * @notice Toggle buyer +7-day manual release extension (enforces H-01B Active-only symmetry).
     * @param dataId Dataset identifier.
     * @param buyer Calling buyer address.
     * @param manual True to add +7d hold, false to clear while Active.
     */
    function setManualRelease(uint256 dataId, address buyer, bool manual) external onlyRegistry {
        EscrowDeposit storage dep = _requireActiveEscrow(dataId, buyer);
        if (escrowDisputed[dataId][buyer]) revert EscrowDisputedError();
        uint256 deadline = dep.capsuleDelivered
            ? _escrowLockDeadline(dep, dataId, buyer, false)
            : dep.depositTime + dep.disputeWindow;
        if (manual && !(block.timestamp < deadline)) {
            revert DisputeWindowExpired();
        }
        manualEscrowRelease[dataId][buyer] = manual;
    }

    /**
     * @notice Freeze a delivered escrow deposit under buyer dispute for governance arbitration.
     * @param dataId Dataset identifier.
     * @param buyer Disputing buyer address.
     */
    function dispute(uint256 dataId, address buyer) external onlyRegistry {
        EscrowDeposit storage dep = _requireDeliveredUndisputed(dataId, buyer);
        if (!(block.timestamp < _escrowLockDeadline(dep, dataId, buyer, true))) revert DisputeWindowExpired();
        escrowDisputed[dataId][buyer] = true;
        escrowDisputedAt[dataId][buyer] = block.timestamp;
        accessGrants[dataId][buyer].isGranted = false;
    }

    function _finalizeRelease(
        uint256 dataId,
        address buyer,
        bool isRevoked,
        uint256 accessDuration
    ) internal returns (bool settled, address seller, uint256 amount) {
        EscrowDeposit storage dep = escrowDeposits[dataId][buyer];
        if (!_isEscrowPending(dep)) return (false, address(0), 0);
        uint256 preservedExpiry = (!isRevoked && dep.capsuleDelivered) ? _effectiveGrantExpiry(dataId, buyer) : 0;
        _resetEscrowFlags(dataId, buyer);
        seller = dep.seller;
        amount = dep.amount;
        dep.released = true;
        if (!isRevoked) {
            AccessGrant storage grant = accessGrants[dataId][buyer];
            if (grant.grantedAt == 0) {
                _setGrant(dataId, buyer, accessDuration);
            } else {
                if (!grant.isGranted) grant.isGranted = true;
                if (preservedExpiry > grant.expiresAt) grant.expiresAt = preservedExpiry;
            }
        }
        settled = true;
    }

    function _finalizeRefund(uint256 dataId, address buyer) internal returns (uint256 refundAmount) {
        EscrowDeposit storage dep = escrowDeposits[dataId][buyer];
        refundAmount = dep.amount;
        dep.refunded = true;
        _resetEscrowFlags(dataId, buyer);
        _clearBuyerCapsule(dataId, buyer);
        delete accessGrants[dataId][buyer];
    }

    /**
     * @notice Buyer confirms capsule receipt and settles escrow immediately.
     * @param dataId Dataset identifier.
     * @param buyer Confirming buyer address.
     * @param isRevoked True if dataset is Revoked.
     * @param accessDuration Dataset access duration in seconds.
     * @return settled True if pending escrow transitioned to released.
     * @return seller Recorded escrow seller address.
     * @return amount Escrowed amount in $GENO wei.
     */
    function confirmAndRelease(
        uint256 dataId,
        address buyer,
        bool isRevoked,
        uint256 accessDuration
    ) external onlyRegistry returns (bool settled, address seller, uint256 amount) {
        _requireDeliveredUndisputed(dataId, buyer);
        return _finalizeRelease(dataId, buyer, isRevoked, accessDuration);
    }

    /**
     * @notice Release escrowed funds to seller after lock deadline or directly by buyer.
     * @param dataId Dataset identifier.
     * @param buyer Buyer address.
     * @param caller Transaction sender on GenomicsRegistry.
     * @param nftOwner Current ERC-721 owner address.
     * @param statusNum Current DataStatus numeric value (0=Active, 1=Paused, 2=Revoked).
     * @param accessDuration Dataset access duration in seconds.
     * @return settled True if pending escrow transitioned to released.
     * @return seller Recorded escrow seller address.
     * @return amount Escrowed amount in $GENO wei.
     */
    function release(
        uint256 dataId,
        address buyer,
        address caller,
        address nftOwner,
        uint8 statusNum,
        uint256 accessDuration
    ) external onlyRegistry returns (bool settled, address seller, uint256 amount) {
        EscrowDeposit storage dep = _requireDeliveredUndisputed(dataId, buyer);
        if (caller != buyer) {
            PauseState storage ps = _pauseState[dataId];
            (uint256 lockDl, uint256 completedDl) = _escrowDeadlines(
                dataId,
                buyer,
                _baseEscrowLockDeadline(dep, dataId, buyer)
            );
            // S1-NEW-01 Vector C + BOOST-V5-H01: Same-seller mid-window pause/revoke permanently bars release.
            if (
                statusNum == 2 &&
                ps.revokedAt > 0 &&
                ps.revokedAt < completedDl &&
                (ps.statusActor == dep.seller || ps.revokePauser == dep.seller)
            ) {
                revert DataNotActive();
            }
            // S1-NEW-01 Vector A: Never allow non-buyer release while Paused if pause began before completedDl.
            if (statusNum == 1 && ps.pausedAt > 0 && ps.pausedAt < completedDl) {
                revert DataNotActive();
            }
            if (block.timestamp < lockDl) {
                if (statusNum != 0) revert DataNotActive();
                revert DisputeWindowActive();
            }
            if (caller != dep.seller && caller != nftOwner) revert NotDataOwner();
        }
        return _finalizeRelease(dataId, buyer, statusNum == 2, accessDuration);
    }

    /**
     * @notice Validate eligibility and finalize a 100% buyer escrow refund.
     * @param dataId Dataset identifier.
     * @param buyer Claiming buyer address.
     * @param statusNum Current DataStatus numeric value (0=Active, 1=Paused, 2=Revoked).
     * @return refundAmount Refunded amount in $GENO wei.
     */
    function claimRefund(
        uint256 dataId,
        address buyer,
        uint8 statusNum
    ) external onlyRegistry returns (uint256 refundAmount) {
        EscrowDeposit storage dep = escrowDeposits[dataId][buyer];
        if (dep.amount == 0 || dep.refunded) revert EscrowNotActive();
        if (dep.released) revert CapsuleAlreadyDelivered();

        if (dep.capsuleDelivered) {
            PauseState storage ps = _pauseState[dataId];
            (, uint256 completedDl) = _escrowDeadlines(dataId, buyer, _baseEscrowLockDeadline(dep, dataId, buyer));
            if (statusNum == 2) {
                // S1-NEW-01 Vector C + BOOST-V5-H01: Same-seller mid-window pause/revoke unlocks buyer refund;
                // secondary-owner revoke blocks unilateral refund (anti-collusion F07; buyer retains disputeCapsule).
                if (
                    !(
                        ps.revokedAt > 0 &&
                        ps.revokedAt < completedDl &&
                        (ps.statusActor == dep.seller || ps.revokePauser == dep.seller)
                    )
                ) {
                    revert CapsuleAlreadyDelivered();
                }
            } else if (statusNum == 1) {
                // S1-NEW-01 Vector A: Any pause starting before completedDl that remains stuck-paused past
                // the full post-delivery inspection window unlocks buyer refund (immediate cross-owner pause reverts).
                if (ps.pausedAt == 0 || !(ps.pausedAt < completedDl)) {
                    revert CapsuleAlreadyDelivered();
                }
                _requireStuckPausedEligible(dep, dataId, buyer);
            } else {
                revert CapsuleAlreadyDelivered();
            }
        }
        if (escrowDisputed[dataId][buyer]) revert EscrowDisputedError();
        if (!dep.capsuleDelivered && statusNum == 0 && block.timestamp < dep.depositTime + dep.disputeWindow) {
            revert DisputeWindowActive();
        }
        return _finalizeRefund(dataId, buyer);
    }

    function _requireStuckPausedEligible(EscrowDeposit storage dep, uint256 dataId, address buyer) internal view {
        PauseState storage ps = _pauseState[dataId];
        uint256 base = _escrowPausedBase[dataId][buyer].totalPaused;
        uint256 baseDl = _baseEscrowLockDeadline(dep, dataId, buyer);
        uint256 grantedAt = accessGrants[dataId][buyer].grantedAt;
        // BOOST-V5-H01 (CASE_1D): Bound required cumulative pause strictly to the post-delivery inspection
        // window (baseDl - grantedAt), never inflating it by pre-delivery seller wait time!
        uint256 w = baseDl > grantedAt ? baseDl - grantedAt : dep.disputeWindow;
        uint256 curPause;
        uint256 cumPause;
        uint256 wPlusGrace;
        unchecked {
            curPause = ps.pausedAt > 0 ? block.timestamp - ps.pausedAt : 0;
            cumPause = (ps.totalPausedSeconds > base ? ps.totalPausedSeconds - base : 0) + curPause;
            wPlusGrace = w + 15 minutes;
        }
        if (
            cumPause < w ||
            block.timestamp < baseDl ||
            (curPause < 15 minutes && cumPause < wPlusGrace)
        ) {
            revert CapsuleAlreadyDelivered();
        }
    }

    /**
     * @notice Governance resolution of a disputed escrow deposit.
     * @param dataId Dataset identifier.
     * @param buyer Disputing buyer address.
     * @param refundBuyer True to refund buyer 100%, false to settle to seller.
     * @param isRevoked True if dataset is Revoked.
     * @param accessDuration Dataset access duration in seconds.
     * @return seller Recorded escrow seller address.
     * @return amount Settled or refunded amount in $GENO wei.
     */
    function resolveDispute(
        uint256 dataId,
        address buyer,
        bool refundBuyer,
        bool isRevoked,
        uint256 accessDuration
    ) external onlyRegistry returns (address seller, uint256 amount) {
        EscrowDeposit storage dep = _requireActiveEscrow(dataId, buyer);
        if (!escrowDisputed[dataId][buyer]) revert EscrowNotDisputed();
        if (refundBuyer) {
            return (dep.seller, _finalizeRefund(dataId, buyer));
        }
        (, seller, amount) = _finalizeRelease(dataId, buyer, isRevoked, accessDuration);
    }

    /**
     * @notice Unilateral buyer refund after DISPUTE_ARBITRATION_TIMEOUT (30 days) elapses on a disputed escrow.
     * @param dataId Dataset identifier.
     * @param buyer Disputing buyer address.
     * @return refundAmount Refunded amount in $GENO wei.
     */
    function claimDisputeTimeout(uint256 dataId, address buyer) external onlyRegistry returns (uint256 refundAmount) {
        _requireActiveEscrow(dataId, buyer);
        if (!escrowDisputed[dataId][buyer]) revert EscrowNotDisputed();
        if (block.timestamp < escrowDisputedAt[dataId][buyer] + DISPUTE_ARBITRATION_TIMEOUT) {
            revert DisputeArbitrationActive();
        }
        return _finalizeRefund(dataId, buyer);
    }

    function _recordUnpauseGrace(
        PauseState storage ps,
        uint256 pa,
        uint256 oldTotal,
        uint256 oldOwnerPaused,
        address pauser,
        uint256 dur
    ) internal {
        unchecked {
            uint256 a = pa > oldTotal ? pa - oldTotal : 0;
            uint256 bid = a / 300;
            bool isLong = dur > 15 minutes - 1;
            uint256 oldOther = oldTotal > oldOwnerPaused ? oldTotal - oldOwnerPaused : 0;
            for (uint256 k = 0; k < 2; ++k) {
                address who = k == 0 ? address(0) : pauser;
                OwnerChain storage c = ps.ownerChains[who];
                if (!(a < c.endA)) {
                    c.originA = a;
                    c.originOther = k == 0 ? 0 : oldOther;
                    c.originAt = block.timestamp;
                    c.endA = a + 15 minutes;
                } else if (isLong) {
                    uint256 nextEnd = a + 15 minutes;
                    if (nextEnd > c.endA) c.endA = nextEnd;
                }
                ActorBucket storage ab = ps.actorBuckets[bid][who];
                if (k == 1) ab.paused += dur;
                if (isLong && ab.longMinA == 0) {
                    ab.longMinA = a + 1;
                    ab.originA = c.originA;
                    ab.originOther = c.originOther;
                    ab.originAt = c.originAt;
                }
            }
            GraceBucket storage gb = ps.buckets[bid & 7];
            if (gb.lastUnpausedAt == 0 || gb.bucketId != bid) {
                gb.bucketId = bid;
                gb.minPa = pa;
                gb.minOldTotal = oldTotal;
            }
            gb.maxA = a;
            gb.lastUnpausedAt = block.timestamp;
            ps.latestBucketId = bid;
        }
    }

    /**
     * @notice Record pause-blackout and revocation timing updates when a dataset transitions Active <-> Paused/Revoked.
     * @param dataId Dataset identifier.
     * @param oldStatus Previous DataStatus numeric code.
     * @param newStatus Target DataStatus numeric code.
     * @param actor Live NFT owner address that triggered the status transition.
     */
    function onStatusTransition(uint256 dataId, uint8 oldStatus, uint8 newStatus, address actor) external onlyRegistry {
        PauseState storage ps = _pauseState[dataId];
        if (newStatus == 2) {
            uint256 effRevokeAt = block.timestamp;
            if (oldStatus == 1 && ps.pausedAt > 0) {
                uint256 pa = ps.pausedAt;
                ps.revokePauseDur = block.timestamp - pa;
                ps.revokePauser = ps.statusActor != address(0) ? ps.statusActor : actor;
                ps.pausedAt = 0;
                effRevokeAt = pa;
            }
            ps.revokedAt = effRevokeAt;
            ps.statusActor = actor;
        } else if (oldStatus == 0 && newStatus == 1) {
            ps.pausedAt = block.timestamp;
            ps.statusActor = actor;
        } else if (oldStatus == 1 && newStatus == 0) {
            uint256 pa = ps.pausedAt;
            if (pa > 0) {
                uint256 dur = block.timestamp - pa;
                address pauser = ps.statusActor != address(0) ? ps.statusActor : actor;
                uint256 oldTotal = ps.totalPausedSeconds;
                uint256 oldOwnerPaused = _ownerPausedSeconds[dataId][pauser];
                _ownerPausedSeconds[dataId][pauser] = oldOwnerPaused + dur;
                ps.totalPausedSeconds = oldTotal + dur;
                _recordUnpauseGrace(ps, pa, oldTotal, oldOwnerPaused, pauser, dur);
                ps.pausedAt = 0;
                ps.statusActor = address(0);
            }
        }
    }

    function _validateDeliveryContext(
        uint256 dataId,
        address researcher
    ) internal view returns (bool isPendingEscrow, uint256 deadline) {
        EscrowDeposit storage dep = escrowDeposits[dataId][researcher];
        if (dep.amount > 0) {
            if (dep.refunded) revert EscrowNotActive();
            if (dep.released) {
                if (!_hasValidBuyerGrant(dataId, researcher)) revert EscrowNotActive();
            } else {
                if (escrowDisputed[dataId][researcher]) revert EscrowDisputedError();
                deadline = dep.capsuleDelivered
                    ? _escrowLockDeadline(dep, dataId, researcher, true)
                    : dep.depositTime + dep.disputeWindow;
                if (!(block.timestamp < deadline)) revert DisputeWindowExpired();
                isPendingEscrow = true;
            }
        } else {
            _requireActiveGrant(dataId, researcher);
        }
    }

    function _applyEscrowDeliveryWindow(
        uint256 dataId,
        address researcher,
        uint256 deadline,
        bool sameCapsule,
        uint256 accessDuration
    ) internal {
        EscrowDeposit storage dep = escrowDeposits[dataId][researcher];
        if (!dep.capsuleDelivered) {
            // F22: Reset post-delivery pause baseline at delivery so pre-delivery pauses are not double-counted.
            _escrowPausedBase[dataId][researcher] = EscrowPauseBase({
                sellerPaused: uint128(_ownerPausedSeconds[dataId][dep.seller]),
                totalPaused: uint128(_pauseState[dataId].totalPausedSeconds)
            });
            // F06: Guarantee human-safe post-delivery inspection floor (24 hours, capped at accessDuration).
            uint256 inspectionFloor = accessDuration < MIN_POST_DELIVERY_INSPECTION
                ? accessDuration
                : MIN_POST_DELIVERY_INSPECTION;
            if (block.timestamp + inspectionFloor > deadline) {
                dep.disputeWindow = (block.timestamp - dep.depositTime) + inspectionFloor;
            }
            _setGrant(dataId, researcher, accessDuration);
            dep.capsuleDelivered = true;
        } else if (
            !sameCapsule &&
            block.timestamp + ROTATION_EXTENSION_GRACE > deadline &&
            _escrowRotationExtensions[dataId][researcher] < MAX_ROTATION_ESCROW_EXTENSIONS
        ) {
            // F03: Cap cumulative RSA key-rotation escrow extensions to MAX_ROTATION_ESCROW_EXTENSIONS (2 x 15m = 30m).
            unchecked {
                ++_escrowRotationExtensions[dataId][researcher];
            }
            uint256 grantExpiry = accessGrants[dataId][researcher].expiresAt;
            uint256 targetDeadline = block.timestamp + ROTATION_EXTENSION_GRACE;
            if (grantExpiry > 0 && targetDeadline > grantExpiry) {
                targetDeadline = grantExpiry;
            }
            if (targetDeadline > deadline) {
                dep.disputeWindow += (targetDeadline - deadline);
            }
        }
    }

    /**
     * @notice Validate capsule, enforce buyer public key & rotation/override rules, persist capsule, and activate grant.
     * @param dataId Dataset identifier.
     * @param researcher Recipient researcher address.
     * @param capsule Serialized RSA-OAEP JSON key capsule.
     * @param accessDuration Dataset access duration in seconds.
     * @param currentKeyHash Keccak-256 hash of researcher's registered public key.
     * @param hasPublicKey True if researcher registered a non-empty public key.
     * @param allowIdempotent True when called via `emitTransformedCapsule`.
     * @param isLiveNftOwner True when called directly by the current live ERC-721 owner (may override dispatcher delivery).
     * @return newCapsuleHash Keccak-256 digest of the delivered capsule.
     */
    function deliverCapsule(
        uint256 dataId,
        address researcher,
        string calldata capsule,
        uint256 accessDuration,
        bytes32 currentKeyHash,
        bool hasPublicKey,
        bool allowIdempotent,
        bool isLiveNftOwner
    ) external onlyRegistry returns (bytes32 newCapsuleHash) {
        if (bytes(capsule).length == 0) revert EmptyCapsule();
        (bool isPendingEscrow, uint256 deadline) = _validateDeliveryContext(dataId, researcher);
        if (!GENOMIC_NFT.validateCapsule(capsule)) revert InvalidCapsuleFormat();
        // F08: Enforce buyer RSA public key registration on initial AND subsequent capsule deliveries.
        if (!hasPublicKey) revert ResearcherPublicKeyNotSet();

        newCapsuleHash = keccak256(bytes(capsule));
        bytes32 prevCapsuleHash = _buyerCapsuleHash[dataId][researcher];
        bool sameCapsule = prevCapsuleHash == newCapsuleHash;

        if (prevCapsuleHash != bytes32(0)) {
            bool idempotentEmit = sameCapsule && allowIdempotent;
            bool keyRotated = currentKeyHash != _capsuleDeliveryKeyHash[dataId][researcher];
            // F15: Live NFT owner can replace a corrupted capsule delivered by a dispatcher/worker without buyer key rotation.
            bool ownerOverrideDispatcher = isLiveNftOwner && !_capsuleDeliveredByOwner[dataId][researcher];
            if (!idempotentEmit && !keyRotated && !ownerOverrideDispatcher) {
                revert CapsuleAlreadyDelivered();
            }
        }
        if (isPendingEscrow) _applyEscrowDeliveryWindow(dataId, researcher, deadline, sameCapsule, accessDuration);
        if (!sameCapsule) {
            _capsuleDeliveredByOwner[dataId][researcher] = isLiveNftOwner;
            _capsuleDeliveryKeyHash[dataId][researcher] = currentKeyHash;
            _buyerCapsuleHash[dataId][researcher] = newCapsuleHash;
            _buyerCapsules[dataId][researcher] = capsule;
        }
    }

    /**
     * @notice Persist an RSA-OAEP DEK handoff capsule encrypted for a secondary NFT owner (F19).
     * @param dataId Dataset identifier.
     * @param nextOwner Incoming NFT owner address.
     * @param capsule Validated RSA-OAEP JSON key capsule.
     * @param hasPublicKey True if `nextOwner` has registered a non-empty RSA public key.
     * @return capsuleHash Keccak-256 digest of the stored handoff capsule.
     */
    function storeOwnerHandoffCapsule(
        uint256 dataId,
        address nextOwner,
        string calldata capsule,
        bool hasPublicKey
    ) external onlyRegistry returns (bytes32 capsuleHash) {
        if (nextOwner == address(0)) revert InvalidRecipient();
        if (bytes(capsule).length == 0) revert EmptyCapsule();
        if (!hasPublicKey) revert ResearcherPublicKeyNotSet();
        if (!GENOMIC_NFT.validateCapsule(capsule)) revert InvalidCapsuleFormat();
        capsuleHash = keccak256(bytes(capsule));
        _ownerHandoffCapsules[dataId][nextOwner] = capsule;
    }

    /**
     * @notice Read an RSA-OAEP DEK handoff capsule scoped to the live NFT owner (F19).
     * @param dataId Dataset identifier.
     * @param ownerAddr Live NFT owner address.
     * @return capsule Serialized RSA-OAEP JSON key capsule or empty string.
     */
    function getOwnerHandoffCapsule(
        uint256 dataId,
        address ownerAddr
    ) external view onlyRegistry returns (string memory capsule) {
        return _ownerHandoffCapsules[dataId][ownerAddr];
    }

    /**
     * @notice Rescue mistakenly sent ERC-20 tokens stuck on this non-custodial escrow engine (F25).
     * @param tokenAddress ERC-20 token address to rescue.
     * @param to Recipient address.
     * @param amount Token amount in wei.
     */
    function rescueTokens(address tokenAddress, address to, uint256 amount) external onlyRegistry {
        if (tokenAddress == address(0) || to == address(0)) revert InvalidRecipient();
        IERC20(tokenAddress).safeTransfer(to, amount);
    }

    /**
     * @notice Return effective pause-adjusted escrow lock deadline or 0 if no pending deposit exists.
     * @param dataId Dataset identifier.
     * @param buyer Buyer address.
     * @return deadline Effective Unix timestamp deadline, or 0.
     */
    function getEscrowLockDeadline(uint256 dataId, address buyer) external view returns (uint256 deadline) {
        EscrowDeposit storage dep = escrowDeposits[dataId][buyer];
        if (!_isEscrowPending(dep)) return 0;
        if (!dep.capsuleDelivered) return dep.depositTime + dep.disputeWindow;
        return _escrowLockDeadline(dep, dataId, buyer, true);
    }

    function _hasValidBuyerGrant(uint256 dataId, address user) internal view returns (bool valid) {
        if (escrowDisputed[dataId][user]) return false;
        EscrowDeposit storage dep = escrowDeposits[dataId][user];
        if (dep.amount > 0 && (dep.refunded || !dep.capsuleDelivered)) return false;
        AccessGrant storage g = accessGrants[dataId][user];
        return g.isGranted && block.timestamp < _effectiveGrantExpiry(dataId, user);
    }

    /**
     * @notice Check whether a buyer holds a non-disputed, delivered, unexpired license grant (onlyRegistry, INV-16).
     * @param dataId Dataset identifier.
     * @param user Buyer address.
     * @return valid True if active access is granted.
     */
    function hasValidBuyerGrant(uint256 dataId, address user) external view onlyRegistry returns (bool valid) {
        return _hasValidBuyerGrant(dataId, user);
    }

    function _requireBuyerActiveAccess(uint256 dataId, address user) internal view {
        if (escrowDisputed[dataId][user]) revert EscrowDisputedError();
        EscrowDeposit storage dep = escrowDeposits[dataId][user];
        if (dep.amount > 0 && (dep.refunded || !dep.capsuleDelivered)) revert AccessNotGranted();
        _requireActiveGrant(dataId, user);
    }

    /**
     * @notice Revert with specific access error if buyer does not hold active undisputed access (onlyRegistry, INV-16).
     * @param dataId Dataset identifier.
     * @param user Buyer address.
     */
    function requireBuyerActiveAccess(uint256 dataId, address user) external view onlyRegistry {
        _requireBuyerActiveAccess(dataId, user);
    }

    /**
     * @notice Unified capsule getter restricted strictly to GenomicsRegistry (`onlyRegistry`),
     *         enforcing INVARIANT-16 lifecycle and caller authorization symmetry so no external
     *         caller can bypass GenomicsRegistry's Active status or role checks.
     * @param dataId Dataset identifier.
     * @param user Researcher address.
     * @param mode 0 = unauthorized (empty string), 1 = buyer verified (reverts on inactive/disputed), 2 = owner/worker.
     * @return capsule Serialized RSA-OAEP JSON key capsule or empty string.
     */
    function getBuyerCapsuleByMode(
        uint256 dataId,
        address user,
        uint8 mode
    ) external view onlyRegistry returns (string memory capsule) {
        if (mode == 0) return "";
        if (mode == 1) {
            _requireBuyerActiveAccess(dataId, user);
            return _buyerCapsules[dataId][user];
        }
        return _hasValidBuyerGrant(dataId, user) ? _buyerCapsules[dataId][user] : "";
    }
}
