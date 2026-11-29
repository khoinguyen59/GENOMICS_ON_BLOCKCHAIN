# Báo Cáo Đối Chiếu Đề Bài & Kiểm Định Smart Contracts (Bài Tập 06)

> **Phạm vi:** Phần 1 — Smart Contracts, Tokenomics & Deploy (`contracts/GenomicsRegistry.sol`, `contracts/GenomicToken.sol`, `contracts/GenomicNFT.sol`, các mô-đun `contracts/registry/`, và `scripts/deploy/`)  
> **Chuẩn biên dịch:** `solc 0.8.24`, `evmVersion: "cancun"`, `viaIR: true`, `optimizer.runs: 200`  
> **Liên kết audit toàn repo:** Xem thêm [FULL_REPO_SECURITY_AND_LOGIC_AUDIT.md](../FULL_REPO_SECURITY_AND_LOGIC_AUDIT.md)

---

## 1. Bảng Đối Chiếu 1-1 Yêu Cầu Đề Bài (Tiêu Chí 1 & Tiêu Chí 4)

### 1.1. Tiêu chí 1: Xây dựng & Triển khai Hợp đồng thông minh

| Yêu cầu đề bài | Hiện thực trong mã nguồn | Vị trí chính xác | Kiểm thử xác nhận |
| :--- | :--- | :--- | :--- |
| **`registerGenomicData()`** — Đăng ký hash dữ liệu DNA kèm đặc điểm kiểu hình (CID Metadata JSON) | Đăng ký `rawDataHash`, 3 CID IPFS (`rawCid`, `summaryCid`, `metadataCid`), giá `$GENO`, thời hạn, royalty EIP-2981 và đúc `GenomicNFT`; biến thể `registerGenomicDataBundle()` neo đủ 3 hash + blind tags; biến thể Commit-Reveal chống front-running. | [GenomicsRegistry.sol](../../contracts/GenomicsRegistry.sol#L497-L532) | [RubricAndSecurityAudit.test.js](../../test/RubricAndSecurityAudit.test.js) (Nhóm 1) |
| **`grantAccess()`** — Cấp quyền truy cập cho ví nhà nghiên cứu sau khi thanh toán | Thu đủ `$GENO`, ghi nhận giấy phép có thời hạn `accessDuration`, tách dòng tiền theo EIP-2981; hàm `grantAccess(dataId, maxPrice)` bắt buộc chống trượt giá MEV; biến thể `grantAccessWithEscrow(dataId, disputeWindow, maxPrice)` giữ ký quỹ an toàn. | [GenomicsRegistry.sol](../../contracts/GenomicsRegistry.sol#L632-L673) | [RubricAndSecurityAudit.test.js](../../test/RubricAndSecurityAudit.test.js) (Nhóm 1, 3) |
| **`updateDataStatus()`** — Tạm dừng chia sẻ hoặc thu hồi quyền bất cứ lúc nào | Cho phép chủ sở hữu NFT chuyển `Active <-> Paused` và `Revoked` (thu hồi vĩnh viễn không thể khôi phục qua `ConsentPermanentlyRevoked`). | [GenomicsRegistry.sol](../../contracts/GenomicsRegistry.sol#L838-L844) | [RubricAndSecurityAudit.test.js](../../test/RubricAndSecurityAudit.test.js) (Nhóm 1) |
| **Ràng buộc 1 — Bảo mật quyền hạn** | Modifier `onlyMutableDataOwner(dataId)` kiểm tra trực tiếp `ERC721.ownerOf(tokenId)` hiện tại cho `updateDataPrice()`, `updateDataStatus()`, `grantDirectAccess()`. Người lạ hoặc chủ cũ sau chuyển nhượng bị chặn bằng `NotDataOwner()`. | [GenomicsRegistry.sol](../../contracts/GenomicsRegistry.sol#L838-L872) | [RubricAndSecurityAudit.test.js](../../test/RubricAndSecurityAudit.test.js) (Nhóm 2) |
| **Ràng buộc 2 — Kiểm tra tính hợp lệ thanh toán** | `_validatePurchase()` kiểm tra dữ liệu `Active`, chặn tự mua (`OwnerCannotBuyOwnData`), kiểm tra `maxPrice` (`PriceExceedsMax`), và `SafeERC20.safeTransferFrom` bắt buộc người mua đủ số dư & `approve` `$GENO`. | [GenomicsRegistry.sol](../../contracts/GenomicsRegistry.sol#L636-L645) | [RubricAndSecurityAudit.test.js](../../test/RubricAndSecurityAudit.test.js) (Nhóm 2) |

### 1.2. Tiêu chí 4: Tạo & Triển khai Token ERC-20 / NFT

| Yêu cầu đề bài | Hiện thực trong mã nguồn | Vị trí chính xác | Kiểm thử xác nhận |
| :--- | :--- | :--- | :--- |
| **ERC-20 (`GenomicToken` / `$GENO`)** | Token thanh toán chuẩn `ERC20` + `ERC20Burnable` + `Ownable2Step`, trần cung cứng `MAX_TOTAL_SUPPLY = 100,000,000 $GENO`, faucet có cooldown 1 giờ + khóa chống spam EIP-1153 + chế độ voucher ECDSA cho mạng công khai. | [GenomicToken.sol](../../contracts/GenomicToken.sol#L26-L282) | [RubricAndSecurityAudit.test.js](../../test/RubricAndSecurityAudit.test.js) (Nhóm 4) |
| **NFT (`GenomicNFT` / `GNFT`)** | Mỗi bộ dữ liệu tương ứng 1 NFT duy nhất (`ERC721URIStorage`), lưu trữ thông tin CID và `rawDataHash`, chỉ duy nhất `GenomicsRegistry` được đúc (`OnlyRegistry`), kiểm tra định dạng CID, tokenURI UTF-8 & JSON capsule UTF-8 (`validateCapsule`). | [GenomicNFT.sol](../../contracts/GenomicNFT.sol#L178-L421), [validateCapsule](../../contracts/GenomicNFT.sol#L743-L785) | [RubricAndSecurityAudit.test.js](../../test/RubricAndSecurityAudit.test.js) (Nhóm 4) |
| **Payment & EIP-2981 Royalty + Reuse 5%** | `_settleRoyaltyPayment()` tự động chia doanh thu theo `royaltyInfo(tokenId, amount)` (mặc định 90% chủ sở hữu NFT hiện tại / 10% tác giả gốc). Hàm `recordStudyReuse()` thu thêm phí tái sử dụng 5% (`REUSE_FEE_BPS = 500`) kèm chống trượt giá và chống ghi nhận trùng biên lai. | [GenomicsRegistry.sol](../../contracts/GenomicsRegistry.sol#L1397-L1447) | [RubricAndSecurityAudit.test.js](../../test/RubricAndSecurityAudit.test.js) (Nhóm 4) |

---

## 2. Kiến Trúc Phân Tách Mô-Đun (Tuân Thủ Trần 24 KB EIP-170)

Ethereum giới hạn kích thước runtime bytecode mỗi hợp đồng tối đa `24,576 bytes` (EIP-170). Để tích hợp đầy đủ Registry, Commit-Reveal, Escrow, Trọng tài tranh chấp, Blind Tags và ZK Bridge mà vẫn giữ ABI thống nhất cho Frontend, `GenomicsRegistry` được thiết kế theo mô hình **Facade + 2 Child Modules** với một bất biến quan trọng: **100% tiền ký quỹ `$GENO` chỉ lưu giữ tại `GenomicsRegistry`**.

```mermaid
flowchart TD
    User["Data Owner / Researcher"] -->|"Gọi API thống nhất"| Reg["GenomicsRegistry (23,104 B)\nLưu ký 100% $GENO & EIP-1153 Lock"]
    Reg -->|"Mint & EIP-2981 royaltyInfo"| NFT["GenomicNFT (18,662 B)"]
    Reg -->|"Transfer / SafeERC20"| Token["GenomicToken $GENO (5,626 B)"]
    Reg -->|"Ủy quyền trạng thái metadata & blind tags"| Meta["GenomicsMetadataStore (11,519 B)\nonlyRegistry"]
    Reg -->|"Ủy quyền sổ cái escrow & grant"| Escrow["GenomicsEscrowEngine (12,168 B)\nonlyRegistry"]
    Meta -->|"Kiểm tra bằng chứng Groth16"| ZK["GenomicZkVerifier (21,050 B)"]
```

- **`GenomicsMetadataStore` (11,519 B):** Lưu bản ghi metadata gọn, hash tài liệu (PDF + JSON), khóa công khai nhà nghiên cứu (kiểm soát ASCII in được `0x20..0x7E` + khoảng trắng hợp lệ chống tiêm `0xff`), blind tags và cam kết commit-reveal. Mọi hàm ghi đều gắn `onlyRegistry`.
- **`GenomicsEscrowEngine` (12,168 B):** Quản lý bảng ghi ký quỹ `EscrowDeposit`, thời hạn `accessGrants`, máy trạng thái `PauseState` phẳng `O(1)` tuân thủ đặc tả đóng băng [`07_escrow_pause_state_machine_spec.md`](../specs/07_escrow_pause_state_machine_spec.md) (`E1`–`E8`, `T1`–`T3`) với `REPAUSE_COOLDOWN = 15m` (`PauseCooldownActive()`), kiểm chứng bởi fuzzer [`test/EscrowPauseInvariantFuzz.test.js`](../../test/EscrowPauseInvariantFuzz.test.js) và guard ngân sách [`scripts/audit/check_architecture_budget.py`](../../scripts/audit/check_architecture_budget.py), và kho chứa `buyerCapsules`. Hợp đồng này **không giữ bất kỳ đồng `$GENO` nào** — toàn bộ việc chuyển tiền nằm ở `GenomicsRegistry`.
- **Lợi ích:** Tổng headroom còn lại của `GenomicsRegistry` là **`1,472 bytes`** dưới ngưỡng EIP-170 và **`735 bytes`** raw initcode / **`639 bytes`** live Cancun deploy (`48,417 B` raw / `48,513 B` +96 B constructor args trên ngưỡng EIP-3860 `49,152 B`; `GenomicNFT` còn **`5,914 bytes`**, `GenomicZkVerifier` còn **`3,526 bytes`**, `GenomicsMetadataStore` còn **`13,057 bytes`**, `GenomicsEscrowEngine` còn **`12,408 bytes`**), đồng thời giảm thiểu diện tích tấn công tài chính về duy nhất một hợp đồng lưu ký.

---

## 3. Sơ Đồ Luồng Nghiệp Vụ & Bảo Mật

### 3.1. Luồng 3 Hàm Cốt Lõi & Commit-Reveal

```mermaid
flowchart LR
    A["1. registerGenomicData / Bundle\n(hoặc commit -> reveal)"] -->|"Đúc NFT + Active"| B["Dataset Active"]
    B -->|"2. grantAccess / WithEscrow\nThanh toán $GENO"| C["Cấp quyền truy cập\nhoặc Mở Escrow"]
    B -->|"3. updateDataStatus(Paused)"| D["Paused\n(Chặn mua & tải capsule)"]
    D -->|"updateDataStatus(Active)"| B
    B -->|"updateDataStatus(Revoked)"| E["Revoked\n(Thu hồi vĩnh viễn)"]
    D -->|"updateDataStatus(Revoked)"| E
```

### 3.2. Máy Trạng Thái Ký Quỹ Escrow & Trọng Tài Tranh Chấp

```mermaid
stateDiagram-v2
    [*] --> Deposited: "grantAccessWithEscrow()"
    Deposited --> Refunded: "claimEscrowRefund() (quá hạn chưa giao khóa)"
    Deposited --> CapsuleDelivered: "storeTransformedCapsule()"
    CapsuleDelivered --> Settled: "confirmCapsuleAndReleaseEscrow() / releaseEscrow()"
    CapsuleDelivered --> Disputed: "disputeCapsule() (trong disputeWindow)"
    Disputed --> Refunded: "resolveEscrowDispute(refundBuyer=true)"
    Disputed --> Settled: "resolveEscrowDispute(refundBuyer=false)"
    Disputed --> Refunded: "claimDisputeTimeoutRefund() (>= 30 ngày)"
```

### 3.3. Luồng Thanh Toán `$GENO`, Bản Quyền EIP-2981 & Phí Tái Sử Dụng 5%

```mermaid
sequenceDiagram
    participant B as "Researcher (Buyer)"
    participant R as "GenomicsRegistry"
    participant N as "GenomicNFT (EIP-2981)"
    participant O as "Current NFT Owner (90%)"
    participant C as "Original Creator (10%)"

    B->>R: "grantAccess(dataId, maxPrice) / confirmCapsuleAndReleaseEscrow(dataId)"
    R->>N: "royaltyInfo(tokenId, price)"
    N-->>R: "(creator, royaltyAmount = 10%)"
    R->>C: "Transfer 10% $GENO"
    R->>O: "Transfer 90% $GENO"
    Note over B,C: "Tái sử dụng nghiên cứu tiếp theo (recordStudyReuse)"
    B->>R: "recordStudyReuse(dataId, studyCommitment, maxFee)"
    R->>N: "royaltyInfo(tokenId, reuseFee = 5% price)"
    R->>C: "Transfer 10% của reuseFee (0.5%)"
    R->>O: "Transfer 90% của reuseFee (4.5%)"
```

### 3.4. Cơ Chế Chống Reentrancy 3 Lớp

```mermaid
flowchart TD
    L1["Lớp 1: EIP-1153 Transient Storage\ntload / tstore(_REENTRANCY_GUARD_SLOT) trên GenomicsRegistry"] --> L2["Lớp 2: OpenZeppelin ReentrancyGuard\ntrên GenomicNFT"]
    L2 --> L3["Lớp 3: Mẫu Checks-Effects-Interactions (CEI)\nCập nhật grant/escrow trước khi gọi SafeERC20"]
```

---

## 4. Tổng Hợp 7 Tình Huống Biên (Edge Cases) Đã Rà Soát

| # | Tình huống biên | Cơ chế xử lý trong hợp đồng | Tham chiếu kiểm chứng |
| :--- | :--- | :--- | :--- |
| **1** | Chuyển nhượng `GenomicNFT` khi hợp đồng ký quỹ (Escrow) đang mở | Escrow giải ngân cho `dep.seller` đã ghi nhận tại thời điểm ký quỹ, không trả cho người mua NFT sau này để tránh chiếm đoạt doanh thu giao dịch trước khi chuyển nhượng. | [EscrowGuarantee.test.js](../../test/adversarial/agent2/EscrowGuarantee.test.js#L113) (`A2-E03`) |
| **2** | Chuyển nhượng `GenomicNFT` làm lộ quyền worker ủy quyền cũ | Callback `resetAuthorizedWorkersForToken()` tự động tăng `workerEpoch`, vô hiệu hóa toàn bộ worker cũ với chi phí `O(1)`. | [GenomicNFT.sol](../../contracts/GenomicNFT.sol#L838-L849) |
| **3** | Phí tái sử dụng 5% (`recordStudyReuse`) với giá nhỏ hoặc bị front-run tăng giá | Ép tối thiểu `1 wei` để tránh làm tròn về `0`, kiểm tra `reuseFee <= maxFee` (`PriceExceedsMax`), và khóa `studyCommitments` chống ghi nhận trùng biên lai (`StudyReuseAlreadyRecorded`). | [GenomicsRegistry.sol](../../contracts/GenomicsRegistry.sol#L1401-L1416) |
| **4** | Faucet `$GENO` bị bot hoặc hợp đồng nhà máy gọi hàng loạt | Chặn địa chỉ có bytecode (`extcodesize == 0`), khóa EIP-1153 1 lần/tx, cooldown 1 giờ 2 chiều (`msg.sender` và `to`), giới hạn theo giờ (`50,000 $GENO`) và cho phép bật chế độ ECDSA voucher (`claimFaucetWithVoucher`). | [GenomicToken.sol](../../contracts/GenomicToken.sol#L196-L282) |
| **5** | Chủ dữ liệu đặt `royaltyBps` quá cao để chiếm toàn bộ thanh toán | `GenomicNFT` giới hạn cứng `MAX_ROYALTY_BPS = 5000` (50%), và `_settleRoyaltyPayment()` kẹp `royaltyAmount <= totalPrice` chống tràn trừ. | [GenomicsRegistry.sol](../../contracts/GenomicsRegistry.sol#L1437) |
| **6** | Trọng tài bỏ quên vụ tranh chấp Escrow (hoặc khóa quyền quản trị) | Sau `DISPUTE_ARBITRATION_TIMEOUT = 30 days` kể từ thời điểm mở tranh chấp (`escrowDisputedAt[dataId][buyer]`), người mua được tự động rút lại `100% $GENO` qua `claimDisputeTimeoutRefund()`. | [GenomicsRegistry.sol](../../contracts/GenomicsRegistry.sol#L776-L780) |
| **7** | Dữ liệu đang `Paused` hoặc bị `Revoked` vĩnh viễn | Mọi đường mua mới, giao khóa, đọc khóa, chỉnh giá đều bị chặn đối xứng (`DataNotActive`); `Revoked` khóa cứng chuyển trạng thái ngược lại qua `ConsentPermanentlyRevoked()`. | [RubricAndSecurityAudit.test.js](../../test/RubricAndSecurityAudit.test.js) (Nhóm 1) |

---

## 5. Kết Quả Kiểm Định Thực Tế Sau Hoàn Tất C1–C12 (`UNC-05`)

Tất cả công cụ dưới đây được chạy trực tiếp trên mã nguồn hiện tại sau khi hoàn tất toàn bộ các cụm sửa đổi C1–C12 (không dùng ước lượng điểm chủ quan, chỉ liệt kê số đo thực nghiệm tái lập được):

| Công cụ / Bộ kiểm thử | Lệnh thực thi | Kết quả thực tế | Trạng thái |
| :--- | :--- | :--- | :---: |
| **Solhint Linter** | `npm run lint:sol` (`--max-warnings 0`) | `0` errors, `0` warnings trên toàn bộ `contracts/**/*.sol` | **PASS** |
| **EIP-170 & EIP-3860 Size** | `python scripts/audit/check_eip170.py` | 7/7 hợp đồng đạt chuẩn (`GenomicsRegistry`: `23,104 / 24,576 B`, dư `1,472 B`, init `48,417 B` / deploy +96 B args `48,513 / 49,152 B` dư `639 B`; `GenomicNFT`: `18,662 / 24,576 B`, dư `5,914 B`; `GenomicZkVerifier`: `21,050 / 24,576 B`, dư `3,526 B`; `GenomicsMetadataStore`: `11,519 / 24,576 B`, dư `13,057 B`; `GenomicsEscrowEngine`: `12,168 / 24,576 B`, dư `12,408 B`, init `12,442 / 49,152 B`) | **PASS** |
| **Slither Static Analysis (`UNC-01`)** | `python scripts/audit/parse_slither.py docs/reports/slither_latest.json` | `0` High, `0` Medium trong toàn bộ `contracts/` sản xuất (`105` raw detectors: `84` prod `0H/0M/44L/40I`, `21` excluded mocks) | **PASS** |
| **Post-Deploy Verification** | `npx hardhat run scripts/deploy/verify_deployment.js --network localhost` | Kiểm tra node local (`chainId=31337`): `failures=0, warnings=0` (kiểm `verificationKeyHash()`, `maxBountyDuration`, `TREASURY_ADDRESS`) | **PASS** |
| **Rubric, RBAC & Cluster C2–C10 Suites** | `npx hardhat test test/RubricAndSecurityAudit.test.js test/RbacAccessControlMatrix.test.js` | `13 + 4 passing` cùng đầy đủ bộ kiểm thử chuyên biệt `ClusterC3..ClusterC10` | **PASS** |
| **Full Hardhat Test Suite (`DOC-03`)** | `npm test` | **`679 passing, 0 failing`** (`54` tệp kiểm thử: gồm `EscrowPauseInvariantFuzz.test.js`, `RbacAccessControlMatrix.test.js`, `ClusterC3..ClusterC10*.test.js`, `RemediationRegression.test.js` & `Wave1..Wave9RemediationVerification.test.js`) | **PASS** |
| **Live End-to-End `web3_demo.py` (`C11`)** | `python scripts/demo/web3_demo.py` (trên Hardhat `:8545` + Kubo PNET `:5001`) | **PASS 100%** (ký raw tx `eth-account`, kiểm SHA-256 trước giải mã cho cả 3 tạo phẩm raw VCF, PDF & Phenopacket v2, bọc khóa bằng PEM đọc từ chain, chia royalty thứ cấp `90%/10%`, Groth16 BN254 thật qua `zk_prover_cli.mjs`) | **PASS** |
| **Hồ sơ Triển khai Testnet (`SC-16`)** | [`docs/deployments/README.md`](../deployments/README.md) | Đã tách riêng quy trình & manifest mẫu Sepolia / Base Sepolia không ghi đè localhost (cần khóa ví testnet & RPC ngoài kho khi triển khai công khai) | **READY** |
