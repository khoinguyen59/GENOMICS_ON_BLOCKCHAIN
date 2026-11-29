# GenoChain — Tờ Tóm Tắt Bảo Vệ Đồ Án 10–15 Phút (Oral Defense One-Pager)

> **Môn học:** IS355 — Công nghệ Blockchain (Khoa Hệ thống Thông tin, Trường ĐH Công nghệ Thông tin — ĐHQG-HCM)  
> **Giảng viên hướng dẫn:** ThS. Hà Lê Hoài Trung  
> **Sinh viên thực hiện:** Nguyễn Trọng Khôi (`MSSV: 23520783`)  
> **Tài liệu đối chiếu chi tiết:** [README.md](../README.md) · [Ma trận RBAC 08](specs/08_rbac_access_control_matrix.md) · [Đặc tả Ký quỹ 07](specs/07_escrow_pause_state_machine_spec.md) · [Triển khai Testnet](deployments/README.md)

---

## 1. Ba Tác Nhân Hệ Thống (3 Core Actors)

| Tác nhân | Vai trò & Quyền chủ quyền mật mã | Hợp đồng / Thành phần tương tác |
| :--- | :--- | :--- |
| **1. Chủ dữ liệu (Data Owner / Donor)** | Kéo-thả tệp `.vcf`/`.fastq`/`.fa`, mã hóa tại trình duyệt bằng `AES-256-GCM` (`GNC2` 64 KiB, `37B` AAD), đúc `GenomicNFT` (`ERC-721` + `EIP-2981`), bọc khóa cho người mua và nhận tác quyền vĩnh viễn. | `DragDropMintingStudio`, `PatientSovereignVault`, `GenomicsRegistry`, `GenomicNFT` |
| **2. Nhà nghiên cứu (Researcher / Buyer)** | Khởi tạo cặp khóa `RSA-OAEP-2048` (`extractable: false` trong `IndexedDB v2`), lọc danh mục theo đặc tính di truyền & thẻ mù, mua giấy phép qua Ký quỹ công bằng (`Escrow` mặc định), xác thực `SHA-256` bản mã trước giải mã trên RAM. | `ResearcherMarketplace`, `LicensedDatasetsView`, `GenomicToken ($GENO)`, `GenomicsRegistry` |
| **3. Quản trị & Trọng tài Giao thức (Protocol / Timelock)** | Phân xử tranh chấp trong cửa sổ `<= 30 ngày`, phê duyệt danh sách phòng xét nghiệm `approvedLabAttestors`, cấu hình khóa xác minh Groth16 (`setupVerificationKeyV2`) qua `Ownable2Step` + `GenomicTimelock`. | `AdminPortal`, `GenomicTimelock`, `GenomicZkVerifier`, `GenomicsRegistry` |

---

## 2. Ba Nghiệp Vụ Cốt Lõi & Hai Ràng Buộc Bắt Buộc Theo Rubric

### 2.1. Ba nghiệp vụ chính (100% thực thi thật trên EVM & Private IPFS)
1. **Đăng ký dữ liệu & Đúc NFT (`registerGenomicData` / `registerGenomicDataBundle` / Commit-Reveal):**
   - Neo 3 tạo phẩm IPFS tách biệt (`rawCiphertextCid`, `summaryCiphertextCid`, `metadataCid`) cùng 3 mã băm `SHA-256` bất biến (`rawDataHash`, `summaryHash`, `metadataHash`), đúc `GenomicNFT` gắn `originalCreator` hưởng tác quyền `EIP-2981` (mặc định `10%`, trần `50%`).
   - **Siêu dữ liệu 2 lớp (`GA4GH Phenopackets v2` — `PRIV-01`):** Lớp công khai (`metadataCid` / `seedMetadata.json`) chỉ chứa mô tả tệp và phân loại loài cấp cohort không nhạy cảm (`NCBITaxon:9606`, `0` trường cá thể nhạy cảm); toàn bộ nguồn gốc tổ tiên (`HANCESTRO`), kiểu hình/bệnh lý (`HP:`/`MONDO:`) và biến thể cá thể (`interpretations`/`variationDescriptor`) nằm trong phong bì lâm sàng mã hóa `AES-256-GCM` (`GENOCHAIN_ENCRYPTED_PHENOPACKET_V2`), chỉ mở khóa bằng `summaryKey` sau khi người mua hợp lệ giải mã.
2. **Cấp quyền truy cập & Thanh toán Ký quỹ (`grantAccessWithEscrow` mặc định trên UI & `grantAccess` trực tiếp):**
   - **Bọc khóa lai bất đối xứng (Hybrid Asymmetric Key Wrapping: `AES-256-GCM + RSA-OAEP-2048`):** Chủ dữ liệu (hoặc worker/dispatcher được ủy quyền) đọc khóa công khai `researcherPublicKeys(buyer)` trên chuỗi để bọc `rawKey` + `summaryKey` thành JSON Capsule (`storeTransformedCapsule`).
   - Khi hoàn tất (`confirmCapsuleAndReleaseEscrow` / `releaseEscrow`), hợp đồng tự động chia doanh thu bảo toàn tuyệt đối `sellerProceeds + royaltyAmount == totalPrice` (`0 wei` thất thoát), kể cả giao dịch thứ cấp sau chuyển nhượng NFT (`Owner 1 -> Owner 2`) và phí tái sử dụng `5%` (`recordStudyReuse`).
3. **Quản trị vòng đời chia sẻ (`updateDataStatus`: `Active <-> Paused -> Revoked`):**
   - **Tạm dừng (`Paused` — hai chiều `Active <-> Paused`):** Chặn đối xứng mọi lượt mua mới, giao khóa, đọc capsule và lượt tải từ người mua không phải chủ sở hữu trên Gateway (`403`), **giữ nguyên pin trên Private Kubo PNET và vẫn cho phép chủ NFT hiện tại (`GenomicNFT.ownerOf`) đọc lại dữ liệu của chính mình** (`deploy/genochain_gateway/authz.py:182`).
   - **Thu hồi vĩnh viễn (`Revoked` — một chiều không thể khôi phục):** Chặn tuyệt đối mọi lượt truy cập mới từ cả người mua lẫn chủ sở hữu và kích hoạt gỡ ghim chiều tiến theo GDPR Điều 17 trên Private Kubo PNET (`GdprErasureReconciler`).

### 2.2. Hai ràng buộc bảo mật bắt buộc & Ma trận 30 ngày tranh chấp
- **Ràng buộc 1 — Quyền sở hữu trực tiếp (`onlyDataOwner` / `onlyMutableDataOwner`):** Đối chiếu trực tiếp `GenomicNFT.ownerOf(tokenId) == msg.sender`; người lạ hoặc chủ cũ sau khi bán NFT gọi cập nhật giá/trạng thái/cấp quyền lập tức revert `NotDataOwner()`.
- **Ràng buộc 2 — Kiểm định thanh toán chặt (`_validatePurchase` + `SafeERC20`):** Chặn tự mua (`OwnerCannotBuyOwnData`), chặn dữ liệu không hoạt động (`DataNotActive`), chặn trượt giá (`PriceExceedsMax`), và revert nếu thiếu số dư hoặc `allowance` `$GENO`.
- **Ma trận biên thời gian trọng tài 30 ngày (`DISPUTE_ARBITRATION_TIMEOUT = 30 days` kể từ `escrowDisputedAt = T0`):**
  - `block.timestamp < T0 + 30 days`: Trọng tài phân xử qua `resolveEscrowDispute`; người mua chưa được tự rút hoàn tiền (revert `DisputeArbitrationActive()`).
  - `block.timestamp >= T0 + 30 days` (gồm đúng mốc biên `== T0 + 30 days`): Mở `claimDisputeTimeoutRefund` cho người mua rút lại `100% $GENO`; khi ký quỹ còn mở, giao dịch tất toán hợp lệ nào (`claimDisputeTimeoutRefund` hoặc `resolveEscrowDispute`) khớp lệnh trước sẽ chốt bất biến `E6: released XOR refunded`, giao dịch sau tự động revert `EscrowNotActive()` chống chi tiêu kép.

---

## 3. Bảng Tóm Tắt Phân Quyền RBAC (Chi Tiết Tại `08_rbac_access_control_matrix.md`)

| Modifier / Vai trò | Hợp đồng áp dụng | Thực thể hợp lệ | Hành vi khi chuyển nhượng NFT / Timelock |
| :--- | :--- | :--- | :--- |
| `onlyOwner` (`Ownable2Step`) | `Registry`, `Token`, `NFT`, `ZkVerifier` | Quản trị viên hoặc `GenomicTimelock` (`admin = 0x0`) | Bắt buộc 2 bước `transferOwnership` -> `acceptOwnership` |
| `onlyRegistry` | `GenomicNFT`, `MetadataStore`, `EscrowEngine` | Duy nhất `GenomicsRegistry` | Khóa cứng chống gọi trực tiếp đúc NFT hoặc sửa/đọc kho capsule |
| `onlyMutableDataOwner(dataId)` | `GenomicsRegistry` | Chủ hiện tại `GenomicNFT.ownerOf(tokenId)` | Chuyển quyền tức thì cho người nhận NFT mới |
| `onlyDataOwnerOrDispatcher(dataId)` | `GenomicsRegistry` | Chủ NFT hiện tại, `authorizedWorker` kỉ nguyên hiện hành, hoặc `capsuleDispatcher` (khi chưa opt-out) | Chuyển nhượng NFT tự động tăng `workerEpoch[dataId]` xóa sạch worker của chủ cũ (`O(1)`) |

---

## 4. Sơ Đồ Tuần Tự Đầu-Cuối (End-to-End Workflow)

```mermaid
sequenceDiagram
  autonumber
  actor D as Data Owner
  actor R as Researcher
  participant B as Browser WebCrypto + IndexedDB
  participant G as SIWE IPFS Gateway + Kubo PNET
  participant C as GenomicsRegistry + NFT + Token + ZkVerifier

  D->>B: Kéo thả VCF -> Mã hóa GNC2 AES-256-GCM + PDF đa dòng + Phenopacket 2 lớp
  B->>G: Upload 3 tạo phẩm (SIWE EIP-4361) -> nhận 3 CID
  D->>C: commitGenomicData -> revealAndRegisterGenomicDataBundle (3 SHA-256 + 3 CID + Blind Tags)
  R->>B: Tạo khóa RSA-OAEP-2048 (extractable=false) -> registerResearcherPublicKey(PEM/JWK)
  R->>C: approve($GENO) + grantAccessWithEscrow(dataId, disputeWindow, maxPrice)
  D->>C: Đọc researcherPublicKeys(R) -> Bọc khóa AES -> storeTransformedCapsule(dataId, R, capsule)
  R->>G: Tải bản mã (SIWE EIP-4361) -> Kiểm SHA-256 khớp getArtifactHashes TRƯỚC giải mã
  R->>C: confirmCapsuleAndReleaseEscrow(dataId) -> 90% Chủ NFT hiện tại + 10% Tác giả gốc EIP-2981
  D->>C: Tạo bằng chứng Groth16 BN254 (MiMC-7 366 R1CS) + Chữ ký Lab -> claimDatasetAttestedZkBounty
```

---

## 5. Công Bố Ranh Giới Tin Cậy Trung Thực (Candid Trust Model — Bảo Vệ Hỏi Đáp)

1. **Bọc khóa bất đối xứng vs. PRE & Hậu lượng tử:** Hệ thống hiện thực **Hybrid Asymmetric Key Wrapping (`AES-256-GCM + RSA-OAEP-2048`)** trên Web Crypto bản địa; mạng Threshold PRE và bọc khóa lai hậu lượng tử (`ML-KEM-768 + RSA-OAEP-2048`) nằm trong lộ trình mở rộng sản xuất.
2. **Phạm vi mạch ZK Groth16 (`INV-12`):** Mạch R1CS `366` ràng buộc chứng minh tiền ảnh `witnessSecret` qua hàm băm `91` vòng MiMC-7 và tách miền `(verifier, chainId, vkEpoch, bountyId, donor, traitId)` (không phân tích cú pháp VCF thô trong mạch). Tính xác thực sinh học dựa vào chữ ký ECDSA của phòng xét nghiệm (`approvedLabAttestors`), và giao dịch nhận thưởng liên kết công khai ví người nhận với `bountyId` / `_slotAttestors` trên chuỗi; bộ `.zkey` trong kho là lễ thiết lập cục bộ một tiến trình phục vụ học thuật/kiểm thử.
3. **Custodial Dispatcher tùy chọn & Thu hồi chiều tiến (Forward-Only):** `capsule_dispatcher.py` chỉ dùng cho dữ liệu mẫu (`demo-seed-only`, giải mã DEK theo yêu cầu rồi xóa buffer RAM, có thể opt-out theo dataset hoặc tắt về `0x0`). Thu hồi `Revoked` khóa truy cập mới và gỡ ghim trên Private Kubo PNET nhưng không thể xóa hồi tố bản sao mà người mua hợp lệ đã tải trước thời điểm thu hồi.
4. **Giới hạn thực thi tác quyền `EIP-2981` trên sàn NFT bên thứ ba (`SC-12`):** Mọi giao dịch mua giấy phép sơ cấp/thứ cấp và phí tái sử dụng `5%` đi qua `GenomicsRegistry` đều cưỡng chế tự động `EIP-2981` (`sellerProceeds + royaltyAmount == totalPrice`, định tuyến vĩnh viễn về `originalCreator`). Tuy nhiên, ở cấp chuẩn `ERC-721` thuần túy (`transferFrom` / `safeTransferFrom`), hợp đồng không thể tự biết giá thanh toán trên các sàn NFT ngoài giao thức; nếu sàn bên thứ ba không tôn trọng `royaltyInfo()`, giao dịch sang tay chứng thư `GNFT` trên sàn ngoài có thể không trích tác quyền lần chuyển nhượng đó (dù mọi doanh thu bán quyền truy cập dữ liệu kế tiếp trên `GenomicsRegistry` vẫn trả đủ `royaltyBps` cho `originalCreator`).
