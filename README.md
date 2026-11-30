<div align="center">
  <img src="assets/readme/genochain_banner.svg" alt="GenoChain — Hạ tầng Trao đổi Dữ liệu Hệ gen Phi tập trung và Xác thực Không tiết lộ trên EVM" width="100%" />

  <p>
    <img src="https://img.shields.io/badge/Solidity-0.8.24_Cancun_(viaIR)-363636?style=flat-square&logo=solidity" alt="Solidity 0.8.24 Cancun viaIR" />
    <img src="https://img.shields.io/badge/OpenZeppelin-v5.6.1-4E5EE4?style=flat-square" alt="OpenZeppelin v5.6.1" />
    <img src="https://img.shields.io/badge/Web_Crypto-AES--256--GCM_%2B_RSA--OAEP--2048-0EA5E9?style=flat-square" alt="Web Crypto AES-256-GCM và RSA-OAEP-2048" />
    <img src="https://img.shields.io/badge/Zero--Knowledge-Groth16_BN254_(snarkjs)-7C3AED?style=flat-square" alt="Groth16 BN254 snarkjs" />
    <img src="https://img.shields.io/badge/Metadata-GA4GH_Phenopackets_v2-059669?style=flat-square" alt="GA4GH Phenopackets v2" />
    <img src="https://img.shields.io/badge/React_18_%2B_Vite_8-WCAG_2.2_AA-2563EB?style=flat-square" alt="React 18 + Vite 8 WCAG 2.2 AA" />
    <img src="https://img.shields.io/badge/License-MIT-F59E0B?style=flat-square" alt="MIT License" />
  </p>

  <p>
    <a href="#tong-quan">Tổng Quan</a> ·
    <a href="#giao-dien-ux">Giao Diện &amp; UX</a> ·
    <a href="#kien-truc-workflow">Kiến Trúc &amp; Workflow</a> ·
    <a href="#dac-ta-mat-ma">Đặc Tả Mật Mã</a> ·
    <a href="#hop-dong-thong-minh">Hợp Đồng Thông Minh</a> ·
    <a href="#ipfs-va-du-lieu">IPFS &amp; Dữ Liệu Hệ Gen</a> ·
    <a href="#cong-nghe">Công Nghệ</a> ·
    <a href="#cau-truc-thu-muc">Cấu Trúc Thư Mục</a> ·
    <a href="#trien-khai">Triển Khai</a> ·
    <a href="#tai-lieu-tham-khao">Tham Khảo</a>
  </p>
</div>

---

<a id="tong-quan"></a>
## 1. Tổng Quan & Động Lực Khoa Học

Dữ liệu giải trình tự hệ gen người (`VCF`, `VCF.GZ`, `BAM`, `Crypt4GH`, `FASTA`, `FASTQ`) là tài sản sinh học mang tính định danh bất biến và nhạy cảm bậc nhất trong nghiên cứu y sinh học và di truyền quần thể. Các nền tảng tập trung truyền thống đặt ra ba điểm nghẽn mang tính cấu trúc:

1. **Rủi ro lưu ký tập trung (Custodial Risk):** Người hiến dữ liệu phải tin tưởng tuyệt đối vào máy chủ trung gian trong việc lưu giữ bản rõ và khóa giải mã, thiếu cơ chế chứng minh mật mã độc lập.
2. **Đứt gãy tính toàn vẹn khi tái sử dụng (Integrity & Attribution Gap):** Khi một bộ dữ liệu di truyền tham gia nhiều công trình phân tích thứ cấp, người sở hữu gốc khó kiểm soát trạng thái thu hồi đồng thuận và không tự động nhận được chia sẻ giá trị minh bạch.
3. **Nghịch lý tìm kiếm vs. bảo mật (Search-Privacy Tradeoff):** Nhà nghiên cứu cần sàng lọc chính xác biến thể hoặc quần thể mục tiêu trước khi chi trả, nhưng việc công khai đặc tính nhạy cảm dạng bản rõ làm lộ danh tính di truyền của chủ thể.

**GenoChain** giải quyết đồng thời ba thách thức trên bằng một kiến trúc **phi lưu ký phía máy khách (Non-Custodial Client-Side Architecture, kèm dịch vụ tùy chọn Custodial Capsule Dispatcher chỉ dành cho dữ liệu mẫu/ủy quyền)** vận hành trên máy ảo Ethereum (`Solidity 0.8.24`, mục tiêu `Cancun`, biên dịch `viaIR`), kết hợp cơ chế **Bọc Khóa Lai Bất Đối Xứng (Hybrid Asymmetric Key Wrapping: `AES-256-GCM + RSA-OAEP-2048`)**, tầng lưu trữ định địa chỉ nội dung **IPFS** (`Private SIWE Gateway -> Kubo PNET` + `Pinata Cloud API` tùy chọn hai chiều) và hệ chứng minh tiền ảnh không tiết lộ **Groth16 BN254** chạy trực tiếp trên trình duyệt:

- **Bảo mật dữ liệu đầu-cuối & Siêu dữ liệu 2 lớp (`GA4GH Phenopackets v2`):** Tệp giải trình tự văn bản và nhị phân nén (`.vcf.gz`, `.bam`, `.c4gh`) được mã hóa phân đoạn `64 KB` (`GNC2` streaming container với `37-byte AAD` ràng buộc `streamId`, mặc định tắt `allowLegacyGnc1 = false` và bắt buộc đối chiếu `expectedRawDataHash` trước khi giải mã) bằng `AES-256-GCM` qua W3C Web Crypto API ngay tại RAM trình duyệt; siêu dữ liệu tách làm **2 lớp** (lớp công khai cấp quần thể `buildPublicCohortPhenopacket` và lớp lâm sàng/kiểu hình mã hóa `AES-256-GCM` mở bằng `summaryKey`), neo bất biến bằng ba mã băm `SHA-256` độc lập lên chuỗi.
- **Ký quỹ trao đổi công bằng mặc định (`useEscrow: true`) & Trọng tài biên `30 ngày`:** Giao diện đặt chế độ Ký quỹ khóa thời gian (`grantAccessWithEscrow`) làm mặc định an toàn (kèm cảnh báo rủi ro cho mua trực tiếp `grantAccess`), giới hạn thời hạn truy cập (`<= 365 ngày`), kiểm tra cú pháp JSON chuẩn RFC 8259 cho vỏ bọc khóa (`validateCapsule`), khóa giải ngân thủ công (`<= +7 ngày`), hoàn tiền `100%` tức thì khi chủ dữ liệu tạm dừng/thu hồi trước khi giao khóa, và phân định chặt biên trọng tài `30 ngày` (`< T0 + 30d` trọng tài phân xử qua `resolveEscrowDispute`, người mua gọi rút tự động revert `DisputeArbitrationActive()`; `>= T0 + 30d` kể cả đúng mốc `== T0 + 30d` mở `claimDisputeTimeoutRefund` cho người mua rút hoàn `100%`, giao dịch tất toán hợp lệ nào khớp lệnh trước chốt `E6: released XOR refunded` và giao dịch sau revert `EscrowNotActive()` chống chi tiêu kép).
- **Hòm khóa bất đối xứng phi trích xuất (`IndexedDB` `extractable: false`) & Mật khẩu PBKDF2 bắt buộc:** Khóa riêng `RSA-OAEP-2048` không thể đọc thô qua JavaScript và khóa phiên `AES-GCM` giải bọc sang đối tượng `CryptoKey` phi trích xuất (không lưu `keyHex` lâu trên JS heap); bản sao lưu `Sovereign Key Vault v2` mặc định bắt buộc mật khẩu mạnh `>= 12` ký tự đa lớp ký tự (`PBKDF2 600,000` vòng, nhắc sao lưu ngay sau lần đúc đầu tiên) và hỗ trợ xoay vòng mã hóa lại toàn bộ tài sản bị thu hồi (`rotateRevokedDatasetEncryption`).
- **Tìm kiếm đa thẻ mù đa thiết bị & Chứng minh Groth16 BN254 (`INV-12`):** Lọc tối đa `16` thẻ băm có muối `GENOCHAIN_BLIND_TAG_V1` (phục hồi đa phiên/đa trình duyệt qua phong bì khóa mã hóa mà không lưu bản rõ vào `sessionStorage`), kết hợp mạch R1CS Groth16 `91` vòng **MiMC-7 Miyaguchi-Preneel** (`366` ràng buộc, `3` đầu vào công khai, `0` biến tự do) chạy `snarkjs` WebAssembly ngay tại trình duyệt (ghim SHA-256 `.zkey` + `verificationKeyHash()` trên chuỗi); mạch chứng minh tri thức tiền ảnh `witnessSecret` và tách miền, tính chân thực sinh học đến từ chữ ký ECDSA của phòng xét nghiệm được duyệt (`requireLabAttestation = true` mặc định, chặn nhận thưởng không gắn `rawDataHash`), đồng thời công bố rõ giao dịch nhận thưởng liên kết công khai ví người nhận với `bountyId` và `_slotAttestors` trên chuỗi.

---

<a id="giao-dien-ux"></a>
## 2. Kiến Trúc Giao Diện (UI) & Trải Nghiệm Người Dùng (UX)

Giao diện web (`React 18.3` + `Vite 8.3`) được tổ chức theo mô hình **Cổng đa vai trò hợp nhất (Unified Multi-Role Web3 Portal)** phục vụ đồng thời ba nhóm tác nhân trên cùng một không gian làm việc, hỗ trợ chuyển đổi ngữ cảnh tức thời mà không làm mất trạng thái bộ lọc hoặc khóa cục bộ.

### 2.1. Trực Quan Vận Hành Đa Vai Trò (Thực Thi Trực Tiếp Trên EVM Cục Bộ & IPFS)

<div align="center">
  <img src="assets/readme/genochain_walkthrough.gif" alt="Luồng thao tác thực tế qua Cổng Nhà Nghiên Cứu, Nhà Cung Cấp Dữ Liệu và Quản Trị Giao Thức trên GenoChain" width="92%" />
  <br />
  <sub><em>Hình 1: Chuỗi tương tác đầy đủ từ truy vấn bộ gen trên sàn giao dịch, mã hóa phân đoạn tại máy khách và đúc NFT, ký quỹ trao đổi khóa phiên, giải mã tại RAM trình duyệt đến điều phối quản trị giao thức.</em></sub>
</div>

### 2.2. Toàn Cảnh 6 Phân Hệ Giao Diện Cốt Lõi (`1440×900`)

| Sàn Giao Dịch & Bộ Lọc Sinh Học (Nhà Nghiên Cứu) | Chi Tiết Tài Sản, ZK Badge & Ký Quỹ (`Escrow`) |
| :---: | :---: |
| <img src="assets/readme/01_researcher_marketplace.png" alt="Sàn giao dịch bộ dữ liệu hệ gen và bộ lọc đa chiều" width="100%" /> | <img src="assets/readme/02_asset_escrow_modal.png" alt="Hộp thoại chi tiết tài sản hệ gen và thanh toán ký quỹ Escrow" width="100%" /> |
| *Đồng bộ danh mục phân trang ưu tiên qua `getDataItemsPaginated(offset, 100)` (giữ `getAllDataItems()` on-chain theo `INVARIANT-10`), lọc theo nhiễm sắc thể, gen, nhóm máu, mã phả hệ `HANCESTRO`, định dạng, khung giá và thẻ mù.* | *Hiển thị 3 mã băm `SHA-256`, 3 CID IPFS, trạng thái xác thực ZK trên chuỗi, tỷ lệ tác quyền `EIP-2981` và chế độ thanh toán ký quỹ.* |

| Studio Kéo-Thả Mã Hóa & Đúc `GNFT` (Nhà Cung Cấp) | Hòm Khóa Tự Chủ (`IndexedDB` `extractable: false`) |
| :---: | :---: |
| <img src="assets/readme/03_donor_minting_studio.png" alt="Studio kéo-thả tệp sinh học, kiểm toán RAM trực tiếp và đúc GNFT" width="100%" /> | <img src="assets/readme/04_sovereign_key_vault.png" alt="Hòm khóa tự chủ quản lý tài sản, worker và sao lưu mật mã" width="100%" /> |
| *Phân tích header `VCF`/`VCF.GZ`/`BAM`/`Crypt4GH`/`FASTA`/`FASTQ`, đo trực tiếp `plaintextBytesOverWire = 0`, giới hạn xem trước `10 MB`.* | *Quản lý danh mục tài sản (`Active`/`Paused`/`Revoked`), chứng minh `ZK Trait Bounty` bằng `snarkjs`, giữ bền vững thẻ mù tùy biến và hạch toán chính xác tác quyền từ log `RoyaltyPaid`.* |

| Giải Mã Tại Bộ Nhớ Đệm & Ký Quỹ Công Bằng | Bảng Điều Khiển Quản Trị & Trọng Tài Giao Thức |
| :---: | :---: |
| <img src="assets/readme/05_in_memory_decryption.png" alt="Điều khiển ký quỹ công bằng và giải mã gói bản mã tại RAM trình duyệt" width="100%" /> | <img src="assets/readme/06_admin_governance.png" alt="Bảng điều khiển quản trị tham số, trọng tài tranh chấp và quỹ thưởng ZK" width="100%" /> |
| *Đối soát 3 mã băm `SHA-256` từ IPFS Kubo, giải mã nguyên vẹn `.VCF`/`.VCF.GZ`/`.PDF`/`Phenopacket v2` trên RAM kèm nút `Xác Nhận & Giải Phóng` và `Khiếu Nại Khóa`.* | *Chuyển nhanh tài khoản vai trò cục bộ, theo dõi telemetry, bật/tắt `Commit-Reveal`, cập nhật `capsuleDispatcher` / `zkVerifier`, mở quỹ ZK và phân xử tranh chấp.* |

### 2.3. Thiết Kế Trải Nghiệm Người Dùng (UX Principles)

- **Giao diện Sáng / Tối, Song ngữ `VI`/`EN` (`818/818` khóa, `712` khóa tĩnh `t()`/`tRef.current()`, `0` khóa thiếu) & Trợ năng `WCAG 2.2 AA`:** Toàn bộ nút điều khiển tương tác đạt kích thước mục tiêu tối thiểu `>= 24×24px` (`SC 2.5.8`), đồng bộ động `<html lang>`, hiển thị trọn vẹn thanh điều hướng tiếng Việt sau khi kết nối ví ở cả 3 độ phân giải laptop/desktop chuẩn (`1280×800`, `1366×768`, `1440×900` — `0px` tràn ngang), dùng chuẩn `role="dialog"` trên `11/11` hộp thoại kèm khóa tiêu điểm (`useModalFocusTrap`), vòng tiêu điểm `:focus-visible` (`--focus-ring-color`), khóa phím tắt `/` khi đang mở modal, và đạt `0` vi phạm chặn trên `75` kịch bản offline (đã gồm 30 mốc modal 3 giai đoạn) cùng `60` kịch bản nền online (mở rộng 90 kịch bản khi chạy kèm 30 mốc modal trên EVM sống).
- **Quản trị `GenomicTimelock` theo từng hợp đồng & Hiển thị trung thực dữ liệu chuỗi:** `AdminPortal` tự động phát hiện Timelock riêng biệt (`isRegistryTimelock`, `isTokenTimelock`, `isNftTimelock`, `isZkTimelock`), tra cứu đúng `getMinDelay()` của từng địa chỉ Timelock đích (`resolveTimelockProposalTarget`), sinh calldata `schedule(...)`/`execute(...)` cho đủ `16` hàm `onlyOwner` (hỗ trợ `tokenDecimals` động); ô **Floor Price** tính chính xác giá thấp nhất trong các listing `Active` (`computeCatalogFloorPrice`), không tự gán tên tổ chức/phòng lab theo ký hiệu gene khi dataset thiếu thông tin lab (`resolveDatasetAttribution`), hiển thị trạng thái EVM trung thực (`unconfigured`/`wallet_required`/`online`/`offline`) và yêu cầu xác nhận tường minh `DevSignerConfirmModal` trước khi dùng ví phát triển cục bộ.
- **Khóa chặt CSP Production, Gỡ dữ liệu mẫu tĩnh & Chống trôi cấu hình mạng:** Trên các bản dựng mạng không phải `31337` (ví dụ `VITE_CHAIN_ID=11155111`), hệ thống loại bỏ `100%` nguồn lặp vòng (`127.0.0.0/8`, `localhost`, `[::1]`, NAT64/SIIT), tự động khóa fail-closed về `connect-src 'self';` nếu không khai báo allowlist (chỉ mở các cổng stack thực tế ở chế độ local), tự động gỡ thư mục dữ liệu mẫu tĩnh khỏi gói `dist/`, gắn `HSTS` + chống clickjacking trong `_headers`, kiểm tra khớp chính xác `chainId` (từ chối `1337` cho `31337`), đọc lại `eth_chainId` sau `wallet_addEthereumChain` và lắng nghe sự kiện EIP-1193 `disconnect`.
- **Định tuyến Private IPFS Gateway đồng nhất, Lọc XSS bảo toàn ký hiệu VCF & Đo kiểm đường truyền sống:** Thống nhất chính sách nguồn tải lên – tải xuống (`selectActiveIpfsEndpoint` & Dual-Engine 2 chiều tường minh), kiểm tra Origin chống CSRF trên proxy `/ipfs-rpc`, đo trực tiếp byte bản mã/IV/tag của chính phiên tải lên thật (`measureCiphertextWireTelemetry`), lọc XSS không làm hỏng toán tử khoa học (`MAF < 5%`) hay alen VCF (`<DEL>`/`<INS>`), và hiển thị trung thực 5 mức xác minh metadata (`verified`/`unanchored`/`unverified`/`tampered`/`ipfs_unreachable` kèm `#metadata-tamper-alert-banner` & `#ipfs-degraded-banner`).
- **Bộ nhớ thẻ mù thuần RAM + IndexedDB v2 mã hóa (`rsa-oaep-aes256gcm-v2`) & Hạch toán tác quyền chính xác theo `(dataId, creator)`:** Tuyệt đối không lưu thẻ mù/muối riêng tư hay `Pinata JWT` trong `sessionStorage`/`localStorage`; khi không nhập muối riêng, hệ thống tự sinh muối CSPRNG `256-bit` cho các đặc tính nhạy cảm (`gene`, `disease`, `trait`, `hpo`, `ancestry`, `rsid` — chỉ dùng muối công khai cho `format`/`platform`), mã hóa lưu trong `IndexedDB v2` + Két khóa V2 (`GENO-COHORT-SEARCH-KEY-v1`), dọn sạch bộ đệm giải mã tức thì khi đổi ví `A -> B`, và cộng dồn sự kiện `RoyaltyPaid` theo đúng cặp `(dataId, receiver)` để không bao giờ gán nhầm tác quyền của Tác giả gốc A cho chủ sở hữu thứ cấp B.
- **Ổn định trạng thái Web3 bất đồng bộ theo kỷ nguyên (`Connection Epoch Guard`):** `Web3Context` cố định tham chiếu callback và gắn bộ đếm kỷ nguyên đơn điệu trên mọi `await` (`connectLocalAccount`, `connectWallet`, `accountsChanged`, `getContracts`, `fetchOnChainDatasets`), triệt tiêu vòng lặp tái kết nối EIP-1193 và lỗi ghi đè `signer` cũ khi chuyển ví nhanh.
- **Ba chế độ quan sát & Khép kín vòng đời Ký quỹ:** Chuyển đổi tức thời giữa lưới thẻ (`Grid`), bảng đối chiếu (`Table`), luồng sự kiện (`Activity Feed`) và kho dữ liệu đã mua (`Licensed Datasets`); hỗ trợ phím tắt `/` và `Escape`, cảnh báo rõ sai lệch mạng RPC và đầy đủ thao tác ký quỹ cho cả ba vai trò.

---

<a id="kien-truc-workflow"></a>
## 3. Kiến Trúc Hệ Thống & Luồng Nghiệp Vụ (Workflows)

### 3.1. Kiến Trúc Phân Tầng Theo Ranh Giới Tin Cậy (Trust Boundaries)

```mermaid
flowchart LR
  subgraph Client["Thiết bị Máy khách (Trình duyệt / Web Crypto + IndexedDB + snarkjs WASM)"]
    direction TB
    UI["React 18 + Vite 8 Multi-Role Portal"]
    Stream["AES-256-GCM 64KB Streaming (GNC2/GNC1) + Khóa PDF Độc Lập 256-bit"]
    Vault["RSA-OAEP 2048 Non-Extractable Keypair (IndexedDB v2)"]
    Prover["Browser-Native Groth16 Prover (snarkjs + genomic_variant.zkey)"]
    UI --> Stream
    UI --> Vault
    UI --> Prover
  end

  subgraph OffChain["Tầng Lưu Trữ Phi Tập Trung & Tự Động Hóa (Private IPFS Gateway -> Kubo PNET / Pinata + Web3.py)"]
    direction TB
    Gateway["Private SIWE IPFS Access Gateway (deploy/ipfs_access_gateway.py -> deploy/genochain_gateway/ -> Private Kubo PNET)"]
    Kubo["Local IPFS Kubo PNET Daemon (ipfs/kubo_client.js, chỉ dev cục bộ khi chưa bật Gateway)"]
    Pinata["Pinata Cloud REST API Tùy Chọn (ipfs/pinata_client.js, volatile RAM JWT)"]
    Pheno["GA4GH Phenopackets v2 + HANCESTRO (ipfs/phenopacket_builder.js)"]
    Dispatcher["Python Web3.py Capsule Dispatcher (scripts/demo/capsule_dispatcher.py)"]
  end

  subgraph OnChain["Mạng Hợp Đồng Thông Minh (EVM Cancun, viaIR)"]
    direction TB
    Registry["GenomicsRegistry.sol (Registry, Commit-Reveal, Escrow, Blind Tags, Reuse)"]
    Token["GenomicToken.sol ($GENO ERC-20 + ERC20Burnable + Faucet Anti-Sybil)"]
    NFT["GenomicNFT.sol (GNFT ERC-721 + EIP-2981 + CID/Capsule Validator)"]
    Verifier["GenomicZkVerifier.sol (Groth16 BN254 + vkEpoch Isolation)"]
    Registry --> Token
    Registry --> NFT
    Registry --> Verifier
  end

  Stream -->|"Ưu tiên #1 fail-closed (SIWE)"| Gateway
  Stream -->|"Dev cục bộ không bật Gateway"| Kubo
  Stream -->|"Tùy chọn khi không bật Gateway"| Pinata
  Pheno -->|"metadataCid + metadataHash"| Registry
  Stream -->|"rawDataHash + summaryDataHash + CID"| Registry
  Prover -->|"Groth16 Proof (A, B, C)"| Verifier
  Dispatcher <-->|"Quét sự kiện & Estimate Gas 1.25x"| Registry
```

### 3.2. Workflow 1 — Mã Hóa Máy Khách, Đăng Ký Chống Front-Running & Giao Dịch Ký Quỹ Công Bằng

```mermaid
sequenceDiagram
  autonumber
  actor Donor as Nhà Cung Cấp Dữ Liệu
  actor Researcher as Nhà Nghiên Cứu
  actor Admin as Trọng Tài Giao Thức
  participant Browser as Trình Duyệt (Web Crypto & IndexedDB)
  participant IPFS as IPFS (Pinata / Kubo)
  participant Registry as GenomicsRegistry.sol
  participant Dispatcher as Chủ Sở Hữu / Worker / Dispatcher

  Donor->>Browser: Kéo thả tệp VCF/FASTA/FASTQ vào Minting Studio
  Browser->>Browser: Sinh khóa phiên AES-256 GNC2 64KB & khóa summaryKeyHex ngẫu nhiên 256-bit độc lập cho PDF
  Browser->>IPFS: Tải 3 tạo phẩm (Raw mã hóa, PDF mã hóa, Phenopacket JSON) -> nhận 3 CID
  alt Chế độ chống front-running Commit-Reveal được bật
    Donor->>Registry: commitGenomicData(keccak256(abi.encodePacked(rawDataHash, salt, msg.sender)))
    Donor->>Registry: revealAndRegisterGenomicDataBundle(...) ở block kế tiếp
  else Đăng ký tiêu chuẩn
    Donor->>Registry: registerGenomicDataBundle() -> đúc GNFT EIP-2981 & gắn Blind Tags
  end

  Researcher->>Browser: Tạo cặp khóa RSA-OAEP 2048 extractable=false trong IndexedDB
  Researcher->>Registry: registerResearcherPublicKey(SPKI/JWK)
  Researcher->>Registry: grantAccessWithEscrow(dataId, disputeWindow, maxPrice)

  Dispatcher->>Registry: storeTransformedCapsule(dataId, buyer, capsuleJson) [kiểm tra GenomicNFT.validateCapsule()]
  Note over Registry: Nếu giao sát hạn (dưới 24 giờ), tự động gia hạn tối thiểu 24 giờ kiểm khóa (MIN_POST_DELIVERY_INSPECTION) và cộng 15 phút chống pause-pulsing sau unpause

  alt Người mua giải mã thành công hoặc hết thời hạn tranh chấp
    Researcher->>Registry: confirmCapsuleAndReleaseEscrow(dataId) hoặc chờ releaseEscrow()
    Registry->>Registry: Giải ngân 90% Chủ sở hữu / 10% Tác giả gốc EIP-2981
  else Người mua phát hiện khóa sai trong disputeWindow
    Researcher->>Registry: disputeCapsule(dataId) [đóng băng tiền, thu hồi isGranted=false]
    Admin->>Registry: resolveEscrowDispute(dataId, buyer, refundBuyer) [xử lý an toàn cả khi Paused/Revoked]
  else Người bán không giao khóa đúng hạn hoặc dữ liệu bị tạm dừng/thu hồi trước khi giao khóa
    Researcher->>Registry: claimEscrowRefund(dataId) -> hoàn 100% $GENO
  end

  Researcher->>IPFS: Tải bản mã trực tiếp từ IPFS theo CID, đối chiếu khớp 100% SHA-256 on-chain
  Researcher->>Browser: Giải bọc khóa phiên qua IndexedDB PrivateKey & giải mã trên RAM
```

### 3.3. Workflow 2 — Tìm Kiếm Thẻ Mù & Xác Thực Cam Kết Tiền Ảnh Không Tiết Lộ (`zk-Genomics`)

```mermaid
flowchart TD
  A["Nhà Nghiên Cứu tạo truy vấn (traitKey, traitValue, datasetSalt)"] --> B["Tính cục bộ keccak256('GENOCHAIN_BLIND_TAG_V1', traitKey, traitValue, salt)"]
  B --> C{"matchesBlindTag / datasetBlindTags"}
  C -->|"Chỉ trả về true khi data.status == Active"| D["Hiển thị tập hợp bộ dữ liệu phù hợp trên Marketplace"]

  E["Nhà Tài Trợ mở quỹ createAttestedZkBounty(targetTraitId, reward, maxClaims, duration, lab)"] --> F["Khóa $GENO & kiểm tra approvedLabAttestors[lab] trên GenomicZkVerifier.sol"]
  G["Trình duyệt nạp /zk/genomic_variant.zkey & chạy snarkjs.groth16.prove (R1CS MiMC-7 366 ràng buộc)"] --> H["claimDatasetAttestedZkBounty(bountyId, a, b, c, commitment, rawDataHash, deadline, labSig)"]
  H --> I["Xác thực chữ ký ECDSA phòng lab (digest dùng 1 lần) + kiểm tra điểm G1/G2 & nhóm con G2[r]"]
  I --> J["Gọi EVM Precompiles 0x06 ecAdd, 0x07 ecMul, 0x08 ecPairing (k=4, 181,000 gas)"]
  J -->|"Hợp lệ & đúng vkEpoch hiện hành"| K["Lưu địa chỉ phòng lab vào _slotAttestors & trả thưởng $GENO"]
  K --> L["GenomicsRegistry.verifyDatasetBoundTrait(dataId, traitId) xác nhận huy hiệu ZK gắn rawDataHash (tự thu hồi tức thì nếu lab bị revoke)"]
```

---

<a id="dac-ta-mat-ma"></a>
## 4. Đặc Tả Mật Mã Học & Định Dạng Dữ Liệu

Toàn bộ hoạt động mã hóa/giải mã đối xứng, bất đối xứng, quản trị khóa và chứng minh Groth16 được hiện thực trong phân hệ [`crypto/`](crypto/client_crypto.js) và [`circuits/`](circuits/genomic_variant_proof.circom):

### 4.1. Khung Truyền Tải Phân Đoạn `GNC2` (`64 KB Chunked AEAD Framing`, Tương Thích Ngược `GNC1`)

Áp dụng mô hình cắt lát phân đoạn `64 KB` (`Blob.slice`, trần bảo vệ `500 MB`) lấy cảm hứng từ **GA4GH Crypt4GH** kết hợp chuẩn **NIST SP 800-38D (AES-256-GCM)** nhằm tránh treo luồng giao diện với tệp lớn và chống cắt ngắn, đảo vị trí hoặc tráo phân đoạn:

| Phân Vùng Nhị Phân | Kích Thước | Quy Cách Đóng Gói & Ràng Buộc Xác Thực |
| :--- | :---: | :--- |
| **Header Khung `GNC2`** | `20 bytes` | Magic `0x47 0x4E 0x43 0x32` (`"GNC2"`, `4 B`; bộ giải mã hỗ trợ ngược `"GNC1"`) + Kích thước phân đoạn mặc định `65,536 B` (`uint32 BE`) + Số phân đoạn (`uint32 BE`) + Tổng kích thước bản rõ (`uint64 BE`). |
| **Phụ Phí Mỗi Phân Đoạn** | `32 bytes` | Tiền tố độ dài phân đoạn (`4 B`) + Vector khởi tạo ngẫu nhiên `IV` (`12 B` CSPRNG riêng mỗi khối) + Thẻ xác thực `GMAC` (`16 B`). |
| **Dữ Liệu Xác Thực Bổ Sung (`AAD`)** | `37 bytes` | Ràng buộc toàn diện `GNC2`: `magic (4 B) \|\| chunkSize (uint32 BE) \|\| chunkIndex (uint32 BE) \|\| chunkCount (uint32 BE) \|\| totalPlaintextSize (uint64 BE) \|\| isFinal (1 B) \|\| streamId (12 B)` (`GNC1` cũ: `16 B`; opt-in `GNC2` cũ: `25 B`). |
| **Định Dạng Khối Đơn** | `>= 28 bytes` | Dùng cho tệp nhỏ hoặc siêu dữ liệu theo bố cục `IV [12 bytes] \|\| Ciphertext \|\| GMAC [16 bytes]`. |

- **Ngân sách gọi khóa & Khóa PDF độc lập:** Giới hạn $2^{32}$ lần gọi mỗi khóa `AES-256-GCM` (NIST SP 800-38D §8.2.2); báo cáo `ISO 32000 / PDF-1.4` (`crypto/reporting/pdf_generator.js`) mã hóa bằng khóa `summaryKeyHex` ngẫu nhiên 256-bit độc lập bọc trong RSA-OAEP Key Capsule (giữ dự phòng tách miền cho capsule cũ); phía khách luôn đối chiếu khớp `SHA-256` của toàn bộ gói nhị phân mã hóa với `rawDataHash` on-chain trước khi gọi `crypto.subtle.decrypt()`.

### 4.2. Hòm Khóa `RSA-OAEP-2048` (`IndexedDB v2`), Mạch R1CS Groth16 & Thẻ Mù

- **Hòm khóa phi trích xuất & Khôi phục đa thiết bị (`crypto/storage/key_vault.js`):** Khởi tạo cặp khóa `RSA-OAEP` `2048`-bit ($e = 65537$, `SHA-256`, `extractable: false`) trong `GenomicsKeyStoreDB v2`, hỗ trợ nạp khóa công khai cả dạng JWK lẫn SPKI PEM (`-----BEGIN PUBLIC KEY-----`); sao lưu cả capsule Chủ sở hữu lẫn capsule Nhà nghiên cứu đã mua theo định dạng `GENOCHAIN-ENCRYPTED-KEY-VAULT-v2` / `GENO-WALLET-BACKUP-v2` bằng `AES-256-GCM` dẫn xuất từ chữ ký ví `EIP-191` ràng buộc tên miền (`domain`) + muối ngẫu nhiên 16 byte (`PBKDF2-HMAC-SHA256` `100,000` vòng, tương thích ngược `v1`) hoặc mật khẩu `PBKDF2` (`600,000` vòng), tự động tái đóng gói dưới khóa công khai phi trích xuất của thiết bị đích khi khôi phục.
- **Mạch R1CS Groth16 BN254 & Chứng thực Phòng Lab (`circuits/genomic_variant_proof.circom`, `crypto/zk/groth16_prover.js`):** Mạch gồm `366` ràng buộc R1CS (`370` wire, `3` đầu vào công khai `[variantCommitment, donorTraitBind, domainHash]`, `0` biến tự do/slack) thực hiện hàm băm **91 vòng MiMC-7 ($x^7$, $\gcd(7, r-1) = 1$) cấu trúc Miyaguchi-Preneel** trên trường vô hướng BN254 `Fr`, chứng minh tri thức tiền ảnh bí mật `witnessSecret != 0` và tách miền theo `(verifierAddress, chainId, vkEpoch, bountyId, donorAddress, targetTraitId)`. Mạch **không** phân tích cú pháp DNA/VCF thô bên trong R1CS; tính chân thực sinh học của biến thể phụ thuộc vào chứng thực chữ ký ECDSA ngoài chuỗi của phòng xét nghiệm (`approvedLabAttestors`). Kịch bản [`scripts/zk/build_groth16_artifacts.mjs`](scripts/zk/build_groth16_artifacts.mjs) thực thi lễ thiết lập phát triển/học thuật một tiến trình (`snarkjs` Phase 1 `power = 9` + Phase 2 bằng CSPRNG cục bộ — **không phải** lễ thiết lập đa bên tin cậy hay public random beacon; triển khai Mainnet sản xuất cần dùng bộ Powers-of-Tau cộng đồng như Hermez/Perpetual Powers of Tau + lễ Phase 2 đa bên có drand beacon), xuất hai tệp công khai `frontend/public/zk/genomic_variant.zkey` (được ghim kiểm toàn vẹn SHA-256 khi tải trên trình duyệt) và `verification_key.json` (`IC = 4`), và được đối soát tự động bởi [`scripts/zk/verify_circom_r1cs_parity.mjs`](scripts/zk/verify_circom_r1cs_parity.mjs) trong CI. Trình duyệt tạo bằng chứng nguyên bản qua `snarkjs.groth16.prove` (`singleThread: true`, CSP `'wasm-unsafe-eval'`), hoạt động đồng nhất trên cả `vite dev` lẫn `vite preview`.
- **Chỉ mục Thẻ Mù (`MAX_BLIND_TAGS_PER_DATASET = 16`):** `keccak256(abi.encode("GENOCHAIN_BLIND_TAG_V1", traitKey, traitValue, datasetSalt))` chỉ dùng muối khám phá công khai cho `format`/`platform` và bắt buộc muối ngẫu nhiên CSPRNG `256-bit` (mã hóa `AES-256-GCM + RSA-OAEP` trong `IndexedDB v2`, chia sẻ có kiểm soát qua `GENO-COHORT-SEARCH-KEY-v1`) cho mọi đặc tính lâm sàng/di truyền nhạy cảm, chống dò từ điển trên chuỗi.

---

<a id="hop-dong-thong-minh"></a>
## 5. Đặc Tả Hợp Đồng Thông Minh & Bất Biến Bảo Mật

Bảy hợp đồng lõi & mô-đun biên dịch trên `Solidity 0.8.24` (`cancun`, `optimizer.runs: 200`, `viaIR: true`), đạt **`0` errors và `0` warnings** trên `Solhint --max-warnings 0` cùng **`0` High/Medium** trên `Slither`, kế thừa OpenZeppelin `^5.6.1` (`Ownable2Step`, `TimelockController`, `ERC20Burnable`, `ERC721URIStorage`, `ERC2981`, `SafeERC20`, `ReentrancyGuard`).

### 5.1. Số Đo Kích Thước Bytecode Thực Tế (EIP-170 — Ngưỡng `24,576 bytes` @ `optimizer.runs: 200`)

| Hợp Đồng | Tệp Nguồn | Runtime Bytecode | Initcode | Biên Dự Phòng EIP-170 | Vai Trò Kiến Trúc |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`GenomicsRegistry`** | [`contracts/GenomicsRegistry.sol`](contracts/GenomicsRegistry.sol) | `23,104 bytes` | `48,417 bytes` (`48,513 B` +96 B args) | `1,472 bytes` | Hợp đồng điều phối giữ 100% lưu ký `$GENO`, thanh toán `EIP-2981`, Commit-Reveal Bundle kèm phân biệt 3 mã băm tạo phẩm (`U-02`), điều phối Ký quỹ công bằng (`S1-NEW-01` & Waves 6–9 khóa hoàn toàn tự-revoke/`Paused -> Revoked` rút tiền với sàn ân hạn `revTs + 24h`, cưỡng chế `REPAUSE_COOLDOWN = 15m` (`PauseCooldownActive()`) khi còn escrow hoạt động, bảo toàn quyền truy cập sau tự-tạm dừng & khi xác nhận sớm `confirmCapsuleAndReleaseEscrow`, và cho phép `manualRelease(true)` khi `Paused`), trần `MAX_PRICE = 100M $GENO`, bỏ qua sự kiện trùng `updateDataStatus`, Tái sử dụng `5%`, `disableCapsuleDispatcher` (`0x0`) & `setDispatcherOptOut`, `EIP-1153` Reentrancy, `Ownable2Step` (tương thích `100%` ABI gốc và factory không tham số phụ; dự phòng EIP-3860 `735 B` raw / `639 B` deploy +96 B args). |
| **`GenomicsMetadataStore`** | [`contracts/registry/GenomicsMetadataStore.sol`](contracts/registry/GenomicsMetadataStore.sol) | `11,519 bytes` | `11,850 bytes` | `13,057 bytes` | Mô-đun lưu trữ phi lưu ký (`onlyRegistry`) quản lý danh mục lõi kèm biên kiểm tra `MAX_PRICE`/`MAX_ACCESS_DURATION`, khóa công khai nhà nghiên cứu (kiểm tra printable ASCII chặt chống byte `0xff` — `R2-C1`), kỷ nguyên worker `O(1)`, 3 mã băm tạo phẩm phân biệt đôi một (`U-02`), thẻ mù, Commit-Reveal, biên lai tái sử dụng và cầu nối `GenomicZkVerifier`. |
| **`GenomicsEscrowEngine`** | [`contracts/registry/GenomicsEscrowEngine.sol`](contracts/registry/GenomicsEscrowEngine.sol) | `12,168 bytes` | `12,442 bytes` | `12,408 bytes` | Mô-đun phi lưu ký (`onlyRegistry` cả ghi lẫn đọc capsule) vận hành `EscrowDeposit` đóng gói 5-slot và máy trạng thái tạm dừng `PauseState` phẳng `O(1)` theo đặc tả đóng băng [`07_escrow_pause_state_machine_spec.md`](docs/specs/07_escrow_pause_state_machine_spec.md) (bất biến `E1`–`E8`: `REPAUSE_COOLDOWN = 15m` khi `activeEscrowCount > 0`, GDPR `Revoked` luôn `0s`, được kiểm chứng bằng fuzzer có seed `test/EscrowPauseInvariantFuzz.test.js`), `manualEscrowRelease` (`H-01B`), van xả `30 ngày` và kho `_buyerCapsules`. |
| **`GenomicNFT`** | [`contracts/GenomicNFT.sol`](contracts/GenomicNFT.sol) | `18,662 bytes` | `19,860 bytes` | `5,914 bytes` | Chứng thư `GNFT` (`ERC-721` + `EIP-2981` trần `5000 bps`, `ReentrancyGuard`, `Ownable2Step`), `setRegistryContract` gắn khớp `genomicNFT()`, `validateCid` kèm phân biệt đôi một 3 mã băm multihash chuẩn tắc CIDv0/CIDv1 (`U-02` & `R1-L2`), `validateTokenUri` chặn XSS (`javascript:`/`data:`/`vbscript:`/`< 0x20`) & UTF-8 không hợp lệ cùng trần `MAX_TOKEN_URI_LENGTH = 2048`, và SWAR 32-byte `validateCapsule` kiểm tra UTF-8 RFC 3629 nghiêm ngặt (`R2-C1`). |
| **`GenomicZkVerifier`** | [`contracts/GenomicZkVerifier.sol`](contracts/GenomicZkVerifier.sol) | `21,050 bytes` | `22,277 bytes` | `3,526 bytes` | Quỹ thưởng `Groth16 BN254` (`ZkBounty` đóng gói 10-slot, `MIN_BOUNTY_REWARD = 10 $GENO`, `maxBountyDuration = 90 days` có thể cấu hình, `MAX_ACTIVE_BOUNTIES = 1024`, `MAX_TRAIT_DESCRIPTION_BYTES = 512`, `verificationKeyHash()` chống lệch khóa VK, `sweepExpiredBounties` dọn quỹ hết hạn cho mọi người gọi, kiểm tra UTF-8 RFC 3629 `R2-C1` & từ chối mô tả chỉ chứa khoảng trắng `B3-I1`), `requireLabAttestation` chặn nhận thưởng không gắn dataset + đa phòng lab `_slotAttestors` (`<= 8` lab/slot), `claimDatasetAttestedZkBounty`, `Ownable2Step`. |
| **`GenomicToken`** | [`contracts/GenomicToken.sol`](contracts/GenomicToken.sol) | `5,626 bytes` | `6,758 bytes` | `18,950 bytes` | Token `$GENO` (`ERC20Burnable`, `Ownable2Step`, `IGenomicTokenFaucet`), cung khởi tạo `10M`, trần cứng `MAX_TOTAL_SUPPLY = 100M`, trần faucet `50M` & `50k/h`, khóa `EIP-1153`, công tắc tắt & chế độ voucher ECDSA (`claimFaucetWithVoucher`). |
| **`GenomicTimelock`** | [`contracts/GenomicTimelock.sol`](contracts/GenomicTimelock.sol) | `5,279 bytes` | `6,533 bytes` | `19,297 bytes` | Hợp đồng quản trị trì hoãn sản xuất bọc OpenZeppelin `TimelockController`, tích hợp bàn giao `Ownable2Step` tự động qua `ENABLE_TIMELOCK=1` và [`scripts/deploy/timelock_accept_ownership.js`](scripts/deploy/timelock_accept_ownership.js). |

### 5.2. Các Cơ Chế Phòng Thủ Trọng Tâm Ở Tầng EVM

| Cơ Chế Bảo Mật | Hiện Thực Trong Hợp Đồng Thông Minh | Nguy Cơ Được Triệt Tiêu |
| :--- | :--- | :--- |
| **Fair-Exchange Escrow, Trần Thời Hạn & Trọng Tài An Toàn** | `MAX_ACCESS_DURATION = 365 days`; `manualEscrowRelease` chỉ bật trong `disputeWindow` (tối đa `+7 days`); hoàn `100%` tức thì khi `Paused`/`Revoked` trước giao khóa, chặn hoàn đơn phương sau giao khóa (`CapsuleAlreadyDelivered`) và cho phép tất toán `releaseEscrow`/`confirmCapsuleAndReleaseEscrow` công bằng; `resolveEscrowDispute` không kẹt `DataNotActive()`; với tranh chấp mở tại `T0`, trước hạn `< T0 + 30 days` người mua gọi hoàn tiền sẽ revert `DisputeArbitrationActive()`, còn từ mốc `>= T0 + 30 days` (`DISPUTE_ARBITRATION_TIMEOUT`) mở van xả `claimDisputeTimeoutRefund` chốt bất biến một chiều `E6: released XOR refunded` (giao dịch tất toán đến sau revert `EscrowNotActive()`); hỗ trợ tái phát capsule sau giải ngân cho xoay khóa RSA mà không đặt lại `expiresAt`. | Ngăn người mua rút hoàn tiền sau khi đã nhận khóa giải mã, ngăn kẹt vĩnh viễn tiền ký quỹ khi trọng tài không phản hồi hoặc tạm dừng sau giao khóa, và hỗ trợ khôi phục đa thiết bị. |
| **Kiểm Định Multihash CID & JSON RFC 8259** | `GenomicNFT.validateCid()` xác thực phạm vi Base58btc 34-byte SHA2-256 (`0x12 0x20`) cho CIDv0 và giải mã trực tiếp 6 byte đầu Base32 RFC 4648 cho CIDv1 (`ver=0x01`, `codec ∈ {0x70, 0x55, 0x71}`, `SHA2-256` 59 ký tự, `BLAKE2b-256` 62 ký tự LEB128 `0xa0 0xe4 0x02`, `SHA2-512` 110 ký tự + bit đệm `0`); `validateCapsule()` kiểm tra JSON lồng nhau chuẩn RFC 8259 với `"keyCipher"` hex chẵn `>= 512` ký tự khác `0`. | Chặn CID giả mạo header multihash / varint ở mọi độ dài và gói khóa rỗng/toàn số `0`. |
| **Worker `O(1)`, Quỹ ZK Ràng Buộc Dataset & `Ownable2Step`** | Quyền worker lưu theo kỷ nguyên `O(1)` (`workerEpoch[dataId]++`) với kiểm tra biên `DataNotFound()`; `GenomicZkVerifier` nâng `MAX_ACTIVE_BOUNTIES = 1024` kèm cắt tỉa `O(1)` theo nhà tài trợ (`<= 4`), chế độ sản xuất `requireLabAttestation` + `approvedLabAttestors`, `claimDatasetAttestedZkBounty` & `verifyDatasetBoundTrait` khóa chặt `rawDataHash` + `bountyId` + digest dùng 1 lần; toàn bộ 4 hợp đồng dùng `Ownable2Step`. | Triệt tiêu DoS bão hòa 64 slot và quỹ Sybil không xác thực, chặn gắn nhầm chứng minh ZK giữa các bộ dữ liệu khác nhau của cùng chủ sở hữu và chống chuyển nhầm quyền quản trị một bước. |
| **Chống Front-running, Đối Xứng Trạng Thái & Faucet Production** | `commitGenomicData()` + `revealAndRegisterGenomicDataBundle()` khóa muối theo `msg.sender`; `_requireValidDataId()` revert `DataNotFound()` ngoài biên; `recordStudyReuse(..., maxFee)` chống trượt giá; `GenomicToken` hỗ trợ đồng thời faucet demo (`extcodesize == 0`, khóa tạm `EIP-1153`, cooldown `1 giờ` hai chiều, trần `50,000 $GENO/giờ`) và chế độ sản xuất khóa voucher ECDSA (`setFaucetConfig`, `claimFaucetWithVoucher`) hỗ trợ ví hợp đồng thông minh. | Chặn bot mempool, rò rỉ đọc bất đối xứng, bòn rút faucet qua constructor-factory, và sẵn sàng chuyển sang cấp phát có xác thực chữ ký khi đưa lên mạng công khai. |

### 5.3. Định Giá Gas Xác Thực ZK-SNARK Theo EIP-1108 & Đo Đạc Thực Nghiệm

Phương trình kiểm tra bằng chứng Groth16 gồm $k = 4$ cặp song tuyến tính trên BN254/alt_bn128: $e(-A, B) \cdot e(\alpha, \beta) \cdot e(vk_x, \gamma) \cdot e(C, \delta) = 1$. Theo chuẩn **EIP-1108**, riêng precompile `0x08` (`ecPairing`) tiêu tốn $34{,}000 \cdot k + 45{,}000 = 181{,}000$ gas (chưa tính 3 phép `ecMul` `0x07`, 3 phép `ecAdd` `0x06`, kiểm tra nhóm con G2, quản trị `vkEpoch`/nullifier, `SafeERC20` transfer và chữ ký phòng lab). Đo đạc thực nghiệm trực tiếp trên EVM Cancun (`solc 0.8.24`, `viaIR: true`, `runs: 200`, V2 3-public-input `snarkjs` proof):
- `claimZkBounty()` (đo ở chế độ dev `requireLabAttestation == false`, không chứng thực phòng lab; ở chế độ sản xuất mặc định `requireLabAttestation == true` hàm này bị khóa, revert `LabAttestationRequired()`): **`481,574 gas`** (lần đầu cold) / **`462,015 gas`** (lần kế tiếp warm).
- `claimAttestedZkBounty()` (đo ở chế độ tương thích `requireLabAttestation == false` không gắn dataset; ở chế độ sản xuất mặc định `requireLabAttestation == true` hàm này bị từ chối với `InvalidLabAttestation()` để bắt buộc ràng buộc bộ dữ liệu): **`492,808 gas`**.
- `claimDatasetAttestedZkBounty()` (đường dẫn chuẩn sản xuất khi `requireLabAttestation == true` — chữ ký ECDSA phòng lab + ràng buộc chặt `rawDataHash` bộ dữ liệu): **`641,881 gas`**.

### 5.4. Mô Hình Đe Dọa & Ranh Giới Tin Cậy Minh Bạch (Candid Threat Model & Trust Roots)

Để tuân thủ nguyên tắc trung thực mật mã (`INV-12`, `INV-17`), GenoChain công bố rõ 4 gốc tin cậy / ranh giới kiến trúc ngoài chuỗi hoặc tùy chọn và giới hạn vật lý của giao thức:
1. **Oracle Phòng Xét Nghiệm Ngoài Chuỗi (Lab Attestation Oracle & Liên Kết Công Khai `bountyId`):** Mạch Groth16 chỉ chứng minh tri thức tiền ảnh `witnessSecret` và tách miền; tính xác thực sinh học (rằng bộ gen thực sự mang đa hình mục tiêu) dựa vào các địa chỉ phòng lab được phê duyệt (`approvedLabAttestors`) ký chứng thực ECDSA ngoài chuỗi. Ngoài ra, giao dịch nhận thưởng ZK trên chuỗi liên kết công khai địa chỉ ví người nhận với `bountyId` và `_slotAttestors` (ẩn giá trị biến thể/VCF thô, không ẩn danh tính ví tham gia quỹ thưởng).
2. **Dịch Vụ Capsule Dispatcher Lưu Ký Tùy Chọn (Optional Custodial Dispatcher):** `scripts/demo/capsule_dispatcher.py` thuộc hồ sơ `demo-seed-only` (tách riêng khóa bảo vệ tại `~/.genochain_vault_keys` với quyền `0o600` + `icacls`, dùng `OnDemandSeedVault` giải mã DEK theo yêu cầu khi giao rồi xóa sạch buffer RAM, kiểm SHA-256 toàn tệp và giải mã thử cả `raw` lẫn `summary` trước khi giao). Chủ sở hữu dữ liệu có thể từ chối theo từng bộ dữ liệu (`setDispatcherOptOut(dataId, true)`) hoặc quản trị có thể tắt hoàn toàn toàn cục về `0x0` (`disableCapsuleDispatcher()`, mặc định tắt trên bản triển khai `ENABLE_TIMELOCK=1 SKIP_SEEDING=1`). Đối với bảo mật dài hạn hậu lượng tử, lộ trình sản xuất tích hợp cơ chế bọc khóa lai `ML-KEM-768 + RSA-OAEP-2048`.
3. **Thu Hồi Quyền Chiều Tiến (Forward-Only SIWE Revocation & Giới Hạn GDPR Điều 17 / HIPAA):** Khi chủ dữ liệu gọi `updateDataStatus(dataId, Revoked)`, hợp đồng khóa vĩnh viễn quyền truy cập mới và `GdprErasureReconciler` gỡ ghim + chạy `repo/gc` trên nút **Private Kubo PNET** do giao thức vận hành. Tuy nhiên, đây là cơ chế **forward-only**: giao thức không thể thu hồi bản sao ciphertext/bản rõ hay DEK mà người mua hợp lệ đã tải và giải mã trước thời điểm thu hồi, không xóa được calldata/event lịch sử bất biến trên EVM (như `emitTransformedCapsule`), và không kiểm soát việc lưu trữ ngoài nếu người dùng tự chọn ghim lên dịch vụ công cộng bên thứ ba như Pinata Cloud. Tương tự, GenoChain chỉ cung cấp các lớp bảo vệ kỹ thuật (mã hóa AES-256-GCM, ẩn danh hóa `subjectId`), không thay thế quy trình tuân thủ pháp lý tổ chức (BAA/DPA) theo HIPAA hay GDPR.
4. **Giới Hạn Thực Thi Tác Quyền `EIP-2981` Trên Sàn NFT Bên Thứ Ba (`SC-12`):** Mọi giao dịch cấp quyền truy cập sơ cấp/thứ cấp và phí tái sử dụng `5%` đi qua `GenomicsRegistry` đều cưỡng chế tự động chia tách `EIP-2981` (`sellerProceeds + royaltyAmount == totalPrice`, định tuyến vĩnh viễn về `originalCreator`). Tuy nhiên, ở cấp chuẩn `ERC-721` thuần túy (`transferFrom` / `safeTransferFrom`), hợp đồng không thể tự biết giá mua bán trên các sàn NFT bên thứ ba; nếu sàn ngoài không tự nguyện tôn trọng `royaltyInfo()`, giao dịch sang tay chứng thư `GNFT` ngoài giao thức có thể bỏ qua tác quyền lần chuyển nhượng đó (trong khi mọi doanh thu bán giấy phép dữ liệu kế tiếp trên `GenomicsRegistry` vẫn trả đủ `royaltyBps` cho `originalCreator`).

---

<a id="ipfs-va-du-lieu"></a>
## 6. Tầng Lưu Trữ IPFS, Chuẩn Hóa Sinh Học & Tự Động Hóa Web3.py

### 6.1. Lưu Trữ IPFS Hai Động Cơ (`Pinata Cloud` + `Local Kubo`) & Đường Ống Python `Web3.py`

- **Lưu trữ & Truy xuất thực tế ([`ipfs/pinata_uploader.js`](ipfs/pinata_uploader.js), [`ipfs/pinata_client.js`](ipfs/pinata_client.js), [`ipfs/kubo_client.js`](ipfs/kubo_client.js)):**
  - **Ưu tiên Private Gateway & Fail-Closed (`R18-06o` / `L3-F3`):** Khi cấu hình **Private IPFS Gateway** (`VITE_KUBO_GATEWAY` / `sessionStorage`), mọi tải lên và tải xuống đều định tuyến **trước tiên và độc quyền** qua cổng SIWE riêng tư (không rò rỉ sang Pinata Cloud hay fallback về Kubo RPC không xác thực khi gặp lỗi); trên các bản dựng mạng không cục bộ (`VITE_CHAIN_ID != 31337` / `__GENOCHAIN_NON_LOCAL_CHAIN__`) không khai báo `VITE_KUBO_GATEWAY`, `retrieveFromIpfs` fail-closed cho mọi truy vấn bản mã/riêng tư thay vì tự động rơi về cổng công cộng (`pinata.cloud`/`dweb.link`/`ipfs.io`/`w3s.link`).
  - **Cách ly Kubo PNET & Pinata JWT thuần RAM:** Ở chế độ phát triển cục bộ chưa đặt Private Gateway, ưu tiên ghim vào node `IPFS Kubo` cục bộ (`http://127.0.0.1:5001/api/v0/add`, bắt buộc xác nhận cách ly mạng riêng tư `PNET`) trước khi chuyển sang `Pinata REST API` tùy chọn hai chiều (`setPinataDualMode(true)`, chỉ giữ JWT cá nhân trong biến RAM bay hơi của phiên làm việc trình duyệt hoặc biến môi trường máy chủ, `0` ghi `sessionStorage`/`localStorage`, `0` nhúng `VITE_PINATA_JWT` vào gói build) cùng công cụ dọn pin mồ côi an toàn (`gcUnreferencedOrphanPins`).
  - **Toàn vẹn Multihash & Luồng Lớn:** Chặn trang lỗi `text/html`/`<!doctype html>`, đọc luồng có giới hạn dung lượng và timeout `60s` cho tệp lớn, tự tính và kiểm chứng toàn vẹn `100%` các tổ hợp CIDv0 & CIDv1 được hợp đồng chấp nhận (`raw 0x55`, `dag-pb 0x70`, `dag-cbor 0x71` × `SHA2-256`, `SHA2-512`, RFC 7693 `BLAKE2b-256`); bộ tính CID cục bộ ([`ipfs/multihash.js`](ipfs/multihash.js)) khớp byte-for-byte với Kubo cho cả CIDv0 và CIDv1 đa tầng `174`-link đến `>45.88 MB`.
- **Khởi tạo, Điều phối khóa & Cổng IPFS Riêng tư Sản xuất:**
  - **Triển khai & Quản trị khóa khởi tạo ([`scripts/deploy/deploy.js`](scripts/deploy/deploy.js), [`scripts/deploy/verify_deployment.js`](scripts/deploy/verify_deployment.js)):** Ghi nhận `deployedBlock` trước khi triển khai `GenomicToken` (chặn bão truy vấn log từ block `0`), tuân thủ tối thiểu đặc quyền khi `SKIP_SEEDING=1` (không tự cấp `capsuleDispatcher` hay `approvedLabAttestor` cho deployer nếu không khai báo tường minh), kiểm tra khớp `VK_HASH` với khóa lễ thiết lập thực tế (chặn khóa NUMS mặc định hàm tạo), hỗ trợ `TREASURY_ADDRESS`, `DISABLE_FAUCET=1`, `FAUCET_VOUCHER_SIGNER`, `ENABLE_TIMELOCK=1` (bàn giao qua [`scripts/deploy/timelock_accept_ownership.js`](scripts/deploy/timelock_accept_ownership.js)) và dẫn xuất khóa vault bằng `PBKDF2-HMAC-SHA256` có muối (`210,000` vòng).
  - **Dịch vụ chuyển phát khóa lưu ký tùy chọn ([`scripts/demo/capsule_dispatcher.py`](scripts/demo/capsule_dispatcher.py)):** Mặc định bật xác minh luồng SHA-256 toàn tệp + giải mã thử cả `raw` lẫn `summary` (`GNC2` 37B AAD / `AES-256-GCM`) trước khi giao khóa, chịu trễ chốt khối `safe < latest` của Gateway bằng hàng đợi chờ có trần (`--gateway-finality-max-retries` / `--gateway-finality-window-sec`, không cách ly oan đơn đang mở), bảo toàn checkpoint khi reorg nông (`<= 128` block), đồng bộ hai chiều `next_nonce`, giới hạn xoay khóa (`--max-rotations-per-hour`), xử lý tắt êm `SIGTERM`/`SIGINT`, hỗ trợ `--health-port` (`/healthz` & `/metrics` Prometheus) và phong bì **AWS KMS** tùy chọn (`AWS_KMS_KEY_ID`).
  - **Hạ tầng VPS & Cổng SIWE Private IPFS ([`deploy/ipfs_access_gateway.py`](deploy/ipfs_access_gateway.py), [`deploy/genochain_gateway/`](deploy/genochain_gateway/)):** Private Kubo cách ly hoàn toàn (`kubo-private-init.sh`, `LIBP2P_FORCE_PNET=1`, `generate_swarm_key.py`, mạng `genochain_private internal: true`), Dockerfiles không quyền root (`Dockerfile.gateway`, `Dockerfile.dispatcher`, `Dockerfile.caddy` gắn IP tĩnh `172.29.240.10/32`, `read_only: true`, `cap_drop: [ALL]`, `Caddyfile.example` mở cả `handle /api/v0/upload` `525MiB` & `handle /api/v0/upload/mint-state` `64KiB`), và facade `162` dòng trên gói `15` tệp Python (`__init__.py` + `14` module gồm `download_guard.py`, `<= 2,470` dòng/module [`server.py` `2,470`, `upload_limiter.py` `1,979`, `provenance_store.py` `584`], `142` symbol, DAO [`ProvenanceStore`](deploy/genochain_gateway/provenance_store.py) kiểm soát bởi [`scripts/audit/check_architecture_budget.py`](scripts/audit/check_architecture_budget.py)): phục vụ công khai `metadataCid` của dataset `Active`, khóa chặt `rawCid`/`summaryCid` bằng chữ ký **EIP-4361 SIWE** (nonce chữ-số chặt `^[A-Za-z0-9]{16,128}\Z`) + `hasActiveAccess` (cùng quyền đọc giới hạn cho Dispatcher xác thực lại tại mốc block mới nhất `confirm_blk` và con trỏ `(block, txIndex, logIndex)` khi còn đơn chưa giao; khi `Paused` chỉ chủ NFT hiện tại được đọc `200 OK` còn người mua bị từ chối `403`), hỗ trợ `POST /api/v0/upload` + `POST /api/v0/upload/mint-state` dùng chung khóa đồng thời `active_uploads_lock` (`per-wallet`/`per-IP`/`global`), đốt nonce khi timeout/EOF/wrong-SHA/OSError, giữ nguyên nonce trên lỗi Kubo `502` và đồng bộ hóa đa phiên `(mint_session_id, cid)` dưới khóa multihash `_MultihashPinLockPool`, stream phân khối `64 KiB` tới `525 MiB`, bền vững hóa SQLite WAL cho `NonceStore` (`TTL 420s`, `MAX_AUTH_SKEW_SEC = 180s`, tách hạn ngạch ví & subnet `/24`/`/64`, không xóa LRU nonce còn hạn) và `GdprErasureReconciler` (đếm tham chiếu + quét lùi 5 block chống reorg + `repo/gc` theo GDPR Điều 17).

### 6.2. Siêu Dữ Liệu GA4GH Phenopackets v2 & 13 Bộ Dữ Liệu Hệ Gen Chuẩn

Mỗi bộ dữ liệu sinh siêu dữ liệu **GA4GH Phenopackets v2 hai lớp (`PRIV-01`)** chuẩn Protobuf (`metaData.phenopacketSchemaVersion: "2.0.0"`, lớp công khai `metadataCid` / `seedMetadata.json` chỉ công bố vỏ cohort `NCBITaxon:9606` + mô tả tệp mã hóa + phong bì `GENOCHAIN_ENCRYPTED_PHENOPACKET_V2` với `0` đặc tính cá thể nhạy cảm; lớp lâm sàng mã hóa dưới `summaryKeyHex` chứa đầy đủ `HANCESTRO`, nhóm máu trong `measurements` `LOINC:882-1` + SNOMED CT, `HP:`/`MONDO:`, `subjectOrBiosampleId` & `interpretationStatus`, mã định danh gen chuẩn số `HGNC:404`/`HGNC:1100`..., ẩn danh chủ thể `>= 128-bit` có muối CSPRNG và kiểm tra khai báo đầy đủ mọi tiền tố CURIE trong `metaData.resources`) qua [`ipfs/phenopacket_builder.js`](ipfs/phenopacket_builder.js). Kho dữ liệu tham chiếu cách ly ngoài web root tại [`data/diverse_real_datasets/`](data/diverse_real_datasets/) và [`data/seed_samples/`](data/seed_samples/) (`0` tệp sinh học dạng rõ trong `frontend/public/`; giao diện người dùng nạp mẫu tổng hợp trong RAM qua [`frontend/src/services/vcf/presetSyntheticSamples.js`](frontend/src/services/vcf/presetSyntheticSamples.js) & [`frontend/src/services/vcf/presetCatalog.js`](frontend/src/services/vcf/presetCatalog.js); toàn bộ `21` tệp kiểm thử đa định dạng `.vcf`/`.fastq`/`.fa`/`.json` khai báo tại [`data/diverse_real_datasets/datasets_catalog.json`](data/diverse_real_datasets/datasets_catalog.json)):

| Tệp Mẫu Sinh Học (`data/diverse_real_datasets/` & `data/seed_samples/`) | Locus / Tham Chiếu | Định Dạng | Đặc Tính / Ứng Dụng Phân Tích |
| :--- | :--- | :---: | :--- |
| `KHV_chr12_1000genomes.vcf` | `chr12` (`KHV` 1000G) | `VCF` | Quần thể người Kinh TP.HCM (`ALDH2`/`ADH1B`, `HANCESTRO:0755`) |
| `NA12878_chr20_sample.vcf` | `chr20` (`NA12878` GIAB) | `VCF` | Mẫu tham chiếu đối chứng NIST Genome in a Bottle |
| `ACTN3_muscle_performance_rs1815739.vcf` | `rs1815739` (*ACTN3*) | `VCF` | Đa hình sợi cơ co giật nhanh (`p.Arg577Ter`) |
| `ALDH2_alcohol_flush_rs671.vcf` | `rs671` (*ALDH2*) | `VCF` | Chuyển hóa enzyme aldehyde & quỹ thưởng ZK Groth16 |
| `ABCC11_earwax_type_rs17822931.vcf` | `rs17822931` (*ABCC11*) | `VCF` | Biến thể kiểu hình biểu mô — kiểm thử thẻ mù đa hình |
| `CYP1A2_caffeine_metabolism_rs762551.vcf` | `rs762551` (*CYP1A2*) | `VCF` | Dược di truyền học — tốc độ thanh thải caffeine ở gan |
| `EDAR_hair_thickness_rs3827760.vcf` | `rs3827760` (*EDAR*) | `VCF` | Hình thái nang tóc và răng trong quần thể Đông Á |
| `HERC2_eye_color_rs12913832.vcf` | `rs12913832` (*HERC2*) | `VCF` | Điều hòa sắc tố mống mắt và da |
| `LCT_lactose_intolerance_rs4988235.vcf` | `rs4988235` (*MCM6/LCT*) | `VCF` | Khả năng dung nạp lactose ở người trưởng thành |
| `TAS2R38_bitter_taste_rs713598.vcf` | `rs713598` (*TAS2R38*) | `VCF` | Thụ thể cảm nhận vị đắng hợp chất PTC |
| `GRCh38_chrM_mitochondrial.fa` | `chrM` (`GRCh38`) | `FASTA` | Trình tự hệ gen ty thể người chuẩn tham chiếu (`NC_012920.1`) |
| `Illumina_WGS_reads_sample.fastq` | Dữ liệu đọc ngắn NGS | `FASTQ` | Kiểm thử đóng gói luồng phân đoạn `GNC2` `64 KB` |
| `SAMtools_bcftools_view.vcf` | `chr20` / `rs6111385` | `VCF` | Bộ gọi biến dị đa mẫu (`SAMtools/BCFtools`) |

---

<a id="cong-nghe"></a>
## 7. Công Nghệ Sử Dụng (Technology Stack)

| Tầng Hệ Thống | Công Nghệ / Thư Viện | Phiên Bản / Tiêu Chuẩn | Vai Trò Trong Kiến Trúc |
| :--- | :--- | :--- | :--- |
| **Smart Contracts** | `Solidity`, `@openzeppelin/contracts` | `0.8.24` (`cancun`, `viaIR`), `^5.6.1` | Logic sổ cái, Escrow, Tokenomics ERC-20/721, EIP-2981, ZK Verifier |
| **Zero-Knowledge Proving** | `snarkjs`, R1CS BN254 (`genomic_variant_proof.circom`) | `^0.7.6`, Groth16 / EIP-197 | Tạo & xác thực bằng chứng tiền ảnh Groth16 trên trình duyệt (ghim SHA-256 `.zkey`) và CLI |
| **Blockchain Tooling** | `Hardhat`, `@nomicfoundation/hardhat-toolbox-mocha-ethers`, `ethers` | `^3.16.0`, `^3.0.7`, `^6.13.0` | Biên dịch EVM, chạy nút local `31337`, triển khai và kiểm thử hợp đồng |
| **Frontend Core** | `React`, `React DOM`, `Vite`, Modular SVG Icon System | `^18.3.1`, `^8.3.8` | Giao diện Web3 đa vai trò WCAG 2.2 AA, React Context, 70 SVG icon nội sinh |
| **Client Crypto & Queue** | `Web Crypto API`, `IndexedDB v2`, `p-queue`, `p-retry`, `sanitizeGenomicMetadata` | Native, `^10.0.0`, `^8.0.1`, Fixed-Point XSS | `AES-256-GCM`, `RSA-OAEP-2048` phi trích xuất, tuần tự hóa giao dịch, chống XSS & prototype-pollution |
| **Storage & Python** | `IPFS Kubo`, `Pinata API`, `GA4GH Phenopackets`, `Python Web3.py` | Kubo `/api/v0/*`, `v2.0.0`, `Python 3.12+` (`web3==7.16.0`) | Lưu trữ bản mã `.vcf`/`.fastq`/`.pdf`, siêu dữ liệu chuẩn & daemon chuyển phát khóa |

---

<a id="cau-truc-thu-muc"></a>
## 8. Cấu Trúc Thư Mục Dự Án

```text
├── assets/readme/              # Banner SVG, GIF walkthrough & 6 ảnh giao diện thực tế
├── circuits/                   # Mạch R1CS Groth16 BN254 (genomic_variant_proof.circom) & artifact R1CS
├── contracts/                  # GenomicsRegistry.sol, registry/ (MetadataStore, EscrowEngine), GenomicZkVerifier.sol, GenomicNFT.sol, GenomicToken.sol, GenomicTimelock.sol, interfaces/, mocks/
├── crypto/
│   ├── core/                   # AES-256-GCM, RSA-OAEP-2048 & streaming GNC2/GNC1 64 KB
│   ├── reporting/              # Bộ sinh báo cáo PDF-1.4 chuẩn ISO 32000 kèm chuyển tự tiếng Việt
│   ├── storage/                # Hòm khóa IndexedDB (GenomicsKeyStoreDB v2) & sao lưu đa thiết bị
│   └── zk/                     # Bộ tính witness R1CS, định dạng .wtns & wrapper snarkjs Groth16
├── ipfs/                       # kubo_client.js, pinata_client.js, pinata_uploader.js, multihash.js, phenopacket_builder.js
├── frontend/
│   ├── .env.example            # Mẫu cấu hình VITE_RPC_URL / VITE_CHAIN_ID / VITE_CHAIN_NAME
│   ├── public/                 # zk/ (genomic_variant.zkey, verification_key.json) & _headers (0 tệp sinh học dạng rõ trong web root)
│   └── src/                    # components/, context/, contracts/, features/ (researcher/donor/admin), hooks/, i18n/, services/, styles/
├── data/                       # Danh mục bộ dữ liệu đa định dạng & dữ liệu giải trình tự tham chiếu
├── deploy/                     # Bộ triển khai VPS riêng tư: ipfs_access_gateway.py (facade 162 dòng) + genochain_gateway/ (15 tệp Python: __init__.py + 14 module gồm download_guard.py, ProvenanceStore DAO), kubo-private-init.sh, generate_swarm_key.py, Dockerfile.gateway/dispatcher/caddy, docker-compose.vps.yml, Caddyfile.example & DEPLOYMENT_RUNBOOK.md
├── docs/                       # DEFENSE_ONE_PAGER.md, đặc tả kỹ thuật (incl. 07_escrow_pause_state_machine_spec.md & 08_rbac_access_control_matrix.md), deployments/ & minh chứng
├── scripts/
│   ├── deploy/                 # deploy.js (SKIP_SEEDING/DISABLE_FAUCET/ENABLE_TIMELOCK/TREASURY_ADDRESS/deploy_history), timelock_accept_ownership.js, verify_deployment.js & sync_abis.py
│   ├── zk/                     # build_groth16_artifacts.mjs (lễ thiết lập dev Phase 1/2 snarkjs) & verify_circom_r1cs_parity.mjs (đối soát R1CS CI)
│   ├── demo/                   # capsule_dispatcher.py (OnDemandSeedVault, streaming SHA-256 + GNC2/AES-GCM pre-delivery verify, single-instance lock), web3_demo.py, zk_ceremony_helper.mjs, zk_prover_cli.mjs
│   └── audit/                  # check_eip170.py, check_architecture_budget.py, verify_gateway_split_ast.py, parse_slither.py, i18n_parity.mjs, verify_navbar_desktop_resolutions.py, audit_ui_ux_axe.py & e2e_fullstack_playwright.py
├── test/                       # Bộ kiểm thử hợp đồng, mật mã, OWASP 2026, Groth16, fuzzer bất biến E1–E8, RBAC & hồi quy bảo mật C1–C10 (54 tệp, 703 tests)
├── .github/workflows/          # Quy trình CI ci.yml (push/PR) & security_ci.yml (định kỳ hàng tuần, ghim phiên bản Python)
├── hardhat.config.js           # Cấu hình Solidity 0.8.24 Cancun + viaIR + mạng localhost / sepolia / baseSepolia / base theo biến môi trường
└── package.json                # Khai báo phụ thuộc và npm scripts gốc
```

---

<a id="trien-khai"></a>
## 9. Cài Đặt, Triển Khai & Tái Lập Kiểm Chứng

### 9.1. Yêu Cầu Môi Trường & Khởi Chạy Cục Bộ (Localhost Stack)

- **Node.js & npm:** Khuyến nghị `Node.js v22.15.0` / `npm 10.9.2` (tương thích hoàn toàn với `Hardhat 3`, `snarkjs` và `Vite 8`).
- **Python:** `Python 3.12+` kèm môi trường ảo `.venv` (`web3==7.16.0`, `cryptography==46.0.3`, `eth-account==0.14.0`, `slither-analyzer==0.11.6`, `solc-select==1.2.0` với `solc 0.8.24`, `playwright`, `requests`, `boto3`).
- **IPFS Kubo:** `Kubo v0.32.1` chạy ở chế độ mạng riêng tư (`LIBP2P_FORCE_PNET=1`, `Routing.Type=none`, `Bootstrap=[]`).

```bash
# 1. Cài đặt phụ thuộc gốc & frontend (có thể dùng npm ci tái lập khóa phiên bản)
npm ci
npm --prefix frontend ci

# 2. Biên dịch 7 hợp đồng Solidity 0.8.24 (Cancun, viaIR), kiểm tra đồng bộ ABI & đối soát mạch Groth16 BN254
npx hardhat compile
python scripts/deploy/sync_abis.py --check
node scripts/zk/verify_circom_r1cs_parity.mjs
# (Tùy chọn tái tạo bộ chứng minh phát triển cục bộ: node scripts/zk/build_groth16_artifacts.mjs)

# 3. Khởi chạy nút EVM Hardhat cục bộ (Terminal 1)
npx hardhat node --hostname 127.0.0.1 --port 8545

# 4. Khởi chạy Private IPFS Kubo PNET cục bộ (Terminal 2, dùng deploy/kubo-private-init.sh hoặc swarm.key)
LIBP2P_FORCE_PNET=1 ipfs daemon

# 5. Triển khai 5 hợp đồng cốt lõi, nạp Verification Key Groth16 V2 & ghim 13 bộ dữ liệu lên Kubo (mặc định fail-closed yêu cầu IPFS sống; offline chỉ dùng npm run deploy:localhost:offline)
npm run deploy:localhost
# (Hoặc chạy trực tiếp: REQUIRE_IPFS=1 npx hardhat run scripts/deploy/deploy.js --network localhost)

# 6. Chạy demo Web3.py đầu-cuối trên EVM + Kubo sống (chế độ kiểm tra ABI ngoại tuyến tách riêng: npm run demo:web3:offline)
npm run demo:web3

# 7. Chạy cổng Web3 React/Vite (cổng 3000 dev hoặc 4173 preview; proxy /ipfs-rpc kiểm tra same-origin `isAllowedViteProxyRequest` -> 403 cross-origin TRƯỚC khi gỡ header Origin/Referer để tương thích Kubo 0.32.1 mặc định không cần mở CORS)
# Lưu ý build: bản checkout mặc định có contractAddresses.json chainId=31337 giữ nguồn loopback cho dev cục bộ;
# khi build phát hành cho mạng công khai (vd. Sepolia), dùng `npm --prefix frontend run build:release` (Vite `--mode release` tự bật bắt buộc kiểm tra chain ID khớp manifest, trả exit != 0 nếu lệch `VITE_CHAIN_ID` vs `contractAddresses.json`), cập nhật `VITE_CHAIN_ID=11155111` & `contractAddresses.json` khớp mạng, và có thể đặt `VITE_CSP_CONNECT_ALLOWLIST` / `VITE_CSP_IMG_ALLOWLIST` để khóa chặt CSP (`img-src 'self' data: blob:` + allowlist, không còn wildcard `https:`).
npm --prefix frontend run build
npm --prefix frontend run preview -- --host 127.0.0.1 --port 4173
```

### 9.2. Triển Khai Sản Xuất Phi Tập Trung (Timelock Tự Trị & Private IPFS VPS)

Hệ thống hỗ trợ đầy đủ quy trình chuyển giao quyền quản trị phi tập trung `Ownable2Step` sang `GenomicTimelock` (không có quản trị viên đặc quyền `admin = 0x0`, độ trễ mặc định `172,800s` = `48h`) cùng hạ tầng **Private Kubo PNET + SIWE IPFS Access Gateway (`deploy/ipfs_access_gateway.py` facade trên `deploy/genochain_gateway/` + DAO `ProvenanceStore`) + Watch-Mode Capsule Dispatcher (`scripts/demo/capsule_dispatcher.py`)**:

```bash
# Triển khai chế độ tối thiểu đặc quyền: tắt Faucet, bỏ dữ liệu mẫu, bàn giao qua Timelock
ENABLE_TIMELOCK=1 SKIP_SEEDING=1 DISABLE_FAUCET=1 npx hardhat run scripts/deploy/deploy.js --network localhost
TIMELOCK_LOCAL_FAST_FORWARD=1 npx hardhat run scripts/deploy/timelock_accept_ownership.js --network localhost
```

Xem chi tiết kiến trúc tường lửa, TLS Caddy, SQLite WAL cho `NonceStore`/`GdprErasureReconciler` và AWS KMS tùy chọn tại [`deploy/DEPLOYMENT_RUNBOOK.md`](deploy/DEPLOYMENT_RUNBOOK.md).

### 9.3. Bảng Kết Quả Kiểm Chứng Thực Nghiệm 22 Cổng (Live Empirical Verification)

Mọi chỉ số dưới đây được đo trực tiếp trên mã nguồn hiện hành bằng lệnh thực tế (không dùng mock, không bỏ qua kiểm tra mật mã):

| Cổng | Hạng Mục Kiểm Chứng | Lệnh Thực Thi | Kết Quả Thực Nghiệm |
| :---: | :--- | :--- | :--- |
| **01** | Toàn bộ bộ kiểm thử Hardhat Mocha | `npx hardhat test` | **703 passing / 0 failing** (`54` tệp test, gồm `EscrowPauseInvariantFuzz.test.js` [`FUZZ_SEEDS=48` mặc định / `500` soak], `RbacAccessControlMatrix.test.js` (`4`), `ClusterC3..ClusterC10*.test.js` (`3/4/6/10/4/11/7/4/8` khối `it()`), `RemediationRegression.test.js` (`56`) & `Wave1..Wave9RemediationVerification.test.js`) |
| **02** | Stress đối kháng & Đa định dạng sinh học | `independent_stress_suite.mjs` & `test_diverse_datasets_e2e.mjs` | **24/24 PASS** (gồm Test 2.7 live EVM) & **14/14 PASS** & `test_chunked_fuzz.mjs` **8/8 PASS** (gồm 4 phép thử phủ định `GNC2`: đảo thứ tự, cắt bớt, nhân bản & ghép chéo chunk) |
| **03** | Trần bytecode EIP-170 & EIP-3860 | `python scripts/audit/check_eip170.py` | **7/7 hợp đồng PASS** (`GenomicsRegistry` `23,104 B` / init `48,417 B` / deploy +96 B args `48,513 B <= 49,152 B` dư `639 B`, `0 B` delta sau `compile --force`; `GenomicNFT` `18,662 B`, `GenomicZkVerifier` `21,050 B`, `GenomicsMetadataStore` `11,519 B`, `GenomicsEscrowEngine` `12,168 B` / init `12,442 B <= 24,576 B`) |
| **04** | Phân tích tĩnh chuẩn phong cách Solhint | `npm run lint:sol` (`--max-warnings 0`) | **0 errors / 0 warnings** |
| **05** | Phân tích bảo mật tĩnh Slither | `slither . --exclude-dependencies` + `parse_slither.py` | **0 High / 0 Medium** trên `contracts/` (`105` raw detectors; `84` prod `0H/0M/44L/40I`, `21` mocks) |
| **06** | Đối xứng song ngữ i18n & từ điển icon | `i18n_parity.mjs` & `verify_frontend_dictionaries.mjs` | **818/818 khóa EN/VI** (`vi.js`/`en.js` `448` dòng / `449` dòng theo `split` `<= 450`), `712` khóa tĩnh `t()`/`tRef.current()`, `0` khóa thiếu, `70` SVG icons (`54` import duy nhất) |
| **07** | Chuỗi cung ứng phụ thuộc (`npm audit`) | `npm audit --omit=dev` (root & `frontend/`) | **0 lỗ hổng** (root `48` gói runtime -> `0`, frontend `53` gói runtime -> `0`) |
| **08** | Liêm chính, UI/UX tĩnh, R1CS, ABI, Budget Guard, LF & VPS Docker | `academic_hygiene_toolkit.py`, `verify_evidence_stream_b.py`, `ui_ux_adversarial_suite.mjs`, `verify_circom_r1cs_parity.mjs`, `sync_abis.py --check`, `check_architecture_budget.py`, `verify_gateway_split_ast.py`, `py_compile`, `bash -n`, `.gitattributes`/0-CRLF & `docker compose config` | **3/3**, **33/33**, **15/15** (`11/11` modal dialogs / `5` JSX), **366/366 R1CS** (+ witness & tamper evaluation; CI kiểm `circom v2.1.9 --O2`), **5/5 ABI**, **0 vi phạm kiến trúc (`<= 2,470` dòng/module trên `15` tệp gateway, `0` SQL ngoài DAO `provenance_store.py` [`584` dòng], `639 B` headroom EIP-3860)**, **AST & SQL parity PASS (`142` symbol)**, **36/36 Python** (`py_compile` sạch 100%), **2/2 Shell**, **fail-closed `demo:web3`/`deploy:localhost`**, **0 CRLF toàn repo** (`IDX_CRLF=0`, `WT_CRLF=0` trên mọi tệp văn bản), **Docker Compose 2 profiles PASS** |
| **09** | Bản dựng Vite, CSP, HSTS & Probe trôi `VITE_CHAIN_ID` | `npm --prefix frontend run build` với `VITE_CHAIN_ID=11155111` + `VITE_KUBO_GATEWAY`/`VITE_RPC_URL`/`VITE_CSP_CONNECT_ALLOWLIST`, `npm --prefix frontend run build:release` / `STRICT_CHAIN_ADDRESS_CHECK=1`, và bỏ trống `VITE_CHAIN_ID` (đọc từ `contractAddresses.json`) | **241 modules**, **0** tệp gen gốc trong `frontend/public/` & `dist/`, **0** rò rỉ loopback trong `index.html` & JS nội bộ, thu hẹp cả `connect-src` & `img-src 'self' data: blob:` (không còn wildcard `https:`, tùy chọn `VITE_CSP_IMG_ALLOWLIST`), `build:release` & `STRICT_CHAIN_ADDRESS_CHECK=1` chặn lệch mạng, `default-src 'self'`, `dist/_headers` gồm `HSTS` + `X-Frame-Options: DENY` + `frame-ancestors 'none'` |
| **10** | Trợ năng WCAG 2.2 AA (Offline Preview) | `audit_ui_ux_axe.py --base-url http://127.0.0.1:4173 --output %TEMP%\ui_ux_axe_offline.json` | **75/75 kịch bản PASS** (gồm 3 mốc modal `opened`/`transitioning 50%`/`settled` trên `10/10` cụm viewport×theme), `0` vi phạm chặn, `0px` overflow trên đủ `1280×800`, `1366×768`, `1440×900`, `1024×768`, `390×844` |
| **11** | Trợ năng WCAG 2.2 AA (Online Live EVM+Kubo) | `audit_ui_ux_axe.py --base-url http://127.0.0.1:4173` | **90/90 kịch bản PASS** (gồm `60` kịch bản nền + `30` mốc modal 3 giai đoạn trên EVM+Kubo sống; `0` vi phạm chặn, `0px` overflow trên đủ `1280×800`, `1366×768`, `1440×900`, `1024×768`, `390×844`, `#navbar-dev-signer-badge`, `#ipfs-degraded-banner`, `nonOwnerAssetModal`) |
| **12** | Cách ly Private Kubo `0.32.1` PNET | `LIBP2P_FORCE_PNET=1 ipfs swarm peers` | **Peers: 0** (cách ly hoàn toàn mạng công cộng) |
| **13** | Khớp byte CIDv0/CIDv1 với Kubo `0.32.1` | `test_ipfs_cid.mjs`, `probe_crypto_cid.mjs` & `W3-F62-F63` (`test/Wave3RemediationVerification.test.js`) | **100% byte-exact parity** (CIDv0 `Qm...` & CIDv1 Base32 `b...`) |
| **14** | Triển khai sống fail-closed & Verify | `npm run deploy:localhost` + `npm run verify:deploy` | **13 cohort** (100% tệp đĩa thật, `seedMetadata.json` tái sinh sống `0` `diagnosis` giả), `verify_deployment.js` `failures=0, warnings=0` |
| **15** | Kiểm toán nút sống, Demo Web3.py & Live E2E | `live_chain_audit.py`, `web3_demo.py --offline-demo` (`deltaBlocks == 0`), `2× web3_demo.py` live & `live_execution_e2e.mjs` | **PASS 100%** (`--offline-demo` không chạm `:8545`, `2×` live `web3_demo.py` sạch, EVM + Kubo + 3-hash thật + Blind Tags + Reuse + live `vkEpoch`) |
| **16** | Cổng SIWE IPFS Gateway & Watch Dispatcher | `ipfs_access_gateway.py` (`deploy/genochain_gateway/`, `:8090`) & `capsule_dispatcher.py` | `/healthz` tối giản 3 khóa `200`, public `200`, unauth `401`, SIWE `200` (`GW-04` `confirm_blk` + `IPFS-06` `/api/v0/upload/mint-state` + DAO `ProvenanceStore`), Dispatcher xác minh `getArtifactHashes` & `OnDemandSeedVault` |
| **17** | Bàn giao quản trị `GenomicTimelock` | `ENABLE_TIMELOCK=1 SKIP_SEEDING=1 DISABLE_FAUCET=1` + `timelock_accept_ownership.js` | **4/4 hợp đồng** thuộc `GenomicTimelock`, `admin=0x0`, `capsuleDispatcher=0x0`, `faucetEnabled=false` |
| **18** | Kiểm thử E2E Chromium toàn ngăn xếp | `e2e_fullstack_playwright.py` (4 luồng trực tiếp + CP-2 `<a download>` vault confirm) | **4/4 luồng PASS** (WASM Groth16 + live dispatcher qua Gateway `:8090` + CP-2 `<a download>` & `#btn-confirm-vault-saved` + F5 IndexedDB decrypt + wallet switch isolation), **0 console/page errors** |
| **19** | Fuzzing JSON Frontend, Slow-Polling, Truthfulness, XSS, PII & Vault | `R18-07a`, `R18-09d`, `R2-06`, `R3-04` & `R4-03..04` (`test/RemediationRegression.test.js`) | `extractSafePhenopacketFields` + `resolveCatalogDisplayFields` (khóa chặt `seedHpoPrefix` + `phenotypeLabel`, `0` backfill/mặc định sinh học giả, bản địa hóa đồng nhất `.disease`/`vcfParser`/`PRESET_CATALOG`/`DragDropMintingStudio` `L-I18N-01`), `ErrorBoundary`, polling nối tiếp `maxInFlight=1`, quote-aware sanitizer, `0` rò rỉ PII/filename, tách bạch tài khoản/`dataId`, `DevSignerConfirmModal`, parity `AdminPortal`/`OpenSeaBottomBar`, chuẩn hóa cắt đuôi `/ipfs` & `/v1/ipfs` trong `kubo_client.js` `R3-NEW-L1`, live Kubo `?format=raw` & JSON `/healthz`, chuẩn hóa `/api/v0`, trạng thái EVM trung thực (`unconfigured`/`wallet_required`) & ưu tiên Private Gateway fail-closed |
| **20** | Chống DoS Gateway Pre-`ecrecover`, Provenance Lá DAG-PB, Per-IP GET Cap & Quota | `R18-07b`, `R18-08a`, `R18-09b`, `R2-04`, `R3-04`, `Wave 5..8` (`test/RemediationRegression.test.js`, `test/Wave5..Wave8RemediationVerification.test.js`) | Tách bạch GET theo ví + giới hạn signed-GET theo IP + kiểm tra `wallet_saturated` chỉ-đọc TRƯỚC `ecrecover` (`0` `ecrecover`/`0` RPC khi bão hòa, phục hồi theo TTL `expires_at >= now`), tách `FileNotFoundError`/HTTP 500 not-found của Kubo vào `_dag_child_absent_cache` ngắn hạn, thu hồi tức thì root & lá DAG-PB khỏi `_public_metadata_mhs` khi `POST /api/v0/upload` (`SW-V7-S2-M01`), chốt `pin_commit_generation` & chuyển giao sở hữu lá 256 KiB dùng chung đóng cả race WAL (`T4a`) lẫn sai lệch tuần tự (`T4b`, `SW-V7-S2-M02`), lọc `sha_verified > 0` trong `get_upload_provenance()`, giữ nguyên `all_ok` trên `list_dag_refs` GDPR/Orphan GC (`SW-V7-S2-L02`), ràng buộc đường dẫn SIWE `/v1/ipfs/<cid>` (`S6-L01`), rà soát `sha_verified = 0` (`1 > 2 > 0`), ảnh chụp nguyên tử `get_upload_provenance_snapshot()`, dọn lá DAG-PB `sha_verified = 2`, `--trusted-proxy-cidrs`, trừ quota theo `bytes_spooled`, 80 stalled POSTs -> `80/80 401`, deadline `408`, `/healthz` cache 3 khóa, `502` khi timeout |
| **21** | Chống Độc Non-UTF-8 `0xff`, Trần RSA/Gas/L2 Fee Dispatcher, Tách Lỗi RPC Tạm Thời & Leo Thang Phí RBF | `R18-07c`, `R18-08b`, `R18-09c`, `R2-01..03`, `R3-01..03`, `R4-01..02,05` & `Wave 6` (`test/RemediationRegression.test.js`, `test/Wave6RemediationVerification.test.js`) | Raw-log & raw `eth_call` miễn nhiễm `0xff` non-UTF-8 trên `ResearcherKeyRegistered`/`researcherPublicKeys` tách bạch lỗi RPC tạm thời (`DecodingError`/empty `0x`, `0` hủy RBF / `0` cách ly oan) khỏi `InvalidUtf8PubkeyError` thật + bảo toàn `isEscrow` khi cách ly `R3-S3-M1`, bảo vệ ASCII/UTF-8 & chống mô tả toàn khoảng trắng on-chain (`GenomicsMetadataStore`/`GenomicZkVerifier`/`GenomicNFT` `R2-C1`/`B3-I1`), hỗ trợ trần phí L2 `< 1 gwei` không tự khóa `B3-L1`, nhận diện biến thể Nethermind/Erigon (`FeeTooLow`/`gas price too low`) & nền phí legacy->EIP-1559, từ chối RSA >4096-bit/`e` bất thường, chuẩn hóa `UnsupportedAlgorithm` sang hủy 21k-gas + cách ly, leo thang sàn phí RBF/cancel dưới trần `--max-fee-gwei`, ẩn khóa API 3-phân-đoạn & `inFlightCancelReason` trong checkpoint (`BOOST-V5-L02`/`NEW-W5-S5-01`), cache `chainId`, `initialStartBlock`, strict base64url + vault v2 KDF fail-closed, `os.fsync` checkpoint & `*_FILE` secrets |
| **22** | Xóa RAM WebCrypto, Tách Key-Budget, Phủ Định `GNC2` & Dọn Cổng | `R18-07d`, `R18-09d`, `Wave 6` & `test_chunked_fuzz.mjs` (`8/8`) + socket check | `.fill(0)` trong `finally` (cả `useDatasetDecryption`/`datasetService`), `includeKeyHex: false`, giải mã phi trích xuất độc lập key-budget, decode UTF-8 một lượt, phát hiện `keyRotated: true`, `TypeError` fail-closed cho `dataId` sai định dạng trong `key_vault.js` (`BOOST-V5-L03`), kiểm thử phủ định `GNC2` (đảo/cắt/lặp/ghép chéo chunk — `TW-S5-L01`), **`OPEN_PORTS == []`** |

> **Minh Bạch Học Thuật về Sự Cố Mất Dữ Liệu Cục Bộ (2026-11-23 07:29 AM):** Một sự cố xóa dữ liệu hồ sơ cục bộ trước khi đẩy lên remote đã làm mất vĩnh viễn các commit cục bộ chưa đẩy (`cf07788..f7fb398c`), một số báo cáo nghiên cứu/tệp lịch sử cũ trong thư mục `docs/` bị bỏ qua bởi `.gitignore` và các bản ghi MP4 cũ trong `recordings/`. Toàn bộ mã nguồn khôi phục, giao diện Solidity/JS bị thiếu, artifact Groth16 mới và 22 cổng kiểm chứng thực nghiệm ở bảng trên đã được tái dựng và xác thực trực tiếp lại từ đầu mà không ngụy tạo hay trích dẫn các tệp đã mất. *(Lưu ý: 22/22 cổng PASS chứng minh baseline + probe không hồi quy, không thay thế kiểm toán đọc mã lạnh độc lập 6 bề mặt.)*

---

<a id="tai-lieu-tham-khao"></a>
## 10. Tài Liệu Tham Khảo, Quy Chuẩn & Đạo Đức Dữ Liệu Hệ Gen

1. **GA4GH Phenopackets v2 Schema (`v2.0.0`):** Global Alliance for Genomics and Health — chuẩn hóa siêu dữ liệu kiểu hình không định danh (`NCBITaxon:9606`, `HANCESTRO`, `HGNC`, `LOINC`, `SO`).
2. **GA4GH Crypt4GH & NIST SP 800-38D:** Tiêu chuẩn mã hóa luồng phân đoạn `AES-256-GCM` cho tệp giải trình tự sinh học (`VCF`, `FASTQ`, `FASTA`, `BAM`).
3. **EIP-2981 (NFT Royalty Standard), ERC-20, ERC-721 & EIP-197 (`ecPairing` BN254):** Nền tảng kinh tế dữ liệu, chia sẻ bản quyền tự động và xác thực bằng chứng Groth16 trên EVM.
4. **OWASP Smart Contract Top 10 (2026 Edition) & W3C WCAG 2.2 Level AA:** Khung phòng thủ bảo mật hợp đồng thông minh và chuẩn trợ năng giao diện Web3.
5. **Nguyên Tắc Dữ Liệu Phi Bệnh Lý (`INV-11`):** Toàn bộ 13 bộ dữ liệu khởi tạo và tập kiểm thử đa định dạng trong kho mã nguồn chỉ sử dụng các đa hình sinh học phân tử lành tính hoặc mẫu tham chiếu mở chuẩn quốc tế (1000 Genomes KHV, NIST GIAB NA12878, dbSNP lành tính, RefSeq `chrM`), tuyệt đối không chứa hồ sơ bệnh án lâm sàng hay danh tính bệnh nhân thật.
6. **Bản Quyền & Môn Học:** Dự án nghiên cứu học thuật môn **IS355 — Công nghệ Blockchain** (Khoa Hệ thống Thông tin, Trường Đại học Công nghệ Thông tin — ĐHQG-HCM; SVTH: **Nguyễn Trọng Khôi — MSSV: 23520783**; GVHD: ThS. Hà Lê Hoài Trung; phát hành theo giấy phép MIT).
