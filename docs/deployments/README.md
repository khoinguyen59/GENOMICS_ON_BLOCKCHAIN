# GenoChain — Hồ Sơ & Quy Trình Triển Khai Public Testnet (`SC-16` / `UNC-04`)

> **Phạm vi tài liệu:** Tách bạch rõ hạng mục triển khai mạng thử nghiệm công khai (`Sepolia` `chainId=11155111` hoặc `Base Sepolia` `chainId=84532`) thành hồ sơ bằng chứng triển khai độc lập, không ghi đè cấu hình phát triển cục bộ (`frontend/src/contracts/contractAddresses.json` `chainId=31337`).

---

## 1. Phân Định Rõ Bằng Chứng Đã Xác Thực Trong Kho vs. Điều Kiện Hạ Tầng Ngoài Kho

| Hạng mục kiểm chứng | Trạng thái hiện tại trong kho (`geno-bak`) | Nguồn bằng chứng / Điều kiện ngoài kho |
| :--- | :--- | :--- |
| **Triển khai & E2E trên Local EVM (`31337`) + Private Kubo PNET (`0.32.1`)** | **ĐÃ XÁC THỰC TRỰC TIẾP 100%** | `deploy.js` (`13` cohort, `verify_deployment.js` `failures=0`), `web3_demo.py` (ký raw tx `eth-account`, kiểm SHA-256 trước giải mã, royalty thứ cấp `90%/10%`, Groth16 BN254 thật), `e2e_fullstack_playwright.py` (`4/4` luồng Chromium). |
| **Giao diện Desktop `1280` / `1366` / `1440 px` & Trợ năng `WCAG 2.2 AA`** | **ĐÃ XÁC THỰC TRỰC TIẾP 100%** | Ảnh chụp thực nghiệm tại [`../evidence/c10_navbar_desktop/`](../evidence/c10_navbar_desktop/) (`verify_navbar_desktop_resolutions.py`), [`../evidence/live_screenshots/`](../evidence/live_screenshots/) và [`../reports/ui_ux_axe_report.json`](../reports/ui_ux_axe_report.json). |
| **Bản dựng Production Non-Local (`VITE_CHAIN_ID=11155111`) & CSP Fail-Closed** | **ĐÃ XÁC THỰC TRỰC TIẾP 100%** | `npm --prefix frontend run build` với `VITE_CHAIN_ID=11155111`: `0` nguồn loopback, tự gỡ dữ liệu mẫu tĩnh khỏi `dist/`, khóa `connect-src 'self';` khi chưa truyền allowlist. |
| **Triển khai lên Public Testnet (`Sepolia` / `Base Sepolia`), Ví tiện ích MetaMask thật & Pinata Cloud (`SC-16`, `UNC-04`)** | **SẴN SÀNG KỊCH BẢN & MANIFEST MẪU — CHỜ KHÓA VÍ & RPC NGOÀI KHO** | Đòi hỏi khóa riêng có ETH testnet (`SEPOLIA_DEPLOYER_PRIVATE_KEY` cho Sepolia hoặc `BASE_SEPOLIA_DEPLOYER_PRIVATE_KEY` cho Base Sepolia), endpoint `SEPOLIA_RPC_URL` / `BASE_SEPOLIA_RPC_URL`, thao tác ký tay trên tiện ích mở rộng MetaMask và tài khoản `Pinata JWT` cá nhân (không lưu khóa bí mật trong git). |

> **Lưu ý đối chiếu Rubric (`SC-16`):** Nếu bảng chấm chính thức của giảng viên chấm riêng tiêu chí triển khai Testnet công khai (~`2.5/40` điểm), thực hiện đúng các lệnh dưới đây với ví có sẵn ~`0.05 SepoliaETH` (hoặc `Base Sepolia ETH`) và điền kết quả vào bản sao của [`sepolia_manifest.template.json`](sepolia_manifest.template.json) mà không làm hỏng cấu hình local.

---

## 2. Quy Trình Triển Khai Sepolia / Base Sepolia Không Phá Cấu Hình Localhost

`scripts/deploy/deploy.js` đã hỗ trợ tự động lưu trữ lịch sử triển khai theo mạng tại `.local/deploy_history/` (hoặc `DEPLOY_HISTORY_DIR`) và cờ bảo vệ `REUSE_EXISTING_DEPLOY=1`:

```bash
# Bước 1: Sao lưu cấu hình localhost hiện hành trước khi chạy deploy testnet
cp frontend/src/contracts/contractAddresses.json /tmp/contractAddresses.localhost.bak.json

# Bước 2: Đặt biến môi trường theo đúng tên khóa tách biệt từng mạng trong hardhat.config.js
# (với Base Sepolia dùng BASE_SEPOLIA_RPC_URL, BASE_SEPOLIA_DEPLOYER_PRIVATE_KEY và --network baseSepolia)
export SEPOLIA_RPC_URL="https://ethereum-sepolia-rpc.publicnode.com"
export SEPOLIA_DEPLOYER_PRIVATE_KEY="0x<KHOA_RIENG_VI_SEPOLIA_CHI_DUNG_CHO_DEMO>"
export TREASURY_ADDRESS="0x<DIA_CHI_VI_TREASURY_NHAN_GENO>"

# --- PHƯƠNG ÁN A: Chế độ Demo Học Thuật Testnet 1 ví EOA ---
# Bước 3A: Deploy với cờ tường minh cho phép EOA owner & dev Groth16 VK trên testnet
ALLOW_EOA_OWNER_NONLOCAL=1 ALLOW_DEV_ZK_VK_ON_NONLOCAL=1 SKIP_SEEDING=1 DISABLE_FAUCET=1 \
  npx hardhat run scripts/deploy/deploy.js --network sepolia

# Bước 4A: Kiểm định hậu triển khai cho Phương án A (truyền ALLOW_EOA_OWNER_NONLOCAL=1;
# nếu Bước 3A dùng SKIP_ZK_CEREMONY=1 thì truyền thêm SKIP_ZK_CEREMONY=1)
ALLOW_EOA_OWNER_NONLOCAL=1 ALLOW_DEV_ZK_VK_ON_NONLOCAL=1 \
  npx hardhat run scripts/deploy/verify_deployment.js --network sepolia

# --- PHƯƠNG ÁN B: Chế độ Quản Trị Sovereign GenomicTimelock chuẩn sản xuất ---
# Bước 3B: Deploy kèm GenomicTimelock & chuyển giao bước 1 (transferOwnership)
# ENABLE_TIMELOCK=1 ALLOW_SHORT_TIMELOCK_TESTNET=1 TIMELOCK_DELAY_SEC=300 \
#   TIMELOCK_PROPOSERS="0x..." TIMELOCK_EXECUTORS="0x..." \
#   VERIFIED_ZK_CEREMONY_VK_PATH="path/to/ceremony_vk.json" SKIP_SEEDING=1 DISABLE_FAUCET=1 \
#   npx hardhat run scripts/deploy/deploy.js --network sepolia
#
# Bước 3B-Handoff: Lên lịch (scheduleBatch) -> chờ hết minDelay (vd. 300s) -> thực thi (executeBatch)
# để hoàn tất Ownable2Step acceptOwnership trên cả 4 hợp đồng trước khi chạy Bước 4B:
# npx hardhat run scripts/deploy/timelock_accept_ownership.js --network sepolia
# # (sau khi đủ minDelay trên Sepolia, chạy lại lệnh trên lần 2 để executeBatch)
# npx hardhat run scripts/deploy/timelock_accept_ownership.js --network sepolia
#
# Bước 4B: Kiểm định hậu triển khai Sovereign Timelock (0 failures, 0 warnings)
# VERIFIED_ZK_CEREMONY_VK_PATH="path/to/ceremony_vk.json" \
#   npx hardhat run scripts/deploy/verify_deployment.js --network sepolia

# Bước 5: Sao chép manifest triển khai sang docs/deployments/sepolia_manifest.json và khôi phục file local
cp frontend/src/contracts/contractAddresses.json docs/deployments/sepolia_manifest.json
cp /tmp/contractAddresses.localhost.bak.json frontend/src/contracts/contractAddresses.json
```

Sau khi triển khai, cập nhật thêm các mã giao dịch kiểm chứng (`registerGenomicDataBundle`, `grantAccessWithEscrow`, `storeTransformedCapsule`, `confirmCapsuleAndReleaseEscrow`, `claimDatasetAttestedZkBounty`) vào `docs/deployments/sepolia_manifest.json` theo khuôn mẫu [`sepolia_manifest.template.json`](sepolia_manifest.template.json).
