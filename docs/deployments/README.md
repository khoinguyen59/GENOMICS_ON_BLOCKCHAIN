# GenoChain — Hồ Sơ & Quy Trình Triển Khai Public Testnet (`SC-16` / `UNC-04`)

> **Phạm vi tài liệu:** Tách bạch rõ hạng mục triển khai mạng thử nghiệm công khai (`Sepolia` `chainId=11155111` hoặc `Base Sepolia` `chainId=84532`) thành hồ sơ bằng chứng triển khai độc lập, không ghi đè cấu hình phát triển cục bộ (`frontend/src/contracts/contractAddresses.json` `chainId=31337`).

---

## 1. Phân Định Rõ Bằng Chứng Đã Xác Thực Trong Kho vs. Điều Kiện Hạ Tầng Ngoài Kho

| Hạng mục kiểm chứng | Trạng thái hiện tại trong kho (`geno-bak`) | Nguồn bằng chứng / Điều kiện ngoài kho |
| :--- | :--- | :--- |
| **Triển khai & E2E trên Local EVM (`31337`) + Private Kubo PNET (`0.32.1`)** | **ĐÃ XÁC THỰC TRỰC TIẾP 100%** | `deploy.js` (`13` cohort, `verify_deployment.js` `failures=0`), `web3_demo.py` (ký raw tx `eth-account`, kiểm SHA-256 trước giải mã, royalty thứ cấp `90%/10%`, Groth16 BN254 thật), `e2e_fullstack_playwright.py` (`4/4` luồng Chromium). |
| **Giao diện Desktop `1280` / `1366` / `1440 px` & Trợ năng `WCAG 2.2 AA`** | **ĐÃ XÁC THỰC TRỰC TIẾP 100%** | Ảnh chụp thực nghiệm tại [`../evidence/c10_navbar_desktop/`](../evidence/c10_navbar_desktop/) (`verify_navbar_desktop_resolutions.py`), [`../evidence/live_screenshots/`](../evidence/live_screenshots/) và [`../reports/ui_ux_axe_report.json`](../reports/ui_ux_axe_report.json). |
| **Bản dựng Production Non-Local (`VITE_CHAIN_ID=11155111`) & CSP Fail-Closed** | **ĐÃ XÁC THỰC TRỰC TIẾP 100%** | `npm --prefix frontend run build` với `VITE_CHAIN_ID=11155111`: `0` nguồn loopback, tự gỡ dữ liệu mẫu tĩnh khỏi `dist/`, khóa `connect-src 'self';` khi chưa truyền allowlist. |
| **Triển khai lên Public Testnet (`Sepolia` / `Base Sepolia`), Ví tiện ích MetaMask thật & Pinata Cloud (`SC-16`, `UNC-04`)** | **SẴN SÀNG KỊCH BẢN & MANIFEST MẪU — CHỜ KHÓA VÍ & RPC NGOÀI KHO** | Đòi hỏi khóa riêng có ETH testnet (`DEPLOYER_PRIVATE_KEY`), endpoint `SEPOLIA_RPC_URL` / `BASE_SEPOLIA_RPC_URL`, thao tác ký tay trên tiện ích mở rộng MetaMask và tài khoản `Pinata JWT` cá nhân (không lưu khóa bí mật trong git). |

> **Lưu ý đối chiếu Rubric (`SC-16`):** Nếu bảng chấm chính thức của giảng viên chấm riêng tiêu chí triển khai Testnet công khai (~`2.5/40` điểm), thực hiện đúng 4 lệnh dưới đây với ví có sẵn ~`0.05 SepoliaETH` (hoặc `Base Sepolia ETH`) và điền kết quả vào bản sao của [`sepolia_manifest.template.json`](sepolia_manifest.template.json) mà không làm hỏng cấu hình local.

---

## 2. Quy Trình Triển Khai Sepolia / Base Sepolia Không Phá Cấu Hình Localhost

`scripts/deploy/deploy.js` đã hỗ trợ tự động lưu trữ lịch sử triển khai theo mạng tại `.local/deploy_history/` (hoặc `DEPLOY_HISTORY_DIR`) và cờ bảo vệ `REUSE_EXISTING_DEPLOY=1`:

```bash
# Bước 1: Sao lưu cấu hình localhost hiện hành trước khi chạy deploy testnet
cp frontend/src/contracts/contractAddresses.json /tmp/contractAddresses.localhost.bak.json

# Bước 2: Đặt biến môi trường trong phiên shell tạm thời (TUYỆT ĐỐI KHÔNG commit file .env chứa khóa thật)
export SEPOLIA_RPC_URL="https://ethereum-sepolia-rpc.publicnode.com"
export DEPLOYER_PRIVATE_KEY="0x<KHOA_RIENG_VI_TESTNET_CHI_DUNG_CHO_DEMO>"
export TREASURY_ADDRESS="0x<DIA_CHI_VI_TREASURY_NHAN_GENO>"

# Bước 3A (Chế độ Demo Học Thuật Testnet 1 ví EOA — tường minh bật cờ cho phép VK dev & EOA owner):
ALLOW_EOA_OWNER_NONLOCAL=1 ALLOW_DEV_ZK_VK_ON_NONLOCAL=1 SKIP_SEEDING=1 DISABLE_FAUCET=1 \
  npx hardhat run scripts/deploy/deploy.js --network sepolia

# (Hoặc Bước 3B — Chế độ Quản Trị Sovereign Timelock chuẩn sản xuất):
# ENABLE_TIMELOCK=1 TIMELOCK_PROPOSERS="0x..." TIMELOCK_EXECUTORS="0x..." \
#   VERIFIED_ZK_CEREMONY_VK_PATH="path/to/ceremony_vk.json" SKIP_SEEDING=1 DISABLE_FAUCET=1 \
#   npx hardhat run scripts/deploy/deploy.js --network sepolia

# Bước 4: Chạy kiểm định hậu triển khai trên mạng Sepolia (xác nhận bytecode, VK hash, Commit-Reveal, RBAC)
npx hardhat run scripts/deploy/verify_deployment.js --network sepolia

# Bước 5: Sao chép manifest triển khai sang docs/deployments/sepolia_manifest.json và khôi phục file local
cp frontend/src/contracts/contractAddresses.json docs/deployments/sepolia_manifest.json
cp /tmp/contractAddresses.localhost.bak.json frontend/src/contracts/contractAddresses.json
```

Sau khi triển khai, cập nhật thêm các mã giao dịch kiểm chứng (`registerGenomicDataBundle`, `grantAccessWithEscrow`, `storeTransformedCapsule`, `confirmCapsuleAndReleaseEscrow`, `claimDatasetAttestedZkBounty`) vào `docs/deployments/sepolia_manifest.json` theo khuôn mẫu [`sepolia_manifest.template.json`](sepolia_manifest.template.json).
