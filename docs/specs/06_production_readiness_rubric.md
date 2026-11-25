# THANG ĐÁNH GIÁ MỨC ĐỘ SẴN SÀNG SẢN XUẤT DOANH NGHIỆP (SCALE B — PRODUCTION READINESS RUBRIC / 40 ĐIỂM)

> **Mã Tài Liệu:** `SPEC-PRODUCTION-READINESS-06`  
> **Phạm Vi Đánh Giá:** Đánh giá độc lập song song với Thang A Học Thuật ([`01_project_rubric.md`](01_project_rubric.md), `/40`) theo chuẩn doanh nghiệp Web3 / DeSci 6 bề mặt (`S1–S6`: Smart Contract + ZK + Gateway + Dispatcher + Frontend/Build/CSP + Client Crypto/PII + VPS Infra/Cross-OS).  
> **Điều Kiện Dừng Nghiệm Thu:** **CẢ HAI** thang điểm (sau khi áp dụng **Trần Điểm Cứng** và **Khóa Phủ Lạnh 6 Bề Mặt**) phải đồng thời đạt **`>= 39.00 / 40.00`** dưới đồng thuận độc lập 3 hệ thống (**Swarm**, **Teamwork**, **Boost**).

---

## 1. Nguyên Tắc Ranh Giới (In-Repo Engineering vs Off-Repo Mainnet Operations)

Để bảo đảm tính khách quan, liêm chính khoa học và **triệt tiêu tuyệt đối lạm phát điểm số (zero score inflation)**:

1. **Phạm vi chấm điểm trực tiếp trong Thang B (`40.00 điểm`) — In-Repo Verifiable Production Engineering:**
   Toàn bộ mã nguồn hợp đồng thông minh, mạch ZK và artifact Groth16 không trapdoor, mô-đun mật mã WebCrypto & lưu trữ IndexedDB, kiến trúc Private IPFS PNET + SIWE Access Gateway + phòng chống DoS/Slowloris/lạm dụng quota + GDPR Art. 17 Reconciler, dịch vụ Capsule Dispatcher, gia cố Frontend (chống crash JSON sai kiểu, non-livelock polling, CSP, XSS, i18n, WCAG 2.2 AA, build parity), **và toàn bộ tệp cấu hình triển khai VPS / CI nằm trong kho mã nguồn** (`deploy/docker-compose.vps.yml`, `deploy/Caddyfile.example`, `deploy/Dockerfile.*`, `deploy/kubo-private-init.sh`, `deploy/generate_swarm_key.py`, `frontend/public/_headers`, `.gitattributes`, `.github/workflows/**`) cùng **22 cổng kiểm chứng thực nghiệm** chạy trực tiếp trên kho mã nguồn.
2. **Phạm vi vận hành ngoài kho mã nguồn (Off-Repo Mainnet Operations — công bố minh bạch, không giả lập):**
   Chỉ áp dụng miễn trừ `0.00` điểm cho các yếu tố tài chính/tổ chức thực sự nằm ngoài kho mã nguồn — gồm kiểm toán trả phí bởi hãng bảo mật bên thứ ba độc lập (Trail of Bits / OpenZeppelin / Spearbit), thuê máy chủ VPS thực tế và cấp chứng chỉ TLS thương mại, vận hành khóa cứng Hardware Security Module (HSM / Gnosis Safe đa chữ ký trên Ethereum/Base Mainnet), và cấp phát phí gas thật trên Mainnet — được tách bạch rõ trong [`deploy/DEPLOYMENT_RUNBOOK.md`](../../deploy/DEPLOYMENT_RUNBOOK.md). **Cấm tuyệt đối** viện dẫn miễn trừ này để bỏ qua lỗi tồn tại ngay trong các tệp cấu hình VPS/Docker/Caddy/CI có sẵn trong repo.

---

## 2. Ma Trận Chấm Điểm 4 Trụ Cột × 10 Điểm = 40.00 Điểm

### Trụ Cột B1: Bảo Mật Hợp Đồng Thông Minh, Quản Trị Chủ Quyền & Zero-Knowledge (10.00 điểm)

| Mã | Hạng Mục Kiểm Chứng Thực Nghiệm | Trọng Số | Tiêu Chí Đạt Tuyệt Đối |
| :---: | :--- | :---: | :--- |
| **B1.1** | Phân tách mô-đun phi lưu ký & giới hạn bytecode EVM | `2.50` | 7 hợp đồng sản xuất biên dịch `solc 0.8.24` (`cancun`, `viaIR`), đạt chuẩn **EIP-170** (`<= 24,576 B`) và **EIP-3860** (`<= 49,152 B`); `GenomicsMetadataStore` & `GenomicsEscrowEngine` dùng `onlyRegistry`, không `delegatecall`, giữ `100%` lưu ký `$GENO` tại `GenomicsRegistry` với `SafeERC20` & khóa tạm `EIP-1153`. |
| **B1.2** | Quản trị chủ quyền tối thiểu đặc quyền (`GenomicTimelock` + `Ownable2Step`) | `2.50` | Triển khai `ENABLE_TIMELOCK=1 SKIP_SEEDING=1 DISABLE_FAUCET=1` chứng minh `capsuleDispatcher == 0x0` (`disableCapsuleDispatcher()`), `faucetEnabled == false`, `admin == address(0)`, hoàn tất bàn giao quyền sở hữu `Ownable2Step` cho cả 4 hợp đồng qua `timelock_accept_ownership.js`, và có cảnh báo/bảo vệ chống mở faucet trần trên mạng công khai. |
| **B1.3** | Máy trạng thái Escrow công bằng & đối xứng vòng đời (`INV-07`, `INV-16`) | `2.50` | Bảo vệ cửa sổ tranh chấp `[1h, 30d]`, gia hạn thủ công `<= +7d` (không bẫy hoàn tiền trước khi giao khóa), bù thời gian tạm dừng (`PauseState` + 15 phút chống pause-pulsing), van xả trọng tài 30 ngày (`claimDisputeTimeoutRefund`), khóa cứng `MAX_ROYALTY_BPS = 5000`, `0` wei dust loss, reset worker O(1) khi chuyển NFT. |
| **B1.4** | Mạch BN254 MiMC-7 Groth16 không trapdoor & phân tích tĩnh (`INV-12`) | `2.50` | Mạch R1CS 366 ràng buộc không biến tự do, biên dịch `genomic_variant.zkey` + `verification_key.json` (`IC=4`), `setupVerificationKeyV2` + `DowngradeNotAllowed`, kiểm tra nhóm con G2, cô lập `vkEpoch`, chứng thực đa phòng lab ECDSA, xóa RAM `wtns.fill(0)`; **Solhint `0/0`**, **Slither `0 High / 0 Medium`**. |

### Trụ Cột B2: Mật Mã Máy Khách, Private IPFS PNET & Bảo Mật Hạ Tầng Dịch Vụ (10.00 điểm)

| Mã | Hạng Mục Kiểm Chứng Thực Nghiệm | Trọng Số | Tiêu Chí Đạt Tuyệt Đối |
| :---: | :--- | :---: | :--- |
| **B2.1** | Mật mã đầu cuối, PII/PHI, xóa RAM & kho khóa chủ quyền (`INV-01`, `INV-04`, `INV-09`) | `2.50` | `AES-256-GCM` nguyên khối & `GNC2` 64 KB, kiểm tra SHA-256 trước giải mã, `.fill(0)` trong `finally` và không giải mã UTF-8 kép gây tốn RAM; ẩn danh hóa `subjectId` một lần duy nhất trước khi đặt tên file/header `X-GenoChain-Filename`/PDF/Phenopacket (không lọt tiền tố miễn băm `DONOR_`); `RSA-OAEP 2048` phi trích xuất (`extractable: false`), cô lập tuyệt đối IndexedDB theo tiền tố ví (không ghi đè chéo tài khoản/`rawCid`), và sao lưu v2 PBKDF2-600k. |
| **B2.2** | Mạng Kubo Private IPFS PNET cách ly tuyệt đối (`INV-08`) | `2.50` | Kubo `v0.32.1` chạy thực tế với `LIBP2P_FORCE_PNET=1`, khóa `swarm.key` CSPRNG tạo nguyên tử `0600`, `Routing.Type=none`, `Bootstrap=[]`, `ipfs swarm peers == 0`, khớp 100% CIDv0/CIDv1 và ghim đủ tạo phẩm cohort qua `REQUIRE_IPFS=1`. |
| **B2.3** | Cổng SIWE Private IPFS Gateway, Chống DoS & GDPR Art. 17 (`deploy/ipfs_access_gateway.py`) | `2.50` | SIWE EIP-191, chuẩn hóa multihash CIDv0/CIDv1, First-Claimant Ownership, SQLite WAL quota/nonce có **giới hạn `GET` theo ví/IP + trần nonce từng ví**, **khấu trừ `bytes_spooled` khi sai SHA/ngắt sớm**, **acceptor không chặn (`blocking=False`), không xả 2s với `401`/`404`, có deadline tổng & timeout `sendall`**, `/healthz` tối giản có cache (`0` rò chỉ số `/metrics`), cache `originalCreatorOf`/`zkVerifier`, fail-closed `502` khi refresh timeout, GDPR Art. 17 + Orphan-Pin GC dùng mốc thời gian sau stream, và client ưu tiên tuyệt đối Private Gateway trên cả upload lẫn read (`0` rò về cổng công cộng). |
| **B2.4** | Tự động hóa Capsule Dispatcher, chuẩn GA4GH & VPS Infra (`INV-11`) | `2.50` | `scripts/demo/capsule_dispatcher.py` truy vấn động `genomicNFT()`, chặn trần RSA (`<= 4096-bit`) & trần gas/fee, lưu `inFlightTxHash`/`inFlightNonce` chống đốt gas revert khi timeout 120s, kiểm tra `stop_event` trong vòng lặp, và chuẩn GA4GH Phenopackets v2 lành tính (`0` `"PATHOGENIC"`/`"CAUSATIVE"`). Cấu hình VPS trong repo đảm bảo `.gitattributes` `LF`, Docker `secrets:`, `pids_limit`, non-root + `healthcheck` và đối khớp route Caddy-Gateway. |

### Trụ Cột B3: Gia Cố Giao Diện Web3, Khả Năng Tiếp Cận WCAG 2.2 AA & E2E Trình Duyệt (10.00 điểm)

| Mã | Hạng Mục Kiểm Chứng Thực Nghiệm | Trọng Số | Tiêu Chí Đạt Tuyệt Đối |
| :---: | :--- | :---: | :--- |
| **B3.1** | Chống XSS, Strict CSP, Build Parity, Chống Crash JSON & Cô lập Ví (`INV-13`) | `2.50` | `0` điểm chèn HTML thô; sanitizer an toàn với ký tự `<` trong thuộc tính; kiểm kiểu mọi trường JSON Phenopacket + `try/catch` từng bản ghi + React `ErrorBoundary`; `vite.config.js` tự đọc dự phòng `contractAddresses.json` khi thiếu `VITE_CHAIN_ID`, `default-src 'self'` + HTTP `_headers` chống Clickjacking; đổi ví/mạng xóa đồng bộ `researcherKeyPair`/`account`/DOM plaintext trước `await`. |
| **B3.2** | Song ngữ 100% EN/VI, Non-Livelock Polling & Thiết kế Thống nhất | `2.50` | `i18n_parity.mjs` `0` khóa tĩnh thiếu, đồng bộ 5 ABI, polling nối tiếp không tự hủy `fetchSeqRef` khi RPC/IPFS chậm `> 2.5s`, timeout commit-reveal `>= 60s` kèm giữ `secretSalt`, và kiểm tra `balanceOf` trước `approve`. |
| **B3.3** | Tuân thủ WCAG 2.2 AA đa khung hình & đa chủ đề (`INV-14`) | `2.50` | Bẫy tiêu điểm `useModalFocusTrap`, vùng chạm `>= 24x24px`, vượt qua **100% kịch bản `axe-core` (`wcag22aa`) Offline (`33/33`) & Online (`42/42`) với `0` vi phạm chặn**, lưu báo cáo tươi tại `docs/reports/ui_ux_axe_report.json`. |
| **B3.4** | Kiểm thử toàn trình trình duyệt thật (`e2e_fullstack_playwright.py`) | `2.50` | Chromium thật chạy trên Vite production build + Hardhat EVM + Kubo IPFS vượt qua đủ 4 luồng nghiệp vụ chính với **`0` console/page errors**, kèm vượt qua Cổng 19 (JSON-fuzz, slow-polling, PII/Vault). |

### Trụ Cột B4: Chuỗi Công Cụ Tái Lập, CI/CD, 22 Cổng Kiểm Chứng & Liêm Chính Học Thuật (10.00 điểm)

| Mã | Hạng Mục Kiểm Chứng Thực Nghiệm | Trọng Số | Tiêu Chí Đạt Tuyệt Đối |
| :---: | :--- | :---: | :--- |
| **B4.1** | Môi trường tái lập, Cross-OS LF & an toàn chuỗi cung ứng (`npm ci` + `npm audit`) | `2.50` | Node `v22.15.0`, `npm ci` sạch & `npm audit --omit=dev` `0/0` ở root & `frontend/`, `.venv` Python ghim phiên bản, `py_compile` & `bash -n` 100%, và `.gitattributes` khóa `LF` cho `*.sh`/`*.svg` đảm bảo CI Linux xanh toàn phần. |
| **B4.2** | Bộ kiểm thử hồi quy & đối kháng toàn diện (`INV-17`) | `2.50` | 100% Mocha/Hardhat tests (gồm `RemediationRegression.test.js` & `RubricAndSecurityAudit.test.js`), `24/24` stress suite, `14/14` diverse datasets, `live_chain_audit.py`, `web3_demo.py`, và bộ kiểm thử đối kháng Cổng 19–22 không làm yếu assertion. |
| **B4.3** | Vận hành đủ 22 cổng kiểm chứng & vệ sinh tiến trình (`OPEN_PORTS == []`) | `2.50` | Thực thi nối tiếp đủ 22 cổng trên commit hiện tại, dọn sạch toàn bộ tiến trình nền (`OPEN_PORTS == []` trên `8545, 3000, 4173, 5001, 8080, 8090, 8091, 8092`), CI workflows xanh đồng bộ. |
| **B4.4** | Hồ sơ kỹ thuật, Đồ thị tri thức & Bộ Agent chống lạm phát (`INV-18`) | `2.50` | Tài liệu đầy đủ, `0` liên kết chết, công bố trung thực sự cố mất dữ liệu 2026-11-23, `graphify-out/GRAPH_REPORT.md` đồng bộ mã nguồn/commit/đường nối liên tầng, bộ `AGENTS.md` + `.agents/` gitignore và mirror `100%` SHA-256 sang `GENOCHAIN_AGENT_BACKUP`. |

---

## 3. Khung Khấu Trừ, Trần Điểm Cứng & Khóa Phủ Lạnh (`Anti-Score-Inflation`)

### 3.1. Bảng Khấu Trừ Mức Độ Nghiêm Trọng (Objective Severity-Band Deductions)

| Mức Độ Nghiêm Trọng | Khấu Trừ / Lỗi | Định Nghĩa & Tác Động |
| :--- | :---: | :--- |
| **`Critical` / `Fatal Functional Bug`** | `-3.00` đến `-5.00` điểm | Mất tiền, lộ khóa/DNA bản rõ, vượt kiểm soát truy cập lõi, hoặc lỗi chức năng không thể vận hành -> **Tự động `REJECT`**. |
| **`High` (Security / DoS / Privacy / Availability)** | `-1.50` đến `-2.50` điểm | DoS cạn kiệt hệ thống, crash toàn sàn, livelock giao diện, rò PII/PHI bản rõ, vượt hạn mức/auth -> **Tự động `REJECT`**. Nếu chạm tiêu chí lõi `01_project_rubric.md`, trừ đồng thời `-1.00..-2.00` trên **Thang A**. |
| **`Medium` (Security / Concurrency / Build-CSP / Multi-Tenant / In-Repo Infra / Functional Gap)** | `-0.50` đến `-1.00` điểm | Bất kỳ lỗi Bảo mật, DoS cục bộ, Rò rỉ PII thứ cấp, Concurrency/Resilience, Lệch Build/CSP, Cô lập đa ví, Hardening hạ tầng trong repo, hoặc Thiếu kiểm chứng lõi — **bất kể bộ cổng happy-path có PASS hay không**. |
| **`Low` / `Minor Robustness Risk`** | `-0.10` đến `-0.25` điểm | Rủi ro biên nhỏ, hardening phòng thủ sâu, hoặc sai lệch tài liệu nhỏ. |
| **`Informational` / Off-Repo Mainnet Ops** | `0.00` điểm | Chỉ áp dụng cho vận hành ngoài repo thật sự (Mục 1.2) đã công bố minh bạch. |

### 3.2. Bảng Trần Điểm Cứng (`FinalScore = min(ArithmeticScore, ActiveCeiling)`)

| Điều Kiện Lỗi Tồn Đọng Đã Xác Minh | Trần Cứng Thang B (`/40`) | Trần Cứng Thang A (`/40`) | Phán Quyết Bắt Buộc |
| :--- | :---: | :---: | :---: |
| `>= 1` `Critical` / `Fatal Functional Bug` | **`<= 28.00`** | **`<= 30.00`** *(nếu chạm tiêu chí lõi)* | **`REJECT`** |
| `>= 3` `High` | **`<= 32.00`** | **`<= 36.00`** *(nếu `>= 3` High chạm tiêu chí lõi)* | **`REJECT`** |
| `1 – 2` `High` | **`<= 35.00`** | **`<= 37.50`** *(nếu `>= 1` High chạm tiêu chí lõi)* | **`REJECT`** |
| `>= 5` `Medium` | **`<= 36.00`** | **`<= 38.50`** *(nếu chạm privacy/UX/IPFS)* | **`REJECT`** |
| `2 – 4` `Medium` | **`<= 37.90`** | Trừ theo rubric | **`REJECT`** |
| `1` `Medium` | **`<= 38.50`** | Trừ theo rubric | **`REJECT`** |
| Thiếu kiểm tra lạnh `>= 1` bề mặt (`S1–S6`) hoặc bỏ/cũ cổng nào trong 22 cổng | **`<= 36.00`** *(và `-1.00`/bề mặt thiếu)* | **`<= 36.00`** *(nếu thiếu `S1/S2/S4/S5`)* | **`REJECT (INCOMPLETE_COVERAGE)`** |

### 3.3. Quy Tắc Chống Hạ Bậc & Khóa Phủ Lạnh 6 Bề Mặt (`S1–S6`)
1. **Khóa `>= 38.00 / 40.00`:** Cấm tuyệt đối chấm `>= 38.00/40` nếu không đính kèm **Bảng Chứng Thực Phủ Lạnh 6 Bề Mặt (`S1–S6`)** liệt kê `file:line` đã đọc trực tiếp (trong đó `>= 50%` là tệp ngoài diff gần nhất) và công bố đủ `Uncapped Arithmetic Score`, `Active Ceiling`, `Final Score = min(Arithmetic, Ceiling)`.
2. **Kỷ luật Cold-Benchmark:** Cấm tin mặc định nhãn `FIXED`/`LOW-01`/`0 High` từ các báo cáo audit trước trong repo (`docs/reports/08_...md`, `GRAPH_REPORT.md`).
3. **Cấm Hạ Bậc Cảm Tính:** Trong Dispute Recheck, mọi đề xuất hạ bậc `High -> Medium` hoặc `Medium -> Low` phải kèm bằng chứng mã nguồn + thực nghiệm chứng minh có lớp phòng thủ mạnh hơn chặn được vector tấn công — tuyệt đối không hạ bậc vì *"22 cổng đã PASS"* hay *"người vận hành nên đọc runbook"*.

---

## 4. Quy Chuẩn Xác Minh 3 Hệ Thống (Tri-System Blind Verification)

1. Tác tử triển khai (`DeepCoder` / `builder-deepcoder`) tuyệt đối không tự chấm điểm sản phẩm do mình sửa và bắt buộc hoàn tất **Ma trận Tự kiểm Red-Team Cấp 2 (6 câu hỏi)** cho mọi bản vá bảo mật mới.
2. Ba hệ thống kiểm toán độc lập (**Swarm**, **Teamwork**, **Boost**) thực hiện kiểm chứng lạnh trên cùng commit cục bộ, tự chạy kiểm tra đối kháng và xuất phiếu điểm công khai đủ `Uncapped / Ceiling / Final` cho **Thang A (`/40`)** và **Thang B (`/40`)**.
3. Chỉ dừng tác vụ khi đồng thời thỏa mãn:
   - Đồng thuận **3/3 `APPROVE`** ở vòng đầu (hoặc **>= 2/3** sau Dispute Recheck có bằng chứng trực tiếp);
   - Điểm chung cuộc sau trần **Thang A `>= 39.00 / 40.00`** VÀ **Thang B `>= 39.00 / 40.00`**;
   - **22/22 cổng thực nghiệm `PASS`**, **6/6 bề mặt `S1–S6` được chứng thực đọc lạnh**, và **`0` lỗi `Critical` / `High` / `Medium` chặn**.
