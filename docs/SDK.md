# SDK / wire contract haif-record/1
Node >=22. Runtime dependencies: built-in crypto, fs, path. API tương thích v0.1, chưa freeze ABI.

## Envelope
JSON plain object {record, approvals}. Record được canonicalize bằng JSON primitive hợp lệ, array có thứ tự, object key UTF-16 sort. Đây là contract HAIF/1, không tuyên bố JCS/RFC 8785 cross-language conformance. JS Node reference là oracle. Hash SHA-256 hex lowercase. Chữ ký Ed25519 trên UTF-8 canonical object chứa domain 'haif-approval/1', recordDigest, actor, role. Toàn bộ record thay đổi làm chữ ký hết hiệu lực.

| Field | Nội dung |
|---|---|
| schema, policy | haif-record/1, haif-cvnss/1 |
| project, taskId, description | định danh và mô tả, không bí mật |
| owner, reviewer | người thật khác nhau, khóa khác nhau |
| createdAt, expiresAt | ISO date-time, cửa sổ <=30 ngày |
| profiles | danh sách profile từ registry, tất cả liên quan |
| tier, decision | tier 0–4, S/V/C/D (structuredness/verifiability/consequence/capability) |
| delegationReason, rollbackPlan, validationMinutes | lý do, quay lui, ngân sách review dương |
| provenance | sourceRevision, inputsDigest, aiUsed; nếu AI, model, modelVersion, promptDigest |
| artifactSha256 | SHA-256 bytes thực |
| validation | status:pass, total, reviewed, errors:0, critical:0, automatedChecks nếu T3+, boundary và auditPlan nếu T4 |
| evidence | danh sách {kind, sha256, status:pass, method}, một mục mỗi kind |
| history (T2+) | taskType, previousTier, cycles[{reviewed,errors,critical}], capacity, approved; evidence capability-history |
| competence (T2+) | exercise, nextDue |
| core | profile; nếu cvnss4: oracleVersion, oracleSha256, ambiguityPolicy:retain-original-and-candidates |

Không tự gán D từ mô hình; history và role được reviewer xác minh. T2+ xác nhận lịch sử bằng file evidence, code không thể tự chứng minh dữ liệu lịch sử là thật.

Trust store độc lập với hồ sơ: map humanId -> {publicKey: PEM SPKI Ed25519, roles:["owner"] hoặc ["reviewer"]}. Danh tính được quản trị xác minh qua kênh ngoài SDK. Không tin khóa gửi kèm bởi AI, không bỏ keys vào repo public, thu hồi bằng cách bỏ public key khỏi trust store khi cần. Khóa bí mật trong máy hoặc kho khóa người chịu trách nhiệm. Hai người duyệt bằng khóa riêng của mình.

## CLI
~~~sh
node src/cli.mjs hash artifact.tar
node src/cli.mjs classify decision.json
node src/cli.mjs attest unsigned.json long-ngo owner owner-private.pem owner-signed.json
node src/cli.mjs attest owner-signed.json independent-reviewer reviewer reviewer-private.pem signed.json
node src/cli.mjs verify signed.json artifact.tar evidence/ /trusted/trust.json /trusted/context.json
~~~
Tệp context bắt buộc khi CLI verify hoặc enforce: {"project":"repo","taskId":"T-001","sourceRevision":"git-commit-sha","requiredProfiles":["code","cvnss4"],"maxTier":2,"minimumConsequence":"medium"}. Các profile, hậu quả tối thiểu và tier tối đa do release planner quy định để ngăn hạ profile/rủi ro trong hồ sơ. validate không có context chỉ dùng để kiểm tra sơ bộ, không được dùng quyết định phát hành. Chỉ định các trường từ release planner tin cậy, không lấy lại từ envelope. Lệnh attest không xác nhận hồ sơ đúng; signer phải review artifact, evidence và context trước. Không overwrite file output. Verify exit 0 PASS, 2 BLOCK.
Evidence bytes lưu theo hash (không extension), chẳng hạn evidence/<sha256>. SDK nhận Map<string,Uint8Array>; artifact truyền Buffer/Uint8Array. Có thể duyệt hồ sơ không có AI nhưng vẫn phải phân loại, ký, test.

## JS API
- classify(decision) -> tier ceiling
- transition(current, cycles, {capacity, approved, requested, ceiling}) -> tier (demotion nhanh, promotion tuần tự)
- canonical(record), digest(record), hash(bytes)
- attest(record, actor, role, privateKey) -> approval
- validate(envelope,{artifact,evidenceBytes,trust,expected,now}) -> {ok,decision,issues}
- enforce(...) -> PASS result hoặc exception
- assertOracle(localPath), convertVerified(authorizedOracle,input,mode)
- encodeSymbol, decodeSymbol, split108, join108, mod, phase108, packT5, unpackT5

## Threat model / hạn chế
Chống lỗi hồ sơ, thiếu check, bytes bị thay và chữ ký sai. Không chống hệ thống host bị chiếm, signer thông đồng, báo cáo test giả nhưng được người ký chấp nhận, bí mật bị rò, quản trị viên tháo gate, đổi policy hoặc replay dùng context y hệt trong thời hạn. Quy trình phải lưu lịch sử release/thu hồi, định danh task và artifact, ghi storage immutable. SDK không tự chạy mọi tool hoặc khẳng định kiểm tra pháp lý/bảo mật hoàn chỉnh. Không ghi prompt plaintext mặc định.
