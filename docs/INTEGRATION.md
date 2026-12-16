# Profile kỹ thuật và tích hợp dài hạn

## Quy tắc hợp nhất
HAIF không thay đổi lõi CVNSS4.0, không phát minh bảng mã riêng. Lớp governance bao quanh thuật toán. Đầu ra phải giữ phân biệt biểu diễn ngôn ngữ, số học, kiến trúc mạng/vòng, định dạng truyền và ngữ nghĩa.

| Profile | Bằng chứng bắt buộc ngoài duyệt | Điều kiện kỹ thuật |
|---|---|---|
| application, code | requirements, tests, rights, security | đặc tả, test âm/dương, dependency review, threat model |
| algorithm | specification, tests, benchmark, rights | invariant, độ phức tạp có giả thiết, baseline, dữ liệu đo |
| cvnss4 | oracle, ambiguity, unicode, tests, rights | hash oracle, 56 canonicals; 5 va chạm; raw/original giữ nguyên |
| base27 | mapping, roundtrip, tests, rights | ASCII a-z rồi space, 27 tryte, không tự ép uppercase |
| trit | numeric, packing, tests, rights | {-1,0,+1}, layout/scale/overflow/padding rõ |
| ring | ring-laws, boundary, tests, rights | closure, identity, distributivity, modulus, wrapping, precision |
| model | dataset, benchmark, reproducibility, tests, rights | seed, split, data rights, accuracy, latency, memory theo hardware |
| research | sources, methods, reproducibility, rights | tham chiếu kiểm chứng, điều kiện, sai số, không tuyên bố chưa đo |

Bằng chứng từng loại phải gồm kết quả thật, cách chạy, phiên bản, đầu vào và phạm vi. SDK kiểm tra hiện diện, hash, trạng thái ký; không tự chấm chất lượng ngữ nghĩa.

## Lõi chuẩn
- CVNSS4.0 oracle 5.0.0-audit-safe: 758 hàng cơ sở, 336 patch, 56 nhóm/56 chính sách canonical, 5 va chạm ed/es/od/of/os. Không suy ra số âm tiết từ số hàng. Converter nhiều–một; adapter lưu original Unicode, dạng NFC/chuẩn hóa và ứng viên mơ hồ. Không xem converter passthrough là từ hợp lệ; kiểm tra từ điển/registry khi cần.
- Base27 d ∈ [0,26], t = (floor(d/9)-1, floor((d%9)/3)-1, d%3-1). Giá trị balanced = d-13. Ví dụ a = [-1,-1,-1], space = [1,1,1]. Không đồng nhất symbol ID với token/embedding ID.
- CRT108: Z/108 ≅ Z/4 × Z/27; split (x mod 4, x mod 27), join (81a+28b) mod 108. 108 ô toán học đầy đủ; tập hợp con ngôn ngữ phải có registry xác định, không mặc định 72/108 là mask đã kiểm chứng.
- CDC-T5: năm trit/digit t+1 mỗi byte, MSB first, 0..242 hợp lệ, padding bằng -1; trit count ngoại sinh. Tách khỏi B27 RC3, TCB1/TCW1 hoặc layout 2 bit. Không hứa tăng tốc khi chưa benchmark.
- Vòng kiến trúc: phase exp(2πi·(x mod 108)/108), chu kỳ 108 nên phase riêng rẽ không khả nghịch. Vòng trạng thái neural, recurrence, ring buffer, số học và phase là các khái niệm riêng; mỗi dự án nêu hợp đồng state/reset/causality/range. Không đánh đồng phase với bảo toàn ngữ nghĩa.

## Kế hoạch kết nối các repo
1. CDCABI (chuẩn ABI draft), TritCore, B27-G2P: áp dụng đúng các version/hash, khai báo profiles, nhận kết quả conformance upstream riêng, không tự cấp LTS.
2. TritLang, Ngôn ngữ V, ViIDE: profile algorithm+code+cvnss4; test parser/IR/codegen và golden vectors, differential test.
3. ELINA/BilaVoice: profile application+cvnss4+model; đối chiếu G2P/P2G và corpus quyền sử dụng, WER/CER, latency, fallback.
4. JEPA/jepa.cpp/TritNAS: model+trit+ring; kiểm tra collapse, seed, vòng state, PTQ/QAT, quality/latency trên từng thiết bị.
5. Corpus NLP/GIS/robotics: thêm kiểm tra nguồn, dữ liệu cá nhân, CRS/đơn vị, time axis, ground truth và giới hạn vận hành ứng với nhiệm vụ; high consequence hạn chế AI.

Đây là hướng dẫn tích hợp dự án khác, không xác nhận các repo đó đã cài HAIF.

## Gắn SDK vào CI của dự án
- Pin commit HAIF đã duyệt (không lấy nhánh mutable); khóa trust registry, gate và quyết định expected context (project, task, source revision, requiredProfiles, maxTier, minimumConsequence) trong pipeline release được bảo vệ.
- Copy AGENTS.md hoặc liên kết tới phiên bản immutable, huấn luyện nhóm theo OPERATIONS.
- Build artifact (zip/binary/model/output JSON), ghi exact SHA. Không dùng hash thư mục tùy tiện: chuẩn hóa archive trước khi ký hoặc ký manifest từng file.
- Chạy test dự án + checks chọn profile; lưu báo cáo thật bằng tên SHA-256 trong evidence-dir. Reviewer kiểm định nội dung, ký cùng hồ sơ. Tổ chức giữ public key theo định danh nhân sự và quyền; private key không đưa AI/CI PR.
- Gọi gate ở khâu cuối và chỉ đưa chính artifact đã xác minh ra ngoài. Ví dụ (từ pipeline tin cậy):
~~~sh
node /trusted/HAIF/src/cli.mjs verify envelope.json artifact.tar evidence/ /trusted/trust.json /trusted/context.json
~~~
- Bắt buộc exit 0 trước publish; exit 2 chặn. Nếu gate ở pipeline không bảo vệ, tác nhân có thể thay gate hoặc tráo artifact sau kiểm tra. Dùng immutable storage, protected branch/environment, required checks và release permission riêng. Không dùng pull_request_target để chạy mã PR không tin cậy.

CI HAIF hiện chạy reference conformance; việc bật branch protection, release controls và trust registry của mỗi dự án là nhiệm vụ quản trị chưa tự động áp dụng.
