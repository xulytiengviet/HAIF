# HAIF · Human–AI Integration Framework
**CVNSS4.0 Ecosystem Governance · v0.1.0 reference candidate**

Khung vận hành hỗn hợp người–AI và SDK kiểm soát đầu ra cho ứng dụng, mã nguồn, thuật toán, mô hình và nghiên cứu thuộc hệ sinh thái CVNSS4.0. Một đặc tả chung, nhiều profile kỹ thuật, mọi quyết định có người chịu trách nhiệm và bằng chứng gắn chính xác với artifact.

**Trạng thái:** SDK Node.js 22+ không phụ thuộc thư viện ngoài; mã tham chiếu, chưa phải chuẩn được chứng nhận hay triển khai bắt buộc toàn hệ sinh thái.

## Quy trình
1. Xác định nhiệm vụ, owner và reviewer là hai người có thẩm quyền; phân loại tất cả profile liên quan.
2. Đánh giá S/V/C/D, quyết định tầng tự chủ, dự toán công sức kiểm định và kế hoạch quay lui.
3. AI hỗ trợ hoặc sản xuất trong phạm vi đã giao; lưu nguồn, phiên bản AI, đầu vào và hash prompt (không cần lưu nội dung nhạy cảm).
4. Kiểm tra kỹ thuật, nguồn dữ liệu, quyền, bảo mật; tạo tệp bằng chứng gắn digest.
5. Hai người ký Ed25519 độc lập vào cùng hồ sơ; HAIF kiểm tra chữ ký, khóa tin cậy, hash bytes, thời hạn, tier, profile/rủi ro bắt buộc từ context tin cậy, điều kiện kiểm định và hồ sơ.
6. Chỉ phát hành qua chính sách gate đáng tin cậy. Nếu BLOCK: cô lập, sửa, hạ tier, kiểm tra và duyệt lại.

## Kiến trúc

    Human owner / reviewer
            ↓
    Task registry → classify S/V/C/D → autonomy tier
            ↓
    AI execution / human execution
            ↓
    CVNSS4.0 adapter | Base27 | trit | CRT108 / ring
    CDCABI / TritCore / B27-G2P integration profiles
            ↓
    Evidence + artifact SHA-256 + provenance
            ↓
    Independent signed approvals → HAIF SDK gate
            ↓
    PASS (policy satisfied) / BLOCK (no release)

## Bắt đầu
~~~sh
git clone https://github.com/xulytiengviet/HAIF.git
cd HAIF
npm test
npm run demo
node src/cli.mjs profile
# converter do người có quyền cung cấp, chưa nhúng vào repo:
npm run audit:oracle -- /path/to/authorized/converter.cjs
node src/cli.mjs convert /path/to/authorized/converter.cjs cqn "tôi yêu tiếng Việt"
~~~

Lệnh demo tạo tệp tổng hợp với khóa ngẫu nhiên; **không phải chứng nhận thật**. SDK có thể cài từ checkout bằng dependency file hoặc Git commit đã pin (chưa phát hành npm). Dùng Node.js 22 trở lên.

~~~js
import { classify, validate, enforce, encodeSymbol, split108 } from '@xulytiengviet/haif';
const ceiling = classify({
  structuredness:'high', verifiability:'high', consequence:'high', capability:'unproven'
}); // 0: AI-restricted
// Hồ sơ thật, artifact bytes, Map digest->bytes và trust store do tổ chức cấp
const result = validate(envelope, {artifact, evidenceBytes, trust, expected}); // preflight
enforce(envelope, {artifact, evidenceBytes, trust, expected}); // throws on BLOCK
~~~

## Thành phần
- [Quy chế vận hành](docs/OPERATIONS.md) · [Tích hợp hệ sinh thái](docs/INTEGRATION.md)
- [Hợp đồng hồ sơ, SDK và chữ ký](docs/SDK.md) · [Profile máy đọc](profiles/cvnss.json)
- [Quy tắc dành cho human/AI](AGENTS.md) · [SDK](src/index.mjs) · [CLI](src/cli.mjs)
- [Conformance Cores](src/core.mjs) · [Test](tests/) · [CI](.github/workflows/conformance.yml)
- [Nguồn và quyền](docs/SOURCES.md) · [Tình trạng nghiệm thu](docs/STATUS.md)

## Giới hạn tin cậy
PASS nghĩa là hồ sơ có đủ điều kiện và bytes/chữ ký khớp; không phải bằng chứng mọi nhận định trong báo cáo là đúng. Reviewer có chuyên môn phải xác minh dữ liệu, tính đúng đắn, các kết quả kiểm thử và quyền trước khi ký. Trust store và code gate phải nằm bên ngoài quyền viết của AI, có quy trình thu hồi khóa. SDK không thể tự áp đặt vào repo chưa tích hợp, ngăn người quản trị bỏ qua gate, chứng minh danh tính người thật từ một public key, hay tự chứng nhận LTS.

Tham chiếu học thuật: Marc Bara, *HAIF: A Human–AI Integration Framework for Hybrid Team Operations*, arXiv:2602.07641v1, 7/2/2026. Đây là mở rộng triển khai độc lập cho CVNSS4.0, không phải phiên bản chính thức của tác giả.
