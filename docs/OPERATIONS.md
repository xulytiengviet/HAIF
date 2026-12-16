# Quy chế HAIF-CVNSS/1

## 1. Nguyên tắc bắt buộc

- Mỗi đầu ra có một người chịu trách nhiệm, không chuyển trách nhiệm pháp lý/tổ chức cho AI.
- Tất cả backlog item được phân loại, kể cả khi không dùng AI. Giao việc phải tường minh, có thể đảo ngược.
- Dự toán kiểm định trước khi sinh kết quả. Ghi nhận thời lượng, lỗi, sai sót lọt qua và chi phí tích hợp.
- Duy trì năng lực con người: lập lịch bài tập không AI và đánh giá theo nhiệm vụ/công nghệ, không chỉ đào tạo chung.
- Không tạo bằng chứng giả, số liệu thử nghiệm giả, chữ ký thay người hay tự tuyên bố 100% khả nghịch.
- An toàn dữ liệu: giảm dữ liệu đưa cho AI, không đưa secrets, khóa ký hay dữ liệu nhạy cảm nếu chưa được cho phép.

## 2. Trách nhiệm

| Hoạt động | Owner | Reviewer | AI | Maintainer / release manager |
|---|---|---|---|---|
| Định nghĩa mục tiêu và rủi ro | A/R | C | C | I |
| Đánh giá S/V/C/D | A/R | C | C | I |
| Sản xuất | A | C | R trong phạm vi | I |
| Kiểm định và ký | A/R | R độc lập | C, không ký | I |
| Phát hành/rollback | A | C | I | R |
| Điều tra lỗi, thu hồi | A | R | C | R |

A chịu trách nhiệm cuối; R thực hiện; C tham vấn; I được thông báo. AI không được là A, reviewer hoặc chủ khóa. Từng tác vụ phải có owner và reviewer khác nhau, kể cả nhóm nhỏ; nếu chỉ có một người thì kết quả là nháp, chưa vượt gate. Đây là yêu cầu chặt hơn preprint.

## 3. S/V/C/D
S = độ cấu trúc, V = khả năng kiểm định, C = hậu quả sai, mỗi yếu tố low/medium/high; D = năng lực thực chứng cụ thể theo task type, unproven/emerging/established/mature.
D không được suy ra từ thương hiệu mô hình hoặc demo khác. Với trường hợp không có dữ liệu, chọn unproven. Phân loại theo mức hậu quả xấu nhất có thể xảy ra. SDK xác định trần tier; nhóm có thể chọn thấp hơn. Mọi thay đổi core CVNSS4.0/Base27/trit/ring không vượt T2.

| Tier | Phân vai | Kiểm định |
|---|---|---|
| 0 restricted | Không AI | Kiểm định con người đầy đủ |
| 1 assisted | Người dẫn dắt | Review đầy đủ theo HAIF-CVNSS |
| 2 supervised | AI thực hiện, người duyệt | Review từng đơn vị, checklist |
| 3 monitored | AI trong phạm vi giao | Kiểm tra tự động, lấy mẫu tối thiểu 20%, giám sát |
| 4 bounded | AI tự động trong ranh giới | Kiểm tra tự động, audit định kỳ, ít nhất một đơn vị kiểm định và ghi ranh giới |

T1 là mặc định nếu không có cấm AI. T3/T4 không dùng cho core hoặc hậu quả cao. Tất cả tier đều cần hai chữ ký trong gate HAIF-CVNSS. Điều này không có nghĩa mỗi đơn vị T3/T4 đều review thủ công; hồ sơ theo lô phải mô tả đơn vị, tổng, mẫu và phương pháp lựa chọn mẫu.

## 4. Tăng, giảm quyền
- T1→T2 tối thiểu 3 chu kỳ; T2→T3 tối thiểu 5; T3→T4 tối thiểu 8. Ngưỡng lỗi quan sát tương ứng 5%, 2%, 1% do HAIF-CVNSS đặt làm mặc định; không phải số liệu thực nghiệm.
- Chỉ tăng một bậc, có năng lực kiểm định, không lỗi nghiêm trọng, reviewer duyệt số liệu lịch sử theo đúng task type. Không tăng từ restricted tự động.
- Giảm ngay khi có lỗi nghiêm trọng, thiếu người kiểm định hoặc hai chu kỳ liên tiếp vượt ngưỡng. Bất kỳ thành viên nào được kích hoạt cảnh báo/dừng; owner và maintainer thu hồi phê duyệt, cô lập artifact và chuyển sang chế độ người làm.
- Thu hồi/revoke key hoặc chặn release qua cơ chế quản trị bên ngoài SDK; không sửa lại lịch sử để che lỗi.
- Ghi lịch tập không AI với ngày đến hạn ở tier 2+; thực hiện, đo và ghi evidence vào kỳ tiếp theo.

## 5. Tích hợp Scrum/Kanban và Definition of Done
Planning: task ID, profile, S/V/C/D, tier, owner/reviewer, tiêu chí nghiệm thu, dự toán spec + generation + validation + integration, rollback plan.
Daily: theo dõi thời gian kiểm định và blocked items; giới hạn WIP theo năng lực reviewer.
Review: kiểm tra bytes, bằng chứng, quyền và chất lượng; ký đúng hồ sơ.
Retro: số đầu ra, số đã review, số lỗi, critical, lỗi lọt qua, thời gian spec/gen/validation/integration thực tế; so sánh với kế hoạch và cập nhật D. Không dùng tỷ lệ AI viết code để chấm năng lực.

Definition of Done: artifact xác định được, nguồn phiên bản hóa, profile đầy đủ, test và evidence thật, review tương ứng tier, giấy phép và rủi ro đã kiểm tra, chữ ký đủ, SDK PASS trong hạ tầng tin cậy; công việc chưa đạt phải hiển thị BLOCK.

## 6. Escalation
Critical incident: stop → isolate → preserve evidence → notify owner/reviewer → human analysis → revert or patch → rerun → sign new record. Giữ hồ sơ cũ để truy vết. Không tái sử dụng chữ ký trên artifact thay đổi. Hồ sơ hết hạn sau tối đa 30 ngày, ký lại sau kiểm định.

## 7. Đo lường
Lỗi quan sát = errors/reviewed, critical là tập con lỗi. Tách lỗi lọt qua sau release, tỷ lệ false accept và thời gian kiểm định. Không xem sample PASS là zero defects. Nếu review không đủ, không nâng tier. Chỉ đánh giá hiệu quả thực tế khi thí điểm có baseline, nhóm so sánh hoặc quy trình đo đã định trước.
