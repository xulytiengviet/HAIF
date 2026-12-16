# Nghiệm thu v0.1.0 — 2026-12-16

Reference SDK candidate; không phải chứng nhận độc lập.

| Gate | Kết quả |
|---|---|
| Node reference tests | 30/30 local PASS (Node 24) |
| B27 | 27/27 ký hiệu roundtrip |
| CRT108 | 108/108 roundtrip; 11.664 cặp kiểm tra cộng và nhân |
| CDC-T5 | 243/243 mã hợp lệ + negative/padding |
| Converter đính kèm | SHA-256 khớp, 23/23 selfTest, 5/5 critical ambiguity, giữ original Unicode |
| Signatures / provenance / evidence | Local unit & CLI PASS; demo synthetic |
| CI cross-platform | Workflow đã khai báo; đợi kết quả chạy thực tế |
| Human review / independent audit | Chưa có |
| Registry publication / cross-language SDK | Chưa thực hiện |
| Enforcement ở các repo đích | Cần tích hợp, thiết lập trust và branch protection riêng |
| Thực nghiệm hiệu quả quản trị | Chưa triển khai |

Các bài toán kiểm thử số học là reference exhaustive trên miền hữu hạn, không đại diện benchmark mô hình/hiệu năng. Không dùng khóa demo để phê duyệt thực tế.
