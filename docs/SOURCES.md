# Nguồn, tham chiếu và quyền

- Marc Bara. HAIF: A Human–AI Integration Framework for Hybrid Team Operations. arXiv:2602.07641v1 (2026-02-07), đặc biệt §5–7 và Appendix A. [Preprint](https://arxiv.org/abs/2602.07641). Tài liệu người dùng cung cấp. Thiết kế preprint chưa được kiểm định thực nghiệm; HAIF-CVNSS là phần mở rộng độc lập.
- CVNSS4.0 Converter version 5.0.0-audit-safe (tệp người dùng cung cấp, SHA-256 8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708). Không nhúng/tải tự động vì quyền phân phối cần được xác nhận. Converter gốc CVNSS4.0: Kiều Trường Lâm và Trần Tư Bình, ghi nhận theo TritCore README.
- [CDCABI](https://github.com/xulytiengviet/CDCABI) (CDC-1.0 draft, 0.3.0-rc.3): spec/ABI.md blob 6069f7157fbb6f517413e8721faf00ecf1b9ed18, spec/manifest.json blob 4a8ba33220c8366bb6ca8d911d9efb4b1339f8b9. Quy ước numerical ABI, oracle, CRT và T5.
- [TritCore](https://github.com/xulytiengviet/TritCore) README blob 5d8dc931c19f2830dd8e9ccb797577acad06937d, 1.0 research edition; quyền nghiên cứu phi thương mại theo README.
- [B27-G2P](https://github.com/xulytiengviet/B27-G2P) README blob d3e7a9f8c894cd621c914d96eb2df2e5c7baa2e6, 0.2.0; phân biệt code roundtrip, coverage và canonical decode.

HAIF không copy paper, weights, converter hay dataset của upstream. Code SDK do dự án tạo mới; chưa áp đặt giấy phép phát hành mới khi chủ repository chưa quyết định. package private tránh publish npm ngoài ý muốn.
