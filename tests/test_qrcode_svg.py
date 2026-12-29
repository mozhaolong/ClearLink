"""原生零依赖 QR Code SVG 生成器验收测试（仅 Python 标准库）。"""

import _bootstrap  # noqa: F401

import unittest

from clearlink.qrcode_svg import make_qr_matrix, render_qr_svg


def _module_version(matrix):
    size = len(matrix)
    return (size - 17) // 4


class QrCodeSvgTests(unittest.TestCase):
    def _assert_finder(self, matrix, top, left):
        for dr in range(7):
            for dc in range(7):
                inner = 2 <= dr <= 4 and 2 <= dc <= 4
                border = dr in (0, 6) or dc in (0, 6)
                expected = bool(inner or border)
                self.assertEqual(
                    matrix[top + dr][left + dc],
                    expected,
                    msg=f"定位图案坐标 ({top + dr},{left + dc}) 不符合 7x7 黑白环",
                )
        # 外侧 1 模块白色分隔符（越界角落除外的内侧边）
        size = len(matrix)
        for offset in range(7):
            for sep_r, sep_c in (
                (top - 1, left + offset),
                (top + 7, left + offset),
                (top + offset, left - 1),
                (top + offset, left + 7),
            ):
                if 0 <= sep_r < size and 0 <= sep_c < size:
                    self.assertFalse(
                        matrix[sep_r][sep_c],
                        msg=f"分隔符坐标 ({sep_r},{sep_c}) 应为浅色",
                    )

    def test_short_text_version1_matrix_and_finders(self):
        matrix = make_qr_matrix("hello ClearLink")
        self.assertEqual(len(matrix), 21)
        self.assertEqual(_module_version(matrix), 1)
        for row in matrix:
            self.assertEqual(len(row), 21)
            for cell in row:
                self.assertIsInstance(cell, bool)
        self._assert_finder(matrix, 0, 0)
        self._assert_finder(matrix, 0, 14)
        self._assert_finder(matrix, 14, 0)
        # 固定黑点位于 (size-8, 8)
        self.assertTrue(matrix[13][8])
        # 时序列第 6 行从第 8 列起黑白交替
        for col in range(8, 13):
            self.assertEqual(matrix[6][col], col % 2 == 0)
        # 相同输入应得到确定性结果
        self.assertEqual(matrix, make_qr_matrix("hello ClearLink"))

    def test_medium_https_url_selects_mid_version_square_matrix(self):
        url = "https://clearlink.example.org/portal?invite=clpair_demo_0123456789abcdef"
        matrix = make_qr_matrix(url)
        size = len(matrix)
        version = _module_version(matrix)
        self.assertEqual(size, 17 + 4 * version)
        self.assertTrue(3 <= version <= 5, msg=f"期望 Version 3~5，实际 V{version}")
        self.assertTrue(all(len(row) == size for row in matrix))
        svg = render_qr_svg(url, title="扫码加入 ClearLink 协作")
        self.assertIn("<svg", svg)
        self.assertIn('xmlns="http://www.w3.org/2000/svg"', svg)
        self.assertIn('role="img"', svg)
        self.assertIn("viewBox=", svg)
        self.assertIn("<path", svg)
        self.assertIn("<rect", svg)
        self.assertNotIn("<script", svg.lower())
        self.assertNotIn("xlink:href", svg)
        self.assertNotIn("href=", svg)

    def test_long_invite_link_and_max_capacity_boundary(self):
        long_invite = (
            "https://clearlink.example.org/portal?invite=" + "clpair_" + "a" * 170
        )
        self.assertGreaterEqual(len(long_invite), 200)
        matrix = make_qr_matrix(long_invite)
        version = _module_version(matrix)
        self.assertTrue(7 <= version <= 10, msg=f"长链接应选高版本，实际 V{version}")
        svg = render_qr_svg(long_invite)
        self.assertIn("<svg", svg)
        self.assertIn("<path", svg)

        # V10-L 最多可编码 271 字节：250 字节必须可编码，越界抛出 ValueError
        blob_250 = "https://example.org/" + "x" * (250 - len("https://example.org/"))
        self.assertEqual(len(blob_250.encode("utf-8")), 250)
        matrix_250 = make_qr_matrix(blob_250)
        self.assertEqual(len(matrix_250), 57)
        self.assertEqual(_module_version(matrix_250), 10)
        # V7+ 含版本信息区域（右上/左下），应为非全空且为功能模块方块
        self.assertTrue(any(matrix_250[0][40:46]))
        matrix_271 = make_qr_matrix("y" * 271)
        self.assertEqual(len(matrix_271), 57)
        with self.assertRaises(ValueError):
            make_qr_matrix("y" * 272)
        with self.assertRaises(ValueError):
            make_qr_matrix("汉" * 91)  # UTF-8 273 字节，超限
        with self.assertRaises(ValueError):
            make_qr_matrix(None)  # type: ignore[arg-type]

    def test_svg_title_escaping_and_custom_geometry(self):
        title = '<script>alert("x&y")</script>\' & 标题'
        svg = render_qr_svg("x", box_size=3, border=2, title=title)
        self.assertNotIn("<script>", svg)
        self.assertIn("&lt;script&gt;alert(&quot;x&amp;y&quot;)&lt;/script&gt;", svg)
        self.assertIn('role="img"', svg)
        self.assertIn("aria-label=", svg)
        # V1 为 21 模块：21 + 2*2 = 25，再乘 box_size=3 => 75
        self.assertIn('viewBox="0 0 75 75"', svg)
        self.assertIn('width="75"', svg)
        self.assertIn('height="75"', svg)
        self.assertTrue(svg.rstrip().endswith("</svg>"))
        # 默认几何：21 + 2*4 = 29，乘 5 => 145
        default_svg = render_qr_svg("x")
        self.assertIn('viewBox="0 0 145 145"', default_svg)
        self.assertIn("<title>QR Code</title>", default_svg)

    def test_invalid_geometry_arguments_raise_value_error(self):
        for bad_box in (0, -1, True, "5", None):
            with self.subTest(bad_box=bad_box):
                with self.assertRaises(ValueError):
                    render_qr_svg("x", box_size=bad_box)  # type: ignore[arg-type]
        for bad_border in (-1, True, "4", None):
            with self.subTest(bad_border=bad_border):
                with self.assertRaises(ValueError):
                    render_qr_svg("x", border=bad_border)  # type: ignore[arg-type]


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
