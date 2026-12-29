"""原生零依赖标准 QR Code SVG 生成器（仅 Python 标准库）。

实现 ISO/IEC 18004 QR Code Byte 模式（UTF-8 文本、纠错等级 L）：
- 自动在 Version 1~10 之间选择最小可容纳版本（V10-L 可容纳 271 字节）；
- 完整绘制定位图案（Finder）、分隔符、时序列（Timing）、对齐图案（Alignment, V2+）、
  固定黑点（Dark module）、格式信息（BCH 15,5）、版本信息（V7+ BCH 18,6）；
- GF(256) Reed-Solomon 纠错码分块交织、8 种掩码与标准罚分自动优选；
- 输出自包含、无脚本、无外链的合法 SVG，可配合零 JS CSP 页面并经手机相机扫描。

对外接口：
- ``make_qr_matrix(text: str) -> List[List[bool]]``：返回不含静区的模块矩阵（True 为深色）；
- ``render_qr_svg(text: str, *, box_size: int = 5, border: int = 4, title: str = "QR Code") -> str``。
"""

from __future__ import annotations

import html
from typing import Dict, List, Tuple

# 纠错等级 L 的格式信息位（ISO/IEC 18004 定义：L=01，M=00，Q=11，H=10）
_EC_LEVEL_L_BITS = 0b01

# 各版本（1~10）纠错等级 L 的分块结构：
# version -> (g1块数, g1每块数据码字数, g2块数, g2每块数据码字数, 每块纠错码字数)
_VERSION_BLOCKS_L: Dict[int, Tuple[int, int, int, int, int]] = {
    1: (1, 19, 0, 0, 7),
    2: (1, 34, 0, 0, 10),
    3: (1, 55, 0, 0, 15),
    4: (1, 80, 0, 0, 20),
    5: (1, 108, 0, 0, 26),
    6: (2, 68, 0, 0, 18),
    7: (2, 78, 0, 0, 20),
    8: (2, 97, 0, 0, 24),
    9: (2, 116, 0, 0, 30),
    10: (2, 68, 2, 69, 18),
}

# 各版本对齐图案中心坐标（ISO/IEC 18004 附录表 E.1，Version 1 无对齐图案）
_ALIGNMENT_PATTERN_POSITIONS: Dict[int, Tuple[int, ...]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
}

_MIN_VERSION = 1
_MAX_VERSION = 10


# ---------------------------------------------------------------- GF(256) 有限域


def _build_gf_tables() -> Tuple[List[int], List[int]]:
    """构造 GF(256) 指数表与对数表（本原多项式 x^8+x^4+x^3+x^2+1 = 0x11D）。"""
    exp_table = [0] * 512
    log_table = [0] * 256
    value = 1
    for index in range(255):
        exp_table[index] = value
        log_table[value] = index
        value <<= 1
        if value & 0x100:
            value ^= 0x11D
    for index in range(255, 512):
        exp_table[index] = exp_table[index - 255]
    return exp_table, log_table


_GF_EXP, _GF_LOG = _build_gf_tables()


def _gf_mul(a: int, b: int) -> int:
    """GF(256) 乘法。"""
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> List[int]:
    """生成给定次数的 Reed-Solomon 生成多项式（高次项在前）。"""
    poly = [1]
    for index in range(degree):
        root = _GF_EXP[index]
        next_poly = [0] * (len(poly) + 1)
        for pos, coefficient in enumerate(poly):
            next_poly[pos] ^= coefficient
            next_poly[pos + 1] ^= _gf_mul(coefficient, root)
        poly = next_poly
    return poly


def _rs_remainder(data: List[int], degree: int) -> List[int]:
    """计算数据码字模生成多项式的余数，即纠错码字。"""
    generator = _rs_generator(degree)
    remainder = [0] * degree
    for byte in data:
        factor = byte ^ remainder[0]
        remainder = remainder[1:] + [0]
        if factor:
            for index in range(degree):
                remainder[index] ^= _gf_mul(generator[index + 1], factor)
    return remainder


# ---------------------------------------------------------------- 位流与编码


def _data_codeword_count(version: int) -> int:
    """返回指定版本（纠错等级 L）的数据码字总数。"""
    g1_count, g1_data, g2_count, g2_data, _ec = _VERSION_BLOCKS_L[version]
    return g1_count * g1_data + g2_count * g2_data


def _char_count_bits(version: int) -> int:
    """Byte 模式字符计数指示符位数：V1~9 为 8 位，V10~26 为 16 位。"""
    return 8 if version <= 9 else 16


def _select_version(byte_length: int) -> int:
    """按 UTF-8 字节长度选择可容纳的最小版本；超限抛出 ValueError。"""
    for version in range(_MIN_VERSION, _MAX_VERSION + 1):
        capacity_bits = _data_codeword_count(version) * 8
        needed_bits = 4 + _char_count_bits(version) + byte_length * 8
        if needed_bits <= capacity_bits:
            return version
    max_bytes = (_data_codeword_count(_MAX_VERSION) * 8 - 4 - 16) // 8
    raise ValueError(
        f"文本过长：UTF-8 编码后 {byte_length} 字节，超过 QR Version {_MAX_VERSION}-L "
        f"最大容量 {max_bytes} 字节"
    )


def _encode_data_codewords(payload: bytes, version: int) -> List[int]:
    """把 Byte 模式载荷编码为带终止符与填充字节的数据码字序列。"""
    capacity_bits = _data_codeword_count(version) * 8
    bits: List[int] = []

    def append_bits(value: int, count: int) -> None:
        for shift in range(count - 1, -1, -1):
            bits.append((value >> shift) & 1)

    append_bits(0b0100, 4)  # Byte 模式指示符
    append_bits(len(payload), _char_count_bits(version))
    for byte in payload:
        append_bits(byte, 8)

    # 终止符：最多 4 个 0 位
    terminator = min(4, capacity_bits - len(bits))
    bits.extend([0] * terminator)
    # 补齐到字节边界
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords: List[int] = []
    for index in range(0, len(bits), 8):
        byte = 0
        for offset in range(8):
            byte = (byte << 1) | bits[index + offset]
        codewords.append(byte)

    # 交替填充 0xEC / 0x11 直到填满数据码字容量
    pad_bytes = (0xEC, 0x11)
    pad_index = 0
    while len(codewords) < _data_codeword_count(version):
        codewords.append(pad_bytes[pad_index % 2])
        pad_index += 1
    return codewords


def _interleave_with_ec(data_codewords: List[int], version: int) -> List[int]:
    """按标准分块计算 Reed-Solomon 纠错码并交错排列数据/纠错码字。"""
    g1_count, g1_data, g2_count, g2_data, ec_count = _VERSION_BLOCKS_L[version]
    block_specs = [(g1_data, g1_count), (g2_data, g2_count)]
    data_blocks: List[List[int]] = []
    ec_blocks: List[List[int]] = []
    cursor = 0
    for size, count in block_specs:
        for _ in range(count):
            block = data_codewords[cursor : cursor + size]
            cursor += size
            data_blocks.append(block)
            ec_blocks.append(_rs_remainder(block, ec_count))

    result: List[int] = []
    max_data_len = max((len(block) for block in data_blocks), default=0)
    for index in range(max_data_len):
        for block in data_blocks:
            if index < len(block):
                result.append(block[index])
    for index in range(ec_count):
        for block in ec_blocks:
            result.append(block[index])
    return result


# ---------------------------------------------------------------- 矩阵绘制


def _mask_condition(mask_id: int, row: int, col: int) -> bool:
    """返回指定掩码在该坐标是否翻转模块。"""
    if mask_id == 0:
        return (row + col) % 2 == 0
    if mask_id == 1:
        return row % 2 == 0
    if mask_id == 2:
        return col % 3 == 0
    if mask_id == 3:
        return (row + col) % 3 == 0
    if mask_id == 4:
        return (row // 2 + col // 3) % 2 == 0
    if mask_id == 5:
        product = row * col
        return product % 2 + product % 3 == 0
    if mask_id == 6:
        product = row * col
        return (product % 2 + product % 3) % 2 == 0
    return ((row + col) % 2 + (row * col) % 3) % 2 == 0


def _format_bits(mask_id: int) -> int:
    """计算 15 位格式信息（5 位数据 + BCH(15,5) 校验 + 固定掩码 0x5412）。"""
    data = (_EC_LEVEL_L_BITS << 3) | mask_id
    remainder = data
    for _ in range(10):
        remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537)
    return ((data << 10) | remainder) ^ 0x5412


def _version_bits(version: int) -> int:
    """计算 18 位版本信息（6 位版本号 + BCH(18,6) 校验，V7+ 使用）。"""
    remainder = version
    for _ in range(12):
        remainder = (remainder << 1) ^ ((remainder >> 11) * 0x1F25)
    return (version << 12) | remainder


class _ModuleCanvas:
    """QR 矩阵画布：区分功能模块与数据模块，便于掩码与格式信息绘制。"""

    def __init__(self, size: int) -> None:
        self.size = size
        self.modules: List[List[bool]] = [
            [False] * size for _ in range(size)
        ]
        self.is_function: List[List[bool]] = [
            [False] * size for _ in range(size)
        ]

    def set_function(self, row: int, col: int, dark: bool) -> None:
        self.modules[row][col] = bool(dark)
        self.is_function[row][col] = True

    def draw_finder(self, top: int, left: int) -> None:
        # 连同外侧 1 模块白色分隔符一起绘制（范围 -1..7）
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                row = top + dr
                col = left + dc
                if not (0 <= row < self.size and 0 <= col < self.size):
                    continue
                inside = 0 <= dr <= 6 and 0 <= dc <= 6
                dark = inside and (
                    dr in (0, 6)
                    or dc in (0, 6)
                    or (2 <= dr <= 4 and 2 <= dc <= 4)
                )
                self.set_function(row, col, dark)

    def draw_alignment(self, center_row: int, center_col: int) -> None:
        for dr in range(-2, 3):
            for dc in range(-2, 3):
                # 5x5：外环与中心为深色，其余为浅色
                dark = max(abs(dr), abs(dc)) != 1
                self.set_function(center_row + dr, center_col + dc, dark)

    def draw_format(self, mask_id: int) -> None:
        bits = _format_bits(mask_id)
        size = self.size

        def bit(index: int) -> bool:
            return ((bits >> index) & 1) != 0

        # 第一份格式信息（左上角周围）
        for index in range(6):
            self.set_function(index, 8, bit(index))
        self.set_function(7, 8, bit(6))
        self.set_function(8, 8, bit(7))
        self.set_function(8, 7, bit(8))
        for index in range(9, 15):
            self.set_function(8, 14 - index, bit(index))
        # 第二份格式信息（右上 / 左下）
        for index in range(8):
            self.set_function(8, size - 1 - index, bit(index))
        for index in range(8, 15):
            self.set_function(size - 15 + index, 8, bit(index))

    def draw_version(self, version: int) -> None:
        if version < 7:
            return
        bits = _version_bits(version)
        size = self.size
        for index in range(18):
            dark = ((bits >> index) & 1) != 0
            a = size - 11 + index % 3
            b = index // 3
            self.set_function(b, a, dark)
            self.set_function(a, b, dark)


def _draw_base_patterns(version: int) -> _ModuleCanvas:
    """绘制所有功能图案并预留格式/版本信息区域。"""
    size = 17 + 4 * version
    canvas = _ModuleCanvas(size)

    # 三个定位图案及分隔符
    canvas.draw_finder(0, 0)
    canvas.draw_finder(0, size - 7)
    canvas.draw_finder(size - 7, 0)

    # 时序列（第 6 行与第 6 列，跳过定位图案分隔区）
    for index in range(8, size - 8):
        dark = index % 2 == 0
        canvas.set_function(6, index, dark)
        canvas.set_function(index, 6, dark)

    # 对齐图案（V2+），跳过与三个定位图案重叠的三个角
    positions = _ALIGNMENT_PATTERN_POSITIONS[version]
    last = len(positions) - 1
    for row_index, center_row in enumerate(positions):
        for col_index, center_col in enumerate(positions):
            if (
                (row_index == 0 and col_index == 0)
                or (row_index == 0 and col_index == last)
                or (row_index == last and col_index == 0)
            ):
                continue
            canvas.draw_alignment(center_row, center_col)

    # 固定黑点（Dark module）与预留格式信息
    canvas.set_function(size - 8, 8, True)
    canvas.draw_format(0)
    canvas.draw_version(version)
    return canvas


def _place_codewords(canvas: _ModuleCanvas, codewords: List[int]) -> None:
    """按标准上下蛇形路径把码字位填入非功能模块。"""
    size = canvas.size
    bits: List[int] = []
    for byte in codewords:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)

    bit_index = 0
    right = size - 1
    while right >= 1:
        if right == 6:
            # 跳过第 6 列时序列
            right = 5
        upward = ((right + 1) & 2) == 0
        for step in range(size):
            row = (size - 1 - step) if upward else step
            for offset in range(2):
                col = right - offset
                if canvas.is_function[row][col]:
                    continue
                if bit_index < len(bits):
                    canvas.modules[row][col] = bits[bit_index] == 1
                    bit_index += 1
                else:
                    # 剩余填充位（Remainder bits）保持浅色，随后照常参与掩码
                    canvas.modules[row][col] = False
        right -= 2


def _apply_mask(canvas: _ModuleCanvas, mask_id: int) -> List[List[bool]]:
    """返回应用指定掩码并写入对应格式信息的矩阵副本。"""
    size = canvas.size
    result = [row[:] for row in canvas.modules]
    for row in range(size):
        for col in range(size):
            if not canvas.is_function[row][col] and _mask_condition(mask_id, row, col):
                result[row][col] = not result[row][col]
    # 覆盖写入该掩码对应的最终格式信息位
    bits = _format_bits(mask_id)

    def bit(index: int) -> bool:
        return ((bits >> index) & 1) != 0

    for index in range(6):
        result[index][8] = bit(index)
    result[7][8] = bit(6)
    result[8][8] = bit(7)
    result[8][7] = bit(8)
    for index in range(9, 15):
        result[8][14 - index] = bit(index)
    for index in range(8):
        result[8][size - 1 - index] = bit(index)
    for index in range(8, 15):
        result[size - 15 + index][8] = bit(index)
    return result


def _penalty_score(matrix: List[List[bool]]) -> int:
    """按 ISO/IEC 18004 四条规则计算掩码罚分（越低越优）。"""
    size = len(matrix)
    score = 0

    # 规则 1：行/列连续同色模块 >=5 的罚分
    for row in range(size):
        run_color = matrix[row][0]
        run_len = 1
        for col in range(1, size):
            value = matrix[row][col]
            if value == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    score += run_len - 2
                run_color = value
                run_len = 1
        if run_len >= 5:
            score += run_len - 2
    for col in range(size):
        run_color = matrix[0][col]
        run_len = 1
        for row in range(1, size):
            value = matrix[row][col]
            if value == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    score += run_len - 2
                run_color = value
                run_len = 1
        if run_len >= 5:
            score += run_len - 2

    # 规则 2：2x2 同色块罚分
    for row in range(size - 1):
        for col in range(size - 1):
            value = matrix[row][col]
            if (
                value == matrix[row + 1][col]
                and value == matrix[row][col + 1]
                and value == matrix[row + 1][col + 1]
            ):
                score += 3

    # 规则 3：类似定位图案 1:1:3:1:1 且一侧有 4 个浅色模块的罚分
    pattern_a = [True, False, True, True, True, False, True, False, False, False, False]
    pattern_b = [False, False, False, False, True, False, True, True, True, False, True]
    for row in range(size):
        line = matrix[row]
        for col in range(size - 10):
            window = line[col : col + 11]
            if window == pattern_a or window == pattern_b:
                score += 40
    for col in range(size):
        line = [matrix[row][col] for row in range(size)]
        for row in range(size - 10):
            window = line[row : row + 11]
            if window == pattern_a or window == pattern_b:
                score += 40

    # 规则 4：深色模块占比偏离 50% 的罚分
    dark_count = sum(1 for row in matrix for cell in row if cell)
    total = size * size
    percent = dark_count * 100 / total
    score += int(abs(percent - 50) // 5) * 10
    return score


def make_qr_matrix(text: str) -> List[List[bool]]:
    """把文本编码为 QR Code 模块矩阵（Byte 模式 UTF-8，纠错等级 L，Version 1~10）。

    返回的矩阵不含静区，``True`` 表示深色模块、``False`` 表示浅色模块；
    文本为空串也允许编码；超过 V10-L 容量（271 字节）时抛出 ``ValueError``。
    """
    if not isinstance(text, str):
        raise ValueError("text 必须是字符串")
    payload = text.encode("utf-8")
    version = _select_version(len(payload))
    data_codewords = _encode_data_codewords(payload, version)
    final_codewords = _interleave_with_ec(data_codewords, version)

    canvas = _draw_base_patterns(version)
    _place_codewords(canvas, final_codewords)

    best_matrix: List[List[bool]] = []
    best_score = -1
    for mask_id in range(8):
        candidate = _apply_mask(canvas, mask_id)
        score = _penalty_score(candidate)
        if best_score < 0 or score < best_score:
            best_score = score
            best_matrix = candidate
    return best_matrix


def render_qr_svg(
    text: str,
    *,
    box_size: int = 5,
    border: int = 4,
    title: str = "QR Code",
) -> str:
    """渲染自包含 QR Code SVG（含白色背景与静区、严格标题转义）。"""
    if isinstance(box_size, bool) or not isinstance(box_size, int) or box_size <= 0:
        raise ValueError("box_size 必须是正整数")
    if isinstance(border, bool) or not isinstance(border, int) or border < 0:
        raise ValueError("border 必须是非负整数")
    if title is None:
        title = ""
    title_text = str(title)
    matrix = make_qr_matrix(text)
    size = len(matrix)
    total_modules = size + 2 * border
    view_size = total_modules * box_size

    dark_parts: List[str] = []
    for row, line in enumerate(matrix):
        for col, dark in enumerate(line):
            if not dark:
                continue
            x = (col + border) * box_size
            y = (row + border) * box_size
            dark_parts.append(
                f"M{x} {y}h{box_size}v{box_size}h-{box_size}z"
            )
    path_data = "".join(dark_parts)
    escaped_title = html.escape(title_text, quote=True)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {view_size} {view_size}" '
        f'width="{view_size}" height="{view_size}" role="img" '
        f'aria-label="{escaped_title}" shape-rendering="crispEdges">\n'
        f"<title>{escaped_title}</title>\n"
        f'<rect x="0" y="0" width="{view_size}" height="{view_size}" fill="#ffffff"/>\n'
        f'<path fill="#000000" d="{path_data}"/>\n'
        "</svg>\n"
    )


__all__ = ["make_qr_matrix", "render_qr_svg"]
