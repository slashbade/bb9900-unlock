import struct
import zlib
from pathlib import Path

SIZE = 48


def pixel_line(pixels, x0, y0, x1, y1, color, thickness=2):
    steps = max(abs(x1 - x0), abs(y1 - y0), 1)
    for step in range(steps + 1):
        x = round(x0 + (x1 - x0) * step / steps)
        y = round(y0 + (y1 - y0) * step / steps)
        for dx in range(-thickness // 2, thickness // 2 + 1):
            for dy in range(-thickness // 2, thickness // 2 + 1):
                if 0 <= x + dx < SIZE and 0 <= y + dy < SIZE:
                    pixels[y + dy][x + dx] = color


def write_icon(path):
    pixels = []
    for y in range(SIZE):
        row = []
        for x in range(SIZE):
            if (x < 6 and y < 6 and (x - 6) ** 2 + (y - 6) ** 2 > 36) or \
                    (x >= 42 and y < 6 and (x - 41) ** 2 + (y - 6) ** 2 > 36) or \
                    (x < 6 and y >= 42 and (x - 6) ** 2 + (y - 41) ** 2 > 36) or \
                    (x >= 42 and y >= 42 and (x - 41) ** 2 + (y - 41) ** 2 > 36):
                row.append((0, 0, 0, 0))
            else:
                row.append((18, 68 + y, 128 + y * 2, 255))
        pixels.append(row)
    white = (245, 250, 255, 255)
    outline = [(12, 10), (36, 10), (36, 24), (32, 34), (24, 39),
               (16, 34), (12, 24), (12, 10)]
    for start, end in zip(outline, outline[1:]):
        pixel_line(pixels, *start, *end, white)
    pixel_line(pixels, 17, 24, 22, 29, white, 3)
    pixel_line(pixels, 22, 29, 33, 18, white, 3)

    raw = b"".join(b"\x00" + b"".join(bytes(pixel) for pixel in row) for row in pixels)

    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(raw, 9))
    png += chunk(b"IEND", b"")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(png)


if __name__ == "__main__":
    write_icon(Path(__file__).parent / "assets" / "ProbeSuite.png")
