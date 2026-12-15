"""Export BYDLO icons with resvg-py 0.5.0. No external icon compiler needed."""
from pathlib import Path
from struct import pack
from xml.etree import ElementTree as ET

from resvg_py import svg_to_bytes

assets = Path(__file__).resolve().parents[1] / "ui" / "assets"
ET.register_namespace("", "http://www.w3.org/2000/svg")
mark = ET.parse(assets / "bydlo.svg").getroot()
black = ET.tostring(mark, encoding="unicode")
mark.set("fill", "#fff")
white = ET.tostring(mark, encoding="unicode")
# Keep the mark visible on panels that do not recolor symbolic icons.
_, _, width, height = mark.get("viewBox").split()
mark.insert(0, ET.Element("rect", width=width, height=height, rx="3", fill="#000"))
tile = ET.tostring(mark, encoding="unicode")


def png(svg, size):
    return svg_to_bytes(svg_string=svg, width=size, height=size)


for name, svg in [("tray-black", black), ("tray-white", white), ("bydlo-256", tile)]:
    (assets / f"{name}.png").write_bytes(png(svg, 256))

sizes = (16, 20, 24, 32, 40, 48, 64, 128, 256)
directory = bytearray(pack("<HHH", 0, 1, len(sizes)))
payload = bytearray()
for size in sizes:
    image = png(tile, size)
    # ICO uses zero for 256 and offsets from the start of the file.
    offset = 6 + 16 * len(sizes) + len(payload)
    directory += pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(image), offset)
    payload += image
(assets / "bydlo.ico").write_bytes(directory + payload)


def chunk(tag, data):
    return pack(">4sI", tag, len(data) + 8) + data


icons = {16: b"icp4", 32: b"icp5", 64: b"icp6", 128: b"ic07",
         256: b"ic08", 512: b"ic09", 1024: b"ic10"}
frames = b"".join(chunk(tag, png(tile, size)) for size, tag in icons.items())
(assets / "bydlo.icns").write_bytes(chunk(b"icns", frames))
