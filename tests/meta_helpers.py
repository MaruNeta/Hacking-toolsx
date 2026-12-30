"""Shared fixtures for metadata tests (images with EXIF/GPS, PDF, Office)."""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path


def ascii_data(value: str) -> bytes:
    return value.encode("ascii") + b"\0"


def rational_data(values: list[tuple[int, int]]) -> bytes:
    return b"".join(struct.pack("<II", numerator, denominator) for numerator, denominator in values)


def build_exif() -> bytes:
    """Build a minimal EXIF block with IFD0 and a GPS IFD."""
    make = ascii_data("TestCam")
    model = ascii_data("Model X")
    software = ascii_data("TestApp/1.0")
    datetime_ = ascii_data("2026:01:02 03:04:05")
    lat = rational_data([(37, 1), (15, 1), (30, 1)])
    lon = rational_data([(122, 1), (26, 1), (12, 1)])
    altitude = struct.pack("<II", 1250, 100)

    ifd0_size = 2 + 12 * 5 + 4
    gps_size = 2 + 12 * 6 + 4
    data_start = 8 + ifd0_size + gps_size

    cursor = data_start
    make_offset = cursor
    cursor += len(make)
    model_offset = cursor
    cursor += len(model)
    software_offset = cursor
    cursor += len(software)
    datetime_offset = cursor
    cursor += len(datetime_)
    lat_offset = cursor
    cursor += len(lat)
    lon_offset = cursor
    cursor += len(lon)
    altitude_offset = cursor

    def entry(tag: int, kind: int, count: int, payload: bytes | int) -> bytes:
        if isinstance(payload, int):
            return struct.pack("<HHI", tag, kind, count) + struct.pack("<I", payload)
        return struct.pack("<HHI", tag, kind, count) + payload.ljust(4, b"\0")

    ifd0 = b"".join(
        [
            struct.pack("<H", 5),
            entry(271, 2, len(make), make_offset),
            entry(272, 2, len(model), model_offset),
            entry(305, 2, len(software), software_offset),
            entry(306, 2, len(datetime_), datetime_offset),
            entry(0x8825, 4, 1, 8 + ifd0_size),
            struct.pack("<I", 0),
        ]
    )
    gps = b"".join(
        [
            struct.pack("<H", 6),
            entry(1, 2, 2, b"N\0\0\0"),
            entry(2, 5, 3, lat_offset),
            entry(3, 2, 2, b"E\0\0\0"),
            entry(4, 5, 3, lon_offset),
            entry(5, 1, 1, b"\0\0\0\0"),
            entry(6, 5, 1, altitude_offset),
            struct.pack("<I", 0),
        ]
    )
    data = make + model + software + datetime_ + lat + lon + altitude
    return b"Exif\0\0" + b"II" + struct.pack("<HI", 42, 8) + ifd0 + gps + data


def make_jpeg_with_gps(path: Path) -> None:
    """Write a small JPEG containing EXIF with GPS coordinates."""
    from PIL import Image

    buffer = io.BytesIO()
    Image.new("RGB", (16, 16), "white").save(buffer, format="JPEG", quality=90)
    jpeg = buffer.getvalue()
    exif = build_exif()
    app1 = b"\xff\xe1" + struct.pack(">H", len(exif) + 2) + exif
    path.write_bytes(b"\xff\xd8" + app1 + jpeg[2:])


def make_pdf(path: Path) -> None:
    """Write a minimal PDF with author and creation metadata."""
    from pypdf import PdfWriter

    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.add_metadata(
        {
            "/Author": "Alice Example",
            "/Creator": "SmokeTest",
            "/CreationDate": "D:20260102030405Z",
        }
    )
    with path.open("wb") as handle:
        writer.write(handle)


def make_docx(path: Path) -> None:
    """Write a minimal Office Open XML document with author and app metadata."""
    core = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties
xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
xmlns:dc="http://purl.org/dc/elements/1.1/"
xmlns:dcterms="http://purl.org/dc/terms/"
xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<dc:creator>Alice Example</dc:creator>
<cp:lastModifiedBy>Bob</cp:lastModifiedBy>
<dcterms:created xsi:type="dcterms:W3CDTF">2026-01-02T03:04:05Z</dcterms:created>
<dcterms:modified xsi:type="dcterms:W3CDTF">2026-01-02T04:05:06Z</dcterms:modified>
</cp:coreProperties>"""
    app = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
<Application>Microsoft Office Word</Application>
<Company>Acme Corp</Company>
<Pages>3</Pages>
</Properties>"""
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("docProps/core.xml", core)
        archive.writestr("docProps/app.xml", app)
