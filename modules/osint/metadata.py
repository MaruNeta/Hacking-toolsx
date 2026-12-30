"""Metadata extraction for images, PDFs, and Office documents."""

from __future__ import annotations

import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.models import Finding, Location, ScanError, Severity, make_finding

IMAGE_SUFFIXES = frozenset(
    {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".webp", ".bmp", ".gif", ".heic", ".avif"}
)
OFFICE_SUFFIXES = frozenset({".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt"})
PDF_SUFFIXES = frozenset({".pdf"})

GPS_IFD_TAG = 0x8825
MAKE_TAG = 271
MODEL_TAG = 272
SOFTWARE_TAG = 305
DATETIME_TAG = 306


@dataclass
class MetadataOutcome:
    """Findings, errors, and metadata from one metadata extraction."""

    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


def _clip(value: Any, limit: int = 300) -> str:
    """Convert metadata to a single-line, bounded string."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    text = " ".join(str(value).split())
    return text[:limit] + ("..." if len(text) > limit else "")


def _rational_to_float(value: Any) -> float | None:
    if isinstance(value, (tuple, list)) and len(value) == 2:
        numerator, denominator = value
        try:
            return float(numerator) / float(denominator)
        except (TypeError, ValueError, ZeroDivisionError):
            return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _dms_to_decimal(values: Any, reference: Any) -> float | None:
    """Convert degrees/minutes/seconds to decimal degrees with a hemispheric sign."""
    if values is None:
        return None
    try:
        parts = list(values)
    except TypeError:
        return None
    if len(parts) != 3:
        return None
    degrees = _rational_to_float(parts[0])
    minutes = _rational_to_float(parts[1])
    seconds = _rational_to_float(parts[2])
    if None in (degrees, minutes, seconds):
        return None
    decimal = degrees + (minutes / 60.0) + (seconds / 3600.0)
    if str(reference).strip().upper()[:1] in {"S", "W"}:
        decimal = -decimal
    return decimal


def _gps_from_exif(exif: Any) -> dict[str, Any]:
    """Return latitude, longitude, and optional altitude from a GPS IFD."""
    try:
        gps_ifd = exif.get_ifd(GPS_IFD_TAG)
    except Exception:
        return {}
    if not gps_ifd:
        return {}

    latitude = _dms_to_decimal(gps_ifd.get(2), gps_ifd.get(1))
    longitude = _dms_to_decimal(gps_ifd.get(4), gps_ifd.get(3))
    if latitude is None or longitude is None:
        return {}

    result: dict[str, Any] = {
        "latitude": round(latitude, 8),
        "longitude": round(longitude, 8),
    }
    altitude = _rational_to_float(gps_ifd.get(6))
    if altitude is not None:
        result["altitude"] = round(altitude, 2)
    return result


def _image_metadata(path: Path) -> MetadataOutcome:
    """Extract EXIF/GPS and device information from an image."""
    findings: list[Finding] = []
    errors: list[ScanError] = []
    metadata: dict[str, Any] = {"format": "image", "suffix": path.suffix.lower()}

    try:
        from PIL import Image
    except ImportError as exc:  # pragma: no cover - Pillow is a core dependency
        errors.append(
            ScanError(
                module="osint",
                kind="dependency_error",
                message=f"Pillow is unavailable: {exc}",
                target=str(path),
            )
        )
        return MetadataOutcome(findings, errors, metadata)

    try:
        with Image.open(path) as image:
            metadata.update({"width": image.width, "height": image.height, "mode": image.mode})
            exif = image.getexif()
            if not exif:
                metadata["exif"] = {}
                return MetadataOutcome(findings, errors, metadata)

            gps = _gps_from_exif(exif)
            if gps:
                findings.append(
                    make_finding(
                        module="osint",
                        kind="gps_metadata",
                        title="Image metadata contains GPS coordinates",
                        severity=Severity.LOW,
                        detail=(
                            "The image embeds GPS coordinates that can reveal where the photo "
                            f"was captured: {gps['latitude']}, {gps['longitude']}."
                        ),
                        evidence=gps,
                        location=Location(path=path.name),
                        remediation=(
                            "Remove EXIF/GPS metadata with an exif tool or re-export the image "
                            "before sharing it."
                        ),
                        target=path.name,
                    )
                )

            device = {
                "make": exif.get(MAKE_TAG),
                "model": exif.get(MODEL_TAG),
                "software": exif.get(SOFTWARE_TAG),
                "date_time": exif.get(DATETIME_TAG),
            }
            device = {key: _clip(value) for key, value in device.items() if value not in (None, "")}
            if device:
                findings.append(
                    make_finding(
                        module="osint",
                        kind="image_metadata",
                        title="Image metadata contains device and software information",
                        severity=Severity.INFO,
                        detail=(
                            "The image embeds camera, software, or timestamp metadata that can "
                            "reveal capture details."
                        ),
                        evidence=device,
                        location=Location(path=path.name),
                        remediation=(
                            "Strip metadata when the device or capture time is not sensitive."
                        ),
                        target=path.name,
                    )
                )

            metadata["exif"] = {
                _clip(key): _clip(value) for key, value in exif.items() if int(key) != GPS_IFD_TAG
            }
    except Exception as exc:
        errors.append(
            ScanError(
                module="osint",
                kind="image_read_error",
                message=f"{type(exc).__name__}: {exc}",
                target=str(path),
            )
        )

    return MetadataOutcome(findings=findings, errors=errors, metadata=metadata)


def _clean_pdf_key(key: Any) -> str:
    return str(key).lstrip("/").strip()


def _pdf_metadata(path: Path) -> MetadataOutcome:
    """Extract Info-dictionary metadata from a PDF."""
    findings: list[Finding] = []
    errors: list[ScanError] = []
    metadata: dict[str, Any] = {"format": "pdf"}

    try:
        from pypdf import PdfReader

        reader = PdfReader(str(path))
        metadata["pages"] = len(reader.pages)
        raw = reader.metadata or {}
        fields = {_clean_pdf_key(key): _clip(value) for key, value in raw.items()}
        metadata["metadata"] = fields

        interesting = {
            key: value
            for key, value in fields.items()
            if key
            in {
                "Author",
                "Creator",
                "Producer",
                "Title",
                "Subject",
                "Keywords",
                "CreationDate",
                "ModDate",
            }
        }
        if interesting:
            findings.append(
                make_finding(
                    module="osint",
                    kind="document_metadata",
                    title="PDF metadata contains document information",
                    severity=Severity.INFO,
                    detail=(
                        "The PDF includes metadata fields that can reveal authors, producers, "
                        "or creation times."
                    ),
                    evidence=interesting,
                    location=Location(path=path.name),
                    remediation=(
                        "Remove document metadata with a sanitization tool before distribution."
                    ),
                    target=path.name,
                )
            )
    except Exception as exc:
        errors.append(
            ScanError(
                module="osint",
                kind="pdf_read_error",
                message=f"{type(exc).__name__}: {exc}",
                target=str(path),
            )
        )

    return MetadataOutcome(findings=findings, errors=errors, metadata=metadata)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _read_xml_parts(archive: zipfile.ZipFile, name: str) -> dict[str, str]:
    try:
        data = archive.read(name)
    except KeyError:
        return {}
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return {}
    return {
        _local_name(element.tag): _clip(element.text, 300)
        for element in root.iter()
        if element.text and element.text.strip()
    }


def _office_metadata(path: Path) -> MetadataOutcome:
    """Extract core and app properties from an Office Open XML document."""
    findings: list[Finding] = []
    errors: list[ScanError] = []
    metadata: dict[str, Any] = {"format": "office"}

    try:
        with zipfile.ZipFile(path) as archive:
            core = _read_xml_parts(archive, "docProps/core.xml")
            app = _read_xml_parts(archive, "docProps/app.xml")
        metadata["core"] = core
        metadata["app"] = app

        authors = {
            key: value
            for key, value in core.items()
            if key in {"creator", "lastModifiedBy", "title", "description", "subject"}
        }
        if authors:
            findings.append(
                make_finding(
                    module="osint",
                    kind="document_metadata",
                    title="Office document metadata contains author information",
                    severity=Severity.LOW,
                    detail=(
                        "The Office document contains author, title, or description metadata "
                        "that can reveal personal or organizational information."
                    ),
                    evidence=authors,
                    location=Location(path=path.name),
                    remediation=(
                        "Remove document properties and author information before distribution."
                    ),
                    target=path.name,
                )
            )

        application = {
            key: value
            for key, value in app.items()
            if key in {"Application", "AppVersion", "Company", "Pages", "Words", "Documents"}
        }
        if application:
            findings.append(
                make_finding(
                    module="osint",
                    kind="document_metadata",
                    title="Office document metadata includes application details",
                    severity=Severity.INFO,
                    detail=(
                        "The Office document records the application and company that created it."
                    ),
                    evidence=application,
                    location=Location(path=path.name),
                    remediation="Strip application and company metadata when not required.",
                    target=path.name,
                )
            )

        timestamps = {key: value for key, value in core.items() if key in {"created", "modified"}}
        if timestamps:
            findings.append(
                make_finding(
                    module="osint",
                    kind="document_metadata",
                    title="Office document metadata includes timestamps",
                    severity=Severity.INFO,
                    detail="The Office document records creation or modification timestamps.",
                    evidence=timestamps,
                    location=Location(path=path.name),
                    remediation="Remove timestamps if the exact editing history is sensitive.",
                    target=path.name,
                )
            )
    except Exception as exc:
        errors.append(
            ScanError(
                module="osint",
                kind="office_read_error",
                message=f"{type(exc).__name__}: {exc}",
                target=str(path),
            )
        )

    return MetadataOutcome(findings=findings, errors=errors, metadata=metadata)


def extract_metadata(path: Path) -> MetadataOutcome:
    """Extract privacy-relevant metadata from an image, PDF, or Office document."""
    if not path.exists():
        raise ValueError(f"File does not exist: {path}")
    if path.is_dir():
        raise ValueError(f"Expected a file, got a directory: {path}")

    suffix = path.suffix.lower()
    if suffix in IMAGE_SUFFIXES:
        return _image_metadata(path)
    if suffix in PDF_SUFFIXES:
        return _pdf_metadata(path)
    if suffix in OFFICE_SUFFIXES:
        return _office_metadata(path)

    return MetadataOutcome(
        findings=[],
        errors=[
            ScanError(
                module="osint",
                kind="unsupported_format",
                message=f"No metadata extractor for suffix '{suffix or 'none'}'",
                target=str(path),
            )
        ],
        metadata={"format": "unsupported", "suffix": suffix},
    )
