"""Tests for image, PDF, and Office metadata extraction."""

from __future__ import annotations

from pathlib import Path

import pytest
from meta_helpers import make_docx, make_jpeg_with_gps, make_pdf

from modules.osint.metadata import extract_metadata


def test_image_extracts_gps_and_device_metadata(tmp_path: Path) -> None:
    path = tmp_path / "photo.jpg"
    make_jpeg_with_gps(path)

    outcome = extract_metadata(path)
    kinds = {finding.kind for finding in outcome.findings}

    assert "gps_metadata" in kinds
    assert "image_metadata" in kinds
    assert outcome.errors == []
    gps = next(finding for finding in outcome.findings if finding.kind == "gps_metadata")
    assert gps.evidence["latitude"] == pytest.approx(37.25833333, abs=1e-6)
    assert gps.evidence["longitude"] == pytest.approx(122.43666667, abs=1e-6)


def test_pdf_extracts_document_metadata(tmp_path: Path) -> None:
    path = tmp_path / "doc.pdf"
    make_pdf(path)

    outcome = extract_metadata(path)
    finding = next(item for item in outcome.findings if item.kind == "document_metadata")

    assert outcome.errors == []
    assert finding.evidence["Author"] == "Alice Example"
    assert finding.evidence["Creator"] == "SmokeTest"


def test_office_extracts_author_and_application_metadata(tmp_path: Path) -> None:
    path = tmp_path / "doc.docx"
    make_docx(path)

    outcome = extract_metadata(path)
    kinds = {finding.kind for finding in outcome.findings}

    assert "document_metadata" in kinds
    assert outcome.errors == []
    combined = " ".join(
        str(value) for finding in outcome.findings for value in finding.evidence.values()
    )
    assert "Alice Example" in combined
    assert "Acme Corp" in combined


def test_unsupported_format_returns_error(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_text("nothing to audit\n", encoding="utf-8")

    outcome = extract_metadata(path)

    assert outcome.findings == []
    assert [error.kind for error in outcome.errors] == ["unsupported_format"]


def test_invalid_image_returns_error(tmp_path: Path) -> None:
    path = tmp_path / "broken.jpg"
    path.write_text("not an image\n", encoding="utf-8")

    outcome = extract_metadata(path)

    assert outcome.findings == []
    assert [error.kind for error in outcome.errors] == ["image_read_error"]


def test_metadata_rejects_directory_and_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        extract_metadata(tmp_path)
    with pytest.raises(ValueError):
        extract_metadata(tmp_path / "missing.jpg")
