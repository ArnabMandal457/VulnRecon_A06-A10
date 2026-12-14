
"""
Automated tests for the VulnRecon A06 SHA-256
manifest and payload integrity utility.

All filesystem operations use temporary test directories.
The actual VulnRecon release files are not modified.
"""

import copy
import hashlib
import json

from datetime import datetime
from pathlib import Path

import pytest

import tools.manifest_a06 as manifest_module

from tools.package_a06 import (
    PACKAGE_NAME,
    REQUIRED_FILES,
    SOURCE_DIRECTORIES,
    PackageEntry,
    PackageResult,
    PackagingError,
    prepare_package,
)

from tools.manifest_a06 import (
    MANIFEST_FILENAME,
    MANIFEST_SCHEMA_VERSION,
    HASH_ALGORITHM,
    HASH_CHUNK_SIZE,
    ManifestError,
    ManifestEntry,
    VerificationResult,
    calculate_sha256,
    validate_relative_path,
    collect_payload_files,
    build_manifest_entries,
    build_manifest,
    validate_manifest,
    write_manifest,
    load_manifest,
    verify_manifest,
    generate_manifest,
    print_verification_summary,
)


# ============================================================
# FIXTURES
# ============================================================


@pytest.fixture
def project(tmp_path):

    root = tmp_path / "project"

    root.mkdir()

    for directory in SOURCE_DIRECTORIES:

        (root / directory).mkdir(
            parents=True,
            exist_ok=True,
        )

    for filename in REQUIRED_FILES:

        path = root / filename

        path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        path.write_text(
            f"Temporary test content: {filename}",
            encoding="utf-8",
        )

    return root


@pytest.fixture
def package_result(project, tmp_path):

    return prepare_package(
        project_root=project,
        output_directory=tmp_path / "distribution",
    )


@pytest.fixture
def package_directory(package_result):

    return package_result.package_directory


@pytest.fixture
def manifest(project, package_result):

    return build_manifest(
        project,
        package_result,
    )


@pytest.fixture
def saved_manifest(
    project,
    package_result,
):

    return generate_manifest(
        project,
        package_result,
    )


# ============================================================
# CONSTANTS AND DATA MODELS
# ============================================================


def test_manifest_filename():

    assert MANIFEST_FILENAME == "MANIFEST.json"


def test_manifest_schema_version():

    assert MANIFEST_SCHEMA_VERSION == "1.0"


def test_hash_algorithm():

    assert HASH_ALGORITHM == "SHA-256"


def test_hash_chunk_size():

    assert HASH_CHUNK_SIZE == 65536


def test_manifest_entry():

    entry = ManifestEntry(
        relative_path="core/models.py",
        size_bytes=100,
        sha256="a" * 64,
    )

    assert entry.relative_path == "core/models.py"
    assert entry.size_bytes == 100
    assert entry.sha256 == "a" * 64


def test_valid_verification_result():

    result = VerificationResult(
        checked_files=10,
    )

    assert result.valid is True


@pytest.mark.parametrize(
    "field",
    [
        "missing_files",
        "unexpected_files",
        "size_mismatches",
        "hash_mismatches",
    ],
)
def test_invalid_verification_result(field):

    result = VerificationResult(
        checked_files=10,
        **{field: ("example.py",)},
    )

    assert result.valid is False


# ============================================================
# SHA-256 CALCULATION
# ============================================================


def test_empty_file_hash(tmp_path):

    path = tmp_path / "empty.txt"

    path.write_bytes(b"")

    assert calculate_sha256(path) == (
        "e3b0c44298fc1c149afbf4c8996fb924"
        "27ae41e4649b934ca495991b7852b855"
    )


def test_known_sha256_value(tmp_path):

    path = tmp_path / "known.txt"

    path.write_bytes(b"abc")

    assert calculate_sha256(path) == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"VulnRecon",
        b"VulnRecon A06",
        b"\x00\x01\x02\xff",
        bytes(range(256)),
        b"line one\nline two\n",
        b"line one\r\nline two\r\n",
    ],
)
def test_hash_matches_hashlib(tmp_path, content):

    path = tmp_path / "sample.bin"

    path.write_bytes(content)

    expected = hashlib.sha256(content).hexdigest()

    assert calculate_sha256(path) == expected


@pytest.mark.parametrize(
    "size",
    [
        HASH_CHUNK_SIZE - 1,
        HASH_CHUNK_SIZE,
        HASH_CHUNK_SIZE + 1,
        HASH_CHUNK_SIZE * 3,
    ],
)
def test_chunked_hashing(tmp_path, size):

    content = b"x" * size

    path = tmp_path / "large.bin"

    path.write_bytes(content)

    assert calculate_sha256(path) == (
        hashlib.sha256(content).hexdigest()
    )


def test_hash_is_repeatable(tmp_path):

    path = tmp_path / "sample.txt"

    path.write_text(
        "Unchanged content",
        encoding="utf-8",
    )

    assert calculate_sha256(path) == (
        calculate_sha256(path)
    )


def test_hash_changes_with_content(tmp_path):

    path = tmp_path / "sample.txt"

    path.write_bytes(b"ABC")

    original = calculate_sha256(path)

    path.write_bytes(b"ABD")

    assert path.stat().st_size == 3

    assert calculate_sha256(path) != original


def test_hash_missing_file(tmp_path):

    with pytest.raises(ManifestError):

        calculate_sha256(
            tmp_path / "missing.txt"
        )


def test_hash_directory_rejected(tmp_path):

    with pytest.raises(ManifestError):

        calculate_sha256(tmp_path)


def test_hash_does_not_modify_file(tmp_path):

    path = tmp_path / "sample.txt"

    content = b"Original content"

    path.write_bytes(content)

    calculate_sha256(path)

    assert path.read_bytes() == content


# ============================================================
# PORTABLE PATH VALIDATION
# ============================================================


@pytest.mark.parametrize(
    "value",
    [
        "requirements.txt",
        "HANDOFF.md",
        "core/models.py",
        "lab/app.py",
        "docs/A06/README.md",
        "modules/a06_insecure_design/scanner.py",
        "reports/evaluation/a06_benchmark.json",
        "folder/file with spaces.txt",
        "folder/manifest.json",
    ],
)
def test_valid_relative_paths(value):

    result = validate_relative_path(value)

    assert isinstance(result, Path)

    assert result.as_posix() == value


@pytest.mark.parametrize(
    "value",
    [
        None,
        123,
        True,
        [],
        {},
    ],
)
def test_non_string_paths_rejected(value):

    with pytest.raises(ManifestError):

        validate_relative_path(value)


@pytest.mark.parametrize(
    "value",
    [
        "",
        ".",
        "..",
        "../outside.py",
        "core/../outside.py",
        "core/./models.py",
        "/absolute.py",
        "//server/share/file.py",
        "C:/Windows/file.py",
        "C:relative.py",
        r"C:\Windows\file.py",
        r"core\models.py",
        r"..\outside.py",
        "core//models.py",
        "core/models.py/",
        "file:name.py",
        "file?.py",
        "file*.py",
        'file".py',
        "file<.py",
        "file>.py",
        "file|.py",
        "file\x00.py",
        "file\n.py",
        "file\t.py",
        "folder./file.py",
        "folder /file.py",
        "file.py.",
        "file.py ",
        "MANIFEST.json",
        "manifest.json",
        "Manifest.JSON",
    ],
)
def test_unsafe_paths_rejected(value):

    with pytest.raises(ManifestError):

        validate_relative_path(value)


@pytest.mark.parametrize(
    "value",
    [
        "CON",
        "CON.txt",
        "PRN.py",
        "AUX.txt",
        "NUL",
        "nul.py",
        "COM1.txt",
        "COM9.py",
        "LPT1.txt",
        "LPT9.py",
        "COM¹.txt",
        "LPT².txt",
        "CONIN$",
        "CONOUT$",
        "folder/NUL.txt",
    ],
)
def test_reserved_windows_names_rejected(value):

    with pytest.raises(ManifestError):

        validate_relative_path(value)


# ============================================================
# PAYLOAD INVENTORY
# ============================================================


def test_collect_payload_inventory(
    package_result,
):

    actual = collect_payload_files(
        package_result.package_directory
    )

    expected = {
        entry.relative_path.as_posix()
        for entry in package_result.entries
    }

    assert actual == expected


def test_collect_excludes_manifest(
    package_directory,
):

    path = package_directory / MANIFEST_FILENAME

    path.write_text(
        "{}",
        encoding="utf-8",
    )

    actual = collect_payload_files(
        package_directory
    )

    assert MANIFEST_FILENAME not in actual


def test_collect_detects_extra_file(
    package_directory,
):

    extra = package_directory / "unexpected.txt"

    extra.write_text(
        "Unexpected content",
        encoding="utf-8",
    )

    actual = collect_payload_files(
        package_directory
    )

    assert "unexpected.txt" in actual


def test_collect_detects_nested_extra_file(
    package_directory,
):

    extra = (
        package_directory
        / "unexpected"
        / "nested.txt"
    )

    extra.parent.mkdir()

    extra.write_bytes(b"Unexpected")

    actual = collect_payload_files(
        package_directory
    )

    assert "unexpected/nested.txt" in actual


def test_collect_missing_directory(tmp_path):

    with pytest.raises(ManifestError):

        collect_payload_files(
            tmp_path / "missing"
        )


def test_collect_file_as_directory(tmp_path):

    path = tmp_path / "file.txt"

    path.write_bytes(b"content")

    with pytest.raises(ManifestError):

        collect_payload_files(path)


# ============================================================
# MANIFEST CONSTRUCTION
# ============================================================


def test_build_manifest_entries(
    project,
    package_result,
):

    entries = build_manifest_entries(
        project,
        package_result,
    )

    assert isinstance(entries, tuple)

    assert len(entries) == (
        package_result.file_count
    )

    assert all(
        isinstance(entry, ManifestEntry)
        for entry in entries
    )


def test_manifest_entries_are_sorted(
    project,
    package_result,
):

    entries = build_manifest_entries(
        project,
        package_result,
    )

    paths = [
        entry.relative_path
        for entry in entries
    ]

    assert paths == sorted(paths)


def test_manifest_entry_hashes(
    project,
    package_result,
):

    entries = build_manifest_entries(
        project,
        package_result,
    )

    for entry in entries:

        original = (
            project / entry.relative_path
        )

        staged = (
            package_result.package_directory
            / entry.relative_path
        )

        assert entry.sha256 == (
            calculate_sha256(original)
        )

        assert entry.sha256 == (
            calculate_sha256(staged)
        )


def test_manifest_entry_sizes(
    project,
    package_result,
):

    entries = build_manifest_entries(
        project,
        package_result,
    )

    for entry in entries:

        source = (
            project / entry.relative_path
        )

        assert entry.size_bytes == (
            source.stat().st_size
        )


@pytest.mark.parametrize(
    "key, expected",
    [
        ("schema_version", "1.0"),
        ("project", "VulnRecon"),
        ("module_id", "A06"),
        ("module_name", "Insecure Design"),
        ("package_name", PACKAGE_NAME),
        ("package_version", "1.0"),
        ("hash_algorithm", "SHA-256"),
    ],
)
def test_manifest_metadata(
    manifest,
    key,
    expected,
):

    assert manifest[key] == expected


def test_manifest_timestamp(manifest):

    timestamp = datetime.fromisoformat(
        manifest["generated_at"]
    )

    assert timestamp.tzinfo is not None

    assert (
        timestamp.utcoffset().total_seconds()
        == 0
    )


def test_manifest_file_count(
    manifest,
    package_result,
):

    assert manifest["file_count"] == (
        package_result.file_count
    )

    assert len(manifest["files"]) == (
        package_result.file_count
    )


def test_manifest_total_bytes(
    manifest,
    package_result,
):

    assert manifest["total_bytes"] == (
        package_result.total_bytes
    )


def test_manifest_excludes_itself(manifest):

    paths = {
        item["path"]
        for item in manifest["files"]
    }

    assert MANIFEST_FILENAME not in paths


def test_manifest_json_serializable(manifest):

    encoded = json.dumps(manifest)

    assert json.loads(encoded) == manifest


def test_build_does_not_write_manifest(
    manifest,
    package_directory,
):

    assert not (
        package_directory / MANIFEST_FILENAME
    ).exists()


def test_invalid_package_result(project):

    with pytest.raises(TypeError):

        build_manifest_entries(
            project,
            None,
        )


def test_dry_run_result_rejected(
    project,
    tmp_path,
):

    result = prepare_package(
        project_root=project,
        output_directory=tmp_path / "preview",
        dry_run=True,
    )

    with pytest.raises(
        ManifestError,
        match="dry run",
    ):

        build_manifest_entries(
            project,
            result,
        )


def test_empty_package_result_rejected(
    project,
    package_directory,
):

    result = PackageResult(
        package_directory=package_directory,
        entries=(),
        dry_run=False,
    )

    with pytest.raises(
        ManifestError,
        match="empty manifest",
    ):

        build_manifest_entries(
            project,
            result,
        )


def test_duplicate_package_entry_rejected(
    project,
    package_result,
):

    result = PackageResult(
        package_directory=(
            package_result.package_directory
        ),
        entries=(
            package_result.entries
            + (package_result.entries[0],)
        ),
        dry_run=False,
    )

    with pytest.raises(
        ManifestError,
        match="Duplicate payload path",
    ):

        build_manifest_entries(
            project,
            result,
        )


def test_incorrect_inventory_size(
    project,
    package_result,
):

    original = package_result.entries[0]

    modified = PackageEntry(
        relative_path=original.relative_path,
        size_bytes=original.size_bytes + 1,
    )

    result = PackageResult(
        package_directory=(
            package_result.package_directory
        ),
        entries=(
            (modified,)
            + package_result.entries[1:]
        ),
        dry_run=False,
    )

    with pytest.raises(
        ManifestError,
        match="Payload size mismatch",
    ):

        build_manifest_entries(
            project,
            result,
        )


# ============================================================
# ORIGINAL AND STAGED FILE COMPARISON
# ============================================================


def test_staged_size_change_rejected(
    project,
    package_result,
):

    entry = package_result.entries[0]

    path = (
        package_result.package_directory
        / entry.relative_path
    )

    path.write_bytes(
        path.read_bytes() + b"modified"
    )

    with pytest.raises(
        ManifestError,
        match="Payload size mismatch",
    ):

        build_manifest(
            project,
            package_result,
        )


def test_same_size_staged_tampering(
    project,
    package_result,
):

    entry = package_result.entries[0]

    path = (
        package_result.package_directory
        / entry.relative_path
    )

    original = path.read_bytes()

    modified = bytes(
        [original[0] ^ 1]
    ) + original[1:]

    path.write_bytes(modified)

    assert len(modified) == len(original)

    with pytest.raises(
        ManifestError,
        match="Payload hash mismatch",
    ):

        build_manifest(
            project,
            package_result,
        )


def test_same_size_original_tampering(
    project,
    package_result,
):

    entry = package_result.entries[0]

    path = project / entry.relative_path

    original = path.read_bytes()

    modified = bytes(
        [original[0] ^ 1]
    ) + original[1:]

    path.write_bytes(modified)

    with pytest.raises(
        ManifestError,
        match="Payload hash mismatch",
    ):

        build_manifest(
            project,
            package_result,
        )


def test_original_file_missing(
    project,
    package_result,
):

    entry = package_result.entries[0]

    (project / entry.relative_path).unlink()

    with pytest.raises(PackagingError):

        build_manifest(
            project,
            package_result,
        )


def test_staged_file_missing(
    project,
    package_result,
):

    entry = package_result.entries[0]

    path = (
        package_result.package_directory
        / entry.relative_path
    )

    path.unlink()

    with pytest.raises(PackagingError):

        build_manifest(
            project,
            package_result,
        )


def test_unexpected_staged_file_rejected(
    project,
    package_result,
):

    extra = (
        package_result.package_directory
        / "unexpected.txt"
    )

    extra.write_bytes(b"Unexpected")

    with pytest.raises(
        ManifestError,
        match="inventory does not match",
    ):

        build_manifest(
            project,
            package_result,
        )


# ============================================================
# MANIFEST SCHEMA VALIDATION
# ============================================================


def test_validate_correct_manifest(manifest):

    entries = validate_manifest(manifest)

    assert len(entries) == (
        manifest["file_count"]
    )


@pytest.mark.parametrize(
    "value",
    [
        None,
        [],
        "invalid",
        123,
        True,
    ],
)
def test_invalid_manifest_type(value):

    with pytest.raises(ManifestError):

        validate_manifest(value)


@pytest.mark.parametrize(
    "key",
    [
        "schema_version",
        "project",
        "module_id",
        "module_name",
        "package_name",
        "package_version",
        "hash_algorithm",
    ],
)
def test_invalid_manifest_metadata(
    manifest,
    key,
):

    manifest[key] = "invalid"

    with pytest.raises(
        ManifestError,
        match="Invalid manifest metadata",
    ):

        validate_manifest(manifest)


@pytest.mark.parametrize(
    "key",
    [
        "schema_version",
        "project",
        "module_id",
        "module_name",
        "package_name",
        "package_version",
        "hash_algorithm",
        "generated_at",
        "file_count",
        "total_bytes",
        "files",
    ],
)
def test_missing_manifest_field(
    manifest,
    key,
):

    del manifest[key]

    with pytest.raises(ManifestError):

        validate_manifest(manifest)


@pytest.mark.parametrize(
    "value",
    [
        None,
        123,
        "",
        "invalid",
        "2026-12-15T12:00:00",
        "2026-12-15T12:00:00+05:30",
    ],
)
def test_invalid_manifest_timestamp(
    manifest,
    value,
):

    manifest["generated_at"] = value

    with pytest.raises(
        ManifestError,
        match="Invalid manifest timestamp",
    ):

        validate_manifest(manifest)


@pytest.mark.parametrize(
    "value",
    [
        None,
        [],
        {},
        123,
        "invalid",
    ],
)
def test_invalid_files_collection(
    manifest,
    value,
):

    manifest["files"] = value

    with pytest.raises(ManifestError):

        validate_manifest(manifest)


@pytest.mark.parametrize(
    "value",
    [
        None,
        [],
        123,
        "invalid",
    ],
)
def test_invalid_file_entry(
    manifest,
    value,
):

    manifest["files"][0] = value

    with pytest.raises(ManifestError):

        validate_manifest(manifest)


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        -1,
        1.5,
        "100",
    ],
)
def test_invalid_file_size(
    manifest,
    value,
):

    manifest["files"][0]["size_bytes"] = value

    with pytest.raises(
        ManifestError,
        match="Invalid file size",
    ):

        validate_manifest(manifest)


@pytest.mark.parametrize(
    "value",
    [
        None,
        123,
        "",
        "a" * 63,
        "a" * 65,
        "g" * 64,
        "A" * 64,
    ],
)
def test_invalid_sha256_fingerprint(
    manifest,
    value,
):

    manifest["files"][0]["sha256"] = value

    with pytest.raises(
        ManifestError,
        match="Invalid SHA-256 fingerprint",
    ):

        validate_manifest(manifest)


@pytest.mark.parametrize(
    "value",
    [
        "../outside.py",
        "/absolute.py",
        "C:/outside.py",
        "core/../outside.py",
        "MANIFEST.json",
        "NUL.txt",
    ],
)
def test_unsafe_manifest_entry_path(
    manifest,
    value,
):

    manifest["files"][0]["path"] = value

    with pytest.raises(ManifestError):

        validate_manifest(manifest)


def test_duplicate_manifest_entry(manifest):

    duplicate = copy.deepcopy(
        manifest["files"][0]
    )

    manifest["files"].append(duplicate)

    manifest["file_count"] += 1

    manifest["total_bytes"] += (
        duplicate["size_bytes"]
    )

    with pytest.raises(
        ManifestError,
        match="Duplicate manifest path",
    ):

        validate_manifest(manifest)


def test_case_insensitive_duplicate_path(
    manifest,
):

    duplicate = copy.deepcopy(
        manifest["files"][0]
    )

    duplicate["path"] = (
        duplicate["path"].swapcase()
    )

    manifest["files"].append(duplicate)

    manifest["file_count"] += 1

    manifest["total_bytes"] += (
        duplicate["size_bytes"]
    )

    with pytest.raises(
        ManifestError,
        match="Duplicate manifest path",
    ):

        validate_manifest(manifest)


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        -1,
        0,
        "100",
        1.5,
    ],
)
def test_invalid_manifest_file_count(
    manifest,
    value,
):

    manifest["file_count"] = value

    with pytest.raises(
        ManifestError,
        match="file count is inconsistent",
    ):

        validate_manifest(manifest)


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        -1,
        0,
        "100",
        1.5,
    ],
)
def test_invalid_manifest_total_bytes(
    manifest,
    value,
):

    manifest["total_bytes"] = value

    with pytest.raises(
        ManifestError,
        match="total bytes are inconsistent",
    ):

        validate_manifest(manifest)


# ============================================================
# MANIFEST WRITING AND LOADING
# ============================================================


def test_write_manifest(
    package_directory,
    manifest,
):

    path = write_manifest(
        package_directory,
        manifest,
    )

    assert path.is_file()

    assert path.name == MANIFEST_FILENAME

    assert path.parent == package_directory


def test_written_manifest_json(
    package_directory,
    manifest,
):

    path = write_manifest(
        package_directory,
        manifest,
    )

    loaded = json.loads(
        path.read_text(encoding="utf-8")
    )

    assert loaded == manifest


def test_load_manifest_round_trip(
    package_directory,
    manifest,
):

    write_manifest(
        package_directory,
        manifest,
    )

    assert load_manifest(
        package_directory
    ) == manifest


def test_manifest_overwrite_prevented(
    package_directory,
    manifest,
):

    path = write_manifest(
        package_directory,
        manifest,
    )

    original = path.read_bytes()

    with pytest.raises(
        ManifestError,
        match="already exists",
    ):

        write_manifest(
            package_directory,
            manifest,
        )

    assert path.read_bytes() == original


def test_invalid_manifest_not_written(
    package_directory,
    manifest,
):

    manifest["file_count"] = -1

    with pytest.raises(ManifestError):

        write_manifest(
            package_directory,
            manifest,
        )

    assert not (
        package_directory / MANIFEST_FILENAME
    ).exists()


def test_write_missing_directory(
    tmp_path,
    manifest,
):

    with pytest.raises(ManifestError):

        write_manifest(
            tmp_path / "missing",
            manifest,
        )


def test_load_missing_manifest(
    package_directory,
):

    with pytest.raises(
        ManifestError,
        match="does not exist",
    ):

        load_manifest(package_directory)


@pytest.mark.parametrize(
    "content",
    [
        "",
        "{",
        "not JSON",
        '{"files":',
        "[]",
        "null",
        "{}",
    ],
)
def test_load_invalid_json(
    package_directory,
    content,
):

    path = (
        package_directory / MANIFEST_FILENAME
    )

    path.write_text(
        content,
        encoding="utf-8",
    )

    with pytest.raises(ManifestError):

        load_manifest(package_directory)


def test_load_invalid_utf8(
    package_directory,
):

    path = (
        package_directory / MANIFEST_FILENAME
    )

    path.write_bytes(b"\xff\xfe\xff")

    with pytest.raises(ManifestError):

        load_manifest(package_directory)


def test_duplicate_json_keys_rejected(
    package_directory,
):

    path = (
        package_directory / MANIFEST_FILENAME
    )

    path.write_text(
        '{"project":"VulnRecon",'
        '"project":"Modified"}',
        encoding="utf-8",
    )

    with pytest.raises(
        ManifestError,
        match="Duplicate JSON key",
    ):

        load_manifest(package_directory)


# ============================================================
# PAYLOAD INTEGRITY VERIFICATION
# ============================================================


def test_verify_unchanged_payload(
    package_directory,
    manifest,
):

    result = verify_manifest(
        package_directory,
        manifest,
    )

    assert result.valid is True

    assert result.checked_files == (
        manifest["file_count"]
    )

    assert result.missing_files == ()
    assert result.unexpected_files == ()
    assert result.size_mismatches == ()
    assert result.hash_mismatches == ()


def test_verify_missing_file(
    package_directory,
    manifest,
):

    relative_path = manifest["files"][0]["path"]

    (package_directory / relative_path).unlink()

    result = verify_manifest(
        package_directory,
        manifest,
    )

    assert result.valid is False

    assert result.missing_files == (
        relative_path,
    )

    assert result.checked_files == (
        manifest["file_count"] - 1
    )


def test_verify_unexpected_file(
    package_directory,
    manifest,
):

    extra = package_directory / "extra.txt"

    extra.write_bytes(b"Unexpected content")

    result = verify_manifest(
        package_directory,
        manifest,
    )

    assert result.valid is False

    assert result.unexpected_files == (
        "extra.txt",
    )


def test_verify_larger_file(
    package_directory,
    manifest,
):

    relative_path = manifest["files"][0]["path"]

    path = package_directory / relative_path

    path.write_bytes(
        path.read_bytes() + b"extra"
    )

    result = verify_manifest(
        package_directory,
        manifest,
    )

    assert result.valid is False

    assert relative_path in result.size_mismatches

    assert relative_path in result.hash_mismatches


def test_verify_smaller_file(
    package_directory,
    manifest,
):

    relative_path = manifest["files"][0]["path"]

    path = package_directory / relative_path

    path.write_bytes(
        path.read_bytes()[:-1]
    )

    result = verify_manifest(
        package_directory,
        manifest,
    )

    assert result.valid is False

    assert relative_path in result.size_mismatches

    assert relative_path in result.hash_mismatches


def test_verify_same_size_tampering(
    package_directory,
    manifest,
):

    relative_path = manifest["files"][0]["path"]

    path = package_directory / relative_path

    original = path.read_bytes()

    modified = bytes(
        [original[0] ^ 1]
    ) + original[1:]

    path.write_bytes(modified)

    assert len(original) == len(modified)

    result = verify_manifest(
        package_directory,
        manifest,
    )

    assert result.valid is False

    assert result.size_mismatches == ()

    assert result.hash_mismatches == (
        relative_path,
    )


def test_verify_multiple_integrity_failures(
    package_directory,
    manifest,
):

    first = manifest["files"][0]["path"]

    second = manifest["files"][1]["path"]

    (package_directory / first).unlink()

    path = package_directory / second

    path.write_bytes(
        path.read_bytes() + b"modified"
    )

    extra = package_directory / "extra.txt"

    extra.write_bytes(b"Unexpected")

    result = verify_manifest(
        package_directory,
        manifest,
    )

    assert result.valid is False

    assert first in result.missing_files

    assert second in result.size_mismatches

    assert second in result.hash_mismatches

    assert "extra.txt" in result.unexpected_files


def test_verify_incorrect_expected_hash(
    package_directory,
    manifest,
):

    relative_path = manifest["files"][0]["path"]

    original = manifest["files"][0]["sha256"]

    replacement = (
        "0" if original[0] != "0" else "1"
    )

    manifest["files"][0]["sha256"] = (
        replacement + original[1:]
    )

    result = verify_manifest(
        package_directory,
        manifest,
    )

    assert result.valid is False

    assert result.hash_mismatches == (
        relative_path,
    )


def test_verify_does_not_modify_payload(
    package_directory,
    manifest,
):

    before = {
        item["path"]: (
            package_directory / item["path"]
        ).read_bytes()
        for item in manifest["files"]
    }

    verify_manifest(
        package_directory,
        manifest,
    )

    after = {
        item["path"]: (
            package_directory / item["path"]
        ).read_bytes()
        for item in manifest["files"]
    }

    assert before == after


# ============================================================
# END-TO-END MANIFEST GENERATION
# ============================================================


def test_generate_manifest(
    project,
    package_result,
):

    path = generate_manifest(
        project,
        package_result,
    )

    assert path.is_file()

    assert path.name == MANIFEST_FILENAME


def test_generated_manifest_is_valid(
    saved_manifest,
    package_directory,
):

    data = load_manifest(
        package_directory
    )

    result = verify_manifest(
        package_directory,
        data,
    )

    assert saved_manifest.is_file()

    assert result.valid is True


def test_generate_manifest_preserves_original(
    project,
    package_result,
):

    before = {
        entry.relative_path: calculate_sha256(
            project / entry.relative_path
        )
        for entry in package_result.entries
    }

    generate_manifest(
        project,
        package_result,
    )

    after = {
        entry.relative_path: calculate_sha256(
            project / entry.relative_path
        )
        for entry in package_result.entries
    }

    assert before == after

    assert not (
        project / MANIFEST_FILENAME
    ).exists()


def test_generate_manifest_no_overwrite(
    project,
    package_result,
    saved_manifest,
):

    original = saved_manifest.read_bytes()

    with pytest.raises(
        ManifestError,
        match="already exists",
    ):

        generate_manifest(
            project,
            package_result,
        )

    assert saved_manifest.read_bytes() == original


def test_generate_cleanup_on_verification_failure(
    project,
    package_result,
    monkeypatch,
):

    def failed_verification(*args, **kwargs):

        return VerificationResult(
            checked_files=1,
            hash_mismatches=("example.py",),
        )

    monkeypatch.setattr(
        manifest_module,
        "verify_manifest",
        failed_verification,
    )

    with pytest.raises(
        ManifestError,
        match="failed",
    ):

        generate_manifest(
            project,
            package_result,
        )

    assert not (
        package_result.package_directory
        / MANIFEST_FILENAME
    ).exists()


def test_generate_cleanup_on_loading_failure(
    project,
    package_result,
    monkeypatch,
):

    def failed_loading(*args, **kwargs):

        raise ManifestError(
            "Synthetic loading failure"
        )

    monkeypatch.setattr(
        manifest_module,
        "load_manifest",
        failed_loading,
    )

    with pytest.raises(
        ManifestError,
        match="Synthetic loading failure",
    ):

        generate_manifest(
            project,
            package_result,
        )

    assert not (
        package_result.package_directory
        / MANIFEST_FILENAME
    ).exists()


# ============================================================
# SYMBOLIC LINK SAFETY
# ============================================================


def create_test_symlink(
    link,
    target,
    *,
    directory=False,
):

    try:

        link.symlink_to(
            target,
            target_is_directory=directory,
        )

    except (OSError, NotImplementedError) as error:

        pytest.skip(
            f"Symbolic link creation unavailable: {error}"
        )


def test_hash_symbolic_link_rejected(tmp_path):

    target = tmp_path / "original.txt"

    target.write_bytes(b"Original")

    link = tmp_path / "linked.txt"

    create_test_symlink(link, target)

    with pytest.raises(PackagingError):

        calculate_sha256(link)


def test_payload_symbolic_link_rejected(
    tmp_path,
    package_directory,
):

    target = tmp_path / "outside.txt"

    target.write_bytes(b"Outside")

    link = package_directory / "linked.txt"

    create_test_symlink(link, target)

    with pytest.raises(PackagingError):

        collect_payload_files(
            package_directory
        )


def test_payload_directory_link_rejected(
    tmp_path,
    package_directory,
):

    target = tmp_path / "outside_directory"

    target.mkdir()

    link = package_directory / "linked_directory"

    create_test_symlink(
        link,
        target,
        directory=True,
    )

    with pytest.raises(PackagingError):

        collect_payload_files(
            package_directory
        )


# ============================================================
# VERIFICATION SUMMARY
# ============================================================


def test_successful_verification_summary(capsys):

    result = VerificationResult(
        checked_files=84,
    )

    print_verification_summary(result)

    output = capsys.readouterr().out

    assert "Files checked: 84" in output

    assert "Missing files: 0" in output

    assert "Unexpected files: 0" in output

    assert "Size mismatches: 0" in output

    assert "Hash mismatches: 0" in output

    assert "Integrity verification: PASSED" in output


def test_failed_verification_summary(capsys):

    result = VerificationResult(
        checked_files=2,
        missing_files=("missing.py",),
        unexpected_files=("extra.py",),
        size_mismatches=("modified.py",),
        hash_mismatches=("modified.py",),
    )

    print_verification_summary(result)

    output = capsys.readouterr().out

    assert "Integrity verification: FAILED" in output

    assert "Missing: missing.py" in output

    assert "Unexpected: extra.py" in output

    assert "Size mismatch: modified.py" in output

    assert "Hash mismatch: modified.py" in output
