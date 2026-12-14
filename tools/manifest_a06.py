
"""
SHA-256 manifest utility for the VulnRecon A06 release.

Responsibilities:
    - Calculate SHA-256 file fingerprints.
    - Compare original and staged payload files.
    - Generate a structured JSON manifest.
    - Verify staged files against the manifest.
    - Reject missing, modified and unexpected files.

This utility does not create ZIP archives or execute
vulnerability assessments.
"""

from __future__ import annotations

import hashlib
import json
import re

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from tools.package_a06 import (
    PACKAGE_NAME,
    PackageResult,
    validate_path_chain,
    validate_source_file,
    reject_unsafe_path,
)


MANIFEST_FILENAME = "MANIFEST.json"

MANIFEST_SCHEMA_VERSION = "1.0"

HASH_ALGORITHM = "SHA-256"

HASH_CHUNK_SIZE = 65536


class ManifestError(RuntimeError):
    """Raised when manifest processing fails."""


@dataclass(frozen=True)
class ManifestEntry:
    """Integrity information for one payload file."""

    relative_path: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of manifest integrity verification."""

    checked_files: int

    missing_files: tuple[str, ...] = ()

    unexpected_files: tuple[str, ...] = ()

    size_mismatches: tuple[str, ...] = ()

    hash_mismatches: tuple[str, ...] = ()

    @property
    def valid(self) -> bool:

        return not any(
            (
                self.missing_files,
                self.unexpected_files,
                self.size_mismatches,
                self.hash_mismatches,
            )
        )


def calculate_sha256(path: Path) -> str:
    """Calculate a file's SHA-256 fingerprint."""

    path = Path(path).absolute()

    validate_path_chain(path)

    if not path.is_file():

        raise ManifestError(
            f"Cannot hash a missing or non-file path: {path}"
        )

    digest = hashlib.sha256()

    with path.open("rb") as file:

        while True:

            chunk = file.read(HASH_CHUNK_SIZE)

            if not chunk:
                break

            digest.update(chunk)

    return digest.hexdigest()


def validate_relative_path(value: str) -> Path:
    """Validate a portable manifest file path."""

    if not isinstance(value, str):

        raise ManifestError(
            "Manifest paths must be strings."
        )

    if not value or "\\" in value:

        raise ManifestError(
            f"Invalid manifest path: {value!r}"
        )

    components = value.split("/")

    if any(
        component in ("", ".", "..")
        for component in components
    ):

        raise ManifestError(
            f"Unsafe manifest path: {value!r}"
        )

    portable_path = PurePosixPath(value)

    if portable_path.is_absolute():

        raise ManifestError(
            f"Absolute manifest path: {value!r}"
        )

    for component in components:

        if any(
            character in '<>:"|?*'
            or ord(character) < 32
            for character in component
        ):

            raise ManifestError(
                f"Invalid path component: {component!r}"
            )

        if component.endswith((" ", ".")):

            raise ManifestError(
                f"Unsafe path component: {component!r}"
            )

        base_name = component.split(".")[0].upper()

        reserved_names = {
            "CON",
            "PRN",
            "AUX",
            "NUL",
            "CONIN$",
            "CONOUT$",
        }

        if (
            base_name in reserved_names
            or re.fullmatch(
                r"(COM|LPT)[0-9¹²³]",
                base_name,
            )
        ):

            raise ManifestError(
                f"Reserved path component: {component!r}"
            )

    if value.casefold() == MANIFEST_FILENAME.casefold():

        raise ManifestError(
            "The manifest cannot include itself."
        )

    return Path(*portable_path.parts)


def collect_payload_files(
    package_directory: Path,
) -> set[str]:
    """Collect regular payload files safely."""

    root = Path(package_directory).absolute()

    validate_path_chain(root)

    if not root.is_dir():

        raise ManifestError(
            f"Package directory is missing: {root}"
        )

    selected: set[str] = set()

    def walk(directory: Path) -> None:

        for child in directory.iterdir():

            reject_unsafe_path(child)

            if child.is_dir():

                walk(child)

            elif child.is_file():

                relative_path = child.relative_to(
                    root
                ).as_posix()

                if relative_path == MANIFEST_FILENAME:
                    continue

                validate_relative_path(relative_path)

                selected.add(relative_path)

            else:

                raise ManifestError(
                    f"Unsupported filesystem entry: {child}"
                )

    walk(root)

    return selected


def build_manifest_entries(
    project_root: Path,
    package_result: PackageResult,
) -> tuple[ManifestEntry, ...]:
    """
    Compare original files with staged files.

    Both file size and SHA-256 must match before
    a manifest entry can be created.
    """

    if not isinstance(package_result, PackageResult):

        raise TypeError(
            "package_result must be a PackageResult."
        )

    if package_result.dry_run:

        raise ManifestError(
            "Cannot build a manifest from a dry run."
        )

    project_root = Path(project_root).absolute()

    package_directory = Path(
        package_result.package_directory
    ).absolute()

    validate_path_chain(project_root)

    validate_path_chain(package_directory)

    project_root = project_root.resolve()

    package_directory = package_directory.resolve()

    if not package_result.entries:

        raise ManifestError(
            "Cannot build an empty manifest."
        )

    expected_paths: set[str] = set()

    casefolded_paths: set[str] = set()

    entries = []

    for entry in package_result.entries:

        relative_name = entry.relative_path.as_posix()

        relative_path = validate_relative_path(
            relative_name
        )

        if relative_name.casefold() in casefolded_paths:

            raise ManifestError(
                f"Duplicate payload path: {relative_name}"
            )

        expected_paths.add(relative_name)

        casefolded_paths.add(relative_name.casefold())

        source = validate_source_file(
            project_root,
            relative_path,
        )

        staged = validate_source_file(
            package_directory,
            relative_path,
        )

        source_size = source.stat().st_size

        staged_size = staged.stat().st_size

        if (
            source_size != entry.size_bytes
            or staged_size != entry.size_bytes
        ):

            raise ManifestError(
                f"Payload size mismatch: {relative_name}"
            )

        source_hash = calculate_sha256(source)

        staged_hash = calculate_sha256(staged)

        if source_hash != staged_hash:

            raise ManifestError(
                f"Payload hash mismatch: {relative_name}"
            )

        entries.append(
            ManifestEntry(
                relative_path=relative_name,
                size_bytes=staged_size,
                sha256=staged_hash,
            )
        )

    actual_paths = collect_payload_files(
        package_directory
    )

    if actual_paths != expected_paths:

        raise ManifestError(
            "Staged payload inventory does not match "
            "the approved package inventory."
        )

    return tuple(
        sorted(
            entries,
            key=lambda entry: entry.relative_path,
        )
    )


def build_manifest(
    project_root: Path,
    package_result: PackageResult,
) -> dict:
    """Build a JSON-compatible release manifest."""

    entries = build_manifest_entries(
        project_root,
        package_result,
    )

    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,

        "project": "VulnRecon",

        "module_id": "A06",

        "module_name": "Insecure Design",

        "package_name": PACKAGE_NAME,

        "package_version": "1.0",

        "hash_algorithm": HASH_ALGORITHM,

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "file_count": len(entries),

        "total_bytes": sum(
            entry.size_bytes
            for entry in entries
        ),

        "files": [
            {
                "path": entry.relative_path,

                "size_bytes": entry.size_bytes,

                "sha256": entry.sha256,
            }
            for entry in entries
        ],
    }


def validate_manifest(
    manifest: dict,
) -> tuple[ManifestEntry, ...]:
    """Validate manifest structure and metadata."""

    if not isinstance(manifest, dict):

        raise ManifestError(
            "Manifest must be a dictionary."
        )

    expected_metadata = {
        "schema_version": MANIFEST_SCHEMA_VERSION,

        "project": "VulnRecon",

        "module_id": "A06",

        "module_name": "Insecure Design",

        "package_name": PACKAGE_NAME,

        "package_version": "1.0",

        "hash_algorithm": HASH_ALGORITHM,
    }

    for key, expected in expected_metadata.items():

        if manifest.get(key) != expected:

            raise ManifestError(
                f"Invalid manifest metadata: {key}"
            )

    try:

        timestamp = datetime.fromisoformat(
            manifest["generated_at"]
        )

        if (
            timestamp.tzinfo is None
            or timestamp.utcoffset()
            != timezone.utc.utcoffset(None)
        ):

            raise ValueError(
                "Timestamp must be UTC."
            )

    except (KeyError, TypeError, ValueError) as error:

        raise ManifestError(
            "Invalid manifest timestamp."
        ) from error

    files = manifest.get("files")

    if not isinstance(files, list) or not files:

        raise ManifestError(
            "Manifest files must be a non-empty list."
        )

    entries = []

    seen_paths: set[str] = set()

    for item in files:

        if not isinstance(item, dict):

            raise ManifestError(
                "Invalid manifest file entry."
            )

        path = item.get("path")

        validate_relative_path(path)

        if path.casefold() in seen_paths:

            raise ManifestError(
                f"Duplicate manifest path: {path}"
            )

        seen_paths.add(path.casefold())

        size = item.get("size_bytes")

        if type(size) is not int or size < 0:

            raise ManifestError(
                f"Invalid file size: {path}"
            )

        digest = item.get("sha256")

        if (
            not isinstance(digest, str)
            or re.fullmatch(
                r"[0-9a-f]{64}",
                digest,
            ) is None
        ):

            raise ManifestError(
                f"Invalid SHA-256 fingerprint: {path}"
            )

        entries.append(
            ManifestEntry(
                relative_path=path,
                size_bytes=size,
                sha256=digest,
            )
        )

    file_count = manifest.get("file_count")

    total_bytes = manifest.get("total_bytes")

    if (
        type(file_count) is not int
        or file_count != len(entries)
    ):

        raise ManifestError(
            "Manifest file count is inconsistent."
        )

    if (
        type(total_bytes) is not int
        or total_bytes != sum(
            entry.size_bytes
            for entry in entries
        )
    ):

        raise ManifestError(
            "Manifest total bytes are inconsistent."
        )

    return tuple(entries)


def write_manifest(
    package_directory: Path,
    manifest: dict,
) -> Path:
    """Write a validated manifest without overwriting."""

    validate_manifest(manifest)

    package_directory = Path(
        package_directory
    ).absolute()

    validate_path_chain(package_directory)

    if not package_directory.is_dir():

        raise ManifestError(
            "Package directory does not exist."
        )

    destination = (
        package_directory / MANIFEST_FILENAME
    )

    if (
        destination.exists()
        or destination.is_symlink()
    ):

        raise ManifestError(
            "Manifest already exists. "
            "Existing manifests will not be overwritten."
        )

    content = json.dumps(
        manifest,
        indent=4,
        ensure_ascii=False,
    ) + "\n"

    created = False

    try:

        with destination.open(
            "x",
            encoding="utf-8",
            newline="\n",
        ) as file:

            created = True

            file.write(content)

    except OSError as error:

        if created:

            destination.unlink(missing_ok=True)

        raise ManifestError(
            f"Manifest writing failed: {error}"
        ) from error

    return destination


def reject_duplicate_json_keys(
    pairs: list[tuple],
) -> dict:
    """Reject duplicate JSON object keys."""

    result = {}

    for key, value in pairs:

        if key in result:

            raise ManifestError(
                f"Duplicate JSON key: {key}"
            )

        result[key] = value

    return result


def load_manifest(
    package_directory: Path,
) -> dict:
    """Load and validate an existing manifest."""

    path = (
        Path(package_directory).absolute()
        / MANIFEST_FILENAME
    )

    validate_path_chain(path)

    if not path.is_file():

        raise ManifestError(
            "Manifest file does not exist."
        )

    try:

        manifest = json.loads(
            path.read_text(encoding="utf-8"),

            object_pairs_hook=reject_duplicate_json_keys,
        )

    except (
        OSError,
        UnicodeError,
        json.JSONDecodeError,
    ) as error:

        raise ManifestError(
            f"Manifest loading failed: {error}"
        ) from error

    validate_manifest(manifest)

    return manifest


def verify_manifest(
    package_directory: Path,
    manifest: dict,
) -> VerificationResult:
    """Verify payload inventory, sizes and hashes."""

    entries = validate_manifest(manifest)

    package_directory = Path(
        package_directory
    ).absolute()

    validate_path_chain(package_directory)

    package_directory = package_directory.resolve()

    actual_paths = collect_payload_files(
        package_directory
    )

    expected_paths = {
        entry.relative_path
        for entry in entries
    }

    missing_files = sorted(
        expected_paths - actual_paths
    )

    unexpected_files = sorted(
        actual_paths - expected_paths
    )

    size_mismatches = []

    hash_mismatches = []

    checked_files = 0

    for entry in entries:

        if entry.relative_path not in actual_paths:
            continue

        relative_path = validate_relative_path(
            entry.relative_path
        )

        source = validate_source_file(
            package_directory,
            relative_path,
        )

        checked_files += 1

        if source.stat().st_size != entry.size_bytes:

            size_mismatches.append(
                entry.relative_path
            )

        if calculate_sha256(source) != entry.sha256:

            hash_mismatches.append(
                entry.relative_path
            )

    return VerificationResult(
        checked_files=checked_files,

        missing_files=tuple(missing_files),

        unexpected_files=tuple(unexpected_files),

        size_mismatches=tuple(
            sorted(size_mismatches)
        ),

        hash_mismatches=tuple(
            sorted(hash_mismatches)
        ),
    )


def generate_manifest(
    project_root: Path,
    package_result: PackageResult,
) -> Path:
    """Generate, write and verify the release manifest."""

    manifest = build_manifest(
        project_root,
        package_result,
    )

    destination = write_manifest(
        package_result.package_directory,
        manifest,
    )

    try:

        saved_manifest = load_manifest(
            package_result.package_directory
        )

        verification = verify_manifest(
            package_result.package_directory,
            saved_manifest,
        )

        if not verification.valid:

            raise ManifestError(
                "Generated manifest failed "
                "payload integrity verification."
            )

    except Exception:

        destination.unlink(missing_ok=True)

        raise

    return destination


def print_verification_summary(
    result: VerificationResult,
) -> None:
    """Display manifest verification results."""

    print("=" * 65)

    print("VULNRECON - A06 MANIFEST VERIFICATION")

    print("=" * 65)

    print(f"Files checked: {result.checked_files}")

    print(
        f"Missing files: "
        f"{len(result.missing_files)}"
    )

    print(
        f"Unexpected files: "
        f"{len(result.unexpected_files)}"
    )

    print(
        f"Size mismatches: "
        f"{len(result.size_mismatches)}"
    )

    print(
        f"Hash mismatches: "
        f"{len(result.hash_mismatches)}"
    )

    print()

    categories = (
        ("Missing", result.missing_files),

        ("Unexpected", result.unexpected_files),

        ("Size mismatch", result.size_mismatches),

        ("Hash mismatch", result.hash_mismatches),
    )

    for label, paths in categories:

        for path in paths:

            print(f"{label}: {path}")

    if result.valid:

        print("Integrity verification: PASSED")

    else:

        print("Integrity verification: FAILED")

    print("=" * 65)
