
"""
Create a clean VulnRecon A06 tester staging package.

This utility copies approved source files, tests,
documentation and evaluation reports into a separate
distribution directory.

It does not execute vulnerability assessments,
modify original source files or create a ZIP archive.
"""

from __future__ import annotations

import argparse
import shutil
import stat
import sys

from dataclasses import dataclass
from pathlib import Path


PACKAGE_NAME = "VulnRecon_A06_v1.0"

PROJECT_ROOT = Path(__file__).resolve().parents[1]

DEFAULT_OUTPUT_DIRECTORY = PROJECT_ROOT / "dist"


class PackagingError(RuntimeError):
    """Raised when package preparation cannot proceed safely."""


SOURCE_DIRECTORIES = (
    "core",
    "config",
    "modules/a06_insecure_design",
    "lab",
    "tests",
)


REQUIRED_FILES = (
    "requirements.txt",
    "TESTING.md",
    "HANDOFF.md",
    "modules/__init__.py",

    "config/__init__.py",

    "core/__init__.py",
    "core/models.py",
    "core/base_module.py",
    "core/registry.py",
    "core/engine.py",
    "core/scope.py",
    "core/http_client.py",
    "core/request_policy.py",

    "modules/a06_insecure_design/config.py",
    "modules/a06_insecure_design/scanner.py",

    "modules/a06_insecure_design/detectors/business_logic.py",
    "modules/a06_insecure_design/detectors/rate_limit.py",
    "modules/a06_insecure_design/detectors/transaction_security.py",
    "modules/a06_insecure_design/detectors/workflow_validation.py",

    "modules/a06_insecure_design/models/design_finding.py",

    "modules/a06_insecure_design/requirements/security_requirements.py",

    "modules/a06_insecure_design/validators/requirement_validator.py",
    "modules/a06_insecure_design/validators/evidence_validator.py",

    "modules/a06_insecure_design/interpreters/business_logic_response.py",
    "modules/a06_insecure_design/runners/business_logic_runner.py",
    "modules/a06_insecure_design/collectors/rate_limit_collector.py",

    "modules/a06_insecure_design/evaluation/metrics.py",
    "modules/a06_insecure_design/evaluation/benchmark.py",
    "modules/a06_insecure_design/evaluation/dataset.py",
    "modules/a06_insecure_design/evaluation/report_generator.py",

    "lab/app.py",
    "lab/business_logic.py",
    "lab/rate_limit_simulator.py",
    "lab/transaction_security.py",
    "lab/workflow_validation.py",

    "tests/integration/test_http_integration.py",
    "tests/integration/test_business_logic_integration.py",
    "tests/integration/test_a06_engine_integration.py",

    "docs/A06/README.md",
    "docs/A06/ARCHITECTURE.md",
    "docs/A06/TESTER_GUIDE.md",
    "docs/A06/BENCHMARK_RESULTS.md",
    "docs/A06/LIMITATIONS.md",

    "reports/evaluation/a06_benchmark.json",
    "reports/evaluation/a06_benchmark.md",
)


EXCLUDED_DIRECTORY_NAMES = frozenset(
    {
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".git",
        ".idea",
        ".vscode",
        "venv",
        ".venv",
        "dist",
        "build",
        "node_modules",
    }
)


EXCLUDED_FILE_NAMES = frozenset(
    {
        "credentials.py",
        "secrets.py",
        "local_settings.py",
        "private_config.py",
    }
)


@dataclass(frozen=True)
class PackageEntry:
    """Represent one approved package file."""

    relative_path: Path
    size_bytes: int


@dataclass(frozen=True)
class PackageResult:
    """Represent the outcome of package preparation."""

    package_directory: Path
    entries: tuple[PackageEntry, ...]
    dry_run: bool

    @property
    def file_count(self) -> int:
        return len(self.entries)

    @property
    def total_bytes(self) -> int:
        return sum(
            entry.size_bytes
            for entry in self.entries
        )


def reject_unsafe_path(path: Path) -> None:
    """
    Reject symbolic links and Windows reparse points.
    """

    metadata = path.lstat()

    if path.is_symlink():
        raise PackagingError(
            f"Symbolic links are not permitted: {path}"
        )

    attributes = getattr(
        metadata,
        "st_file_attributes",
        0,
    )

    reparse_flag = getattr(
        stat,
        "FILE_ATTRIBUTE_REPARSE_POINT",
        0x400,
    )

    if attributes & reparse_flag:
        raise PackagingError(
            f"Reparse points are not permitted: {path}"
        )


def validate_path_chain(path: Path) -> None:
    """
    Validate every existing component of a path.

    Missing components are permitted because output
    directories may not exist yet.
    """

    for component in (
        *reversed(path.parents),
        path,
    ):
        if component.exists() or component.is_symlink():
            reject_unsafe_path(component)


def validate_source_file(
    project_root: Path,
    relative_path: Path,
) -> Path:
    """Validate a selected source file."""

    if relative_path.is_absolute():
        raise PackagingError(
            "Package file paths must be relative."
        )

    if ".." in relative_path.parts:
        raise PackagingError(
            f"Unsafe relative path: {relative_path}"
        )

    source = project_root / relative_path

    validate_path_chain(source)

    if not source.is_file():
        raise PackagingError(
            f"Required source file is missing: "
            f"{relative_path.as_posix()}"
        )

    if not source.resolve().is_relative_to(project_root):
        raise PackagingError(
            f"Source file is outside the project: "
            f"{relative_path.as_posix()}"
        )

    return source


def is_approved_python_file(path: Path) -> bool:
    """Determine whether a Python source file is approved."""

    if path.name.startswith("."):
        return False

    if path.name.lower() in EXCLUDED_FILE_NAMES:
        return False

    return path.suffix.lower() == ".py"


def collect_python_files(
    project_root: Path,
    directory_name: str,
) -> set[Path]:
    """Collect approved Python files recursively."""

    source_directory = project_root / directory_name

    validate_path_chain(source_directory)

    if not source_directory.is_dir():
        raise PackagingError(
            f"Required directory is missing: "
            f"{directory_name}"
        )

    selected_files: set[Path] = set()

    def walk(directory: Path) -> None:

        for child in sorted(
            directory.iterdir(),
            key=lambda item: item.name.lower(),
        ):

            if child.name.startswith("."):
                continue

            if (
                child.name.lower()
                in EXCLUDED_DIRECTORY_NAMES
            ):
                continue

            reject_unsafe_path(child)

            if child.is_dir():
                walk(child)

            elif (
                child.is_file()
                and is_approved_python_file(child)
            ):

                relative_path = child.relative_to(
                    project_root
                )

                validate_source_file(
                    project_root,
                    relative_path,
                )

                selected_files.add(relative_path)

    walk(source_directory)

    return selected_files


def collect_package_entries(
    project_root: Path,
) -> tuple[PackageEntry, ...]:
    """Build the complete approved file inventory."""

    project_root = Path(project_root).absolute()

    validate_path_chain(project_root)

    if not project_root.is_dir():
        raise PackagingError(
            "The project root does not exist."
        )

    project_root = project_root.resolve()

    selected_files: set[Path] = set()

    for filename in REQUIRED_FILES:

        relative_path = Path(filename)

        validate_source_file(
            project_root,
            relative_path,
        )

        selected_files.add(relative_path)

    for directory_name in SOURCE_DIRECTORIES:

        selected_files.update(
            collect_python_files(
                project_root,
                directory_name,
            )
        )

    entries = []

    for relative_path in sorted(
        selected_files,
        key=lambda path: path.as_posix(),
    ):

        source = validate_source_file(
            project_root,
            relative_path,
        )

        entries.append(
            PackageEntry(
                relative_path=relative_path,
                size_bytes=source.stat().st_size,
            )
        )

    if not entries:
        raise PackagingError(
            "No approved package files were found."
        )

    return tuple(entries)


def prepare_package(
    project_root: Path = PROJECT_ROOT,
    output_directory: Path = DEFAULT_OUTPUT_DIRECTORY,
    *,
    dry_run: bool = False,
) -> PackageResult:
    """Prepare the approved A06 staging package."""

    if type(dry_run) is not bool:
        raise TypeError(
            "dry_run must be a boolean."
        )

    project_root = Path(project_root).absolute()

    output_directory = Path(
        output_directory
    ).absolute()

    validate_path_chain(project_root)
    validate_path_chain(output_directory)

    project_root = project_root.resolve()
    output_directory = output_directory.resolve()

    package_directory = (
        output_directory / PACKAGE_NAME
    )

    # ========================================================
    # CORRECTED VALIDATION ORDER - CHECKPOINT 27H.2C
    # ========================================================
    #
    # The original-project containment check must execute
    # before the general existing-package check.
    #
    # Otherwise, an existing project inside the proposed
    # package directory triggers the less specific error.
    # ========================================================

    if project_root.is_relative_to(package_directory):
        raise PackagingError(
            "The package directory cannot contain "
            "the original project."
        )

    if (
        package_directory.exists()
        or package_directory.is_symlink()
    ):
        raise PackagingError(
            f"Package directory already exists: "
            f"{package_directory}. "
            "Existing packages will not be overwritten."
        )

    for directory_name in SOURCE_DIRECTORIES:

        source_directory = (
            project_root / directory_name
        ).resolve()

        if package_directory.is_relative_to(
            source_directory
        ):
            raise PackagingError(
                "The package cannot be created inside "
                "an approved source directory."
            )

    entries = collect_package_entries(
        project_root
    )

    result = PackageResult(
        package_directory=package_directory,
        entries=entries,
        dry_run=dry_run,
    )

    if dry_run:
        return result

    package_created = False

    try:

        output_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        validate_path_chain(output_directory)

        package_directory.mkdir(
            exist_ok=False,
        )

        package_created = True

        for entry in entries:

            source = validate_source_file(
                project_root,
                entry.relative_path,
            )

            destination = (
                package_directory
                / entry.relative_path
            )

            destination.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            validate_path_chain(
                destination.parent
            )

            if (
                destination.exists()
                or destination.is_symlink()
            ):
                raise PackagingError(
                    f"Unexpected destination file: "
                    f"{destination}"
                )

            shutil.copy2(
                source,
                destination,
            )

            if (
                destination.stat().st_size
                != entry.size_bytes
            ):
                raise PackagingError(
                    f"File size verification failed: "
                    f"{entry.relative_path}"
                )

    except Exception as error:

        if package_created:

            try:
                shutil.rmtree(package_directory)

            except OSError as cleanup_error:

                raise PackagingError(
                    "Packaging failed and the incomplete "
                    "package could not be removed. "
                    f"Inspect: {package_directory}"
                ) from cleanup_error

        raise PackagingError(
            f"Package preparation failed: {error}"
        ) from error

    return result


def print_package_summary(
    result: PackageResult,
) -> None:
    """Display the package inventory and summary."""

    print("=" * 65)
    print("VULNRECON - A06 TESTER PACKAGE")
    print("=" * 65)

    print(f"Package: {PACKAGE_NAME}")

    mode = (
        "DRY RUN"
        if result.dry_run
        else "PACKAGE CREATED"
    )

    print(f"Mode: {mode}")
    print(f"Destination: {result.package_directory}")
    print()

    print("APPROVED FILE INVENTORY")
    print("-" * 65)

    for entry in result.entries:

        print(
            f"{entry.relative_path.as_posix()} "
            f"({entry.size_bytes} bytes)"
        )

    print()
    print("PACKAGE SUMMARY")
    print("-" * 65)

    print(f"Total files: {result.file_count}")
    print(f"Total bytes: {result.total_bytes}")

    print(
        f"Total size: "
        f"{result.total_bytes / 1024:.2f} KiB"
    )

    print()

    if result.dry_run:

        print("Preview completed.")
        print("No package files were created.")

    else:

        print("Staging package created successfully.")
        print("Manifest and ZIP generation are pending.")

    print("=" * 65)


def main() -> int:
    """Command-line entry point."""

    parser = argparse.ArgumentParser(
        description=(
            "Prepare a clean VulnRecon A06 "
            "independent tester package."
        )
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Display the approved inventory "
            "without copying files."
        ),
    )

    parser.add_argument(
        "--output-directory",
        type=Path,
        default=DEFAULT_OUTPUT_DIRECTORY,
        help="Directory in which to create the package.",
    )

    arguments = parser.parse_args()

    try:

        result = prepare_package(
            project_root=PROJECT_ROOT,
            output_directory=arguments.output_directory,
            dry_run=arguments.dry_run,
        )

        print_package_summary(result)

        return 0

    except (PackagingError, OSError) as error:

        print(
            f"PACKAGING ERROR: {error}",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())
