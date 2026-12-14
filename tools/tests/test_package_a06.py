
"""
Automated tests for the VulnRecon A06 packaging utility.

These tests use temporary project directories.

They do not modify the original VulnRecon source code
or create packages in the real distribution directory.
"""

from pathlib import Path

import pytest

from tools import package_a06 as packaging

from tools.package_a06 import (
    PACKAGE_NAME,
    REQUIRED_FILES,
    SOURCE_DIRECTORIES,
    PackageEntry,
    PackageResult,
    PackagingError,
    collect_package_entries,
    collect_python_files,
    is_approved_python_file,
    prepare_package,
    print_package_summary,
    reject_unsafe_path,
    validate_path_chain,
    validate_source_file,
)


# ============================================================
# TEST FIXTURES
# ============================================================


@pytest.fixture
def project_root(tmp_path):
    """
    Create a temporary project containing every required
    packaging file.
    """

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
            f"Temporary fixture: {filename}\n",
            encoding="utf-8",
        )

    return root


@pytest.fixture
def output_directory(tmp_path):
    """Return an unused temporary output directory."""

    return tmp_path / "distribution"


def create_file(root, relative_path, content="test content"):
    """Create an additional temporary fixture file."""

    path = root / relative_path

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    path.write_text(
        content,
        encoding="utf-8",
    )

    return path


def inventory_paths(entries):
    """Return package entry paths as portable strings."""

    return {
        entry.relative_path.as_posix()
        for entry in entries
    }


def snapshot_files(root):
    """Capture file contents for source preservation tests."""

    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
    }


# ============================================================
# PACKAGE DATA MODEL TESTS
# ============================================================


def test_package_entry_relative_path():

    entry = PackageEntry(
        relative_path=Path("core/models.py"),
        size_bytes=100,
    )

    assert entry.relative_path == Path("core/models.py")


def test_package_entry_size():

    entry = PackageEntry(
        relative_path=Path("core/models.py"),
        size_bytes=100,
    )

    assert entry.size_bytes == 100


def test_package_result_file_count(tmp_path):

    result = PackageResult(
        package_directory=tmp_path,
        entries=(
            PackageEntry(Path("one.py"), 10),
            PackageEntry(Path("two.py"), 20),
        ),
        dry_run=True,
    )

    assert result.file_count == 2


def test_package_result_total_bytes(tmp_path):

    result = PackageResult(
        package_directory=tmp_path,
        entries=(
            PackageEntry(Path("one.py"), 10),
            PackageEntry(Path("two.py"), 20),
        ),
        dry_run=True,
    )

    assert result.total_bytes == 30


def test_empty_package_result_file_count(tmp_path):

    result = PackageResult(
        package_directory=tmp_path,
        entries=(),
        dry_run=True,
    )

    assert result.file_count == 0


def test_empty_package_result_total_bytes(tmp_path):

    result = PackageResult(
        package_directory=tmp_path,
        entries=(),
        dry_run=True,
    )

    assert result.total_bytes == 0


# ============================================================
# PYTHON FILE FILTERING TESTS
# ============================================================


@pytest.mark.parametrize(
    "filename",
    [
        "models.py",
        "scanner.py",
        "test_scanner.py",
        "__init__.py",
        "MODULE.PY",
    ],
)
def test_approved_python_files(filename):

    assert is_approved_python_file(Path(filename))


@pytest.mark.parametrize(
    "filename",
    [
        "models.pyc",
        "report.json",
        "README.md",
        "requirements.txt",
        "archive.zip",
        "image.png",
        "database.db",
        "script.exe",
        ".env",
        ".hidden.py",
        "credentials.py",
        "secrets.py",
        "local_settings.py",
        "private_config.py",
        "CREDENTIALS.PY",
    ],
)
def test_unapproved_python_files(filename):

    assert not is_approved_python_file(Path(filename))


# ============================================================
# SOURCE VALIDATION TESTS
# ============================================================


def test_validate_existing_source_file(project_root):

    source = validate_source_file(
        project_root,
        Path("core/models.py"),
    )

    assert source.is_file()


def test_validate_missing_source_file(project_root):

    with pytest.raises(
        PackagingError,
        match="Required source file is missing",
    ):
        validate_source_file(
            project_root,
            Path("missing.py"),
        )


def test_validate_absolute_source_path(project_root):

    with pytest.raises(
        PackagingError,
        match="must be relative",
    ):
        validate_source_file(
            project_root,
            project_root / "core/models.py",
        )


@pytest.mark.parametrize(
    "relative_path",
    [
        "../outside.py",
        "core/../outside.py",
        "core/../../outside.py",
    ],
)
def test_validate_parent_traversal(
    project_root,
    relative_path,
):

    with pytest.raises(
        PackagingError,
        match="Unsafe relative path",
    ):
        validate_source_file(
            project_root,
            Path(relative_path),
        )


def test_validate_directory_as_file(project_root):

    with pytest.raises(PackagingError):
        validate_source_file(
            project_root,
            Path("core"),
        )


def test_validate_regular_path(project_root):

    validate_path_chain(
        project_root / "core/models.py"
    )


def test_validate_nonexistent_output_path(tmp_path):

    validate_path_chain(
        tmp_path / "future" / "output"
    )


def test_reject_unsafe_path_accepts_regular_file(
    project_root,
):

    reject_unsafe_path(
        project_root / "core/models.py"
    )


# ============================================================
# FILE COLLECTION TESTS
# ============================================================


def test_collect_required_files(project_root):

    entries = collect_package_entries(project_root)

    selected = inventory_paths(entries)

    assert set(REQUIRED_FILES).issubset(selected)


@pytest.mark.parametrize(
    "relative_path",
    [
        "core/additional.py",
        "config/additional.py",
        "lab/additional.py",
        "tests/test_additional.py",
        "modules/a06_insecure_design/additional.py",
    ],
)
def test_collect_additional_approved_python_files(
    project_root,
    relative_path,
):

    create_file(project_root, relative_path)

    selected = inventory_paths(
        collect_package_entries(project_root)
    )

    assert relative_path in selected


@pytest.mark.parametrize(
    "relative_path",
    [
        "core/__pycache__/cached.py",
        "core/.pytest_cache/cached.py",
        "core/.mypy_cache/cached.py",
        "core/.ruff_cache/cached.py",
        "core/.git/internal.py",
        "core/.idea/settings.py",
        "core/.vscode/settings.py",
        "core/venv/module.py",
        "core/.venv/module.py",
        "core/dist/module.py",
        "core/build/module.py",
        "core/node_modules/module.py",
        "core/.hidden/module.py",
        "core/__pycache__/models.pyc",
        "core/credentials.py",
        "core/secrets.py",
        "core/local_settings.py",
        "core/private_config.py",
        "core/.hidden.py",
        "core/notes.txt",
        "core/database.db",
        "core/report.json",
    ],
)
def test_collect_excludes_unapproved_files(
    project_root,
    relative_path,
):

    create_file(project_root, relative_path)

    selected = inventory_paths(
        collect_package_entries(project_root)
    )

    assert relative_path not in selected


@pytest.mark.parametrize(
    "relative_path",
    [
        "modules/a07_authentication/scanner.py",
        "modules/a08_integrity/scanner.py",
        "modules/a09_logging/scanner.py",
        "modules/a10_exceptional/scanner.py",
        "venv/library.py",
        "tools/package_a06.py",
        "tools/tests/test_package_a06.py",
        ".env",
        "temporary.py",
        "docs/private_notes.md",
        "reports/private_report.json",
    ],
)
def test_collect_excludes_outside_scope(
    project_root,
    relative_path,
):

    create_file(project_root, relative_path)

    selected = inventory_paths(
        collect_package_entries(project_root)
    )

    assert relative_path not in selected


@pytest.mark.parametrize(
    "filename",
    REQUIRED_FILES,
)
def test_each_required_file_is_enforced(
    project_root,
    filename,
):

    (project_root / filename).unlink()

    with pytest.raises(
        PackagingError,
        match="Required source file is missing",
    ):
        collect_package_entries(project_root)


def test_collect_missing_directory(project_root):

    with pytest.raises(
        PackagingError,
        match="Required directory is missing",
    ):
        collect_python_files(
            project_root,
            "missing_directory",
        )


def test_collect_missing_project_root(tmp_path):

    with pytest.raises(PackagingError):
        collect_package_entries(
            tmp_path / "missing_project"
        )


def test_inventory_contains_no_duplicates(project_root):

    entries = collect_package_entries(project_root)

    paths = [
        entry.relative_path
        for entry in entries
    ]

    assert len(paths) == len(set(paths))


def test_inventory_is_sorted(project_root):

    entries = collect_package_entries(project_root)

    paths = [
        entry.relative_path.as_posix()
        for entry in entries
    ]

    assert paths == sorted(paths)


def test_inventory_sizes_are_correct(project_root):

    entries = collect_package_entries(project_root)

    for entry in entries:
        source = project_root / entry.relative_path

        assert entry.size_bytes == source.stat().st_size


def test_inventory_paths_are_relative(project_root):

    entries = collect_package_entries(project_root)

    assert all(
        not entry.relative_path.is_absolute()
        for entry in entries
    )


def test_inventory_is_repeatable(project_root):

    first = collect_package_entries(project_root)
    second = collect_package_entries(project_root)

    assert first == second


# ============================================================
# DRY RUN TESTS
# ============================================================


def test_dry_run_returns_package_result(
    project_root,
    output_directory,
):

    result = prepare_package(
        project_root,
        output_directory,
        dry_run=True,
    )

    assert isinstance(result, PackageResult)
    assert result.dry_run is True


def test_dry_run_does_not_create_output_directory(
    project_root,
    output_directory,
):

    prepare_package(
        project_root,
        output_directory,
        dry_run=True,
    )

    assert not output_directory.exists()


def test_dry_run_does_not_create_package(
    project_root,
    output_directory,
):

    result = prepare_package(
        project_root,
        output_directory,
        dry_run=True,
    )

    assert not result.package_directory.exists()


def test_dry_run_preserves_original_source(
    project_root,
    output_directory,
):

    before = snapshot_files(project_root)

    prepare_package(
        project_root,
        output_directory,
        dry_run=True,
    )

    after = snapshot_files(project_root)

    assert before == after


def test_dry_run_reports_correct_destination(
    project_root,
    output_directory,
):

    result = prepare_package(
        project_root,
        output_directory,
        dry_run=True,
    )

    assert result.package_directory == (
        output_directory / PACKAGE_NAME
    ).resolve()


@pytest.mark.parametrize(
    "invalid_value",
    [
        None,
        0,
        1,
        "true",
        "false",
        [],
    ],
)
def test_invalid_dry_run_values(
    project_root,
    output_directory,
    invalid_value,
):

    with pytest.raises(
        TypeError,
        match="dry_run must be a boolean",
    ):
        prepare_package(
            project_root,
            output_directory,
            dry_run=invalid_value,
        )


# ============================================================
# PACKAGE CREATION TESTS
# ============================================================


def test_package_creation(
    project_root,
    output_directory,
):

    result = prepare_package(
        project_root,
        output_directory,
    )

    assert result.package_directory.is_dir()
    assert result.dry_run is False


def test_package_contains_required_files(
    project_root,
    output_directory,
):

    result = prepare_package(
        project_root,
        output_directory,
    )

    for filename in REQUIRED_FILES:
        assert (
            result.package_directory / filename
        ).is_file()


def test_package_contents_match_original(
    project_root,
    output_directory,
):

    result = prepare_package(
        project_root,
        output_directory,
    )

    for entry in result.entries:

        source = (
            project_root / entry.relative_path
        )

        destination = (
            result.package_directory
            / entry.relative_path
        )

        assert (
            source.read_bytes()
            == destination.read_bytes()
        )


def test_package_file_count(
    project_root,
    output_directory,
):

    result = prepare_package(
        project_root,
        output_directory,
    )

    files = [
        path
        for path in result.package_directory.rglob("*")
        if path.is_file()
    ]

    assert len(files) == result.file_count


def test_package_total_bytes(
    project_root,
    output_directory,
):

    result = prepare_package(
        project_root,
        output_directory,
    )

    actual_bytes = sum(
        path.stat().st_size
        for path in result.package_directory.rglob("*")
        if path.is_file()
    )

    assert actual_bytes == result.total_bytes


def test_package_preserves_original_source(
    project_root,
    output_directory,
):

    before = snapshot_files(project_root)

    prepare_package(
        project_root,
        output_directory,
    )

    after = snapshot_files(project_root)

    assert before == after


def test_package_excludes_unapproved_files(
    project_root,
    output_directory,
):

    excluded = (
        "venv/module.py",
        "core/__pycache__/models.pyc",
        "modules/a07_authentication/scanner.py",
        "tools/package_a06.py",
        ".env",
    )

    for filename in excluded:
        create_file(project_root, filename)

    result = prepare_package(
        project_root,
        output_directory,
    )

    for filename in excluded:
        assert not (
            result.package_directory / filename
        ).exists()


def test_preview_matches_created_package(
    project_root,
    output_directory,
):

    preview = prepare_package(
        project_root,
        output_directory,
        dry_run=True,
    )

    created = prepare_package(
        project_root,
        output_directory,
    )

    assert preview.entries == created.entries
    assert preview.file_count == created.file_count
    assert preview.total_bytes == created.total_bytes


# ============================================================
# OVERWRITE PREVENTION TESTS
# ============================================================


@pytest.mark.parametrize(
    "dry_run",
    [True, False],
)
def test_existing_package_is_rejected(
    project_root,
    output_directory,
    dry_run,
):

    package = output_directory / PACKAGE_NAME

    package.mkdir(parents=True)

    marker = package / "existing.txt"

    marker.write_text(
        "Preserve this file",
        encoding="utf-8",
    )

    with pytest.raises(
        PackagingError,
        match="already exists",
    ):
        prepare_package(
            project_root,
            output_directory,
            dry_run=dry_run,
        )

    assert marker.read_text(
        encoding="utf-8"
    ) == "Preserve this file"


def test_existing_file_at_package_destination(
    project_root,
    output_directory,
):

    output_directory.mkdir()

    destination = output_directory / PACKAGE_NAME

    destination.write_text(
        "Existing file",
        encoding="utf-8",
    )

    with pytest.raises(
        PackagingError,
        match="already exists",
    ):
        prepare_package(
            project_root,
            output_directory,
        )

    assert destination.read_text(
        encoding="utf-8"
    ) == "Existing file"


def test_second_package_creation_is_rejected(
    project_root,
    output_directory,
):

    prepare_package(
        project_root,
        output_directory,
    )

    with pytest.raises(
        PackagingError,
        match="already exists",
    ):
        prepare_package(
            project_root,
            output_directory,
        )


# ============================================================
# OUTPUT PATH SAFETY TESTS
# ============================================================


@pytest.mark.parametrize(
    "directory",
    SOURCE_DIRECTORIES,
)
def test_output_inside_source_directory_is_rejected(
    project_root,
    directory,
):

    output = project_root / directory

    with pytest.raises(
        PackagingError,
        match="inside an approved source directory",
    ):
        prepare_package(
            project_root,
            output,
            dry_run=True,
        )


def test_package_cannot_contain_original_project(
    tmp_path,
):

    output = tmp_path / "distribution"

    project = (
        output / PACKAGE_NAME / "original"
    )

    project.mkdir(parents=True)

    with pytest.raises(
        PackagingError,
        match="cannot contain the original project",
    ):
        prepare_package(
            project,
            output,
            dry_run=True,
        )


# ============================================================
# SYMBOLIC LINK SAFETY TESTS
# ============================================================


def create_symlink_or_skip(
    link,
    target,
    *,
    directory=False,
):
    """
    Windows may require additional permissions
    to create symbolic links.
    """

    try:
        link.symlink_to(
            target,
            target_is_directory=directory,
        )

    except (OSError, NotImplementedError) as error:
        pytest.skip(
            f"Symbolic link creation unavailable: {error}"
        )


def test_source_file_symlink_is_rejected(
    project_root,
    tmp_path,
):

    outside = tmp_path / "outside.py"

    outside.write_text(
        "Outside project",
        encoding="utf-8",
    )

    link = project_root / "core/linked.py"

    create_symlink_or_skip(link, outside)

    with pytest.raises(
        PackagingError,
        match="Symbolic links|Reparse points",
    ):
        collect_package_entries(project_root)


def test_source_directory_symlink_is_rejected(
    project_root,
    tmp_path,
):

    outside = tmp_path / "outside_directory"

    outside.mkdir()

    link = project_root / "core/linked_directory"

    create_symlink_or_skip(
        link,
        outside,
        directory=True,
    )

    with pytest.raises(
        PackagingError,
        match="Symbolic links|Reparse points",
    ):
        collect_package_entries(project_root)


def test_required_file_symlink_is_rejected(
    project_root,
    tmp_path,
):

    outside = tmp_path / "outside.py"

    outside.write_text(
        "Outside project",
        encoding="utf-8",
    )

    required = project_root / "core/models.py"

    required.unlink()

    create_symlink_or_skip(required, outside)

    with pytest.raises(PackagingError):
        collect_package_entries(project_root)


def test_output_directory_symlink_is_rejected(
    project_root,
    tmp_path,
):

    outside = tmp_path / "outside_output"

    outside.mkdir()

    link = tmp_path / "linked_output"

    create_symlink_or_skip(
        link,
        outside,
        directory=True,
    )

    with pytest.raises(PackagingError):
        prepare_package(
            project_root,
            link,
            dry_run=True,
        )


# ============================================================
# FAILURE HANDLING TESTS
# ============================================================


def test_missing_required_file_creates_no_package(
    project_root,
    output_directory,
):

    (project_root / "requirements.txt").unlink()

    with pytest.raises(PackagingError):
        prepare_package(
            project_root,
            output_directory,
        )

    assert not output_directory.exists()


def test_copy_failure_removes_incomplete_package(
    project_root,
    output_directory,
    monkeypatch,
):

    def failing_copy(*args, **kwargs):
        raise OSError("Simulated copy failure")

    monkeypatch.setattr(
        packaging.shutil,
        "copy2",
        failing_copy,
    )

    with pytest.raises(
        PackagingError,
        match="Package preparation failed",
    ):
        prepare_package(
            project_root,
            output_directory,
        )

    assert not (
        output_directory / PACKAGE_NAME
    ).exists()


def test_partial_copy_failure_removes_package(
    project_root,
    output_directory,
    monkeypatch,
):

    original_copy = packaging.shutil.copy2

    calls = []

    def partially_failing_copy(source, destination):

        calls.append(source)

        if len(calls) == 2:
            raise OSError("Simulated partial failure")

        return original_copy(source, destination)

    monkeypatch.setattr(
        packaging.shutil,
        "copy2",
        partially_failing_copy,
    )

    with pytest.raises(PackagingError):
        prepare_package(
            project_root,
            output_directory,
        )

    assert len(calls) == 2

    assert not (
        output_directory / PACKAGE_NAME
    ).exists()


def test_size_mismatch_removes_incomplete_package(
    project_root,
    output_directory,
    monkeypatch,
):

    def incorrect_copy(source, destination):

        original_size = source.stat().st_size

        destination.write_bytes(
            b"X" * (original_size + 1)
        )

    monkeypatch.setattr(
        packaging.shutil,
        "copy2",
        incorrect_copy,
    )

    with pytest.raises(
        PackagingError,
        match="File size verification failed",
    ):
        prepare_package(
            project_root,
            output_directory,
        )

    assert not (
        output_directory / PACKAGE_NAME
    ).exists()


def test_copy_failure_preserves_original_source(
    project_root,
    output_directory,
    monkeypatch,
):

    before = snapshot_files(project_root)

    def failing_copy(*args, **kwargs):
        raise OSError("Simulated failure")

    monkeypatch.setattr(
        packaging.shutil,
        "copy2",
        failing_copy,
    )

    with pytest.raises(PackagingError):
        prepare_package(
            project_root,
            output_directory,
        )

    assert snapshot_files(project_root) == before


def test_copy_failure_preserves_unrelated_output_files(
    project_root,
    output_directory,
    monkeypatch,
):

    output_directory.mkdir()

    marker = output_directory / "unrelated.txt"

    marker.write_text(
        "Preserve unrelated file",
        encoding="utf-8",
    )

    def failing_copy(*args, **kwargs):
        raise OSError("Simulated failure")

    monkeypatch.setattr(
        packaging.shutil,
        "copy2",
        failing_copy,
    )

    with pytest.raises(PackagingError):
        prepare_package(
            project_root,
            output_directory,
        )

    assert marker.read_text(
        encoding="utf-8"
    ) == "Preserve unrelated file"


# ============================================================
# SUMMARY OUTPUT TESTS
# ============================================================


def test_dry_run_summary(
    project_root,
    output_directory,
    capsys,
):

    result = prepare_package(
        project_root,
        output_directory,
        dry_run=True,
    )

    print_package_summary(result)

    captured = capsys.readouterr()

    assert "DRY RUN" in captured.out
    assert "Preview completed." in captured.out
    assert "No package files were created." in captured.out


def test_created_package_summary(
    project_root,
    output_directory,
    capsys,
):

    result = prepare_package(
        project_root,
        output_directory,
    )

    print_package_summary(result)

    captured = capsys.readouterr()

    assert "PACKAGE CREATED" in captured.out
    assert "Staging package created successfully." in captured.out


def test_summary_contains_file_count(
    project_root,
    output_directory,
    capsys,
):

    result = prepare_package(
        project_root,
        output_directory,
        dry_run=True,
    )

    print_package_summary(result)

    captured = capsys.readouterr()

    assert (
        f"Total files: {result.file_count}"
        in captured.out
    )


def test_summary_contains_total_bytes(
    project_root,
    output_directory,
    capsys,
):

    result = prepare_package(
        project_root,
        output_directory,
        dry_run=True,
    )

    print_package_summary(result)

    captured = capsys.readouterr()

    assert (
        f"Total bytes: {result.total_bytes}"
        in captured.out
    )


# ============================================================
# COMMAND-LINE INTERFACE TESTS
# ============================================================


def test_cli_help(monkeypatch, capsys):

    monkeypatch.setattr(
        packaging.sys,
        "argv",
        ["package_a06.py", "--help"],
    )

    with pytest.raises(SystemExit) as error:
        packaging.main()

    assert error.value.code == 0

    captured = capsys.readouterr()

    assert "--dry-run" in captured.out
    assert "--output-directory" in captured.out


def test_cli_dry_run(
    project_root,
    output_directory,
    monkeypatch,
    capsys,
):

    monkeypatch.setattr(
        packaging,
        "PROJECT_ROOT",
        project_root,
    )

    monkeypatch.setattr(
        packaging.sys,
        "argv",
        [
            "package_a06.py",
            "--dry-run",
            "--output-directory",
            str(output_directory),
        ],
    )

    exit_code = packaging.main()

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "DRY RUN" in captured.out
    assert not output_directory.exists()


def test_cli_package_creation(
    project_root,
    output_directory,
    monkeypatch,
    capsys,
):

    monkeypatch.setattr(
        packaging,
        "PROJECT_ROOT",
        project_root,
    )

    monkeypatch.setattr(
        packaging.sys,
        "argv",
        [
            "package_a06.py",
            "--output-directory",
            str(output_directory),
        ],
    )

    exit_code = packaging.main()

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "PACKAGE CREATED" in captured.out

    assert (
        output_directory / PACKAGE_NAME
    ).is_dir()


def test_cli_missing_file_returns_error(
    project_root,
    output_directory,
    monkeypatch,
    capsys,
):

    (project_root / "requirements.txt").unlink()

    monkeypatch.setattr(
        packaging,
        "PROJECT_ROOT",
        project_root,
    )

    monkeypatch.setattr(
        packaging.sys,
        "argv",
        [
            "package_a06.py",
            "--output-directory",
            str(output_directory),
        ],
    )

    exit_code = packaging.main()

    captured = capsys.readouterr()

    assert exit_code == 1
    assert "PACKAGING ERROR" in captured.err
    assert not output_directory.exists()


def test_cli_existing_package_returns_error(
    project_root,
    output_directory,
    monkeypatch,
    capsys,
):

    (output_directory / PACKAGE_NAME).mkdir(
        parents=True
    )

    monkeypatch.setattr(
        packaging,
        "PROJECT_ROOT",
        project_root,
    )

    monkeypatch.setattr(
        packaging.sys,
        "argv",
        [
            "package_a06.py",
            "--output-directory",
            str(output_directory),
        ],
    )

    exit_code = packaging.main()

    captured = capsys.readouterr()

    assert exit_code == 1
    assert "already exists" in captured.err


def test_cli_unknown_argument(monkeypatch):

    monkeypatch.setattr(
        packaging.sys,
        "argv",
        [
            "package_a06.py",
            "--unknown-argument",
        ],
    )

    with pytest.raises(SystemExit) as error:
        packaging.main()

    assert error.value.code == 2
