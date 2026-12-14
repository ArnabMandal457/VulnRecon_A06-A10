
"""
Create the final VulnRecon A06 tester release.

Uses the existing tested packaging and manifest utilities.
"""

import hashlib
import json

from zipfile import ZipFile, ZIP_DEFLATED

from tools.package_a06 import (
    PROJECT_ROOT,
    PACKAGE_NAME,
    prepare_package,
)

from tools.manifest_a06 import (
    MANIFEST_FILENAME,
    generate_manifest,
    load_manifest,
    verify_manifest,
    calculate_sha256,
    print_verification_summary,
)


EXPECTED_FILES = 84
EXPECTED_BYTES = 817919


def main():

    output_directory = PROJECT_ROOT / "dist"

    archive_path = (
        output_directory / f"{PACKAGE_NAME}.zip"
    )

    checksum_path = (
        output_directory / f"{PACKAGE_NAME}.zip.sha256"
    )

    for path in (archive_path, checksum_path):

        if path.exists() or path.is_symlink():

            raise RuntimeError(
                f"Release file already exists: {path}"
            )

    # Verify the frozen inventory before copying.

    preview = prepare_package(
        project_root=PROJECT_ROOT,
        output_directory=output_directory,
        dry_run=True,
    )

    if (
        preview.file_count != EXPECTED_FILES
        or preview.total_bytes != EXPECTED_BYTES
    ):

        raise RuntimeError(
            "Frozen release inventory has changed."
        )

    # Create the staging package.

    package = prepare_package(
        project_root=PROJECT_ROOT,
        output_directory=output_directory,
    )

    root = package.package_directory

    if package.entries != preview.entries:

        raise RuntimeError(
            "Package inventory changed during creation."
        )

    # Generate and verify the manifest.

    manifest_path = generate_manifest(
        PROJECT_ROOT,
        package,
    )

    manifest = load_manifest(root)

    verification = verify_manifest(
        root,
        manifest,
    )

    print_verification_summary(verification)

    if not verification.valid:

        raise RuntimeError(
            "Payload integrity verification failed."
        )

    # Create the ZIP using only approved files.

    archive_created = False
    checksum_created = False

    try:

        with ZipFile(
            archive_path,
            mode="x",
            compression=ZIP_DEFLATED,
            compresslevel=9,
        ) as archive:

            archive_created = True

            for entry in package.entries:

                relative_path = entry.relative_path

                archive.write(
                    root / relative_path,
                    arcname=(
                        f"{PACKAGE_NAME}/"
                        f"{relative_path.as_posix()}"
                    ),
                )

            archive.write(
                manifest_path,
                arcname=(
                    f"{PACKAGE_NAME}/"
                    f"{MANIFEST_FILENAME}"
                ),
            )

        # Verify archive inventory and contents.

        expected_names = {
            f"{PACKAGE_NAME}/{item['path']}"
            for item in manifest["files"]
        }

        manifest_name = (
            f"{PACKAGE_NAME}/{MANIFEST_FILENAME}"
        )

        expected_names.add(manifest_name)

        with ZipFile(archive_path, "r") as archive:

            names = archive.namelist()

            if (
                len(names) != len(expected_names)
                or set(names) != expected_names
            ):

                raise RuntimeError(
                    "Archive inventory mismatch."
                )

            if archive.testzip() is not None:

                raise RuntimeError(
                    "Archive CRC verification failed."
                )

            archived_manifest = json.loads(
                archive.read(manifest_name)
            )

            if archived_manifest != manifest:

                raise RuntimeError(
                    "Archived manifest mismatch."
                )

            for item in manifest["files"]:

                name = (
                    f"{PACKAGE_NAME}/{item['path']}"
                )

                content = archive.read(name)

                digest = hashlib.sha256(
                    content
                ).hexdigest()

                if (
                    len(content) != item["size_bytes"]
                    or digest != item["sha256"]
                ):

                    raise RuntimeError(
                        f"Archive integrity mismatch: {name}"
                    )

        # Generate the external ZIP checksum.

        archive_hash = calculate_sha256(
            archive_path
        )

        with checksum_path.open(
            "x",
            encoding="utf-8",
            newline="\n",
        ) as file:

            checksum_created = True

            file.write(
                f"{archive_hash}  "
                f"{archive_path.name}\n"
            )

    except Exception:

        if checksum_created:
            checksum_path.unlink(missing_ok=True)

        if archive_created:
            archive_path.unlink(missing_ok=True)

        raise

    print()
    print("=" * 65)
    print("VULNRECON A06 RELEASE CREATED")
    print("=" * 65)
    print(f"Payload files: {package.file_count}")
    print(f"Payload bytes: {package.total_bytes}")
    print(f"Archive files: {len(expected_names)}")
    print(f"Staging directory: {root}")
    print(f"Manifest: {manifest_path}")
    print(f"ZIP archive: {archive_path}")
    print(f"ZIP bytes: {archive_path.stat().st_size}")
    print(f"Checksum file: {checksum_path}")
    print(f"SHA-256: {archive_hash}")
    print("Archive integrity verification: PASSED")
    print("=" * 65)


if __name__ == "__main__":

    main()
