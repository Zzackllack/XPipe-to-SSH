# Publishing to PyPI

Releases are built and uploaded by GitHub Actions using PyPI Trusted
Publishing (OIDC), so no API tokens or secrets are stored in the repository.
The workflow is [`.github/workflows/release.yml`](.github/workflows/release.yml).

## One-time setup

1. Create a PyPI account at <https://pypi.org/account/register/> and verify
   your email address. Two-factor authentication is strongly recommended.
2. Register a pending Trusted Publisher so the first workflow run can create
   the project:
   - Sign in to PyPI and open **Your account → Publishing** (also linked as
     "Publishing" in the account sidebar).
   - Choose **Add a new pending publisher → GitHub**.
   - Fill in:
     - **PyPI Project Name**: `xpipe-to-ssh`
     - **Owner**: `Zzackllack`
     - **Repository name**: `XPipe-to-SSH`
     - **Workflow name**: `release.yml`
     - **Environment name**: `pypi`
   - Save it. A pending publisher does not reserve the name until the first
     successful publish, so do not rename the project or workflow before
     then.
3. In the GitHub repository, open **Settings → Environments** and create an
   environment named `pypi` (matching the workflow). Adding required
   reviewers or a wait timer is optional but recommended for releases.

## Publishing a release

1. Make sure the version is the same in:
   - `pyproject.toml` (`[project].version`)
   - `src/xpipe_to_ssh/__init__.py` (`__version__`)
   - `skills/xpipe-to-ssh/scripts/xpipe_to_ssh.py` (the pinned dependency)

   The test suite checks the skill pin against `pyproject.toml`.
   If the skill pin points at an unreleased version, `main` is temporarily
   broken for skill users until the release completes.
2. Run the local checks and commit:

   ```bash
   uv run python -m unittest discover -v
   uv run ruff check .
   uv run ruff format --check .
   uv run ty check
   uv lock --check
   uv build
   ```

3. Create and publish a GitHub release whose tag is `v<version>` (for example
   `v1.7.0`). You can use the GitHub UI (**Releases → Draft a new release**)
   or:

   ```bash
   git tag v1.7.0
   git push origin main --tags
   ```

   Publishing the GitHub release triggers the `release.yml` workflow, which
   verifies the tag matches `pyproject.toml`, runs the tests, builds the wheel
   and source distribution, and uploads them to PyPI.
4. Watch the **Actions** tab. On the first successful run, PyPI creates the
   project and converts the pending publisher into a normal Trusted Publisher.
5. Verify the published package and smoke-test the skill launcher:

   ```bash
   uvx --from xpipe-to-ssh==1.7.0 xpipe-to-ssh --version
   uv run --no-project --script skills/xpipe-to-ssh/scripts/xpipe_to_ssh.py --version
   ```

## Updating the version later

Increase the version in all three files listed above, commit, then publish a
new GitHub release with the matching `v<version>` tag. The tag check in the
workflow fails the release before publishing if the tag and package version
disagree. Existing version numbers cannot be overwritten on PyPI.

## If the workflow fails

- **Tag/version mismatch**: the release tag must equal `v` plus the version in
  `pyproject.toml`.
- **Trusted publisher mismatch**: confirm the PyPI publisher shows owner
  `Zzackllack`, repository `XPipe-to-SSH`, workflow `release.yml`, and
  environment `pypi`, and that the GitHub environment exists.
- **File already exists**: that version was already uploaded to PyPI. Bump the
  version and create a new tag; do not reuse a published version.
