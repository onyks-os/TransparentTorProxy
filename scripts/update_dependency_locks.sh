#!/usr/bin/env bash
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
# Maintainer-only regeneration; review the diff and run CI before merging.
set -euo pipefail
cd "$(dirname "$0")/.."
uv pip compile requirements/tools.in --python-version 3.12 --universal --generate-hashes --upgrade -o requirements/tools.txt
uv pip compile pyproject.toml requirements/tools.in requirements/caps.in --python-version 3.12 --universal --generate-hashes --upgrade -o requirements/runtime.txt
uv pip compile pyproject.toml requirements/tools.in requirements/ci-tools.in requirements/caps.in --extra dev --extra nse --python-version 3.12 --universal --generate-hashes --upgrade -o requirements/ci.txt
# Dependabot must be able to read this input without fetching a parent directory.
{ printf '%s\n' '# Compatibility pins copied from packaging/oldest-supported.pins by the regeneration script.'; sed '/^#/d; /^$/d' packaging/oldest-supported.pins; printf '%s\n' pytest hypothesis 'cyclonedx-python-lib[json-validation]'; } > requirements/oldest.in
uv pip compile requirements/oldest.in requirements/tools.in --python-version 3.12 --universal --generate-hashes --upgrade -o requirements/oldest.txt
uv pip compile requirements/docs.in --python-version 3.12 --universal --generate-hashes --upgrade -o requirements/docs.txt
uv pip compile requirements/workflows.in --python-version 3.12 --universal --generate-hashes --upgrade -o requirements/workflows.txt
uv pip compile requirements/verify.in --python-version 3.12 --universal --generate-hashes --upgrade -o requirements/verify.txt
