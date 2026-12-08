#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Validate and enforce constraints across Rust's build system, cargo.

taplo formats tracked TOML files except those excluded by 'maint/taplo.toml'.
A crate under 'pkgs/' without the 'dash-' prefix stands alone, so only its
dev-dependencies may name a 'dash-' crate.
"""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path

from common import (
  DEFAULT_BASE,
  RETCODE_ERR,
  RETCODE_PASS,
  RETCODE_SKIP,
  declare_verbs,
  formatted,
  relay,
  repo_files,
  require_bin,
  root_dir,
  touched,
)

# Base name of this script (equivalent to argv[0]).
SCRIPT = Path(__file__).stem


def _check_format(
  repo_root: Path,
  *,
  fix: bool,
  only: list[str] | None = None,
) -> int | None:
  """Format or check TOML, or None when taplo is absent."""
  try:
    taplo = require_bin("taplo")
  except FileNotFoundError as e:
    print(f"{e}, skipping the format check", file=sys.stderr)
    return None

  def shorten(out: str, err: str) -> None:
    relay(out, repo_root)
    # Taplo reports the file count on stderr at INFO, so only the lines
    # that name a fault should be emitted.
    relay(
      err,
      repo_root,
      stream=sys.stderr,
      drop=lambda line: line.lstrip().startswith("INFO"),
    )

  sources = (
    repo_files(repo_root, "*.toml")
    if only is None
    else [Path(name) for name in only]
  )
  return formatted(
    SCRIPT,
    "TOML file",
    sources,
    lambda paths: [
      taplo, "fmt",
      "--config", str(repo_root / "maint" / "taplo.toml"),
      *([] if fix else ["--check", "--diff"]),
      *[str(p) for p in paths],
    ],
    fix=fix,
    scoped=only is not None,
    cwd=repo_root,
    output=shorten,
  )


def _check_deny(repo_root: Path) -> int | None:
  """Fail on a yanked or banned crate, or None when cargo-deny is absent."""
  try:
    deny_bin = require_bin("cargo-deny")
  except FileNotFoundError as e:
    print(f"{e}, skipping the yanked and banned check", file=sys.stderr)
    return None

  print("checking yanked and banned: every crate the graph resolves")
  result = subprocess.run(  # noqa: S603
    [
      deny_bin,
      "check",
      "--hide-inclusion-graph",
      "advisories",
      "bans",
      "licenses",
    ],
    capture_output=True,
    check=False,
    cwd=str(repo_root),
    text=True,
  )
  relay(result.stdout, repo_root)
  relay(result.stderr, repo_root, stream=sys.stderr)
  return RETCODE_PASS if result.returncode == 0 else RETCODE_ERR


def _dependency_names(manifest: dict) -> set[str]:
  """Return the package names of the dependency tables *manifest* ships."""
  tables = [manifest]
  tables += manifest.get("target", {}).values()
  names = set()
  for table in tables:
    for kind in ("dependencies", "build-dependencies"):
      for key, spec in table.get(kind, {}).items():
        renamed = spec.get("package") if isinstance(spec, dict) else None
        names.add(renamed or key)
  return names


def _check_standalone(repo_root: Path) -> int:
  """Fail when a crate without the dash- prefix ships a dash- dependency."""
  print("checking standalone: unprefixed crates ship no dash- dependency")
  verdict = RETCODE_PASS
  for path in repo_files(repo_root, "pkgs/**/Cargo.toml"):
    manifest = tomllib.loads(path.read_text(encoding="utf-8"))
    name = manifest.get("package", {}).get("name", "")
    if not name or name.startswith("dash-"):
      continue
    for dep in sorted(_dependency_names(manifest)):
      if dep.startswith("dash-"):
        rel = path.relative_to(repo_root)
        print(f"{rel}: standalone crate {name} depends on {dep}")
        verdict = RETCODE_ERR
  return verdict


def main() -> int:
  args = declare_verbs(
    "Validate the crate graph against yanked releases and banned crates.",
    {
      "check": "report every fault, changing nothing",
      "apply": f"also rewrite TOML this branch changed vs {DEFAULT_BASE}",
      "apply-all": "also rewrite every TOML file in the tree",
    },
  ).parse_args(sys.argv[1:])
  fix = args.verb.startswith("apply")
  repo_root = root_dir()
  only = touched(repo_root, (".toml",)) if args.verb == "apply" else None

  verdicts: list[int | None] = [
    _check_format(repo_root, fix=fix, only=only),
    _check_deny(repo_root),
    _check_standalone(repo_root),
  ]
  ran = [v for v in verdicts if v is not None]
  if not ran:
    return RETCODE_SKIP
  return RETCODE_ERR if any(v != RETCODE_PASS for v in ran) else RETCODE_PASS


if __name__ == "__main__":
  try:
    sys.exit(main())
  except Exception as exc:  # noqa: BLE001
    print(exc, file=sys.stderr)
    sys.exit(RETCODE_ERR)
