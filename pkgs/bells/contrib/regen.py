#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Write the BLS24-509 corpora from the pinned oracles.

Checks out the `third_party/relic`, `third_party/efficient-rust-pairings`
and `third_party/wycheproof` submodules if they are not yet. Under
`target/bells-corpus`, CMake builds RELIC and its program in `oracle/relic`,
and Cargo the program in `oracle/kamel`. The corpora are written only when
both programs and `gen_keygen.py` succeed.

Usage:

  ./pkgs/bells/contrib/regen.py
  ./pkgs/bells/contrib/regen.py --corpus target/bells-corpus/check
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import BinaryIO

HERE = Path(__file__).resolve().parent

# The repository root, which holds the submodules' pins.
ROOT = HERE.parents[2]

# The submodules pinned at the oracles and vectors the corpora come from.
SUBMODULES = [
  ROOT / "third_party" / name
  for name in ("relic", "efficient-rust-pairings", "wycheproof")
]

# Where the corpora are written by default.
CORPUS = HERE.parent / "corpus"

# Where the oracles are built by default.
BUILD = ROOT / "target" / "bells-corpus"


class RegenError(Exception):
  """A step that failed."""


def run(
  cmd: list[str | Path],
  log: BinaryIO | None = None,
) -> bytes:
  """Run *cmd* and return its output, or fail.

  With *log*, the output and errors go to that file instead.
  """
  try:
    proc = subprocess.run(  # noqa: S603
      cmd,
      check=True,
      stdout=log or subprocess.PIPE,
      stderr=subprocess.STDOUT if log else None,
    )
  except subprocess.CalledProcessError as err:
    name = Path(cmd[0]).name
    raise RegenError(f"{name} exited with {err.returncode}") from err
  return proc.stdout or b""


def check_pins() -> None:
  """Check the submodules out at their staged pins if they are not yet.

  A submodule checked out at another commit is left as it is, and stops the
  run, so the corpora always come from the staged pins.
  """
  git = ["git", "-C", ROOT]
  for submodule in SUBMODULES:
    path = submodule.relative_to(ROOT).as_posix()
    pin = run([*git, "rev-parse", f":{path}"]).decode().strip()
    if not (submodule / ".git").exists():
      update = ["submodule", "update", "--init", "--checkout", "--depth", "1"]
      run([*git, *update, "--", path])
    head = run(["git", "-C", submodule, "rev-parse", "HEAD"]).decode().strip()
    if head != pin:
      fix = f"git submodule update --init --checkout -- {path}"
      msg = f"{path} is at {head}, not its staged pin {pin}"
      raise RegenError(f"{msg}, stage it or run {fix}")
    print(f"regen: {path} at {pin}", file=sys.stderr)


def build(out: Path, jobs: int) -> list[Path]:
  """Build both oracles under *out* and return their programs.

  The output goes to a log there, named in the error when a build fails.
  """
  relic = out / "relic"
  kamel = out / "kamel"
  manifest = HERE / "oracle" / "kamel" / "Cargo.toml"
  out.mkdir(parents=True, exist_ok=True)
  log = out / "build.log"
  with log.open("wb") as sink:
    for cmd in [
      [
        "cmake",
        "-S",
        HERE / "oracle" / "relic",
        "-B",
        relic,
        f"-DRELIC_SRC={SUBMODULES[0]}",
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
      ],
      ["cmake", "--build", relic, "--parallel", str(jobs)],
      [
        "cargo",
        "build",
        "--release",
        "--locked",
        "--manifest-path",
        manifest,
        "--target-dir",
        kamel,
        "--jobs",
        str(jobs),
      ],
    ]:
      try:
        run(cmd, log=sink)
      except RegenError as err:
        raise RegenError(f"the build failed, see {log}") from err
  return [relic / "gen_relic", kamel / "release" / "bells-oracle-kamel"]


def jobs_count(text: str) -> int:
  """Parse a number of parallel jobs, at least one."""
  jobs = int(text)
  if jobs < 1:
    raise argparse.ArgumentTypeError(f"{jobs} is not at least 1")
  return jobs


def parse_args() -> argparse.Namespace:
  parser = argparse.ArgumentParser(
    description=__doc__.splitlines()[0] if __doc__ else None
  )
  parser.add_argument(
    "--corpus",
    type=Path,
    default=CORPUS,
    help="directory to write the corpora to, by default the crate's",
  )
  parser.add_argument(
    "--build",
    type=Path,
    default=BUILD,
    help=f"directory to build in, by default {BUILD.relative_to(ROOT)}",
  )
  parser.add_argument(
    "--jobs",
    type=jobs_count,
    default=os.cpu_count() or 1,
    help="parallel build jobs, by default one per processor",
  )
  return parser.parse_args()


def main() -> None:
  args = parse_args()
  check_pins()
  relic, kamel = build(args.build.resolve(), args.jobs)
  output = {
    "oracle_bls24_509_relic": run([relic]),
    "oracle_bls24_509_kamel": run([kamel]),
    "keygen_bls24_509": run([sys.executable, HERE / "gen_keygen.py"]),
  }
  args.corpus.mkdir(parents=True, exist_ok=True)
  for name, text in output.items():
    path = args.corpus / f"{name}.json5"
    # Each corpus is replaced only once it is written in full, so a failed
    # run leaves the old one as it was.
    tmp = path.with_name(f".{path.name}.tmp")
    try:
      tmp.write_bytes(text)
      os.replace(tmp, path)
    finally:
      tmp.unlink(missing_ok=True)


if __name__ == "__main__":
  try:
    main()
  except (RegenError, OSError) as err:
    sys.exit(f"regen: {err}")
