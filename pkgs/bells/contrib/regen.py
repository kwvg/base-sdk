#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Write the BLS24 corpora from the pinned oracles.

Fetches the `third_party/relic`, `third_party/efficient-rust-pairings` and
`third_party/wycheproof` submodules at their pins when they are absent. Under
`target/bells-corpus`, CMake builds RELIC and its program in `relic`, Cargo
the program in `kamel` and Go the program in `gnark`, with gnark-crypto as
`go.sum` pins it. The corpora are written only when every program and
`gen_keygen.py` succeed.

Each corpus opens with a line naming the program that computed it and the
UTC time it ran. A corpus whose JSON is unchanged keeps its line.

Usage:

  ./pkgs/bells/contrib/regen.py
  ./pkgs/bells/contrib/regen.py --corpus target/bells-corpus/check
"""

from __future__ import annotations

import argparse
import datetime
import os
import subprocess
import sys
from pathlib import Path
from typing import BinaryIO

from common import fetch_submodule, git_out, submodule_pin, write_atomic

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
  """Fetch the submodules at their staged pins if they are absent.

  A submodule checked out at another commit is left as it is, and stops the
  run, so the corpora always come from the staged pins.
  """
  for submodule in SUBMODULES:
    path = submodule.relative_to(ROOT).as_posix()
    pin = submodule_pin(ROOT, path)
    fetch_submodule(ROOT, path, pin, ["/*"])
    head = git_out(submodule, "rev-parse", "HEAD")
    if head != pin:
      fix = f"git submodule update --init --checkout -- {path}"
      msg = f"{path} is at {head}, not its staged pin {pin}"
      raise RegenError(f"{msg}, stage it or run {fix}")
    print(f"regen: {path} at {pin}", file=sys.stderr)


def build(out: Path, jobs: int) -> list[Path]:
  """Build the oracles under *out* and return their programs.

  The output goes to a log there, named in the error when a build fails.
  """
  relic = out / "relic"
  kamel = out / "kamel"
  gnark = out / "gnark" / "gen_gnark"
  manifest = HERE / "kamel" / "Cargo.toml"
  out.mkdir(parents=True, exist_ok=True)
  log = out / "build.log"
  with log.open("wb") as sink:
    for cmd in [
      [
        "cmake",
        "-S",
        HERE / "relic",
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
      ["go", "build", "-C", HERE / "gnark", "-o", gnark, "."],
    ]:
      try:
        run(cmd, log=sink)
      except RegenError as err:
        raise RegenError(f"the build failed, see {log}") from err
  return [relic / "gen_relic", kamel / "release" / "bells-corpus-kamel", gnark]


def write(path: Path, program: Path, body: bytes) -> None:
  """Write *body* to *path* under a header naming *program* and the time.

  A corpus whose body is unchanged is left as it is.
  """
  if path.exists() and path.read_bytes().partition(b"\n")[2] == body:
    return
  now = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
  header = f"// {program.relative_to(ROOT).as_posix()}, {now}\n".encode()
  write_atomic(path, header + body)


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
  relic, kamel, gnark = build(args.build.resolve(), args.jobs)
  keygen = HERE / "gen_keygen.py"
  output = {
    "oracle_bls24_317_gnark": (HERE / "gnark" / "main.go", run([gnark])),
    "oracle_bls24_509_relic": (HERE / "relic" / "gen_relic.cpp", run([relic])),
    **{
      f"oracle_bls24_{curve}_kamel": (
        HERE / "kamel" / "src" / "main.rs",
        run([kamel, curve]),
      )
      for curve in ("477", "509")
    },
    "keygen_bls24_509": (keygen, run([sys.executable, keygen])),
  }
  args.corpus.mkdir(parents=True, exist_ok=True)
  for name, (program, body) in output.items():
    write(args.corpus / f"{name}.json5", program, body)


if __name__ == "__main__":
  try:
    main()
  except (RegenError, RuntimeError, OSError) as err:
    sys.exit(f"regen: {err}")
