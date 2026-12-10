# Build dependencies of the C++ and Go programs that write test corpora

{ pkgs }:

{
  packages = [
    pkgs.boost
    pkgs.cmake
    pkgs.gmp
    pkgs.go
    pkgs.nlohmann_json
  ];
}
