# Contributing to loglens

Thanks for contributing to **loglens**!

## Requirements

- JDK 17 or newer (tested on 17, 21, and 25).
- Zero external runtime dependencies — standard library only.

## Workflow

1. Run `bash ./build.sh` (Linux/macOS) or `.\build.ps1` (Windows) to compile with `--release 17`, run tests, and build `build/loglens.jar`.
2. Add regression assertions to `src/test/java/dev/pratwhou/loglens/LogLensTest.java` for new parsers or flags.
