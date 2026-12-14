# ARMv8.0-A / Cortex-A57 test build

This branch rebuilds DroidDeck-Proton 11-14.8 for ARMv8.0-A devices without FEAT_LSE,
including Cortex-A53/A57/A73 class CPUs such as Qualcomm SM6115 / Snapdragon 662.

## Changes

- Native AArch64 and ARM64EC compilation uses `-march=armv8-a -mtune=cortex-a57`.
- FEX's Windows ARM64/ARM64EC components and Unix library use `TUNE_CPU=cortex-a57`.
- The Actions verification permits LSE atomics because DroidDeck's LSE-Emu runtime traps
  and emulates them on ARMv8.0; it still rejects RCpc acquire-load instructions, which
  LSE-Emu does not cover.
- FEX's CRC32 helper uses its portable software path unless the compiler explicitly
  enables the optional ARM CRC32 extension; the global target remains ARMv8.0-A.
- The branch push triggers the normal ARM64 build workflow. It uploads a test artifact
  only; it does not publish or replace a GitHub release.

## Scope and validation

This removes the build-time ARMv8.1+ instruction dependency from the native ARM64
Proton/FEX components. It does not claim that every Windows game is compatible with
the Adreno 610, that Android graphics/SELinux issues are fixed, or that physical-device
gameplay has passed. Test the generated artifact on the target ARMv8.0 device before
proposing the changes upstream.

The workflow file was registered after the branch's initial commit, so that first push
could not trigger it. Subsequent pushes to this branch trigger the build and verification
jobs, producing a downloadable Actions artifact without publishing a release.
