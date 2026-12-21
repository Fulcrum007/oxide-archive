# Third-Party Notices

Oxide Archive's own source code is licensed under Apache-2.0 (see
`LICENSE`). The third-party components below remain under their respective
licenses.

## UnRAR

Oxide Archive uses the UnRAR source code (statically linked via the
`unrar-ng` / `unrar-ng-sys` crates) for read-only RAR archive listing,
testing, and extraction. Oxide Archive does not create RAR archives.

UnRAR is licensed separately by RARLAB and is **not** covered by the
Apache-2.0 license. Review RARLAB's terms before redistributing combined
binaries.

The following license applies to the bundled UnRAR source:

```text
 ******    *****   ******   UnRAR - free utility for RAR archives
 **   **  **   **  **   **  ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
 ******   *******  ******    License for use and distribution of
 **   **  **   **  **   **   ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
 **   **  **   **  **   **         FREE portable version
                                   ~~~~~~~~~~~~~~~~~~~~~

      The source code of UnRAR utility is freeware. This means:

   1. All copyrights to RAR and the utility UnRAR are exclusively
      owned by the author - Alexander Roshal.

   2. UnRAR source code may be used in any software to handle
      RAR archives without limitations free of charge, but cannot be
      used to develop RAR (WinRAR) compatible archiver and to
      re-create RAR compression algorithm, which is proprietary.
      Distribution of modified UnRAR source code in separate form
      or as a part of other software is permitted, provided that
      full text of this paragraph, starting from "UnRAR source code"
      words, is included in license, or in documentation if license
      is not available, and in source code comments of resulting package.

   3. The UnRAR utility may be freely distributed. It is allowed
      to distribute UnRAR inside of other software packages.

   4. THE RAR ARCHIVER AND THE UnRAR UTILITY ARE DISTRIBUTED "AS IS".
      NO WARRANTY OF ANY KIND IS EXPRESSED OR IMPLIED.  YOU USE AT
      YOUR OWN RISK. THE AUTHOR WILL NOT BE LIABLE FOR DATA LOSS,
      DAMAGES, LOSS OF PROFITS OR ANY OTHER KIND OF LOSS WHILE USING
      OR MISUSING THIS SOFTWARE.

   5. Installing and using the UnRAR utility signifies acceptance of
      these terms and conditions of the license.

   6. If you don't agree with terms of the license you must remove
      UnRAR files from your storage devices and cease to use the
      utility.

      Thank you for your interest in RAR and UnRAR.


                                            Alexander L. Roshal
```

## unrar-ng / unrar-ng-sys

The Rust wrapper crates are distributed under the MIT OR Apache-2.0 license.
See their crate manifests for details.

## Rust dependencies

The following major dependencies are used by Oxide Archive. See `Cargo.lock`
and each crate's manifest for the complete dependency tree and license texts.

| Component | License |
| --- | --- |
| eframe / egui | MIT OR Apache-2.0 |
| blake3 | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception |
| zstd | BSD-3-Clause |
| lzma-rs | MIT |
| zip | MIT |
| sevenz-rust2 | Apache-2.0 |
| unrar-ng / unrar-ng-sys | MIT OR Apache-2.0 |
| tar | MIT OR Apache-2.0 |
| flate2 | MIT OR Apache-2.0 |
| xz2 | MIT OR Apache-2.0 |
