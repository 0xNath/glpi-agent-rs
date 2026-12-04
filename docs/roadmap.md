# Roadmap

- Windows and macOS collectors (currently Linux `/proc`; other systems get empty fields).
- Filesystem usage (needs `statvfs` without `unsafe`: evaluate a safe crate).
- More inventory sections (BIOS, storage, software) and GLPI inventory deferred
  `contact`/`prolog` handling.
- Signed commands and per-device server authentication.
- Packaging (.deb, .rpm) and release binaries.
