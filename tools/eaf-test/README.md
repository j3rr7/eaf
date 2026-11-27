# EAF GUI MVP

This is the minimal Slint GUI for EAF. It provides three text-only actions:

- Create an archive from a source folder.
- Verify an existing archive.
- Extract an archive to the source-folder path.

No symbols, icons, or logos are used. Paths are entered manually; folder and
file pickers, progress reporting, and advanced archive options are outside the
MVP.

Run it from the repository root with:

```text
cargo run -p eaf-test
```
