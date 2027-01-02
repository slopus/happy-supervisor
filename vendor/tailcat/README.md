# Tailcat binaries

`src/tailcat.rs` embeds the file for its target. Each is `gzip -9 -n` of the executable Happy Agent
ships (`packages/happy-agent/assets/tailcat/v0.7.0-happy.3/` there, whose README records the source
commit and the reproducible build): Tailcat v0.7.0-happy.3, from Happy's fork
[slopus/tailcat](https://github.com/slopus/tailcat). `src/tailcat.rs` pins the SHA-256 of each
inflated executable. To change the version, replace all five files and hashes together.

The executables are unsigned by Apple and Microsoft. Tailcat is BSD-3-Clause (`LICENSE`).
