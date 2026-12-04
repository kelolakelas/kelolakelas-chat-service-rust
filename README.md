# KelolaKelas Chat in Rust

Rust workspace for the local Chat rewrite. The Go service defines the existing behavior and persisted contracts.

- [Go baseline](https://github.com/kelolakelas/kelolakelas-chat-service)
- [System documentation](https://github.com/kelolakelas/kelolakelas-docs)

The initial crate establishes the toolchain and required CI gate. The migration project tracks implementation and local parity.

Run the repository checks with the pinned toolchain:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo build --locked --all-features
```
