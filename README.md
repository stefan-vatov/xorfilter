# xorfilter

Zero-dependency Rust implementation of the **Xor8** immutable probabilistic set-membership filter from Graf & Lemire (*"Xor Filters: Faster and Smaller Than Bloom and Cuckoo Filters"*, [arXiv:1912.08258](https://arxiv.org/abs/1912.08258)).

## Features

- **Zero dependencies** — pure Rust standard library.
- **Compact static membership** — ~9.84 bits per key with ~0.39% (`1/256`) false positive rate and zero false negatives.
- **Integer and byte-slice keys** — construct from `&[u64]` or `&[&[u8]]` with automatic deduplication.

## Usage

```rust
use xorfilter::Xor8;

// Build from u64 keys
let filter = Xor8::new(&[10, 42, 1337, u64::MAX]);
assert!(filter.contains(42));

// Build from arbitrary byte slices
let byte_filter = Xor8::from_bytes(&[b"alpha", b"beta", b"gamma"]);
assert!(byte_filter.contains_bytes(b"beta"));
```

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT — see [LICENSE](LICENSE).
