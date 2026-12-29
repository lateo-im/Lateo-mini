# KEM interop check

Compares sntrup-kem and classic-mceliece-rust with the authors' reference libraries (libntruprime, libmceliece), in three directions.

Needs their command-line tools. Debian 13 or Ubuntu 25.04+: `apt install ntruprime mceliece`.

    cargo build --release
    ./run.sh target/release/interop s 500    # sntrup1277
    ./run.sh target/release/interop m 100    # mceliece8192128f

All three counters must be 0.

## Results, 2026-12-27 (rustc 1.91, ntruprime 20241021, mceliece 20230612)

| library | x86_64 | arm64 (qemu, not a real phone) |
|---|---|---|
| sntrup-kem 0.1.0-rc.1 | 0 failures / 1500 | 0 / 300 |
| classic-mceliece-rust 3.1.0 | 0 / 300 | 0 / 45 |
| control: sntrup-kem 0.1.0-rc.0 | 216 / 1500 FAILED, silently | not run |
