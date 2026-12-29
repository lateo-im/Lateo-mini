# Rules for implementers

1. docs/SPEC.md is the contract. Never edit it. If it is ambiguous, or a library does not behave as it says, write the question in QUESTIONS.md and leave that part undone.
2. No home-made cryptography. Only the crates of SPEC §2; ask before adding any other.
3. Core: `#![forbid(unsafe_code)]`; no unwrap, expect, panic or unchecked indexing on input; secrets in `Zeroizing`, without Clone, Debug or Display; compare them with `subtle`; never log them.
4. Never delete, skip or loosen a test to make it pass.
5. Do not open reference/ while writing core; tests only run it.
6. One task per session, on its own branch. Never merge, push or publish without the owner. Never commit keys, keystores or passphrases.
7. Deliver: the diff, the exact commands, their output, and what you are unsure about.
