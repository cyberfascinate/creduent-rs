# Contributing to Creduent Rust SDK

Thank you for your interest in contributing to the Creduent Rust SDK (`creduent`)! This guide helps you set up your local development environment and outlines our contribution guidelines.

Please read our [Code of Conduct](CODE_OF_CONDUCT.md) before participating. By contributing, you agree to abide by its terms.

---

## Contributor Licensing (DCO)

By submitting a Pull Request, you certify that your contribution is made under the terms of the [Developer Certificate of Origin](https://developercertificate.org). Add a sign-off to every commit:

```bash
git commit -s -m "your commit message"
```

This adds a `Signed-off-by: Your Name <your@email.com>` line to your commit. Pull Requests without a sign-off on every commit will not be merged.

---

## Development Setup

1. **Clone the Repository:**
   ```bash
   git clone https://github.com/idevsec/creduent-rs.git
   cd creduent-rs
   ```

2. **Install Rust Toolchain:**
   Ensure you have Rust `1.75+` installed (`rustup update stable`).

3. **Run Formatting, Lints & Tests:**
   ```bash
   cargo fmt --all -- --check
   cargo clippy --all-targets --all-features -- -D warnings
   cargo test --all-features
   ```

---

## Code Guidelines & Robustness Guarantees

Please ensure all contributions respect the security and design criteria of the Creduent Protocol:
* **Cryptographic Integrity:** Local signature verification must use standard cryptographic primitives (`ed25519-dalek`, `sha2`) and reject signature mismatches with explicit errors.
* **Canonicalization:** Payloads must be formatted exactly using RFC 8785 JSON Canonicalization Scheme (JCS) before generating or verifying signatures.
* **Safety & Documentation:** Adhere to `rustfmt` and `clippy` standards and ensure all new public items include concise doc comments.

---

## Git Workflow & Branching Strategy

### Branch Naming Conventions
* **Features:** `feat/` (e.g., `feat/rig-adapter`)
* **Bugfixes:** `fix/` (e.g., `fix/jcs-utf16-sort`)
* **Documentation:** `docs/` (e.g., `docs/readme-examples`)
* **Refactoring:** `refactor/` (e.g., `refactor/verify-errors`)

### Pull Request Process
1. Create a local branch from `main`.
2. Make changes and verify locally (`cargo fmt`, `cargo clippy`, `cargo test --all-features`).
3. Push your branch to GitHub.
4. Open a Pull Request (PR) against `main`.
5. Ensure CI checks and DCO sign-off pass.

---

## Commit Message Conventions

We follow Conventional Commits:
- `feat`: A new protocol feature or SDK capability.
- `fix`: A bug fix in the reference implementation or schema.
- `docs`: Documentation updates.
- `refactor`: Code changes that do not alter behavior.

