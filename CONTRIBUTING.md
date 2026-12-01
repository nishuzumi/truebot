# Contributing to Truebot

Install Node.js 24 with npm, stable Rust with Cargo, a C toolchain for Rust dependencies, and Docker Engine with Compose v2. For live sandbox work, follow the [host setup](README.en.md#host-requirements) on a dedicated test host or VM.

Run the same checks as CI from the repository root:

```sh
npm ci --prefix control
npm --prefix control run check
npm --prefix control test
cargo check --locked --manifest-path netd/Cargo.toml
cargo test --locked --manifest-path netd/Cargo.toml
cargo check --locked --manifest-path inject/Cargo.toml
cargo test --locked --manifest-path inject/Cargo.toml
docker compose config -q
```

Describe the observable behavior and the checks you ran in the pull request. For deployment or runtime bugs, include the image tags or digests, host architecture, Docker and Compose versions, and runtime selection. Share only the relevant log excerpt. Replace operator and API tokens, upstream credentials, authorization headers, CA private keys, private URLs, and user or repository data with placeholders before posting.

Report suspected vulnerabilities privately using the [security policy](SECURITY.md).
