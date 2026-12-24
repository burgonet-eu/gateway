# Contributing

Bug reports and ideas are welcome in the [issues](https://github.com/burgonet-eu/gateway/issues).

**Before you write code**, open an issue. The gateway is published under the AGPL and also under a commercial license, which is only possible if its author has the necessary rights on all of its code. A contributor agreement is therefore needed before a change can be accepted: it is not available yet, ask for it in the issue.

Nothing specific to a cloud or to a company is added to this repository: it belongs in an [extension](docs/extensions.md).

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
