# kboot-ddd

Part of [**KBoot**](https://github.com/kense-labs/kboot) — the full-stack DDD web framework for the [K programming language](https://github.com/kense-labs/klang) (inspired by Laravel for Rust).

## Overview

- **Module**: `kboot_ddd` (`kboot_ddd.k`)
- **Description**: Deep Domain-Driven Design (DDD) kernel for K: `@BoundedContext`, `@Aggregate`, `@Entity`, `@ValueObject`, `@CommandHandler`, `@QueryHandler`, `@Policy`, checked `Money`, `AggregateMeta` optimistic locking, `EventCollector`, `UnitOfWork`, and `Specification`.

## Development & Testing

This repository is mounted as a Git submodule at `packages/kboot-ddd` inside [`kense-labs/kboot`](https://github.com/kense-labs/kboot):

```bash
git clone --recursive https://github.com/kense-labs/kboot.git
cd kboot/packages/kboot-ddd
k test --locked
```

## License

MIT © Kense Labs
