# Contributing

How to change the crypt crates (joy-crypt, joy-passphrase, joy-token) and how they are tested. The shared conventions (items, commit messages, coding rules) are those of the Joyint umbrella project's CONTRIBUTING.md.

## How We Work

Every change is tied to a Joy item; every commit references it, or `[no-item]` for infrastructure commits without one. Work on a branch, run `just check`, open a pull request against `main`. joy, the platform and the app build against this checkout: run `just check` there too (or in the umbrella) before you commit a change here.

## Testing

There are three kinds of tests and they are never mixed.

- **Unit tests** check small things: a function, a module, a single graphical
  component. They need NO INFRASTRUCTURE.
- **Component tests** check the interfaces of the product, without a graphical
  surface. Whatever lies beyond the interface is a mock that lives in test
  code. They need NO INFRASTRUCTURE.
- **End-to-end tests** act as the user and check the product complete, exactly
  as the customer has it. Only they may need infrastructure: a database, a
  container, a started server, the network, a third-party service, a built
  binary, a browser or a display.

A test that needs any of it is an end-to-end test and drives the real product from outside. A unit or component test never skips; an end-to-end test fails when its
environment is missing. Test code never ships. Mocks, fakes and fixtures live
in test code only, and product code has no switch, flag or path that exists
for tests. A demo is not a test and a test is not a demo.

| Command | Runs |
|---|---|
| `just check` | format check, lint, the static guards, the unit and component tests |
| `just test-units` | the unit tests |
| `just test-components` | the component tests |
| `just test` | unit and component tests, with the coverage statistics |
| `just test-end-to-end [group]` | the end-to-end tests: all, or one group |

**Workflow.** While you iterate, run `just check`: it is fast and needs no
infrastructure; it is the gate before every push. Before a release or a rollout, run `just test-end-to-end`
once. CI runs `just check` on every pull request and the end-to-end tests in
the nightly run.

**In this repository** the unit tests are the `#[cfg(test)]` modules inside
each crate's `src/`. There are no component tests and no end-to-end tests: the
crates are libraries without an interface of their own, and joy, the platform
and the app test them through theirs. Argon2id runs at its production cost in
the tests as everywhere; the workspace optimises the hash crates in the dev
profile so that stays fast. This repository has no CI workflow of its own: the
umbrella's CI and joy's CI build and test it.

## Release

`just release [patch|minor|major]` bumps the version, runs `just check` (and rolls the bump back if it fails), records the release and tags it locally; `just publish` publishes the three crates to crates.io (a version already there is skipped), pushes commits and tag and creates the forge release. `CARGO_REGISTRY_TOKEN` comes from the environment.
