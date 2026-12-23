# Contributing

How to change the crypt crates (joy-crypt, joy-passphrase, joy-token) and how they are tested.

## Testing

There are three kinds of tests and they are never mixed.

- **Unit tests** check small things: a function, a module, a single graphical
  component. They need NO INFRASTRUCTURE.
- **Component tests** check the interfaces of the product, without a graphical
  surface. Whatever lies beyond the interface is a mock that lives in test
  code. They need NO INFRASTRUCTURE.
- **End-to-end tests** act as the user and check the product complete, exactly
  as the customer has it. Only they may need infrastructure.

Infrastructure is a database, a container, a started server, the network, a
third-party service, a built binary, a browser or a display. A test that needs
any of it is an end-to-end test and drives the real product from outside. A
unit or component test never skips; an end-to-end test fails when its
environment is missing.

Test code never ships. Mocks, fakes and fixtures live in test code only, and
product code has no switch, flag or path that exists for tests. A demo is not a
test and a test is not a demo.

| Command | Runs |
|---|---|
| `just test-units` | the unit tests |
| `just test-components` | the component tests |
| `just test` | both, and prints the coverage statistics |
| `just test-end-to-end` | the end-to-end tests |
| `just check` | the static checks and `just test` |

`just check` is the gate before every push.

In this repository the unit tests are the `#[cfg(test)]` modules inside each
crate's `src/`. There are no component tests and no end-to-end tests here: the
crates are libraries without an interface of their own, and joy, the platform
and the app test them through theirs. Argon2id runs at its production cost in
the tests as everywhere; the workspace optimises the hash crates in the dev
profile so that stays fast.

## Stages

There is one depth here, because there are no component or end-to-end tests: `just check` is the gate before every push, and the umbrella's CI runs it on every pull request (this repository has no workflow of its own). Joy, the platform and the app test these crates through their interfaces, so a change here reaches validation by people (integration) only once their complete end-to-end chain is green, which the umbrella's `just integration` and nightly run check. The crates are released as crates (`just release`, then `just publish`), from a validated state: `just release` writes the versions, records the release and tags it locally; it tests nothing, because the state it starts from passed every test before integration. The umbrella's `just release-all` runs it on this repository's `integration` branch. The road through integration to production is in the umbrella's `CONTRIBUTING.md` (section "Development workflow"). A validation fix or hotfix branches off this repository's `integration` branch (the commit the umbrella's integration pins) and is merged into `main` with a merge commit, never squashed; the umbrella then pins the fix commit itself (`just integration --pin`). Every release, a hotfix too, draws a new version.
