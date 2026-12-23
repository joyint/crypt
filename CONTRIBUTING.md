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
crates are libraries without an interface of their own, and the products that use
them test them through theirs. Argon2id runs at its production cost in
the tests as everywhere; the workspace optimises the hash crates in the dev
profile so that stays fast.

## Development workflow

### Branching model

`main` is always the newest state; every change arrives in it by pull request.

A branch `integration` marks the commit that is currently being validated, together with the other Joyint products, before a release. The maintainers' tooling moves it; nobody commits on it, and it only moves forward.

A fix for something found during validation branches off `integration` and goes by pull request into `main`, merged with a merge commit, never squashed, so the fix commit stays reachable from `integration`.

### Release process

There is one test depth here, because the crates have no component or end-to-end tests.

- **While you work.** `just check` is the gate before every push.
- **Pull request.** This repository has no CI workflow of its own, so `just check` on your machine is the check.
- **Before validation.** The products that use these crates test them through their interfaces. A change here reaches validation by people only once their complete end-to-end chain is green. Validation happens on the maintainers' integration environment, together with the other Joyint products.
- **Nightly.** The maintainers' nightly run exercises the crates through those products on `main`.
- **Release.** Only from a validated state, cut from `integration`; see [Release](#release).
- **Hotfix (exception).** A precise fix into a validated, tested state may be released after `just check` alone.

## Release

Releases are cut locally from the branch `integration`: the state that passed every automated test and was validated. `main` may already be ahead of it.

```sh
git switch integration && git pull --ff-only
just release --dry-run    # every step, nothing pushed or published
just release minor        # or patch, major; a prerelease as a second word: just release minor rc1
```

`just release` tests nothing, because that state passed every test before it was validated. It commits joy's generated files (`.joy/`), writes the new version into the version files and refreshes the workspace's own entries in `Cargo.lock`, records the release with its tag, publishes the crates to crates.io, and pushes `integration` and the tag, then creates the release on the forge. Without items closed since the last release it releases nothing. It stops with one line when the checkout is not on `integration`, when `origin` has no `integration`, or when the local `integration` is behind `origin/integration`. No build starts from the tag: the crates are the release.

**Dry run.** `just release --dry-run` takes the same steps, checks the crates with `cargo publish --dry-run`, and leaves out what cannot be taken back: pushes, uploads and the forge release. It starts from a clean checkout and puts it back as it found it.

**After a failure** put the cause right and run `just release` again: a tagged commit is only published again, and crates already on crates.io are skipped.

**Fixes and the way back to `main`.** A fix for something found during validation branches off `integration` and is merged into `main` with a merge commit, never squashed. After a release, `integration` is merged into `main` with a merge commit, so `main` holds every released commit. Every release draws a new version, a hotfix too.

**Tests.** `just test-end-to-end release` runs `just release` against a local `origin`, with joy and cargo stood in: the refusals, a release, the dry run, and a failed publish finished by running it again. What only a real release shows: crates.io, the forge, and the build the tag starts.
