# Contributing

How to change the crypt crates (joy-crypt, joy-passphrase, joy-token) and how they are tested. The shared conventions (items, commit messages, coding rules) are those of the Joyint umbrella project's CONTRIBUTING.md.

## How We Work

Every change is tied to a Joy item; every commit references it, or `[no-item]` for infrastructure commits without one. Work on a branch, run `just check`, open a pull request against `main`. joy, the platform and the app build against this checkout: run `just check` there too (or in the umbrella) before you commit a change here.

## Coding Conventions

**Comments explain function.** A comment says what the code does where the code does not show it, as briefly as possible. History, reasons for decisions, dates, names and Joy item ids do not belong there; `git blame` leads to the item. `just check` enforces this for ids, names and dates. No Joy item id in text a user sees.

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
environment is missing. Every test recipe runs as an invented person: a home of its own, none of your accounts, keys or settings, and forge tokens that are none. A test that needs a repository or a forge runs against a stand-in at an invented address, never a real one. Test code never ships. Mocks, fakes and fixtures live
in test code only, and product code has no switch, flag or path that exists
for tests. A demo is not a test and a test is not a demo.

| Command | Runs |
|---|---|
| `just check` | format check, lint, the static guards, the unit and component tests |
| `just test-units` | the unit tests |
| `just test-components` | the component tests |
| `just test` | unit and component tests, with the coverage statistics |
| `just test-end-to-end [group]` | the end-to-end tests: all, or one group |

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

Releases are cut from the branch `integration`: the state that passed every automated test and was validated. `main` may be ahead of it.

1. `git switch integration && git pull --ff-only`
2. `just release minor --dry-run` (or `patch`, `major`; a prerelease as a second word: `just release minor rc1`): only the overview, the old and the new version and the closed items the release holds. It changes nothing.
   `just release minor --test-run` goes further: it takes every step here, publishes nothing and puts the checkout back as it was.
3. `just release minor`: shows the same overview, asks once and does exactly that. It tests nothing and updates no third-party dependency. It commits joy's generated files (`.joy/`), writes the new version into the version files, refreshes the workspace's own entries in `Cargo.lock`, packages and verifies the crates (`cargo publish --dry-run`), records the release and tags it, pushes `integration` and the tag, creates the release on the forge. A release is made of closed items: without any since the last one there is none.
   `just release minor --force` asks nothing. Until the release is recorded, a failure puts the checkout back.
4. No build starts from the tag: the crates are the release. `just distribute` brings them to crates.io: it shows what is possible, asks and uploads from the tag, never from the checkout. `--dry-run` only shows, `just distribute <version>` names an older version. crypt goes before joy, and joy before jyn.
5. After the release: merge `integration` into `main` with a merge commit, then update the third-party dependencies on `main`, committed only when `just check` stays green.

**A step failed.** Put the cause right and run `just release` again: a tagged commit is only published again. Run `just distribute` again as well: crates already on crates.io are skipped. `just release` stops with one line when the checkout is not on `integration`, when `origin` has no `integration`, or when the local `integration` is behind `origin/integration`.

**Fixes during validation** branch off `integration` and are merged into `main` with a merge commit, never squashed. Every release draws a new version, a hotfix too.

**Tests.** `just test-end-to-end release` runs `just release` and `just distribute` against a local `origin`, with joy, cargo, gh and crates.io stood in. Only a real release shows crates.io and the forge.
