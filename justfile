# Crypt -- Task Runner
#
# joy-crypt is the leaf crypto crate (ADR-039). It publishes to crates.io
# ahead of joy so joy-core resolves against a fresh joy-crypt, exactly as
# joy-core publishes ahead of joy-cli within the joy workspace. The
# umbrella lists `crypt` first in `subs` for this reason.

# List recipes
default:
    @just --list

# The unit tests: the #[cfg(test)] modules inside src/ (a filter narrows the run)
test-units *ARGS:
    JOYINT_TEST_ARGS="{{ARGS}}" "{{just_executable()}}" _clean-env _test-units

[private]
_test-units:
    cargo nextest run --workspace --lib {{env("JOYINT_TEST_ARGS", "")}}

# The component tests
test-components *ARGS:
    @echo "no component tests in this repository"

# The unit and component tests, with the coverage statistics over both
test: (_clean-env "_test")

[private]
_test:
    cargo llvm-cov nextest --workspace --lib

# The end-to-end tests: group release, `just release` against a local origin
test-end-to-end *ARGS:
    JOYINT_TEST_ARGS="{{ARGS}}" "{{just_executable()}}" _clean-env _test-end-to-end

[private]
_test-end-to-end:
    #!/usr/bin/env bash
    set -euo pipefail
    cd "{{justfile_directory()}}"
    group=all
    for arg in {{env("JOYINT_TEST_ARGS", "")}}; do case "$arg" in --force) ;; *) group=$arg ;; esac; done
    case "$group" in all|release) ;;
        *) echo "unknown group: $group (all, release)" >&2; exit 1 ;;
    esac
    bats tests/end-to-end/release/release.bats

# Format all code
fmt:
    cargo fmt --all

# Check formatting
fmt-check:
    cargo fmt --all -- --check

# Lint all code
lint:
    cargo clippy --workspace -- -D warnings

# Abort if the local Rust stable toolchain is behind the latest release.
[private]
_toolchain-check:
    #!/usr/bin/env bash
    if rustup check stable 2>/dev/null | grep -q "Update available"; then
        echo "Error: Rust stable toolchain is outdated. Run 'rustup update stable'."
        exit 1
    fi

# The static checks and the unit and component tests
check: _toolchain-check fmt-check lint test

# Auto-commit known generated files (.joy/, lockfiles)
[private]
auto-commit:
    #!/usr/bin/env bash
    files=(.joy/ Cargo.lock)
    staged=false
    for f in "${files[@]}"; do
        # no pipe into `grep -q`: under pipefail git dies of SIGPIPE when
        # many files changed, and the files stay uncommitted without a word
        if [ -n "$(git status --porcelain -- "$f" 2>/dev/null)" ]; then
            git add "$f"
            staged=true
        fi
    done
    if [ "$staged" = true ]; then
        git commit --quiet -m "chore: update generated files [no-item]"
        echo "Committed pending changes."
    fi

# Release the branch integration: versions, tag, push, publish (bump: patch, minor, or major; prerelease: e.g. alpha, beta, rc1; --dry-run; --force: no question)
release *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    stop() { echo "Not releasing: $1"; exit 1; }
    bump=patch prerelease="" dry="" force=""
    for arg in {{ARGS}}; do
        case "$arg" in
            --dry-run) dry=--dry-run ;;
            --force) force=--force ;;
            patch|minor|major) bump=$arg ;;
            -*) stop "unknown flag $arg (--dry-run, --force)." ;;
            *) prerelease=$arg ;;
        esac
    done
    # --force needs a joy whose release record takes it (JOY-0303-47).
    [ -z "$force" ] || grep -q -- --force <<< "$(joy release record --help 2>/dev/null)" \
        || stop "the installed joy does not know 'joy release record --force' yet; update joy, or release without --force."
    # The release is cut from the validated state: the branch integration,
    # as origin has it. It writes the versions, records and tags them,
    # pushes and publishes, and tests nothing: that state passed every
    # test before it was handed on for validation.
    branch=$(git symbolic-ref -q --short HEAD || echo "a detached HEAD")
    [ "$branch" = integration ] \
        || stop "the checkout is on $branch, not on the branch integration (git switch integration)."
    git fetch -q origin || stop "origin cannot be reached."
    git rev-parse -q --verify refs/remotes/origin/integration >/dev/null \
        || stop "origin has no branch integration: no state has been handed on for validation."
    git merge-base --is-ancestor origin/integration HEAD \
        || stop "the local integration is behind or apart from origin/integration (git merge --ff-only origin/integration)."
    # A dry run takes every step and leaves out only what cannot be taken
    # back (push, the tag on the forge, the uploads, the forge release);
    # what it commits and tags here is taken back when it ends.
    if [ -n "$dry" ]; then
        [ -z "$(git status --porcelain)" ] || stop "a dry run starts from a clean checkout, so it can leave it as it found it."
        start=$(git rev-parse HEAD)
        tags_before=$(git tag -l)
        trap 'git reset -q --hard "$start"; LC_ALL=C comm -13 <(LC_ALL=C sort <<< "$tags_before") <(git tag -l | LC_ALL=C sort) | xargs -r git tag -d >/dev/null; echo "Dry run: the checkout is back at ${start:0:8}."' EXIT
    fi
    # Run again after a failure: a tagged HEAD is released already and is
    # only published (push, crates, forge release are idempotent).
    if tag=$(git describe --tags --exact-match HEAD 2>/dev/null); then
        echo "$tag is recorded already; publishing it."
        just publish $dry
        exit 0
    fi
    just auto-commit
    if ! command -v joy >/dev/null 2>&1 || ! [ -f ".joy/project.yaml" ]; then
        echo "No Joy project found. Use joy init to set up."
        exit 1
    fi
    if ! joy release show >/dev/null 2>&1; then
        echo "No items closed since last release."
        exit 0
    fi
    # Joy logs every invocation to .joy/logs/YYYY-MM-DD.log, so the
    # `joy release show` above may have dirtied the tree. Absorb those
    # writes before the clean check, otherwise the release aborts on
    # its own audit trail.
    just auto-commit
    if [ -n "$(git status --porcelain)" ]; then
        echo "Error: working tree is not clean:"
        git status --short | sed -n '1,20s/^/  /p'
        exit 1
    fi
    echo "Bumping version files..."
    unreleased=$(git rev-parse HEAD)
    joy release bump "$bump" "$prerelease"
    echo "Refreshing Cargo.lock..."
    cargo update --workspace
    # The record commits only what joy wrote, the version files. The lock
    # file refreshed for the bumped version goes in before it: left
    # uncommitted behind the tag, it keeps this checkout changed, and the
    # umbrella release that follows stops on that.
    if ! git diff --quiet Cargo.lock; then
        git add Cargo.lock
        git commit --quiet -m "chore: Cargo.lock for the release [no-item]"
    fi
    joy release record "$bump" "$prerelease" $force
    # Answered no, joy records nothing and still ends well. Without the tag
    # nothing is published, and the checkout goes back to before the bump.
    if ! tag=$(git describe --tags --exact-match HEAD 2>/dev/null); then
        git reset -q --hard "$unreleased"
        stop "the release was not recorded, so nothing was published."
    fi
    echo "Tagged ${tag}; publishing it."
    just publish $dry

# Upload crates to crates.io only. Idempotent: already-uploaded
# versions are skipped. The forge release is handled separately by
# `joy release publish`.
publish-crates *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    # A dry run packages and verifies every crate of the workspace
    # together and uploads nothing: one at a time, a crate whose new
    # dependency is not on crates.io yet could not be verified.
    if [ "{{ARGS}}" = --dry-run ]; then
        cargo publish --workspace --dry-run
        exit 0
    fi
    if [ -z "${CARGO_REGISTRY_TOKEN:-}" ]; then
        echo "Error: CARGO_REGISTRY_TOKEN is not set."
        echo "  - Local: add it to the umbrella's .env (see .env.example)."
        echo "  - CI: export it from the runner's secret store."
        exit 1
    fi
    # Order matters: joy-token depends on joy-crypt. joy-passphrase
    # depends on neither; joy-core does not upload without it
    # (CRYPT-0019-9F).
    crates=(joy-crypt joy-passphrase joy-token)
    for crate in "${crates[@]}"; do
        version=$(cargo pkgid --quiet -p "$crate" 2>/dev/null | sed 's/.*[#@]\(.*\)/\1/')
        if [ -z "$version" ]; then
            echo "Warning: could not resolve version for $crate, skipping."
            continue
        fi
        # cargo search lags the registry by minutes, so we also catch
        # "already uploaded" from the actual publish call below.
        if cargo search "$crate" --limit 1 2>/dev/null | grep -qE "^$crate = \"$version\""; then
            echo "$crate $version already on crates.io, skipping."
            continue
        fi
        echo "Publishing $crate $version..."
        if ! out=$(cargo publish -p "$crate" 2>&1); then
            # Two cargo error variants both mean "version already published":
            # - "is already uploaded": registry rejected the upload
            # - "already exists on crates.io index": cargo's pre-check
            if echo "$out" | grep -qE "is already uploaded|already exists on crates.io index"; then
                echo "$crate $version already on crates.io (registry confirmed), skipping."
            else
                echo "$out" >&2
                exit 1
            fi
        else
            echo "$out"
        fi
        sleep 5
    done
    echo "crates.io uploads complete."

# Full publish: upload crates + push + create forge release. Called
# per sub by `just release-all` in the umbrella. crates.io upload runs
# first so a failed upload leaves only a local tag to drop.
publish *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    dry=""
    for arg in {{ARGS}}; do
        case "$arg" in
            --dry-run) dry=--dry-run ;;
            *) echo "unknown flag: $arg (--dry-run)" >&2; exit 1 ;;
        esac
    done
    just publish-crates $dry
    if [ -n "$dry" ]; then
        echo "Dry run: would push $(git symbolic-ref -q --short HEAD) and $(git describe --tags --exact-match HEAD 2>/dev/null || echo 'no tag') to origin and create the forge release."
        exit 0
    fi
    joy release publish

# Run a recipe as an invented person, never as the one signed in here
[private]
_clean-env recipe:
    #!/usr/bin/env bash
    # No test sees the data of the person at this machine: not their home,
    # accounts, tokens, keys or settings. This recipe is byte for byte the
    # same in every Joyint justfile, keep the copies identical. The environment starts empty and gets a home of its
    # own; what comes along is named below: the tools a build needs, and
    # what the run itself was given (JOYINT_*). The invented person is
    # signed in to the forges with tokens that are none, so a test that
    # reaches a real forge is refused there and goes red. --no-dotenv: an
    # .env holds release credentials.
    set -euo pipefail
    if [ -n "${JOYINT_CLEAN_ENV:-}" ]; then exec "{{just_executable()}}" --no-dotenv "{{recipe}}"; fi
    home=$(mktemp -d)
    trap 'rm -rf "$home"' EXIT
    mkdir -p "$home/.config/gh" "$home/.config/glab-cli" "$home/.config/tea"
    printf '[user]\n\tname = Test Person\n\temail = person@example.test\n[init]\n\tdefaultBranch = main\n' > "$home/.gitconfig"
    printf 'github.com:\n    user: nobody\n    oauth_token: gho_not-a-token\n    git_protocol: https\n' > "$home/.config/gh/hosts.yml"
    printf 'hosts:\n    gitlab.com:\n        user: nobody\n        token: glpat-not-a-token\n' > "$home/.config/glab-cli/config.yml"
    printf 'logins:\n- name: codeberg\n  url: https://codeberg.org\n  user: nobody\n  token: not-a-token\n' > "$home/.config/tea/config.yml"
    cargo="${CARGO_HOME:-$HOME/.cargo}" rustup="${RUSTUP_HOME:-$HOME/.rustup}"
    # The PATH in its own order, without what lies in the person's home,
    # except where a tool of the build lies. The shell of this recipe comes
    # first: Windows has a bash of its own (WSL).
    tools=:
    for tool in cargo cargo-nextest cargo-llvm-cov just node yarn bats python3 nfpm dist winget; do
        tool=$(command -v "$tool") && tools+="$(dirname "$tool"):"
    done
    path="$(dirname "$BASH")"
    IFS=: read -ra dirs <<< "$PATH"
    for dir in "${dirs[@]}"; do
        case "$dir" in "$HOME"|"$HOME"/*) [[ "$tools" == *":$dir:"* ]] || continue ;; esac
        path+=":$dir"
    done
    env=(HOME="$home" PATH="$path" CARGO_HOME="$cargo" RUSTUP_HOME="$rustup" JOYINT_CLEAN_ENV=1
        COREPACK_ENABLE_DOWNLOAD_PROMPT=0
        PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}")
    if [ "${OS:-}" = Windows_NT ]; then
        own=$(cygpath -w "$home")
        mkdir -p "$home/AppData/Local" "$home/AppData/Roaming"
        env+=(USERPROFILE="$own" LOCALAPPDATA="$own\AppData\Local" APPDATA="$own\AppData\Roaming")
    fi
    while IFS= read -r -d '' var; do
        case "${var%%=*}" in
            TERM|COLORTERM|NO_COLOR|LANG|LC_*|TZ|TMPDIR|TMP|TEMP|CI|JOYINT_*|JOY_BIN|PLAYWRIGHT_MODULE|DISPLAY|WAYLAND_DISPLAY|XAUTHORITY) env+=("$var") ;;
            CARGO_TERM_COLOR|CARGO_INCREMENTAL|CARGO_TARGET_DIR|CARGO_BUILD_*|RUSTFLAGS|RUSTC_WRAPPER|SCCACHE_*|RUNNER_TEMP|RUNNER_TOOL_CACHE|GITHUB_ACTIONS) env+=("$var") ;;
            OS|SYSTEMROOT|SystemRoot|SYSTEMDRIVE|SystemDrive|WINDIR|windir|COMSPEC|ComSpec|PATHEXT|PROCESSOR_*|NUMBER_OF_PROCESSORS|Program*|PROGRAM*|CommonProgram*|COMMONPROGRAM*|MSYS*|MINGW*) env+=("$var") ;;
        esac
    done < <(env -0)
    env -i "${env[@]}" "{{just_executable()}}" --no-dotenv "{{recipe}}"
