# Setup skill installation

## Goal

Let the operator copy SAIFE's built-in skills into a harness skills folder on
explicit request, not by default.

```powershell
saife setup --install-skills              # all harnesses with built-in skills
saife setup --install-skills opencode     # one harness
saife setup --install-skills --force      # replace existing skill folders
```

## Decisions

- Opt-in flag on the existing `setup` verb. Plain `saife setup` keeps its
  check/report behaviour.
- Install all skills relevant to the selected harness at once. No per-skill
  selection.
- Skip existing skill folders and report them. `--force` replaces the whole
  folder with the fixed file set.
- OpenCode only now. The lookup tables are per harness so Claude Code and other
  harnesses can be added later.

## Source and target

- Source: `contrib/opencode-skill/` with `saife-build`, `saife-caps`, and
  `saife-maven` (each has `SKILL.md`, `README.md`, `EXPLANATION.md`, and a
  `.ps1` shim). Files are embedded with `include_str!` so the installed
  `saife.exe` needs no source tree.
- Target: `%USERPROFILE%\.config\opencode\skills\<skill-name>`.
- All destination names and relative file paths are compile-time constants.
  No operator input becomes a destination path. `--force` refuses a target that
  is a junction, symlink, or plain file instead of removing it.

## Order and safety

`setup::check` runs first. Skill installation runs only when the host gate
passes. `--force` without `--install-skills`, a harness argument without
`--install-skills`, and an unknown harness id are refused.

## Tests

- CLI parsing of `--install-skills`, `--force`, and the optional harness id.
- Embedded skill names and file sets.
- Target directory lookup and harness lookup.
- Install, skip-existing, and force-replace semantics through an injected
  `SkillStore` (no host filesystem mutation in unit tests).

## Verification

- `cargo test --bin saife` and `cargo test --bin saife --no-default-features`.
- `cargo clippy --all-targets` in both feature states.
- Live host check of `saife setup --install-skills` on the installed binary.
