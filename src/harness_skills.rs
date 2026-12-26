//! Built-in skills for agent harnesses, installed on explicit opt-in.
//!
//! The skill files live in `contrib/opencode-skill/` and are embedded in the
//! binary, so an installed `saife.exe` can provision them without carrying the
//! source tree. Only the OpenCode layout is defined now; the lookup tables
//! leave room for Claude Code and other harnesses.
//!
//! All names and relative file paths are compile-time constants. No operator
//! input or file from a workspace becomes a destination path, so installing
//! skills can never write outside the named skill folder.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

use crate::harnesses;

/// One file in a built-in skill folder.
#[derive(Debug, Clone, Copy)]
pub struct SkillFile {
    pub rel: &'static str,
    pub content: &'static str,
}

/// A built-in skill: a folder name plus its fixed file set.
#[derive(Debug, Clone, Copy)]
pub struct BuiltinSkill {
    pub name: &'static str,
    pub files: &'static [SkillFile],
}

static SAIFE_BUILD: &[SkillFile] = &[
    SkillFile {
        rel: "SKILL.md",
        content: include_str!("../contrib/opencode-skill/saife-build/SKILL.md"),
    },
    SkillFile {
        rel: "README.md",
        content: include_str!("../contrib/opencode-skill/saife-build/README.md"),
    },
    SkillFile {
        rel: "EXPLANATION.md",
        content: include_str!("../contrib/opencode-skill/saife-build/EXPLANATION.md"),
    },
    SkillFile {
        rel: "saife-build.ps1",
        content: include_str!("../contrib/opencode-skill/saife-build/saife-build.ps1"),
    },
];

static SAIFE_CAPS: &[SkillFile] = &[
    SkillFile {
        rel: "SKILL.md",
        content: include_str!("../contrib/opencode-skill/saife-caps/SKILL.md"),
    },
    SkillFile {
        rel: "README.md",
        content: include_str!("../contrib/opencode-skill/saife-caps/README.md"),
    },
    SkillFile {
        rel: "EXPLANATION.md",
        content: include_str!("../contrib/opencode-skill/saife-caps/EXPLANATION.md"),
    },
    SkillFile {
        rel: "saife-caps.ps1",
        content: include_str!("../contrib/opencode-skill/saife-caps/saife-caps.ps1"),
    },
];

static SAIFE_MAVEN: &[SkillFile] = &[
    SkillFile {
        rel: "SKILL.md",
        content: include_str!("../contrib/opencode-skill/saife-maven/SKILL.md"),
    },
    SkillFile {
        rel: "README.md",
        content: include_str!("../contrib/opencode-skill/saife-maven/README.md"),
    },
    SkillFile {
        rel: "EXPLANATION.md",
        content: include_str!("../contrib/opencode-skill/saife-maven/EXPLANATION.md"),
    },
    SkillFile {
        rel: "saife-maven.ps1",
        content: include_str!("../contrib/opencode-skill/saife-maven/saife-maven.ps1"),
    },
];

/// All skills relevant to OpenCode. The operator installs all of them at once.
pub const OPENCODE_SKILLS: &[BuiltinSkill] = &[
    BuiltinSkill {
        name: "saife-build",
        files: SAIFE_BUILD,
    },
    BuiltinSkill {
        name: "saife-caps",
        files: SAIFE_CAPS,
    },
    BuiltinSkill {
        name: "saife-maven",
        files: SAIFE_MAVEN,
    },
];

/// Built-in skills for one harness id, if any are defined.
pub fn builtin_skills(harness_id: &str) -> Option<&'static [BuiltinSkill]> {
    match harness_id {
        "opencode" => Some(OPENCODE_SKILLS),
        _ => None,
    }
}

/// User-global skills folder for one harness id.
pub fn skills_dir(harness_id: &str, home: &Path) -> Option<PathBuf> {
    match harness_id {
        "opencode" => Some(home.join(".config").join("opencode").join("skills")),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Installed,
    Replaced,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub name: &'static str,
    pub path: PathBuf,
    pub status: Status,
}

/// Host-effect boundary, injected so installation logic is testable without
/// touching the operator's skills folder.
pub trait SkillStore {
    fn exists(&self, path: &Path) -> bool;
    fn write_skill(&self, path: &Path, files: &[SkillFile]) -> io::Result<()>;
}

/// The real filesystem implementation. `write_skill` replaces the whole skill
/// folder so stale files from an older version cannot linger.
pub struct RealSkillStore;

impl SkillStore for RealSkillStore {
    fn exists(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok()
    }

    fn write_skill(&self, path: &Path, files: &[SkillFile]) -> io::Result<()> {
        if std::fs::symlink_metadata(path).is_ok() {
            // A junction or symlink at a skill path can point outside the
            // skills folder. Removing it recursively would follow the link on
            // some Windows configurations and delete the operator's data.
            let meta = std::fs::symlink_metadata(path)?;
            #[cfg(windows)]
            let reparse = {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
                meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            };
            #[cfg(not(windows))]
            let reparse = meta.file_type().is_symlink();
            if reparse || !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "not a plain directory: {}; remove or fix it by hand",
                        path.display()
                    ),
                ));
            }
            std::fs::remove_dir_all(path)?;
        }
        std::fs::create_dir_all(path)?;
        for file in files {
            std::fs::write(path.join(file.rel), file.content.as_bytes())?;
        }
        Ok(())
    }
}

/// Install all skills for one harness into `dir`. Without `force`, an existing
/// skill folder is left untouched and reported as skipped.
pub fn install(
    skills: &[BuiltinSkill],
    dir: &Path,
    force: bool,
    store: &dyn SkillStore,
) -> Result<Vec<Report>> {
    let mut reports = Vec::with_capacity(skills.len());
    for skill in skills {
        let dest = dir.join(skill.name);
        let status = if store.exists(&dest) {
            if !force {
                Status::Skipped
            } else {
                store.write_skill(&dest, skill.files)?;
                Status::Replaced
            }
        } else {
            store.write_skill(&dest, skill.files)?;
            Status::Installed
        };
        reports.push(Report {
            name: skill.name,
            path: dest,
            status,
        });
    }
    Ok(reports)
}

/// `saife setup --install-skills [harness]` entry point. Returns `Ok(())` when
/// `--install-skills` is absent and `--force` / harness were not misused.
pub fn run(install_skills: bool, force: bool, harness: Option<&str>) -> Result<()> {
    if !install_skills {
        if force {
            bail!("--force requires --install-skills");
        }
        if harness.is_some() {
            bail!("harness argument requires --install-skills");
        }
        return Ok(());
    }

    let explicit = harness.is_some();
    let ids: Vec<&str> = match harness {
        Some(id) => {
            if harnesses::find(id).is_none() {
                let known = harnesses::HARNESSES
                    .iter()
                    .map(|h| h.id)
                    .collect::<Vec<_>>()
                    .join(", ");
                bail!("unknown harness `{id}` (known harnesses: {known})");
            }
            vec![id]
        }
        None => harnesses::HARNESSES.iter().map(|h| h.id).collect(),
    };

    let home = std::env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("USERPROFILE is not set"))?;
    let store = RealSkillStore;
    let mut installed_any = false;

    for id in ids {
        let Some(skills) = builtin_skills(id) else {
            if explicit {
                bail!("no built-in skills for harness `{id}` yet");
            }
            continue;
        };
        let Some(dir) = skills_dir(id, &home) else {
            continue;
        };
        let _ = writeln!(
            io::stdout(),
            "[saife] skills for `{id}` in {}:",
            dir.display()
        );
        for skill in skills {
            let _ = writeln!(io::stdout(), "  - {}", skill.name);
        }
        for report in install(skills, &dir, force, &store)? {
            match report.status {
                Status::Installed => {
                    let _ = writeln!(
                        io::stdout(),
                        "[saife] installed {} -> {}",
                        report.name,
                        report.path.display()
                    );
                }
                Status::Replaced => {
                    let _ = writeln!(
                        io::stdout(),
                        "[saife] replaced {} -> {}",
                        report.name,
                        report.path.display()
                    );
                }
                Status::Skipped => {
                    let _ = writeln!(
                        io::stdout(),
                        "[saife] skipped {} (exists; use --force to replace)",
                        report.name
                    );
                }
            }
        }
        installed_any = true;
    }

    if !installed_any {
        bail!("no harness has built-in skills yet");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeSkillStore {
        // path -> (file name -> contents)
        dirs: RefCell<HashMap<PathBuf, HashMap<String, String>>>,
    }

    impl SkillStore for FakeSkillStore {
        fn exists(&self, path: &Path) -> bool {
            self.dirs.borrow().contains_key(path)
        }

        fn write_skill(&self, path: &Path, files: &[SkillFile]) -> io::Result<()> {
            let mut dirs = self.dirs.borrow_mut();
            let mut map = HashMap::new();
            for file in files {
                map.insert(file.rel.to_string(), file.content.to_string());
            }
            dirs.insert(path.to_path_buf(), map);
            Ok(())
        }
    }

    fn skill_files(store: &FakeSkillStore, path: &Path) -> HashMap<String, String> {
        store.dirs.borrow().get(path).cloned().unwrap_or_default()
    }

    #[test]
    fn embedded_skills_have_the_expected_names_and_files() {
        let names: Vec<&str> = OPENCODE_SKILLS.iter().map(|s| s.name).collect();
        assert_eq!(names, vec!["saife-build", "saife-caps", "saife-maven"]);
        for skill in OPENCODE_SKILLS {
            let rels: Vec<&str> = skill.files.iter().map(|f| f.rel).collect();
            assert_eq!(
                rels,
                vec![
                    "SKILL.md",
                    "README.md",
                    "EXPLANATION.md",
                    &format!("{}.ps1", skill.name)
                ]
            );
            assert!(skill.files.iter().all(|f| !f.content.is_empty()));
        }
    }

    #[test]
    fn skills_dir_targets_the_opencode_user_skills_folder() {
        let home = Path::new(r"C:\Users\marku");
        assert_eq!(
            skills_dir("opencode", home).unwrap(),
            PathBuf::from(r"C:\Users\marku\.config\opencode\skills")
        );
        assert_eq!(skills_dir("claude", home), None);
        assert!(builtin_skills("claude").is_none());
    }

    #[test]
    fn install_writes_all_skills_and_skips_existing_without_force() {
        let store = FakeSkillStore::default();
        let dir = Path::new(r"C:\Users\marku\.config\opencode\skills");
        let reports = install(OPENCODE_SKILLS, dir, false, &store).unwrap();
        assert_eq!(reports.len(), 3);
        assert!(reports.iter().all(|r| r.status == Status::Installed));
        for skill in OPENCODE_SKILLS {
            let files = skill_files(&store, &dir.join(skill.name));
            assert_eq!(files.len(), 4);
            assert_eq!(files["SKILL.md"], skill.files[0].content);
        }

        let again = install(OPENCODE_SKILLS, dir, false, &store).unwrap();
        assert!(again.iter().all(|r| r.status == Status::Skipped));
    }

    #[test]
    fn force_replaces_an_existing_skill_with_its_fixed_file_set() {
        let store = FakeSkillStore::default();
        let dir = Path::new(r"C:\Users\marku\.config\opencode\skills");
        let target = dir.join("saife-caps");
        let mut stale = HashMap::new();
        stale.insert("old-file.txt".to_string(), "stale".to_string());
        store.dirs.borrow_mut().insert(target.clone(), stale);

        // A no-force run leaves even a foreign file alone: the folder is the
        // operator's data, and only an explicit --force may replace it.
        let skipped = install(&OPENCODE_SKILLS[1..2], dir, false, &store).unwrap();
        assert_eq!(skipped[0].status, Status::Skipped);
        assert!(skill_files(&store, &target).contains_key("old-file.txt"));

        let replaced = install(&OPENCODE_SKILLS[1..2], dir, true, &store).unwrap();
        assert_eq!(replaced[0].status, Status::Replaced);
        let files = skill_files(&store, &target);
        assert_eq!(files.len(), 4);
        assert!(!files.contains_key("old-file.txt"));
    }

    #[test]
    fn real_store_refuses_to_replace_a_plain_file_at_a_skill_path() {
        let dir = std::env::temp_dir().join(format!(
            "saife-skill-guard-{}-{}",
            std::process::id(),
            "saife-caps"
        ));
        std::fs::write(&dir, b"operator file").unwrap();
        let err = RealSkillStore
            .write_skill(&dir, OPENCODE_SKILLS[1].files)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&dir).unwrap(), b"operator file");
        std::fs::remove_file(&dir).unwrap();
    }
}
