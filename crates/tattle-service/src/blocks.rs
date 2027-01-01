// SPDX-License-Identifier: GPL-3.0-only
//! Keeps the saved blocks for Windows' filters in step with the rules.
use std::io;
use std::sync::Arc;
use tattle_core::fallback::{fallback, Filter};
use tattle_core::ruleset::Ruleset;
use tattle_win::data::DataDir;
use tattle_win::signature::Signatures;

pub struct Blocks {
    data: DataDir,
    signatures: Arc<Signatures>,
    /// None if what was saved cannot be read.
    saved: Option<Vec<Filter>>,
}

impl Blocks {
    pub fn new(data: &DataDir, signatures: Arc<Signatures>) -> Self {
        Self { data: data.clone(), signatures, saved: data.read_blocks().ok() }
    }

    /// Saves the blocks if they changed since. True if they did.
    pub fn update(&mut self, rules: &Ruleset) -> io::Result<bool> {
        let now = fallback(&rules.sorted(), &|a| self.signatures.seen(a)).filters;
        if self.saved.as_ref() == Some(&now) { return Ok(false); }
        self.data.save_blocks(&now)?;
        self.saved = Some(now);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tattle_core::rule::{same_program_path, Action, App, Program, Publisher, Rule};

    #[test]
    fn blocks_are_saved_when_the_rules_or_the_programs_change() {
        let dir = std::env::temp_dir().join(format!("tattle-blocks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let data = DataDir::for_test(&dir);
        let signatures = Arc::new(Signatures::open(&data));
        let mut b = Blocks::new(&data, signatures.clone());
        assert_eq!(b.update(&Ruleset::default()).unwrap(), false, "nothing saved means no blocks");

        // A rule by publisher with a pattern, so that only a checked program gives a path.
        let cmd = format!(r"{}\System32\cmd.exe", std::env::var("SystemRoot").unwrap());
        let publisher = signatures.check(&cmd);
        assert!(matches!(publisher, Publisher::Signed(_)));
        let signed = Program::App(App { path: same_program_path(&cmd), publisher });
        let missing = Program::App(App { path: r"c:\missing.exe".into(), publisher: Publisher::Unsigned });
        let deny = |program: &Program| Ruleset { rules: vec![Rule { program: program.clone(), ..Rule::new(1, Action::Deny) }], ..Default::default() };
        for program in [&signed, &missing] {
            assert!(b.update(&deny(program)).unwrap());
            assert!(!b.update(&deny(program)).unwrap(), "no change");
            let saved = data.read_blocks().unwrap();
            assert!(saved.iter().any(|f| f.block && f.program.is_some()), "{saved:?}");
        }
        assert!(b.update(&Ruleset::default()).unwrap());
        assert_eq!(data.read_blocks(), Ok(vec![]));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
