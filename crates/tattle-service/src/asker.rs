// SPDX-License-Identifier: GPL-3.0-only
//! Finds out what takes too long for the driver loop, and watches the deadlines.
use crate::engine::Engine;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::thread;

const THREADS: usize = 4;

/// Works until dropped.
pub struct Asker(Arc<Engine>);

impl Asker {
    pub fn start(engine: Arc<Engine>) -> Self {
        for _ in 0..THREADS {
            let e = engine.clone();
            thread::spawn(move || while let Some(job) = e.next_job() {
                let found = catch_unwind(AssertUnwindSafe(|| e.look(&job))).ok();
                e.finish(&job, found);
            });
        }
        let e = engine.clone();
        thread::spawn(move || while e.watch_deadlines() {});
        Self(engine)
    }
}

impl Drop for Asker { fn drop(&mut self) { self.0.stop(); } }
