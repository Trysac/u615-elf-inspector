use crate::hardening::{Hardening, Nx, Pie, Relro};

/// A single finding from a policy check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Machine-readable rule code, e.g. `ELF001`.
    pub code: &'static str,
    /// Human-readable description.
    pub message: String,
}

/// A policy that checks hardening features and returns findings.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    rules: Vec<fn(&Hardening<'_>) -> Option<Finding>>,
}

impl Policy {
    /// Create the strict policy.
    ///
    /// The strict policy requires full RELRO, PIE, NX enabled, canary present,
    /// and no RPATH or RUNPATH. Each failing rule yields one [`Finding`].
    #[must_use]
    pub fn strict() -> Self {
        let rules: Vec<fn(&Hardening<'_>) -> Option<Finding>> = vec![
            |h| {
                (h.pie != Pie::Yes).then(|| Finding {
                    code: "ELF001",
                    message: "Not a position-independent executable".to_string(),
                })
            },
            |h| {
                (h.relro != Relro::Full).then(|| Finding {
                    code: "ELF002",
                    message: "RELRO is not full".to_string(),
                })
            },
            |h| {
                (h.nx != Nx::Enabled).then(|| Finding {
                    code: "ELF003",
                    message: "NX (non-executable stack) is not enabled".to_string(),
                })
            },
            |h| {
                (!h.canary).then(|| Finding {
                    code: "ELF004",
                    message: "Stack canary is missing".to_string(),
                })
            },
            |h| {
                h.rpath.is_some().then(|| Finding {
                    code: "ELF005",
                    message: "RPATH is present".to_string(),
                })
            },
            |h| {
                h.runpath.is_some().then(|| Finding {
                    code: "ELF006",
                    message: "RUNPATH is present".to_string(),
                })
            },
        ];
        Self { rules }
    }

    /// Check the given hardening report and return all findings.
    #[must_use]
    pub fn check(&self, hardening: &Hardening<'_>) -> Vec<Finding> {
        self.rules
            .iter()
            .filter_map(|rule| rule(hardening))
            .collect()
    }
}
