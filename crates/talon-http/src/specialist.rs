//! Specialist investigation lanes.
//!
//! Besides the general investigation lane, an alert can be handed to a
//! specialist: an investigation lane of its own per kind of attack, with
//! its own queue (so the kinds run side by side), its own focus brief
//! (`groups/<folder>/specialists/<slug>.md`) and a tool selection limited
//! to the MCP servers that kind of case needs.
//!
//! The general lane stays the default. A specialist is chosen only when the
//! caller of `POST /investigate` names one, either directly (`category`) or
//! through the alert title (`alert_name`, e.g. `"[Phishing] Reported
//! mail"`). An unknown or missing category, and a specialist the operator
//! switched off, go to the general lane.

use std::fmt;

/// MCP servers every specialist needs: CoPilot write-back, the alert
/// lookup, the SIEM, prior context and threat intelligence.
const CORE_MCP_SERVERS: [&str; 6] = [
    "copilot",
    "mysql",
    "opensearch",
    "opensearch_anon",
    "mempalace",
    "cve",
];

/// Longest `category` / `alert_name` value (in bytes) that is looked at;
/// a longer one is treated as absent.
pub const MAX_LABEL_BYTES: usize = 1024;
/// Longest category label that can match (the known names are short).
const MAX_LABEL_CHARS: usize = 64;

/// A kind of attack with its own investigation lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Specialist {
    /// Dangerous and reported mail, fake sign-in pages.
    Phishing,
    /// Viruses, trojans, infostealers, unwanted programs.
    Malware,
    /// Shadow-copy deletion, mass file changes, canary files. Always first
    /// in line for a free container slot.
    Ransomware,
    /// Admin groups, brute force, Kerberoasting, honey accounts.
    Identity,
    /// Firewalls, switches, scans.
    Network,
}

impl Specialist {
    /// Every specialist, in a stable order.
    pub const ALL: [Self; 5] = [
        Self::Phishing,
        Self::Malware,
        Self::Ransomware,
        Self::Identity,
        Self::Network,
    ];

    /// Lowercase key used in lane JIDs, session keys, file names and the
    /// API (`phishing`, `malware`, `ransomware`, `identity`, `network`).
    pub fn slug(self) -> &'static str {
        match self {
            Self::Phishing => "phishing",
            Self::Malware => "malware",
            Self::Ransomware => "ransomware",
            Self::Identity => "identity",
            Self::Network => "network",
        }
    }

    /// Name of the lane shown to operators.
    pub fn lane_name(self) -> &'static str {
        match self {
            Self::Phishing => "CoPilot Investigations (Phishing)",
            Self::Malware => "CoPilot Investigations (Malware)",
            Self::Ransomware => "CoPilot Investigations (Ransomware)",
            Self::Identity => "CoPilot Investigations (Identity)",
            Self::Network => "CoPilot Investigations (Network)",
        }
    }

    /// Whether this lane waits ahead of ordinary lanes for a free slot.
    pub fn is_urgent(self) -> bool {
        matches!(self, Self::Ransomware)
    }

    /// The specialist a category label names, ignoring case, surrounding
    /// whitespace and brackets. English and German names are accepted.
    /// `None` for anything else (the general lane takes it).
    pub fn from_label(label: &str) -> Option<Self> {
        let key: String = label
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .trim()
            .chars()
            .take(MAX_LABEL_CHARS)
            .flat_map(char::to_lowercase)
            .collect();
        match key.as_str() {
            "phishing" | "e-mail" | "email" | "mail" | "phishing / e-mail" | "phishing/e-mail" => {
                Some(Self::Phishing)
            }
            "malware" | "schadsoftware" | "virus" | "trojaner" | "infostealer" => {
                Some(Self::Malware)
            }
            "ransomware" => Some(Self::Ransomware),
            "identity" | "identität" | "identitaet" | "ad" | "active directory"
            | "identität / ad" | "identity / ad" | "identität/ad" | "identity/ad" => {
                Some(Self::Identity)
            }
            "network" | "netzwerk" | "firewall" => Some(Self::Network),
            _ => None,
        }
    }

    /// The specialist named by the bracketed tag an alert title starts with
    /// (`"[Phishing] Reported mail"`). The rest of the title is ignored.
    pub fn from_alert_title(title: &str) -> Option<Self> {
        let rest = title.trim_start().strip_prefix('[')?;
        let (tag, _) = rest.split_once(']')?;
        Self::from_label(tag)
    }

    /// MCP servers this specialist is given unless the operator configured
    /// its own list: the core set plus what the kind of case needs. Names
    /// that the deployment's `.mcp.json` does not define are ignored.
    pub fn default_mcp_servers(self) -> Vec<String> {
        let extra: &[&str] = match self {
            Self::Phishing => &["shuffle"],
            Self::Malware | Self::Ransomware => &["wazuh", "velociraptor", "shuffle"],
            Self::Identity | Self::Network => &["wazuh", "shuffle"],
        };
        CORE_MCP_SERVERS
            .iter()
            .chain(extra)
            .map(|s| (*s).to_string())
            .collect()
    }
}

impl fmt::Display for Specialist {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_matched_loosely_in_both_languages() {
        assert_eq!(
            Specialist::from_label("phishing"),
            Some(Specialist::Phishing)
        );
        assert_eq!(
            Specialist::from_label(" [Phishing] "),
            Some(Specialist::Phishing)
        );
        assert_eq!(Specialist::from_label("E-Mail"), Some(Specialist::Phishing));
        assert_eq!(
            Specialist::from_label("Schadsoftware"),
            Some(Specialist::Malware)
        );
        assert_eq!(
            Specialist::from_label("RANSOMWARE"),
            Some(Specialist::Ransomware)
        );
        assert_eq!(
            Specialist::from_label("Identität / AD"),
            Some(Specialist::Identity)
        );
        assert_eq!(Specialist::from_label("AD"), Some(Specialist::Identity));
        assert_eq!(
            Specialist::from_label("Netzwerk"),
            Some(Specialist::Network)
        );
        assert_eq!(Specialist::from_label("Allgemein"), None);
        assert_eq!(Specialist::from_label(""), None);
        assert_eq!(Specialist::from_label("phishing; rm -rf"), None);
    }

    #[test]
    fn every_slug_is_its_own_label() {
        for s in Specialist::ALL {
            assert_eq!(Specialist::from_label(s.slug()), Some(s));
            assert_eq!(s.to_string(), s.slug());
        }
    }

    #[test]
    fn only_a_leading_tag_of_the_title_counts() {
        assert_eq!(
            Specialist::from_alert_title("[Phishing] Reported mail from finance"),
            Some(Specialist::Phishing)
        );
        assert_eq!(
            Specialist::from_alert_title("  [Ransomware] Shadow copies deleted"),
            Some(Specialist::Ransomware)
        );
        assert_eq!(
            Specialist::from_alert_title("Reported mail [Phishing]"),
            None
        );
        assert_eq!(Specialist::from_alert_title("[Unknown] something"), None);
        assert_eq!(Specialist::from_alert_title("[Phishing"), None);
        assert_eq!(Specialist::from_alert_title("ransomware everywhere"), None);
    }

    #[test]
    fn only_ransomware_is_urgent() {
        let urgent: Vec<_> = Specialist::ALL
            .into_iter()
            .filter(|s| s.is_urgent())
            .collect();
        assert_eq!(urgent, vec![Specialist::Ransomware]);
    }

    #[test]
    fn every_specialist_keeps_the_core_servers() {
        for s in Specialist::ALL {
            let servers = s.default_mcp_servers();
            for core in CORE_MCP_SERVERS {
                assert!(servers.iter().any(|n| n == core), "{s} lacks {core}");
            }
        }
        assert!(
            !Specialist::Phishing
                .default_mcp_servers()
                .iter()
                .any(|n| n == "velociraptor")
        );
    }
}
