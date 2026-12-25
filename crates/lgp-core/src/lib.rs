//! Core logic for Linux Group Policy (lgp).
//!
//! Nothing in this crate touches the network or the filesystem: it turns the
//! raw material Active Directory hands out (LDAP attributes, SYSVOL files)
//! into decisions, the same way the Windows Group Policy engine does:
//!
//! * [`regpol`]   parses and writes `Registry.pol`, where GPMC stores
//!   Administrative Template settings.
//! * [`certblob`] takes the certificate out of the blobs GPMC stores there for
//!   Public Key Policies.
//! * [`registry`] merges several GPOs' `Registry.pol` files into one virtual
//!   policy registry, keeping track of which GPO won each value.
//! * [`resolve`]  decides which GPOs apply, and in what order: Site, Domain,
//!   OUs, link order, Enforced, Block Inheritance, security filtering, WMI.
//! * [`gpp`]      parses Group Policy Preferences XML and evaluates item-level
//!   targeting.
//! * [`inf`]      parses the security templates of Security Settings
//!   (`GptTmpl.inf`) and merges them across GPOs.
//! * [`defs`]    the Linux policy definitions (one YAML file) and typed access
//!   to settings; [`admx`] renders the same definitions as ADMX/ADML, and
//!   [`policydoc`] as the policy reference, `docs/policies.md`.

pub mod admx;
pub mod certblob;
pub mod defs;
pub mod dn;
mod explain;
pub mod gplink;
pub mod gpo;
pub mod gpp;
pub mod inf;
pub mod inifile;
pub mod policydoc;
pub mod registry;
pub mod regpol;
pub mod resolve;
pub mod secdesc;
pub mod sid;
pub mod wmi;

#[cfg(test)]
mod frozen_tests;

/// The built-in Linux policy definitions shipped with lgp.
pub const BUILTIN_DEFINITIONS_YAML: &str = include_str!("../../../policies/linux.yaml");
