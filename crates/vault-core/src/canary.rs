//! `canary.rs`: Deterministic, strictly length- and format-preserving secret canaries,
//! zero-config domain binding, and single-pass `LeftmostLongest` Aho-Corasick scanners.

use aho_corasick::{AhoCorasick, MatchKind};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::Serialize;
use sha2::Sha256;
use std::collections::HashSet;
use std::ops::Range;
use std::path::Path;
use std::sync::RwLock;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Host matching rule for secret egress authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum HostRule {
    Exact(String),
    Suffix(String),
}

impl HostRule {
    pub fn matches(&self, candidate_host: &str) -> bool {
        let host = candidate_host.trim().to_ascii_lowercase();
        match self {
            HostRule::Exact(expected) => host == expected.to_ascii_lowercase(),
            HostRule::Suffix(suffix) => {
                let sfx = suffix.to_ascii_lowercase();
                host.ends_with(&sfx) && host.len() > sfx.len()
            }
        }
    }

    pub fn display_label(&self) -> String {
        match self {
            HostRule::Exact(h) => h.clone(),
            HostRule::Suffix(s) => format!("*{s}"),
        }
    }
}

/// Restricts where in an outbound HTTP request a canary may be swapped for its real secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectScope {
    /// Only swap inside approved auth headers (`Authorization`, `x-api-key`, `Cookie`, etc.).
    /// Never swap inside an HTTP request body (prevents LLM prompt-body self-exfiltration).
    HeaderOnly,
    /// Swap in headers or body when heading to an explicitly approved host.
    Any,
}

/// Encoding variant detected during outbound Aho-Corasick scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Raw,
    UrlEncoded,
    Base64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IngressEncoding {
    Raw,
    JsonEscaped,
    UrlEncoded,
}

/// A single secret tracked by `CanaryVault`.
pub struct SecretEntry {
    pub env_key: String,
    pub source_file: String,
    /// Deterministic session canary with `canary.len() == real_value.len()`.
    pub canary: String,
    /// Real secret value, automatically wiped from RAM when dropped.
    pub real_value: Zeroizing<String>,
    pub inject_scope: InjectScope,
    /// Mutable per-session host rules so JIT user approvals can append a host for the session.
    allowed_hosts: RwLock<Vec<HostRule>>,
}

impl SecretEntry {
    pub fn is_host_allowed(&self, host: &str) -> bool {
        let guard = self.allowed_hosts.read().unwrap();
        guard.iter().any(|rule| rule.matches(host))
    }

    pub fn has_any_allowed_hosts(&self) -> bool {
        !self.allowed_hosts.read().unwrap().is_empty()
    }

    pub fn approve_host_for_session(&self, host: &str) {
        let normalized = host.trim().to_ascii_lowercase();
        let mut guard = self.allowed_hosts.write().unwrap();
        if !guard.iter().any(|r| r.matches(&normalized)) {
            guard.push(HostRule::Exact(normalized));
        }
    }

    pub fn allowed_host_labels(&self) -> Vec<String> {
        self.allowed_hosts
            .read()
            .unwrap()
            .iter()
            .map(HostRule::display_label)
            .collect()
    }

    /// Returns a UI-safe masked representation of the canary (`sk-proj-CNRY••••••••`).
    /// Never touches `real_value`.
    pub fn masked_canary_preview(&self) -> String {
        let prefix_keep = self.canary.find("CNRY").map(|idx| idx + 4).unwrap_or(4);
        let safe_keep = self
            .canary
            .char_indices()
            .map(|(i, _)| i)
            .find(|&i| i >= prefix_keep.min(self.canary.len()))
            .unwrap_or(self.canary.len());
        let head = &self.canary[..safe_keep];
        let hidden_len = self.canary.len().saturating_sub(safe_keep).clamp(4, 10);
        format!("{head}{}", "•".repeat(hidden_len))
    }
}

/// Summary exposed to SwiftUI's Drop Chamber (never contains real secret values).
#[derive(Debug, Clone, Serialize)]
pub struct ManifestSecretPreview {
    pub env_key: String,
    pub source_file: String,
    pub byte_len: usize,
    pub masked_canary: String,
    pub allowed_hosts: Vec<String>,
    pub requires_jit_approval: bool,
    pub inject_scope: InjectScope,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceManifest {
    pub root_path: String,
    pub env_files_detected: Vec<String>,
    pub secrets: Vec<ManifestSecretPreview>,
    #[serde(default)]
    pub blocked_secret_files: Vec<String>,
    pub protected_git_paths: Vec<String>,
}

/// Outcome of scanning an HTTP component (request target, header value, or body) on egress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressDecision {
    /// No canary pattern appeared; forward bytes untouched.
    Clean,
    /// Authorized canary(s) swapped in-place to real secret value(s).
    /// `swapped_keys` lists the `env_key` names that were injected.
    Swapped {
        output: Zeroizing<Vec<u8>>,
        swapped_keys: Vec<String>,
    },
    /// Unknown key attempting raw header auth to `target_host`; caller should request JIT approval.
    NeedsJitApproval {
        entry_idx: usize,
        env_key: String,
        target_host: String,
    },
    /// Exfiltration attempt caught: wrong host, encoded canary, or disallowed body injection.
    BlockedExfiltration {
        env_key: String,
        target_host: String,
        encoding: Encoding,
        reason: &'static str,
    },
}

/// Immutable per-session secret vault with `Zeroize` backing and `LeftmostLongest` automata.
pub struct CanaryVault {
    session_salt: Zeroizing<[u8; 32]>,
    entries: Vec<SecretEntry>,
    custom_locked_patterns: Vec<String>,
    egress_matcher: Option<AhoCorasick>,
    egress_map: Vec<(usize, Encoding)>,
    ingress_matcher: Option<AhoCorasick>,
    ingress_map: Vec<(usize, IngressEncoding)>,
    max_ingress_pattern_len: usize,
}

impl CanaryVault {
    /// Generates a fresh CSPRNG session salt and builds an empty vault.
    pub fn new_random_session() -> Self {
        let mut salt = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(&mut *salt);
        Self::from_entries_with_salt(salt, Vec::new(), Vec::new())
    }

    /// Scans all shadowable secret files (`.env*`, `.npmrc`, `.pypirc`, `.netrc`) up to depth 3
    /// and loads optional `.agentvault` custom secret-file patterns.
    pub fn from_workspace(workspace_root: &Path) -> std::io::Result<Self> {
        let mut salt = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(&mut *salt);
        Self::from_workspace_with_salt(workspace_root, salt)
    }

    pub fn from_workspace_with_salt(
        workspace_root: &Path,
        session_salt: Zeroizing<[u8; 32]>,
    ) -> std::io::Result<Self> {
        let custom_locked = load_agentvault_patterns(workspace_root);
        let mut secret_files = discover_shadowable_files(workspace_root)?;
        secret_files.sort();

        let mut entries: Vec<SecretEntry> = Vec::new();
        let mut seen_canaries: HashSet<String> = HashSet::new();

        for rel_name in &secret_files {
            let full_path = workspace_root.join(rel_name);
            if let Ok(raw_bytes) = std::fs::read(&full_path) {
                if let Ok(text) = std::str::from_utf8(&raw_bytes) {
                    let (_, discovered) =
                        shadow_secret_file_internal(text, rel_name, &session_salt);
                    for entry in discovered {
                        if seen_canaries.insert(entry.canary.clone()) {
                            entries.push(entry);
                        }
                    }
                }
            }
        }

        Ok(Self::from_entries_with_salt(
            session_salt,
            entries,
            custom_locked,
        ))
    }

    pub fn from_env_str_for_test(env_content: &str, salt: [u8; 32]) -> (String, Self) {
        let (shadowed, entries) = shadow_secret_file_internal(env_content, ".env", &salt);
        let vault = Self::from_entries_with_salt(Zeroizing::new(salt), entries, Vec::new());
        (shadowed, vault)
    }

    fn from_entries_with_salt(
        session_salt: Zeroizing<[u8; 32]>,
        entries: Vec<SecretEntry>,
        custom_locked_patterns: Vec<String>,
    ) -> Self {
        let mut egress_patterns: Vec<Vec<u8>> = Vec::new();
        let mut egress_map: Vec<(usize, Encoding)> = Vec::new();
        let mut seen_egress: HashSet<Vec<u8>> = HashSet::new();

        let mut ingress_patterns: Vec<Vec<u8>> = Vec::new();
        let mut ingress_map: Vec<(usize, IngressEncoding)> = Vec::new();
        let mut seen_ingress: HashSet<Vec<u8>> = HashSet::new();
        let mut max_ingress_pattern_len = 0usize;

        for (idx, entry) in entries.iter().enumerate() {
            // 1. Egress patterns: Raw first, then UrlEncoded / Base64 ONLY if distinct from Raw.
            let raw_canary = entry.canary.as_bytes().to_vec();
            if seen_egress.insert(raw_canary.clone()) {
                egress_patterns.push(raw_canary);
                egress_map.push((idx, Encoding::Raw));
            }

            let url_canary = url_encode_str(&entry.canary).into_bytes();
            if seen_egress.insert(url_canary.clone()) {
                egress_patterns.push(url_canary);
                egress_map.push((idx, Encoding::UrlEncoded));
            }

            for b64_canary in [
                B64_STD.encode(entry.canary.as_bytes()).into_bytes(),
                B64_URL.encode(entry.canary.as_bytes()).into_bytes(),
            ] {
                if seen_egress.insert(b64_canary.clone()) {
                    egress_patterns.push(b64_canary);
                    egress_map.push((idx, Encoding::Base64));
                }
            }

            // 2. Ingress patterns: real_value in Raw, JSON-escaped, and URL-encoded forms.
            let raw_real = entry.real_value.as_bytes().to_vec();
            if !raw_real.is_empty() && seen_ingress.insert(raw_real.clone()) {
                max_ingress_pattern_len = max_ingress_pattern_len.max(raw_real.len());
                ingress_patterns.push(raw_real);
                ingress_map.push((idx, IngressEncoding::Raw));
            }

            let json_real = json_escape_str(&entry.real_value).into_bytes();
            if seen_ingress.insert(json_real.clone()) {
                max_ingress_pattern_len = max_ingress_pattern_len.max(json_real.len());
                ingress_patterns.push(json_real);
                ingress_map.push((idx, IngressEncoding::JsonEscaped));
            }

            let url_real = url_encode_str(&entry.real_value).into_bytes();
            if seen_ingress.insert(url_real.clone()) {
                max_ingress_pattern_len = max_ingress_pattern_len.max(url_real.len());
                ingress_patterns.push(url_real);
                ingress_map.push((idx, IngressEncoding::UrlEncoded));
            }
        }

        let egress_matcher = if egress_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::builder()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&egress_patterns)
                    .expect("failed to compile LeftmostLongest egress Aho-Corasick"),
            )
        };

        let ingress_matcher = if ingress_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::builder()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&ingress_patterns)
                    .expect("failed to compile LeftmostLongest ingress Aho-Corasick"),
            )
        };

        Self {
            session_salt,
            entries,
            custom_locked_patterns,
            egress_matcher,
            egress_map,
            ingress_matcher,
            ingress_map,
            max_ingress_pattern_len,
        }
    }

    pub fn entries(&self) -> &[SecretEntry] {
        &self.entries
    }

    pub fn custom_locked_patterns(&self) -> &[String] {
        &self.custom_locked_patterns
    }

    /// Produces a strictly byte-length-identical buffer for any shadowable secret file
    /// (`.env*`, `.npmrc`, `.pypirc`, `.netrc`) using this session's `session_salt`.
    pub fn render_shadowed_env(&self, raw_text: &str, source_file: &str) -> String {
        let (shadowed, _) = shadow_secret_file_internal(raw_text, source_file, &self.session_salt);
        debug_assert_eq!(
            shadowed.len(),
            raw_text.len(),
            "shadowed secret file MUST preserve exact byte length"
        );
        shadowed
    }

    /// Builds a sanitized pre-flight manifest for SwiftUI, Tauri, and Ghostty CLI.
    pub fn build_manifest(&self, workspace_root: &Path) -> WorkspaceManifest {
        let env_files_detected = discover_shadowable_files(workspace_root).unwrap_or_default();
        let blocked_secret_files =
            discover_blocked_secret_files(workspace_root, &self.custom_locked_patterns)
                .unwrap_or_default();
        let secrets = self
            .entries
            .iter()
            .map(|e| {
                let allowed_hosts = e.allowed_host_labels();
                let requires_jit_approval = allowed_hosts.is_empty();
                ManifestSecretPreview {
                    env_key: e.env_key.clone(),
                    source_file: e.source_file.clone(),
                    byte_len: e.canary.len(),
                    masked_canary: e.masked_canary_preview(),
                    allowed_hosts,
                    requires_jit_approval,
                    inject_scope: e.inject_scope,
                }
            })
            .collect();

        let mut protected_git_paths = vec![
            ".git/hooks/*".to_string(),
            ".git/config".to_string(),
            ".git/info/*".to_string(),
            ".git/modules/*".to_string(),
        ];
        if workspace_root.join(".husky").exists() {
            protected_git_paths.push(".husky/*".to_string());
        }
        if workspace_root.join(".agentvault").exists() {
            protected_git_paths.push(".agentvault".to_string());
        }
        if workspace_root.join(".agentvault.toml").exists() {
            protected_git_paths.push(".agentvault.toml".to_string());
        }
        for yaml_cfg in [".agentvault.yaml", ".agentvault.yml"] {
            if workspace_root.join(yaml_cfg).exists() {
                protected_git_paths.push(yaml_cfg.to_string());
            }
        }

        WorkspaceManifest {
            root_path: workspace_root.display().to_string(),
            env_files_detected,
            secrets,
            blocked_secret_files,
            protected_git_paths,
        }
    }

    /// Scans an outbound slice (`is_auth_header` distinguishes approved auth headers from
    /// generic headers, URLs, or HTTP request bodies).
    ///
    /// Guarantees:
    /// - Single $O(n)$ pass via `MatchKind::LeftmostLongest`.
    /// - Every authorized `Encoding::Raw` swap replaces `canary` with `real_value` of the
    ///   **exact same byte length**, preserving `Content-Length` and chunk framing.
    /// - Any encoded canary (`UrlEncoded`/`Base64`), body occurrence of a `HeaderOnly` secret,
    ///   or unauthorized destination host triggers `BlockedExfiltration` (or `NeedsJitApproval`
    ///   when an unknown key first attempts raw header auth).
    pub fn scan_and_swap_egress(
        &self,
        input: &[u8],
        target_host: &str,
        is_auth_header: bool,
    ) -> EgressDecision {
        let Some(matcher) = &self.egress_matcher else {
            return EgressDecision::Clean;
        };

        let mut matches = matcher.find_iter(input).peekable();
        if matches.peek().is_none() {
            return EgressDecision::Clean;
        }

        let mut out = Zeroizing::new(Vec::with_capacity(input.len()));
        let mut last_end = 0usize;
        let mut swapped_keys: Vec<String> = Vec::new();

        for mat in matches {
            let (entry_idx, encoding) = self.egress_map[mat.pattern().as_usize()];
            let entry = &self.entries[entry_idx];

            // 1. Encoded canaries (Base64 / UrlEncoded) are always treated as exfiltration.
            if encoding != Encoding::Raw {
                return EgressDecision::BlockedExfiltration {
                    env_key: entry.env_key.clone(),
                    target_host: target_host.to_string(),
                    encoding,
                    reason: "encoded_canary_detected",
                };
            }

            // 2. Enforce HeaderOnly scope (prevents Claude Code pasting .env into prompt body).
            if entry.inject_scope == InjectScope::HeaderOnly && !is_auth_header {
                return EgressDecision::BlockedExfiltration {
                    env_key: entry.env_key.clone(),
                    target_host: target_host.to_string(),
                    encoding,
                    reason: "secret_in_request_body_or_unapproved_header",
                };
            }

            // 3. Check host authorization or trigger JIT approval if key has zero rules yet.
            if !entry.is_host_allowed(target_host) {
                if !entry.has_any_allowed_hosts() && is_auth_header {
                    return EgressDecision::NeedsJitApproval {
                        entry_idx,
                        env_key: entry.env_key.clone(),
                        target_host: target_host.to_string(),
                    };
                }
                return EgressDecision::BlockedExfiltration {
                    env_key: entry.env_key.clone(),
                    target_host: target_host.to_string(),
                    encoding,
                    reason: "unauthorized_destination_host",
                };
            }

            // 4. Authorized swap! Because canary.len() == real_value.len(), total length is unchanged.
            out.extend_from_slice(&input[last_end..mat.start()]);
            out.extend_from_slice(entry.real_value.as_bytes());
            last_end = mat.end();

            if !swapped_keys.contains(&entry.env_key) {
                swapped_keys.push(entry.env_key.clone());
            }
        }

        out.extend_from_slice(&input[last_end..]);
        debug_assert_eq!(out.len(), input.len());

        EgressDecision::Swapped {
            output: out,
            swapped_keys,
        }
    }

    /// Redacts any echoed real secret values (raw, JSON-escaped, or URL-encoded) in a complete buffer.
    pub fn redact_ingress_bytes(&self, input: &[u8]) -> Vec<u8> {
        let Some(matcher) = &self.ingress_matcher else {
            return input.to_vec();
        };

        let mut matches = matcher.find_iter(input).peekable();
        if matches.peek().is_none() {
            return input.to_vec();
        }

        let mut out = Vec::with_capacity(input.len());
        let mut last_end = 0usize;

        for mat in matches {
            let (entry_idx, enc) = self.ingress_map[mat.pattern().as_usize()];
            let entry = &self.entries[entry_idx];
            out.extend_from_slice(&input[last_end..mat.start()]);
            match enc {
                IngressEncoding::Raw => out.extend_from_slice(entry.canary.as_bytes()),
                IngressEncoding::JsonEscaped => {
                    out.extend_from_slice(json_escape_str(&entry.canary).as_bytes());
                }
                IngressEncoding::UrlEncoded => {
                    out.extend_from_slice(url_encode_str(&entry.canary).as_bytes());
                }
            }
            last_end = mat.end();
        }
        out.extend_from_slice(&input[last_end..]);
        out
    }

    /// Creates a chunk-boundary-safe streaming redactor for upstream HTTP response streams.
    pub fn new_ingress_stream_redactor(&self) -> IngressStreamRedactor<'_> {
        IngressStreamRedactor {
            vault: self,
            pending: Zeroizing::new(Vec::new()),
        }
    }
}

/// Sliding-window redactor ensuring a real secret split across two TCP packets can never leak.
pub struct IngressStreamRedactor<'a> {
    vault: &'a CanaryVault,
    pending: Zeroizing<Vec<u8>>,
}

impl<'a> IngressStreamRedactor<'a> {
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.vault.max_ingress_pattern_len == 0 {
            return chunk.to_vec();
        }
        self.pending.extend_from_slice(chunk);

        let overlap = self.vault.max_ingress_pattern_len.saturating_sub(1);
        if self.pending.len() <= overlap {
            return Vec::new();
        }

        // Redact everything currently buffered; if a match overlaps the split boundary, shift
        // the safe emit point past that match, otherwise hold back `overlap` trailing bytes.
        let safe_raw_cutoff = self.pending.len() - overlap;
        let Some(matcher) = &self.vault.ingress_matcher else {
            let emitted = self.pending[..safe_raw_cutoff].to_vec();
            self.pending.drain(..safe_raw_cutoff);
            return emitted;
        };

        let mut emit_raw_until = safe_raw_cutoff;
        for mat in matcher.find_iter(&self.pending) {
            if mat.start() < safe_raw_cutoff && mat.end() > emit_raw_until {
                emit_raw_until = mat.end();
            }
        }

        let redacted = self
            .vault
            .redact_ingress_bytes(&self.pending[..emit_raw_until]);
        self.pending.drain(..emit_raw_until);
        redacted
    }

    pub fn finish(&mut self) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        let out = self.vault.redact_ingress_bytes(&self.pending);
        self.pending.clear();
        out
    }
}

// ---------------------------------------------------------------------------
// .env Parsing, Prefix Detection & Length-Preserving Canary Generation
// ---------------------------------------------------------------------------

fn discover_shadowable_files(root: &Path) -> std::io::Result<Vec<String>> {
    let mut found = Vec::new();
    discover_shadowable_files_inner(root, "", 0, &mut found)?;
    found.sort();
    Ok(found)
}

fn discover_shadowable_files_inner(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    found: &mut Vec<String>,
) -> std::io::Result<()> {
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if depth == 0 => return Err(e),
        Err(_) => return Ok(()),
    };

    for item in rd.flatten() {
        let name = item.file_name().to_string_lossy().to_string();
        let Ok(ft) = item.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let rel_path = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };

        if ft.is_file() && is_shadowable_secret_filename(&name) {
            found.push(rel_path);
        } else if ft.is_dir() && depth < 3 && !is_skipped_scan_dir(&name) {
            discover_shadowable_files_inner(&item.path(), &rel_path, depth + 1, found)?;
        }
    }
    Ok(())
}

/// Discovers vault-locked key/credential files (`*.pem` containing private keys, `*.key`,
/// `id_rsa`, `id_ed25519`, `*.p12`, `*.tfstate*`, plus `.agentvault` custom patterns) for pre-flight display.
pub fn discover_blocked_secret_files(
    root: &Path,
    custom_patterns: &[String],
) -> std::io::Result<Vec<String>> {
    let mut found = Vec::new();
    discover_blocked_files_inner(root, "", 0, custom_patterns, &mut found)?;
    found.sort();
    Ok(found)
}

fn discover_blocked_files_inner(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    custom_patterns: &[String],
    found: &mut Vec<String>,
) -> std::io::Result<()> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Ok(());
    };

    for item in rd.flatten() {
        let name = item.file_name().to_string_lossy().to_string();
        let Ok(ft) = item.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let rel_path = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let components: Vec<String> = rel_path.split('/').map(String::from).collect();

        if ft.is_file() {
            if is_unconditionally_locked_secret_path(&components, custom_patterns) {
                found.push(rel_path);
            } else if is_pem_filename(&name) {
                let is_priv = std::fs::read(item.path())
                    .map(|bytes| pem_bytes_contain_private_key(&bytes))
                    .unwrap_or(true);
                if is_priv {
                    found.push(rel_path);
                }
            }
        } else if ft.is_dir() && depth < 3 && !is_skipped_scan_dir(&name) {
            discover_blocked_files_inner(
                &item.path(),
                &rel_path,
                depth + 1,
                custom_patterns,
                found,
            )?;
        }
    }
    Ok(())
}

/// Loads optional per-repo `.agentvault` secret-file lock patterns (one pattern per line; `#` comments).
/// Lines inside `[mcp...]` TOML sections are ignored here and parsed by `mcp.rs`.
pub fn load_agentvault_patterns(workspace_root: &Path) -> Vec<String> {
    let cfg_path = workspace_root.join(".agentvault");
    let Ok(meta) = std::fs::symlink_metadata(&cfg_path) else {
        return Vec::new();
    };
    if !meta.file_type().is_file() || meta.len() > 64 * 1024 {
        return Vec::new();
    }
    let Ok(text) = std::fs::read_to_string(&cfg_path) else {
        return Vec::new();
    };
    let mut patterns = Vec::new();
    let mut in_toml_section = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_toml_section = true;
            continue;
        }
        if in_toml_section {
            continue;
        }
        patterns.push(line.trim_start_matches("./").replace('\\', "/"));
    }
    patterns
}

fn is_skipped_scan_dir(dir_name: &str) -> bool {
    matches!(
        dir_name,
        ".git"
            | "node_modules"
            | "target"
            | ".next"
            | ".turbo"
            | "dist"
            | "build"
            | "Build"
            | ".venv"
            | "venv"
    )
}

pub fn is_shadowable_secret_filename(file_name: &str) -> bool {
    if is_shadowable_env_filename(file_name) {
        return true;
    }
    matches!(
        file_name.to_ascii_lowercase().as_str(),
        ".npmrc" | ".pypirc" | ".netrc" | "_netrc"
    )
}

pub fn is_pem_filename(file_name: &str) -> bool {
    file_name.to_ascii_lowercase().ends_with(".pem")
}

/// Inspects `.pem` bytes to distinguish asymmetric private keys (`BEGIN ... PRIVATE KEY` / `SECRET`)
/// from harmless public CA certificate bundles (`BEGIN CERTIFICATE` only).
/// Fails closed (`true`) if oversized (>256 KiB) or binary/non-UTF8.
pub fn pem_bytes_contain_private_key(bytes: &[u8]) -> bool {
    if bytes.len() > 256 * 1024 {
        return true;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return true;
    };
    let upper = text.to_ascii_uppercase();
    upper.contains("PRIVATE KEY-----")
        || upper.contains("BEGIN OPENSSH PRIVATE KEY")
        || upper.contains("BEGIN PGP PRIVATE KEY")
        || upper.contains("SECRET KEY-----")
}

/// Returns `true` for private keystores, SSH keys, cloud credential blobs, Terraform state,
/// and any path matching a user-configured `.agentvault` pattern.
pub fn is_unconditionally_locked_secret_path(
    components: &[String],
    custom_patterns: &[String],
) -> bool {
    let Some(leaf) = components.last() else {
        return false;
    };
    let lower_leaf = leaf.to_ascii_lowercase();

    // 1. Private key extensions & binary keystores
    for ext in [
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".kdbx",
        ".tfstate",
        ".tfstate.backup",
    ] {
        if lower_leaf.ends_with(ext) {
            return true;
        }
    }

    // 2. Well-known SSH private keys & framework master keys
    if matches!(
        lower_leaf.as_str(),
        "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | "id_ed25519_sk"
            | "id_ecdsa_sk"
            | "master.key"
    ) {
        return true;
    }

    // 3. GCP service-account keys & `.aws/credentials` / `.kube/config` / `.docker/config.json`
    if lower_leaf.contains("service-account") && lower_leaf.ends_with(".json") {
        return true;
    }
    let rel_lower = components.join("/").to_ascii_lowercase();
    if rel_lower.ends_with(".aws/credentials")
        || rel_lower.ends_with(".kube/config")
        || rel_lower.ends_with(".docker/config.json")
    {
        return true;
    }

    // 4. User-configured `.agentvault` patterns
    for pat in custom_patterns {
        if matches_vault_pattern(&rel_lower, &lower_leaf, &pat.to_ascii_lowercase()) {
            return true;
        }
    }

    false
}

fn matches_vault_pattern(rel_lower: &str, leaf_lower: &str, pat_lower: &str) -> bool {
    if pat_lower.is_empty() {
        return false;
    }
    if let Some(dir_prefix) = pat_lower.strip_suffix("/*") {
        return rel_lower.starts_with(&format!("{dir_prefix}/"));
    }
    let target = if pat_lower.contains('/') {
        rel_lower
    } else {
        leaf_lower
    };
    wildcard_match(pat_lower.as_bytes(), target.as_bytes())
}

fn wildcard_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

pub fn is_shadowable_env_filename(file_name: &str) -> bool {
    if file_name == ".env" {
        return true;
    }
    if let Some(rest) = file_name.strip_prefix(".env.") {
        let lower = rest.to_ascii_lowercase();
        // Skip committed example/sample templates that hold placeholder docs, not real secrets.
        if matches!(
            lower.as_str(),
            "example" | "sample" | "template" | "dist" | "schema"
        ) {
            return false;
        }
        return !lower.is_empty();
    }
    false
}

fn key_has_explicit_secret_word(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PWD",
        "KEY",
        "PRIVATE",
        "CREDENTIAL",
        "DSN",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
}

fn is_non_secret_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "NODE_ENV"
            | "APP_ENV"
            | "RAILS_ENV"
            | "RUST_LOG"
            | "LOG_LEVEL"
            | "LOG_FORMAT"
            | "DEBUG"
            | "PORT"
            | "HOST"
            | "HOSTNAME"
            | "TZ"
            | "TIMEZONE"
            | "LANG"
            | "LOCALE"
            | "CI"
            | "REGION"
            | "AWS_REGION"
            | "AWS_DEFAULT_REGION"
            | "GCP_REGION"
            | "PUBLIC_URL"
            | "PUBLIC_BASE_URL"
            | "BASE_URL"
            | "APP_URL"
            | "NEXT_PUBLIC_APP_URL"
            | "VITE_APP_TITLE"
    ) {
        return true;
    }

    if key_has_explicit_secret_word(&upper) {
        return false;
    }

    const NON_SECRET_SUFFIXES: &[&str] = &[
        "_DIR",
        "_DIRS",
        "_DIRECTORY",
        "_PATH",
        "_PORT",
        "_HOST",
        "_HOSTS",
        "_MODE",
        "_ENV",
        "_LEVEL",
        "_FORMAT",
        "_MODEL",
        "_MODELS",
        "_TIMEZONE",
        "_TZ",
        "_LOCALE",
        "_REGION",
        "_DOMAIN",
        "_DOMAINS",
        "_ORIGIN",
        "_ORIGINS",
        "_ENABLED",
        "_DISABLED",
        "_TIMEOUT",
        "_INTERVAL",
        "_RETRIES",
        "_LIMIT",
        "_MAX",
        "_MIN",
        "_COUNT",
        "_SIZE",
        "_TTL",
    ];
    NON_SECRET_SUFFIXES.iter().any(|sfx| upper.ends_with(sfx))
}

fn is_obvious_non_secret_value(val: &str) -> bool {
    if val.len() < 8 {
        return true;
    }
    let lower = val.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "development"
            | "production"
            | "staging"
            | "localhost"
            | "127.0.0.1"
            | "0.0.0.0"
            | "true"
            | "false"
    ) {
        return true;
    }
    // Plain URLs without embedded `user:pass@` credentials (e.g. `https://example.com/api`)
    if (lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://"))
        && extract_url_password_span(val).is_none()
    {
        return true;
    }
    // Relative filesystem paths (`./data/backups`, `../shared/assets`)
    if (val.starts_with("./") || val.starts_with("../"))
        && !val
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'@' || b == b':')
    {
        return true;
    }
    // Standard IANA timezone identifiers (`Australia/Sydney`, `America/New_York`, `Etc/UTC`)
    if is_iana_timezone_value(val) {
        return true;
    }
    // Well-known public LLM model slugs (`claude-sonnet-4-5`, `gpt-4o-mini`, `anthropic/claude-...`)
    if is_known_model_identifier(&lower) {
        return true;
    }
    false
}

fn is_iana_timezone_value(val: &str) -> bool {
    const TZ_REGIONS: &[&str] = &[
        "Africa/",
        "America/",
        "Antarctica/",
        "Asia/",
        "Atlantic/",
        "Australia/",
        "Europe/",
        "Indian/",
        "Pacific/",
        "Etc/",
    ];
    TZ_REGIONS.iter().any(|pfx| val.starts_with(pfx))
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
}

fn is_known_model_identifier(lower: &str) -> bool {
    const MODEL_PREFIXES: &[&str] = &[
        "claude-3",
        "claude-4",
        "claude-sonnet-",
        "claude-opus-",
        "claude-haiku-",
        "gpt-3.5-",
        "gpt-4",
        "gpt-5",
        "o1-",
        "o3-",
        "o4-",
        "gemini-1.",
        "gemini-2.",
        "gemini-3",
        "anthropic/claude-",
        "openai/gpt-",
        "google/gemini-",
    ];
    MODEL_PREFIXES.iter().any(|pfx| lower.starts_with(pfx))
        && !lower.bytes().any(|b| b.is_ascii_whitespace())
}

/// Resolves the inner byte range of `full_val` to shadow with a canary, returning `None` for
/// non-secret config paths/domains/models/timezones while **always** shadowing recognized API
/// tokens, JWTs, and URL passwords regardless of key name.
fn resolve_env_value_secret_span(env_key: &str, full_val: &str) -> Option<Range<usize>> {
    // 1. Value-first safety override: embedded URL passwords, known SDK prefixes, and JWTs
    //    are ALWAYS shadowed even if placed under a `_DIR` / `_URL` / `_MODEL` variable name!
    if let Some(pass_rel) = extract_url_password_span(full_val) {
        return Some(pass_rel);
    }
    let (sdk_pfx, _, _) = classify_secret("", full_val);
    if !sdk_pfx.is_empty() && full_val.len() >= sdk_pfx.len() + 6 {
        return Some(0..full_val.len());
    }
    if full_val.starts_with("eyJ") && full_val.len() >= 36 && full_val.matches('.').count() == 2 {
        return Some(0..full_val.len());
    }

    // 2. Short values (`< 8` bytes) or structural non-secret config keys/values stay readable
    if full_val.len() < 8 || is_non_secret_env_key(env_key) {
        return None;
    }
    if !key_has_explicit_secret_word(env_key) && is_obvious_non_secret_value(full_val) {
        return None;
    }
    // Plain `http(s)://` URLs without credentials are safe even if the key is e.g. `TOKEN_ENDPOINT`
    let lower_val = full_val.to_ascii_lowercase();
    if (lower_val.starts_with("http://") || lower_val.starts_with("https://"))
        && extract_url_password_span(full_val).is_none()
    {
        return None;
    }

    Some(0..full_val.len())
}

/// Detects `scheme://user:PASS@host...` or `scheme://:PASS@host...` and returns the byte range
/// of `PASS` inside `val`.
fn extract_url_password_span(val: &str) -> Option<Range<usize>> {
    let scheme_sep = val.find("://")?;
    let after_scheme = scheme_sep + 3;
    let rest = &val[after_scheme..];
    // Authority ends at first `/`, `?`, or `#`
    let auth_end_rel = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end_rel];
    let at_rel = authority.rfind('@')?;
    let userinfo = &authority[..at_rel];
    let colon_rel = userinfo.find(':')?;
    let pass_start = after_scheme + colon_rel + 1;
    let pass_end = after_scheme + at_rel;
    if pass_end.saturating_sub(pass_start) >= 6 {
        Some(pass_start..pass_end)
    } else {
        None
    }
}

/// Known SDK prefixes -> `(preserved_prefix, auto_allowed_hosts, inject_scope)`.
fn classify_secret(env_key: &str, secret: &str) -> (&'static str, Vec<HostRule>, InjectScope) {
    const KNOWN_PREFIXES: &[(&str, &[&str])] = &[
        ("sk-ant-api03-", &["api.anthropic.com"]),
        ("sk-ant-", &["api.anthropic.com"]),
        ("sk-proj-", &["api.openai.com"]),
        ("sk-svcacct-", &["api.openai.com"]),
        ("sk-or-v1-", &["openrouter.ai"]),
        (
            "github_pat_",
            &["api.github.com", "github.com", "uploads.github.com"],
        ),
        (
            "ghp_",
            &["api.github.com", "github.com", "uploads.github.com"],
        ),
        ("gho_", &["api.github.com", "github.com"]),
        ("ghu_", &["api.github.com", "github.com"]),
        ("ghs_", &["api.github.com", "github.com"]),
        ("ghr_", &["api.github.com", "github.com"]),
        ("glpat-", &["gitlab.com"]),
        ("sk_live_", &["api.stripe.com"]),
        ("sk_test_", &["api.stripe.com"]),
        ("rk_live_", &["api.stripe.com"]),
        ("rk_test_", &["api.stripe.com"]),
        ("npm_", &["registry.npmjs.org", "npmjs.org"]),
        ("pypi-", &["pypi.org", "upload.pypi.org", "test.pypi.org"]),
        (
            "AIza",
            &[
                "generativelanguage.googleapis.com",
                "aiplatform.googleapis.com",
            ],
        ),
        ("hf_", &["huggingface.co"]),
        ("gsk_", &["api.groq.com"]),
        ("r8_", &["api.replicate.com"]),
    ];

    for (prefix, hosts) in KNOWN_PREFIXES {
        if secret.starts_with(prefix) {
            let rules = hosts
                .iter()
                .map(|h| HostRule::Exact((*h).to_string()))
                .collect();
            return (prefix, rules, InjectScope::HeaderOnly);
        }
    }

    for slack_pfx in ["xoxb-", "xoxp-", "xapp-"] {
        if secret.starts_with(slack_pfx) {
            return (
                slack_pfx,
                vec![
                    HostRule::Exact("slack.com".to_string()),
                    HostRule::Suffix(".slack.com".to_string()),
                ],
                InjectScope::HeaderOnly,
            );
        }
    }

    if (secret.starts_with("AKIA") || secret.starts_with("ASIA"))
        && secret.len() == 20
        && secret
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        let pfx = if secret.starts_with("AKIA") {
            "AKIA"
        } else {
            "ASIA"
        };
        return (
            pfx,
            vec![HostRule::Suffix(".amazonaws.com".to_string())],
            InjectScope::HeaderOnly,
        );
    }

    // Legacy OpenAI `sk-...` (avoid matching `sk_...` handled above)
    if secret.starts_with("sk-") {
        return (
            "sk-",
            vec![HostRule::Exact("api.openai.com".to_string())],
            InjectScope::HeaderOnly,
        );
    }

    // Fallback env-key hint ONLY for unambiguous first-party provider keys without standard prefix
    let upper_key = env_key.to_ascii_uppercase();
    if upper_key == "ANTHROPIC_API_KEY" {
        return (
            "",
            vec![HostRule::Exact("api.anthropic.com".to_string())],
            InjectScope::HeaderOnly,
        );
    }
    if upper_key == "OPENAI_API_KEY" {
        return (
            "",
            vec![HostRule::Exact("api.openai.com".to_string())],
            InjectScope::HeaderOnly,
        );
    }
    if upper_key == "GEMINI_API_KEY" {
        return (
            "",
            vec![
                HostRule::Exact("generativelanguage.googleapis.com".to_string()),
                HostRule::Exact("aiplatform.googleapis.com".to_string()),
            ],
            InjectScope::HeaderOnly,
        );
    }
    if upper_key == "OPENROUTER_API_KEY" {
        return (
            "",
            vec![HostRule::Exact("openrouter.ai".to_string())],
            InjectScope::HeaderOnly,
        );
    }

    // Unknown secret -> Empty allowed_hosts triggers Just-in-Time user approval on first egress.
    ("", Vec::new(), InjectScope::HeaderOnly)
}

/// Generates a deterministic canary with `canary.len() == real_secret.len()`.
pub fn generate_length_preserving_canary(
    session_salt: &[u8; 32],
    env_key: &str,
    real_secret: &str,
    sdk_prefix: &str,
) -> String {
    let total_len = real_secret.len();
    if total_len == 0 {
        return String::new();
    }

    let body = &real_secret[sdk_prefix.len()..];
    let is_strict_lower_hex = sdk_prefix.is_empty()
        && total_len >= 16
        && body
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let is_strict_upper_alnum = !sdk_prefix.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());

    let alphabet: &[u8] = if is_strict_lower_hex {
        b"0123456789abcdef"
    } else if is_strict_upper_alnum {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    };

    let tag = if is_strict_lower_hex { "c0de" } else { "CNRY" };

    // Only keep `sdk_prefix` + `tag` if at least 6 random-looking HMAC chars still fit;
    // otherwise shrink prefix/tag so short secrets still get strong per-session entropy.
    let mut out = String::with_capacity(total_len);
    if sdk_prefix.len() + tag.len() + 6 <= total_len {
        out.push_str(sdk_prefix);
        out.push_str(tag);
    } else if tag.len() + 4 <= total_len {
        out.push_str(tag);
    }

    let remaining = total_len - out.len();
    let stream = expand_hmac_bytes(session_salt, env_key, real_secret, remaining);
    for &b in stream.iter() {
        let ch = alphabet[(b as usize) % alphabet.len()] as char;
        out.push(ch);
    }

    debug_assert_eq!(out.len(), total_len);
    out
}

fn expand_hmac_bytes(
    session_salt: &[u8; 32],
    env_key: &str,
    real_secret: &str,
    needed_len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut result = Zeroizing::new(Vec::with_capacity(needed_len + 32));
    let mut counter: u32 = 0;
    while result.len() < needed_len {
        let mut mac =
            HmacSha256::new_from_slice(session_salt).expect("HMAC accepts 32-byte session salt");
        mac.update(env_key.as_bytes());
        mac.update(&[0x00]);
        mac.update(real_secret.as_bytes());
        mac.update(&counter.to_be_bytes());
        let block = mac.finalize().into_bytes();
        result.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    result.truncate(needed_len);
    result
}

/// Dispatches length-preserving secret shadowing by filename (`.env*`, `.npmrc`, `.pypirc`, `.netrc`).
fn shadow_secret_file_internal(
    content: &str,
    source_file: &str,
    session_salt: &[u8; 32],
) -> (String, Vec<SecretEntry>) {
    let base = source_file
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(source_file)
        .to_ascii_lowercase();

    match base.as_str() {
        ".npmrc" => shadow_npmrc_content_internal(content, source_file, session_salt),
        ".pypirc" => shadow_pypirc_content_internal(content, source_file, session_salt),
        ".netrc" | "_netrc" => shadow_netrc_content_internal(content, source_file, session_salt),
        _ => shadow_env_content_internal(content, source_file, session_salt),
    }
}

fn split_line_ending(segment: &str) -> (&str, &str) {
    if let Some(stripped) = segment.strip_suffix("\r\n") {
        (stripped, "\r\n")
    } else if let Some(stripped) = segment.strip_suffix('\n') {
        (stripped, "\n")
    } else {
        (segment, "")
    }
}

/// Extracts the inner value byte range from `line[after_sep..]` (preserving quotes & inline `#`/`;` comments).
fn extract_ini_value_span(
    line: &str,
    after_sep: usize,
    allow_semicolon_comment: bool,
) -> Option<Range<usize>> {
    let bytes = line.as_bytes();
    let mut i = after_sep;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }

    if bytes[i] == b'"' || bytes[i] == b'\'' {
        let quote = bytes[i];
        let start = i + 1;
        let mut j = start;
        while j < bytes.len() {
            if bytes[j] == b'\\' && quote == b'"' && j + 1 < bytes.len() {
                j += 2;
                continue;
            }
            if bytes[j] == quote {
                return (j > start).then_some(start..j);
            }
            j += 1;
        }
        return None;
    }

    let start = i;
    let mut end = bytes.len();
    for pos in start..bytes.len() {
        let is_comment_char = bytes[pos] == b'#' || (allow_semicolon_comment && bytes[pos] == b';');
        if is_comment_char && pos > start && (bytes[pos - 1] == b' ' || bytes[pos - 1] == b'\t') {
            end = pos;
            break;
        }
    }
    while end > start && (bytes[end - 1] == b' ' || bytes[end - 1] == b'\t') {
        end -= 1;
    }
    (end > start).then_some(start..end)
}

/// Length-preserving `.npmrc` canary shadower (`//registry.npmjs.org/:_authToken=...`, `_auth=...`).
fn shadow_npmrc_content_internal(
    content: &str,
    source_file: &str,
    session_salt: &[u8; 32],
) -> (String, Vec<SecretEntry>) {
    let mut shadowed = String::with_capacity(content.len());
    let mut entries = Vec::new();

    for segment in content.split_inclusive('\n') {
        let (line_no_nl, ending) = split_line_ending(segment);
        let trimmed = line_no_nl.trim_start();
        let is_comment_line = trimmed.starts_with('#') || trimmed.starts_with(';');
        let parse_slice = if is_comment_line {
            trimmed.trim_start_matches(['#', ';', ' ', '\t'])
        } else {
            line_no_nl
        };
        let slice_offset = line_no_nl.len() - parse_slice.len();

        if !parse_slice.is_empty() {
            if let Some(eq_pos_rel) = parse_slice.find('=') {
                let eq_pos = slice_offset + eq_pos_rel;
                let raw_lhs = parse_slice[..eq_pos_rel].trim();
                let lhs_lower = raw_lhs.to_ascii_lowercase();
                let is_secret_prop = lhs_lower.ends_with("_authtoken")
                    || lhs_lower.ends_with("_auth")
                    || lhs_lower.ends_with(":_password")
                    || lhs_lower == "_password";

                if is_secret_prop {
                    if let Some(val_range) = extract_ini_value_span(line_no_nl, eq_pos + 1, true) {
                        let real_val = &line_no_nl[val_range.clone()];
                        // Skip `${NPM_TOKEN}` environment interpolation placeholders
                        if real_val.len() >= 8
                            && !(real_val.starts_with("${") && real_val.ends_with('}'))
                        {
                            let registry_host = extract_npmrc_registry_host(raw_lhs);
                            let base_label = if let Some(ref h) = registry_host {
                                format!("NPMRC_TOKEN@{h}")
                            } else {
                                "NPMRC_AUTH_TOKEN".to_string()
                            };
                            let key_label = if is_comment_line {
                                format!("#{base_label}")
                            } else {
                                base_label
                            };

                            let (sdk_prefix, mut rules, inject_scope) =
                                classify_secret(&key_label, real_val);
                            if is_comment_line {
                                rules.clear();
                            } else if let Some(h) = registry_host {
                                let exact = HostRule::Exact(h);
                                if !rules.contains(&exact) {
                                    rules.push(exact);
                                }
                            } else if rules.is_empty() {
                                rules.push(HostRule::Exact("registry.npmjs.org".to_string()));
                                rules.push(HostRule::Exact("npmjs.org".to_string()));
                            }

                            let canary = generate_length_preserving_canary(
                                session_salt,
                                &key_label,
                                real_val,
                                sdk_prefix,
                            );

                            let tail_scrubbed = shadow_inline_secret_tokens_in_span(
                                &line_no_nl[val_range.end..],
                                source_file,
                                session_salt,
                                &mut entries,
                            );

                            shadowed.push_str(&line_no_nl[..val_range.start]);
                            shadowed.push_str(&canary);
                            shadowed.push_str(&tail_scrubbed);
                            shadowed.push_str(ending);

                            entries.push(SecretEntry {
                                env_key: key_label,
                                source_file: source_file.to_string(),
                                canary,
                                real_value: Zeroizing::new(real_val.to_string()),
                                inject_scope,
                                allowed_hosts: RwLock::new(rules),
                            });
                            continue;
                        }
                    }
                }
            }
        }

        if is_comment_line {
            shadowed.push_str(&shadow_inline_secret_tokens_in_span(
                line_no_nl,
                source_file,
                session_salt,
                &mut entries,
            ));
        } else {
            shadowed.push_str(line_no_nl);
        }
        shadowed.push_str(ending);
    }

    debug_assert_eq!(shadowed.len(), content.len());
    (shadowed, entries)
}

fn extract_npmrc_registry_host(lhs: &str) -> Option<String> {
    let after_slashes = lhs.find("//").map(|idx| &lhs[idx + 2..])?;
    let host_end = after_slashes
        .find(['/', ':'])
        .unwrap_or(after_slashes.len());
    let host = after_slashes[..host_end].trim().to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// Length-preserving `.pypirc` canary shadower (`password = pypi-...`).
fn shadow_pypirc_content_internal(
    content: &str,
    source_file: &str,
    session_salt: &[u8; 32],
) -> (String, Vec<SecretEntry>) {
    let mut shadowed = String::with_capacity(content.len());
    let mut entries = Vec::new();
    let mut section = "pypi".to_string();

    for segment in content.split_inclusive('\n') {
        let (line_no_nl, ending) = split_line_ending(segment);
        let trimmed = line_no_nl.trim();
        let is_comment_line = trimmed.starts_with('#') || trimmed.starts_with(';');
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
            section = trimmed[1..trimmed.len() - 1].trim().to_string();
        } else if !trimmed.is_empty() {
            let parse_slice = if is_comment_line {
                trimmed.trim_start_matches(['#', ';', ' ', '\t'])
            } else {
                line_no_nl
            };
            let slice_offset = line_no_nl.len() - parse_slice.len();
            if let Some(sep_rel) = parse_slice.find(['=', ':']) {
                let sep_pos = slice_offset + sep_rel;
                let key_part = parse_slice[..sep_rel].trim();
                if key_part.eq_ignore_ascii_case("password") {
                    if let Some(val_range) = extract_ini_value_span(line_no_nl, sep_pos + 1, true) {
                        let real_val = &line_no_nl[val_range.clone()];
                        if real_val.len() >= 8
                            && !(real_val.starts_with("${") && real_val.ends_with('}'))
                        {
                            let base_label =
                                format!("PYPIRC_PASSWORD_{}", section.to_ascii_uppercase());
                            let key_label = if is_comment_line {
                                format!("#{base_label}")
                            } else {
                                base_label
                            };
                            let (sdk_prefix, mut rules, inject_scope) =
                                classify_secret(&key_label, real_val);
                            if is_comment_line {
                                rules.clear();
                            } else if rules.is_empty() {
                                rules = vec![
                                    HostRule::Exact("pypi.org".to_string()),
                                    HostRule::Exact("upload.pypi.org".to_string()),
                                    HostRule::Exact("test.pypi.org".to_string()),
                                ];
                            }
                            let canary = generate_length_preserving_canary(
                                session_salt,
                                &key_label,
                                real_val,
                                sdk_prefix,
                            );

                            let tail_scrubbed = shadow_inline_secret_tokens_in_span(
                                &line_no_nl[val_range.end..],
                                source_file,
                                session_salt,
                                &mut entries,
                            );

                            shadowed.push_str(&line_no_nl[..val_range.start]);
                            shadowed.push_str(&canary);
                            shadowed.push_str(&tail_scrubbed);
                            shadowed.push_str(ending);

                            entries.push(SecretEntry {
                                env_key: key_label,
                                source_file: source_file.to_string(),
                                canary,
                                real_value: Zeroizing::new(real_val.to_string()),
                                inject_scope,
                                allowed_hosts: RwLock::new(rules),
                            });
                            continue;
                        }
                    }
                }
            }
        }

        if is_comment_line {
            shadowed.push_str(&shadow_inline_secret_tokens_in_span(
                line_no_nl,
                source_file,
                session_salt,
                &mut entries,
            ));
        } else {
            shadowed.push_str(line_no_nl);
        }
        shadowed.push_str(ending);
    }

    debug_assert_eq!(shadowed.len(), content.len());
    (shadowed, entries)
}

/// Length-preserving `.netrc` canary shadower (`machine <host> login <user> password <secret>`).
fn shadow_netrc_content_internal(
    content: &str,
    source_file: &str,
    session_salt: &[u8; 32],
) -> (String, Vec<SecretEntry>) {
    let bytes = content.as_bytes();
    let mut tokens: Vec<Range<usize>> = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Skip `#` comments to end of line
        if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            tokens.push(start..i);
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens.push(start..i);
        }
    }

    let mut replacements: Vec<(Range<usize>, String)> = Vec::new();
    let mut entries = Vec::new();
    let mut current_machine: Option<String> = None;
    let mut t_idx = 0usize;

    while t_idx < tokens.len() {
        let kw = &content[tokens[t_idx].clone()];
        if kw.eq_ignore_ascii_case("machine") && t_idx + 1 < tokens.len() {
            current_machine = Some(content[tokens[t_idx + 1].clone()].to_ascii_lowercase());
            t_idx += 2;
            continue;
        }
        if kw.eq_ignore_ascii_case("default") {
            current_machine = None;
            t_idx += 1;
            continue;
        }
        if kw.eq_ignore_ascii_case("password") && t_idx + 1 < tokens.len() {
            let secret_range = tokens[t_idx + 1].clone();
            let real_val = &content[secret_range.clone()];
            if real_val.len() >= 6 {
                let key_label = match current_machine {
                    Some(ref host) => format!("NETRC_PASSWORD@{host}"),
                    None => "NETRC_DEFAULT_PASSWORD".to_string(),
                };
                let (sdk_prefix, mut rules, inject_scope) = classify_secret(&key_label, real_val);
                if let Some(ref host) = current_machine {
                    let rule = HostRule::Exact(host.clone());
                    if !rules.contains(&rule) {
                        rules.push(rule);
                    }
                }
                let canary = generate_length_preserving_canary(
                    session_salt,
                    &key_label,
                    real_val,
                    sdk_prefix,
                );
                replacements.push((secret_range, canary.clone()));
                entries.push(SecretEntry {
                    env_key: key_label,
                    source_file: source_file.to_string(),
                    canary,
                    real_value: Zeroizing::new(real_val.to_string()),
                    inject_scope,
                    allowed_hosts: RwLock::new(rules),
                });
            }
            t_idx += 2;
            continue;
        }
        t_idx += 1;
    }

    let mut shadowed = String::with_capacity(content.len());
    let mut cursor = 0usize;
    for (range, canary) in replacements {
        shadowed.push_str(&content[cursor..range.start]);
        shadowed.push_str(&canary);
        cursor = range.end;
    }
    shadowed.push_str(&content[cursor..]);
    debug_assert_eq!(shadowed.len(), content.len());

    (shadowed, entries)
}

/// Parses `.env` text without altering comments, blank lines, quotes, or line endings,
/// returning `(shadowed_env_text, discovered_entries)`.
fn shadow_env_content_internal(
    content: &str,
    source_file: &str,
    session_salt: &[u8; 32],
) -> (String, Vec<SecretEntry>) {
    let mut shadowed = String::with_capacity(content.len());
    let mut entries = Vec::new();

    for segment in content.split_inclusive('\n') {
        let (line_no_nl, line_ending) = if let Some(stripped) = segment.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = segment.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (segment, "")
        };

        let parsed_line = parse_env_line_secret_span(line_no_nl)
            .map(|(k, r)| (k, r, false))
            .or_else(|| {
                parse_commented_env_line_secret_span(line_no_nl).map(|(k, r)| (k, r, true))
            });

        if let Some((env_key, secret_range_in_line, is_commented)) = parsed_line {
            let full_val = &line_no_nl[secret_range_in_line.clone()];
            if let Some(rel_span) = resolve_env_value_secret_span(&env_key, full_val) {
                let target_range = (secret_range_in_line.start + rel_span.start)
                    ..(secret_range_in_line.start + rel_span.end);
                if !target_range.is_empty() {
                    let real_slice = &line_no_nl[target_range.clone()];
                    let (sdk_prefix, mut rules, inject_scope) =
                        classify_secret(&env_key, real_slice);
                    if is_commented {
                        // Commented-out secrets are shadowed & kill-switch armed, but never auto-injected
                        // into outbound traffic without explicit JIT session approval.
                        rules.clear();
                    }
                    let key_label = if is_commented {
                        format!("#{env_key}")
                    } else {
                        env_key
                    };
                    let canary = generate_length_preserving_canary(
                        session_salt,
                        &key_label,
                        real_slice,
                        sdk_prefix,
                    );

                    // Also scrub any standalone secret tokens in a trailing `# inline comment`
                    let tail_scrubbed = shadow_inline_secret_tokens_in_span(
                        &line_no_nl[target_range.end..],
                        source_file,
                        session_salt,
                        &mut entries,
                    );

                    shadowed.push_str(&line_no_nl[..target_range.start]);
                    shadowed.push_str(&canary);
                    shadowed.push_str(&tail_scrubbed);
                    shadowed.push_str(line_ending);

                    entries.push(SecretEntry {
                        env_key: key_label,
                        source_file: source_file.to_string(),
                        canary,
                        real_value: Zeroizing::new(real_slice.to_string()),
                        inject_scope,
                        allowed_hosts: RwLock::new(rules),
                    });
                    continue;
                }
            }
        }

        // Prose `#` / `;` comment lines (or non-secret lines with `#` inline comments):
        // scrub any embedded high-confidence API tokens (`sk-or-v1-...`, `sk-proj-...`, `ghp_...`, etc.)
        // or credential URLs (`postgres://user:pass@host`) while preserving exact byte length!
        if line_no_nl.contains('#') || line_no_nl.contains(';') {
            shadowed.push_str(&shadow_inline_secret_tokens_in_span(
                line_no_nl,
                source_file,
                session_salt,
                &mut entries,
            ));
        } else {
            shadowed.push_str(line_no_nl);
        }
        shadowed.push_str(line_ending);
    }

    debug_assert_eq!(shadowed.len(), content.len());
    (shadowed, entries)
}

/// Parses commented-out `.env` assignments such as `#OPENAI_API_KEY=sk-or-v1-...`,
/// `# export STRIPE_SECRET_KEY="sk_live_..."`, or `; DATABASE_URL=postgres://u:pass@db/app`.
fn parse_commented_env_line_secret_span(line: &str) -> Option<(String, Range<usize>)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i >= bytes.len() || (bytes[i] != b'#' && bytes[i] != b';') {
        return None;
    }
    while i < bytes.len()
        && (bytes[i] == b'#' || bytes[i] == b';' || bytes[i] == b' ' || bytes[i] == b'\t')
    {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }

    let sub = &line[i..];
    let has_export = sub.starts_with("export ") || sub.starts_with("export\t");
    let (key, rel_range) = parse_env_line_secret_span(sub)?;
    let abs_range = (i + rel_range.start)..(i + rel_range.end);
    let val = &line[abs_range.clone()];

    // Require either a canonical uppercase env var name (`OPENAI_API_KEY`), `export `,
    // a secret-indicative key name (`api_key`, `auth_token`, `password`, `secret`),
    // a recognized SDK token prefix, or a credential URL so ordinary prose comments stay untouched.
    let is_screaming_snake = key
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
        && key.bytes().any(|b| b.is_ascii_uppercase());
    let lower_key = key.to_ascii_lowercase();
    let has_secret_keyword = [
        "key", "token", "secret", "pass", "pwd", "auth", "cred", "dsn", "url", "uri", "private",
    ]
    .iter()
    .any(|kw| lower_key.contains(kw));
    let (sdk_pfx, _, _) = classify_secret(&key, val);

    if is_screaming_snake
        || has_export
        || has_secret_keyword
        || !sdk_pfx.is_empty()
        || extract_url_password_span(val).is_some()
    {
        Some((key, abs_range))
    } else {
        None
    }
}

/// Scans a comment suffix or comment line for standalone high-confidence API tokens
/// (`sk-or-v1-...`, `sk-proj-...`, `sk-ant-...`, `ghp_...`, `sk_live_...`, `AKIA...`, `AIza...`,
/// JWTs `eyJ...`, and `scheme://user:PASS@host` URLs) and replaces each secret in place with
/// an exact-byte-length canary.
fn shadow_inline_secret_tokens_in_span(
    span: &str,
    source_file: &str,
    session_salt: &[u8; 32],
    entries: &mut Vec<SecretEntry>,
) -> String {
    let Some(comment_idx) = span.find(['#', ';']) else {
        return span.to_string();
    };
    let mut out = String::with_capacity(span.len());
    out.push_str(&span[..comment_idx]);

    let comment = &span[comment_idx..];
    let bytes = comment.as_bytes();
    let mut cursor = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if is_token_delimiter_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && !is_token_delimiter_byte(bytes[i]) {
            i += 1;
        }
        let raw_tok = &comment[start..i];
        // Strip leading `#` / `;` (and any `label:` prefix when not a `scheme://` URL) plus trailing punctuation
        let lead_trimmed = if raw_tok.contains("://") {
            raw_tok.trim_start_matches(['#', ';'])
        } else if let Some((_, after_colon)) = raw_tok.rsplit_once(':') {
            after_colon.trim_start_matches(['#', ';'])
        } else {
            raw_tok.trim_start_matches(['#', ';', ':'])
        };
        let tok_start = start + (raw_tok.len() - lead_trimmed.len());
        let trimmed_tok = lead_trimmed.trim_end_matches([',', ';', ')', ']']);
        let tok_end = tok_start + trimmed_tok.len();
        if trimmed_tok.len() < 12 {
            continue;
        }

        // 1. Check credential URL (`postgres://user:PASS@host`)
        if let Some(pass_rel) = extract_url_password_span(trimmed_tok) {
            let pass_abs = (tok_start + pass_rel.start)..(tok_start + pass_rel.end);
            let real_pass = &comment[pass_abs.clone()];
            let label = "#COMMENT_URL_PASSWORD".to_string();
            let canary = generate_length_preserving_canary(session_salt, &label, real_pass, "");
            out.push_str(&comment[cursor..pass_abs.start]);
            out.push_str(&canary);
            cursor = pass_abs.end;
            entries.push(SecretEntry {
                env_key: label,
                source_file: source_file.to_string(),
                canary,
                real_value: Zeroizing::new(real_pass.to_string()),
                inject_scope: InjectScope::HeaderOnly,
                allowed_hosts: RwLock::new(Vec::new()),
            });
            continue;
        }

        // 2. Check recognized SDK token prefixes or JWT (`eyJ...`)
        let (sdk_prefix, _, inject_scope) = classify_secret("", trimmed_tok);
        let is_jwt = sdk_prefix.is_empty()
            && trimmed_tok.starts_with("eyJ")
            && trimmed_tok.len() >= 36
            && trimmed_tok.matches('.').count() == 2;
        let effective_prefix = if !sdk_prefix.is_empty() {
            Some(sdk_prefix)
        } else if is_jwt {
            Some("eyJ")
        } else {
            None
        };

        if let Some(pfx) = effective_prefix {
            // Skip tokens that were already shadowed (`sk-or-v1-CNRY...`) or short placeholders (`sk-...`)
            if trimmed_tok.len() >= pfx.len() + 8 && !trimmed_tok[pfx.len()..].starts_with("CNRY") {
                let label = "#COMMENT_SECRET_TOKEN".to_string();
                let canary =
                    generate_length_preserving_canary(session_salt, &label, trimmed_tok, pfx);
                out.push_str(&comment[cursor..tok_start]);
                out.push_str(&canary);
                cursor = tok_end;
                entries.push(SecretEntry {
                    env_key: label,
                    source_file: source_file.to_string(),
                    canary,
                    real_value: Zeroizing::new(trimmed_tok.to_string()),
                    inject_scope,
                    allowed_hosts: RwLock::new(Vec::new()),
                });
            }
        }
    }

    out.push_str(&comment[cursor..]);
    debug_assert_eq!(out.len(), span.len());
    out
}

fn is_token_delimiter_byte(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'=' | b'"' | b'\'' | b'`' | b'(' | b'[' | b'{' | b'}' | b'<'
        )
}

/// Locates `(KEY, value_byte_range)` within a single `.env` line (excluding `\r\n`),
/// preserving surrounding quotes and trailing `# comments`.
fn parse_env_line_secret_span(line: &str) -> Option<(String, Range<usize>)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] == b'#' {
        return None;
    }

    // Optional `export ` prefix
    if line[i..].starts_with("export ") || line[i..].starts_with("export\t") {
        i += "export".len();
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
    }

    let key_start = i;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
    {
        i += 1;
    }
    if i == key_start {
        return None;
    }
    let key = line[key_start..i].to_string();

    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'=' {
        return None;
    }
    i += 1; // skip '='

    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }

    // Quoted value (`"..."` or `'...'`)
    if bytes[i] == b'"' || bytes[i] == b'\'' {
        let quote = bytes[i];
        let val_start = i + 1;
        let mut j = val_start;
        while j < bytes.len() {
            if bytes[j] == b'\\' && quote == b'"' && j + 1 < bytes.len() {
                j += 2;
                continue;
            }
            if bytes[j] == quote {
                return Some((key, val_start..j));
            }
            j += 1;
        }
        return None;
    }

    // Unquoted value: stops before inline ` #` comment or trailing whitespace
    let val_start = i;
    let mut val_end = bytes.len();
    for pos in val_start..bytes.len() {
        if bytes[pos] == b'#'
            && pos > val_start
            && (bytes[pos - 1] == b' ' || bytes[pos - 1] == b'\t')
        {
            val_end = pos;
            break;
        }
    }
    while val_end > val_start && (bytes[val_end - 1] == b' ' || bytes[val_end - 1] == b'\t') {
        val_end -= 1;
    }

    if val_end > val_start {
        Some((key, val_start..val_end))
    } else {
        None
    }
}

fn url_encode_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn json_escape_str(input: &str) -> String {
    let encoded = serde_json::to_string(input).unwrap_or_else(|_| format!("\"{input}\""));
    encoded[1..encoded.len() - 1].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SALT: [u8; 32] = [0x42; 32];

    #[test]
    fn preserves_exact_env_byte_length_comments_crlf_and_url_spans() {
        let sample_env = concat!(
            "# Production configuration\r\n",
            "NODE_ENV=production\r\n",
            "PORT=3000\r\n",
            "export OPENAI_API_KEY=\"sk-proj-9a8f7b6c5d4e3f2a1b0c9d8e7f6a5b4c\" # inline comment\r\n",
            "ANTHROPIC_API_KEY=sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH\n",
            "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwx\n",
            "DATABASE_URL=postgres://vault_user:Sup3rS3cr3tDbP@ss!@db.internal:5432/appdb\n",
            "WEBHOOK_HEX=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
            "ACME_CUSTOM_KEY=acme_live_99887766554433221100\n",
        );

        let (shadowed, vault) = CanaryVault::from_env_str_for_test(sample_env, TEST_SALT);

        // Strict byte-length invariant for fs_9p.rs stat()/offset stability
        assert_eq!(shadowed.len(), sample_env.len());
        assert!(shadowed.contains("# Production configuration\r\n"));
        assert!(shadowed.contains("NODE_ENV=production\r\n"));
        assert!(shadowed.contains("PORT=3000\r\n"));
        assert!(shadowed.contains("# inline comment\r\n"));

        // Real secrets are completely absent from shadowed output
        assert!(!shadowed.contains("9a8f7b6c5d4e3f2a1b0c9d8e7f6a5b4c"));
        assert!(!shadowed.contains("Sup3rS3cr3tDbP@ss!"));
        assert!(!shadowed.contains("acme_live_99887766554433221100"));

        // SDK prefixes and URL non-secret structure remain intact
        assert!(shadowed.contains("OPENAI_API_KEY=\"sk-proj-CNRY"));
        assert!(shadowed.contains("ANTHROPIC_API_KEY=sk-ant-api03-CNRY"));
        assert!(shadowed.contains("GITHUB_TOKEN=ghp_CNRY"));
        assert!(shadowed.contains("DATABASE_URL=postgres://vault_user:CNRY"));
        assert!(shadowed.contains("@db.internal:5432/appdb\n"));

        // Pure lowercase hex stays valid lowercase hex
        let hex_entry = vault
            .entries()
            .iter()
            .find(|e| e.env_key == "WEBHOOK_HEX")
            .unwrap();
        assert_eq!(hex_entry.canary.len(), 64);
        assert!(hex_entry
            .canary
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));

        // Every single entry preserves exact byte length
        for entry in vault.entries() {
            assert_eq!(entry.canary.len(), entry.real_value.len());
        }
    }

    #[test]
    fn deterministic_within_session_rotates_across_vm_reboots() {
        let env_text = "OPENAI_API_KEY=sk-proj-9a8f7b6c5d4e3f2a1b0c9d8e7f6a5b4c\n";
        let (s1, _) = CanaryVault::from_env_str_for_test(env_text, [1u8; 32]);
        let (s1_repeat, _) = CanaryVault::from_env_str_for_test(env_text, [1u8; 32]);
        let (s2, _) = CanaryVault::from_env_str_for_test(env_text, [2u8; 32]);

        assert_eq!(s1, s1_repeat);
        assert_ne!(s1, s2);
    }

    #[test]
    fn header_only_scope_prevents_llm_prompt_body_self_exfiltration() {
        let env_text = concat!(
            "ANTHROPIC_API_KEY=sk-ant-api03-real_secret_key_value_1234567890\n",
            "STRIPE_SECRET_KEY=sk_live_99887766554433221100aabbccddeeff\n",
        );
        let (_, vault) = CanaryVault::from_env_str_for_test(env_text, TEST_SALT);
        let ant = &vault.entries()[0];
        let stripe = &vault.entries()[1];

        // 1. Anthropic canary in `x-api-key` header to `api.anthropic.com` -> SWAPPED cleanly
        let auth_hdr = format!("Bearer {}", ant.canary);
        match vault.scan_and_swap_egress(auth_hdr.as_bytes(), "api.anthropic.com", true) {
            EgressDecision::Swapped {
                output,
                swapped_keys,
            } => {
                assert_eq!(
                    std::str::from_utf8(&output).unwrap(),
                    format!("Bearer {}", ant.real_value.as_str())
                );
                assert_eq!(output.len(), auth_hdr.len());
                assert_eq!(swapped_keys, vec!["ANTHROPIC_API_KEY".to_string()]);
            }
            other => panic!("expected Swapped, got {other:?}"),
        }

        // 2. Anthropic canary pasted inside JSON prompt body to `api.anthropic.com` -> BLOCKED!
        let prompt_body = format!(
            r#"{{"messages":[{{"content":".env has {}"}}]}}"#,
            ant.canary
        );
        match vault.scan_and_swap_egress(prompt_body.as_bytes(), "api.anthropic.com", false) {
            EgressDecision::BlockedExfiltration {
                env_key, reason, ..
            } => {
                assert_eq!(env_key, "ANTHROPIC_API_KEY");
                assert_eq!(reason, "secret_in_request_body_or_unapproved_header");
            }
            other => panic!("expected BlockedExfiltration on body leak, got {other:?}"),
        }

        // 3. Stripe canary sent in header to `api.anthropic.com` -> BLOCKED!
        let cross_hdr = format!("Bearer {}", stripe.canary);
        match vault.scan_and_swap_egress(cross_hdr.as_bytes(), "api.anthropic.com", true) {
            EgressDecision::BlockedExfiltration {
                env_key, reason, ..
            } => {
                assert_eq!(env_key, "STRIPE_SECRET_KEY");
                assert_eq!(reason, "unauthorized_destination_host");
            }
            other => panic!("expected cross-host block, got {other:?}"),
        }

        // 4. Base64-encoded canary exfil attempt -> BLOCKED even to allowed host!
        let b64_exfil = B64_STD.encode(stripe.canary.as_bytes());
        match vault.scan_and_swap_egress(b64_exfil.as_bytes(), "api.stripe.com", true) {
            EgressDecision::BlockedExfiltration { encoding, .. } => {
                assert_eq!(encoding, Encoding::Base64);
            }
            other => panic!("expected Base64 exfil block, got {other:?}"),
        }
    }

    #[test]
    fn unknown_key_triggers_jit_then_succeeds_after_session_approval() {
        let env_text = "ACME_API_KEY=acme_secret_token_abcdef0123456789\n";
        let (_, vault) = CanaryVault::from_env_str_for_test(env_text, TEST_SALT);
        let entry = &vault.entries()[0];
        let hdr = format!("Bearer {}", entry.canary);

        match vault.scan_and_swap_egress(hdr.as_bytes(), "api.acme.com", true) {
            EgressDecision::NeedsJitApproval {
                entry_idx,
                env_key,
                target_host,
            } => {
                assert_eq!(entry_idx, 0);
                assert_eq!(env_key, "ACME_API_KEY");
                assert_eq!(target_host, "api.acme.com");
                vault.entries()[entry_idx].approve_host_for_session(&target_host);
            }
            other => panic!("expected NeedsJitApproval, got {other:?}"),
        }

        // Subsequent request in the same session now swaps cleanly
        match vault.scan_and_swap_egress(hdr.as_bytes(), "api.acme.com", true) {
            EgressDecision::Swapped { output, .. } => {
                assert_eq!(
                    std::str::from_utf8(&output).unwrap(),
                    format!("Bearer {}", entry.real_value.as_str())
                );
            }
            other => panic!("expected Swapped after JIT approval, got {other:?}"),
        }
    }

    #[test]
    fn leftmost_longest_handles_overlapping_prefix_secrets_and_chunked_ingress() {
        // Construct two entries where one real secret is a strict prefix of a longer real secret
        let entries = vec![
            SecretEntry {
                env_key: "SHORT_TOKEN".to_string(),
                source_file: ".env".to_string(),
                canary: "CNRY_SHORT_12345".to_string(), // 16 bytes
                real_value: Zeroizing::new("REAL_PREFIX_1234".to_string()), // 16 bytes
                inject_scope: InjectScope::HeaderOnly,
                allowed_hosts: RwLock::new(vec![HostRule::Exact("api.example.com".to_string())]),
            },
            SecretEntry {
                env_key: "LONG_TOKEN".to_string(),
                source_file: ".env".to_string(),
                canary: "CNRY_SHORT_12345_EXTENDED".to_string(), // 25 bytes (starts with SHORT canary!)
                real_value: Zeroizing::new("REAL_PREFIX_1234_EXTENDED".to_string()), // 25 bytes
                inject_scope: InjectScope::HeaderOnly,
                allowed_hosts: RwLock::new(vec![HostRule::Exact("api.example.com".to_string())]),
            },
        ];

        let vault =
            CanaryVault::from_entries_with_salt(Zeroizing::new(TEST_SALT), entries, Vec::new());

        // Egress must match LONG_TOKEN in full via LeftmostLongest, not corrupt via SHORT_TOKEN
        let hdr = b"Authorization: Bearer CNRY_SHORT_12345_EXTENDED";
        match vault.scan_and_swap_egress(hdr, "api.example.com", true) {
            EgressDecision::Swapped {
                output,
                swapped_keys,
            } => {
                assert_eq!(
                    output.as_slice(),
                    b"Authorization: Bearer REAL_PREFIX_1234_EXTENDED"
                );
                assert_eq!(swapped_keys, vec!["LONG_TOKEN".to_string()]);
            }
            other => panic!("expected LeftmostLongest full swap, got {other:?}"),
        }

        // Streaming ingress redaction across arbitrary 3-byte packet splits!
        let upstream_response =
            b"{\"echoed_long\":\"REAL_PREFIX_1234_EXTENDED\",\"short\":\"REAL_PREFIX_1234\"}";
        let mut redactor = vault.new_ingress_stream_redactor();
        let mut reassembled = Vec::new();
        for chunk in upstream_response.chunks(3) {
            reassembled.extend_from_slice(&redactor.push_chunk(chunk));
        }
        reassembled.extend_from_slice(&redactor.finish());

        assert_eq!(
            std::str::from_utf8(&reassembled).unwrap(),
            "{\"echoed_long\":\"CNRY_SHORT_12345_EXTENDED\",\"short\":\"CNRY_SHORT_12345\"}"
        );
    }

    #[test]
    fn shadows_npmrc_pypirc_and_netrc_preserving_exact_byte_lengths_and_host_bindings() {
        let npmrc = concat!(
            "; registry configuration\n",
            "//registry.npmjs.org/:_authToken=npm_REAL_NPM_SECRET_TOKEN_12345678\n",
            "//npm.pkg.github.com/:_authToken=\"ghp_REAL_GH_PKG_TOKEN_9876543210\" # inline\n",
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
        );
        let (npm_shadow, npm_entries) = shadow_secret_file_internal(npmrc, ".npmrc", &TEST_SALT);
        assert_eq!(npm_shadow.len(), npmrc.len());
        assert!(!npm_shadow.contains("REAL_NPM_SECRET_TOKEN"));
        assert!(!npm_shadow.contains("REAL_GH_PKG_TOKEN"));
        assert!(npm_shadow.contains("npm_CNRY"));
        assert!(npm_shadow.contains("ghp_CNRY"));
        assert!(
            npm_shadow.contains("${NPM_TOKEN}"),
            "env interpolation placeholder must remain untouched"
        );
        assert_eq!(npm_entries.len(), 2);
        assert!(npm_entries[0].is_host_allowed("registry.npmjs.org"));
        assert!(npm_entries[1].is_host_allowed("npm.pkg.github.com"));

        let pypirc = concat!(
            "[distutils]\nindex-servers = pypi\n\n",
            "[pypi]\n  username = __token__\n  password = pypi-REAL_PYPI_SECRET_TOKEN_ABCDEF012345\n",
        );
        let (pypi_shadow, pypi_entries) =
            shadow_secret_file_internal(pypirc, ".pypirc", &TEST_SALT);
        assert_eq!(pypi_shadow.len(), pypirc.len());
        assert!(!pypi_shadow.contains("REAL_PYPI_SECRET_TOKEN"));
        assert!(pypi_shadow.contains("pypi-CNRY"));
        assert_eq!(pypi_entries.len(), 1);
        assert!(pypi_entries[0].is_host_allowed("upload.pypi.org"));

        let netrc = "machine api.heroku.com\n  login dev@example.com\n  password heroku_real_secret_token_9988\n";
        let (netrc_shadow, netrc_entries) =
            shadow_secret_file_internal(netrc, ".netrc", &TEST_SALT);
        assert_eq!(netrc_shadow.len(), netrc.len());
        assert!(!netrc_shadow.contains("heroku_real_secret_token_9988"));
        assert!(netrc_shadow.contains("CNRY"));
        assert_eq!(netrc_entries.len(), 1);
        assert!(netrc_entries[0].is_host_allowed("api.heroku.com"));
        assert!(!netrc_entries[0].is_host_allowed("evil.example"));
    }

    #[test]
    fn shadows_commented_out_env_lines_and_inline_comment_tokens_preserving_exact_length() {
        let env_text = concat!(
            "# Server & Storage\n",
            "PORT=3000\n",
            "OPENAI_API_KEY=sk-proj-ACTIVE_OPENAI_REAL_SECRET_1122334455\n",
            "#OPENAI_API_KEY=sk-or-v1-a8c299887766554433221100ffeeddccbbaa\n",
            "# export STRIPE_SECRET_KEY=\"sk_live_COMMENTED_STRIPE_SECRET_998877\"\n",
            "# old db: postgres://admin:CommentedDbP@ss99@db.internal:5432/app\n",
            "MODEL=claude # fallback key:sk-ant-api03-INLINE_COMMENT_SECRET_ABCDEF123456\n",
        );

        let (shadowed, vault) = CanaryVault::from_env_str_for_test(env_text, TEST_SALT);
        assert_eq!(shadowed.len(), env_text.len());

        // Ordinary prose comments and non-secrets remain completely untouched
        assert!(shadowed.contains("# Server & Storage\n"));
        assert!(shadowed.contains("PORT=3000\n"));

        // Zero commented or inline secrets survive in shadowed output
        assert!(!shadowed.contains("ACTIVE_OPENAI_REAL_SECRET"));
        assert!(!shadowed.contains("a8c299887766554433221100ffeeddccbbaa"));
        assert!(!shadowed.contains("COMMENTED_STRIPE_SECRET"));
        assert!(!shadowed.contains("CommentedDbP@ss99"));
        assert!(!shadowed.contains("INLINE_COMMENT_SECRET"));

        // Commented-out OpenRouter line retains `#OPENAI_API_KEY=sk-or-v1-CNRY...` structure
        assert!(shadowed.contains("#OPENAI_API_KEY=sk-or-v1-CNRY"));
        assert!(shadowed.contains("# export STRIPE_SECRET_KEY=\"sk_live_CNRY"));
        assert!(shadowed.contains("# old db: postgres://admin:CNRY"));
        assert!(shadowed.contains("key:sk-ant-api03-CNRY"));

        // Commented-out keys must NEVER auto-authorize outbound header injection without JIT approval
        let commented_or = vault
            .entries()
            .iter()
            .find(|e| e.env_key == "#OPENAI_API_KEY")
            .expect("commented OPENAI_API_KEY entry");
        assert!(!commented_or.is_host_allowed("openrouter.ai"));
        assert!(!commented_or.is_host_allowed("api.openai.com"));
    }

    #[test]
    fn preserves_non_secret_paths_domains_models_and_timezones_while_still_catching_misplaced_keys()
    {
        let env_text = concat!(
            "BACKUP_DIR=./data/backups\n",
            "ALLOWED_EMAIL_DOMAINS=example.com,corp.example.org\n",
            "SWEEP_MODEL=claude-sonnet-4-5-20250929\n",
            "#SWEEP_TIMEZONE=Australia/Sydney\n",
            "#OPENAI_BASE_URL=https://openrouter.ai/api/v1\n",
            "GOOGLE_CLIENT_SECRET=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\n",
            "M365_TENANT_ID=11112222-3333-4444-5555-666677778888\n",
            "MISPLACED_DIR=sk-proj-RealSecretAccidentallyInDirVar1234\n",
        );

        let (shadowed, _vault) = CanaryVault::from_env_str_for_test(env_text, TEST_SALT);
        assert_eq!(shadowed.len(), env_text.len());

        // Non-secret runtime config remains intact so apps boot normally inside `/work`
        assert!(shadowed.contains("BACKUP_DIR=./data/backups\n"));
        assert!(shadowed.contains("ALLOWED_EMAIL_DOMAINS=example.com,corp.example.org\n"));
        assert!(shadowed.contains("SWEEP_MODEL=claude-sonnet-4-5-20250929\n"));
        assert!(shadowed.contains("#SWEEP_TIMEZONE=Australia/Sydney\n"));
        assert!(shadowed.contains("#OPENAI_BASE_URL=https://openrouter.ai/api/v1\n"));

        // Real secrets, tenant/client IDs, AND misplaced SDK tokens in `_DIR` vars are shadowed!
        assert!(!shadowed.contains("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"));
        assert!(!shadowed.contains("11112222-3333-4444-5555-666677778888"));
        assert!(!shadowed.contains("RealSecretAccidentallyInDirVar1234"));
        assert!(shadowed.contains("MISPLACED_DIR=sk-proj-CNRY"));
    }
}
