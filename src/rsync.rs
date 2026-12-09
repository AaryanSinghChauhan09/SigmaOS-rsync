//! rsync model — `rsyncd.conf` daemon config, filter rules
//! (`.rsync-filter` / `--filter`), and module/path validation.

use std::collections::BTreeMap;

// ---------- rsyncd.conf ----------

/// One `[module]` section of rsyncd.conf.
#[derive(Debug, Clone, Default)]
pub struct Module {
    pub name: String,
    /// `path = /srv/share`.
    pub path: Option<String>,
    /// `comment`.
    pub comment: Option<String>,
    pub read_only: Option<bool>,
    pub write_only: Option<bool>,
    pub list: Option<bool>,
    pub use_chroot: Option<bool>,
    pub uid: Option<String>,
    pub gid: Option<String>,
    /// `hosts allow`/`hosts deny` CIDR lists.
    pub hosts_allow: Vec<String>,
    pub hosts_deny: Vec<String>,
    /// `auth users`/`secrets file`.
    pub auth_users: Option<bool>,
    pub secrets_file: Option<String>,
    pub max_connections: Option<u32>,
    pub timeout: Option<u32>,
    /// Extra unrecognized keys preserved.
    pub extra: BTreeMap<String, String>,
    pub line: usize,
}

/// Whole rsyncd.conf.
#[derive(Debug, Clone, Default)]
pub struct RsyncdConf {
    /// Global options before first `[module]`.
    pub globals: BTreeMap<String, String>,
    pub modules: Vec<Module>,
}

/// Parse rsyncd.conf. Format: `key = value` or `key value`, `#`/`;`
/// comments, `[module]` sections, `hosts allow = a b c` space lists.
pub fn parse_conf(text: &str) -> RsyncdConf {
    let mut conf = RsyncdConf::default();
    let mut cur: Option<usize> = None;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if let Some(end) = line.find(']') {
                let name = line[1..end].trim().to_string();
                conf.modules.push(Module {
                    name,
                    line: idx + 1,
                    ..Default::default()
                });
                cur = Some(conf.modules.len() - 1);
            }
            continue;
        }
        // key = value | key value
        let (key, val) = if let Some(eq) = line.find('=') {
            (
                line[..eq].trim().to_string(),
                line[eq + 1..].trim().to_string(),
            )
        } else {
            let mut it = line.splitn(2, char::is_whitespace);
            (
                it.next().unwrap_or("").to_string(),
                it.next().unwrap_or("").trim().to_string(),
            )
        };
        if key.is_empty() {
            continue;
        }
        if let Some(i) = cur {
            let m = &mut conf.modules[i];
            let k = key.to_lowercase();
            match k.as_str() {
                "path" => m.path = Some(val),
                "comment" => m.comment = Some(val),
                "read only" => m.read_only = Some(val == "yes" || val == "true"),
                "write only" => m.write_only = Some(val == "yes" || val == "true"),
                "list" => m.list = Some(val == "yes" || val == "true"),
                "use chroot" => m.use_chroot = Some(val == "yes" || val == "true"),
                "uid" => m.uid = Some(val),
                "gid" => m.gid = Some(val),
                "hosts allow" => {
                    m.hosts_allow = val.split_whitespace().map(str::to_string).collect()
                }
                "hosts deny" => m.hosts_deny = val.split_whitespace().map(str::to_string).collect(),
                "auth users" => m.auth_users = Some(val == "yes" || val == "true"),
                "secrets file" => m.secrets_file = Some(val),
                "max connections" => m.max_connections = val.parse().ok(),
                "timeout" => m.timeout = val.parse().ok(),
                _ => {
                    m.extra.insert(k, val);
                }
            }
        } else {
            conf.globals.insert(key.to_lowercase(), val);
        }
    }
    conf
}

// ---------- filter rules ----------

/// Merge-file direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Sender → receiver.
    Send,
    /// Receiver → sender.
    Receive,
    /// Both.
    Both,
}

/// A single filter rule from `.rsync-filter` / `--filter=`.
#[derive(Debug, Clone, PartialEq)]
pub struct FilterRule {
    /// `+` include / `-` exclude / `H` hide / `S` show / `P` protect / `R` risk / `C` clear / `m` merge / `dir-merge`.
    pub action: char,
    /// Pattern (may contain `*`, `?`, `**`, `[...]`, leading `/`, trailing `/`).
    pub pattern: String,
    /// Direction modifier.
    pub dir: Direction,
    /// Perishable flag `,` suffix / `p`.
    pub perishable: bool,
    /// `merge` file reference for `m`/`dir-merge`.
    pub merge_file: Option<String>,
    /// Modifiers (`s` sender-side, `r` receiver-side).
    pub modifiers: String,
}

impl FilterRule {
    /// Parse one filter rule token: `[dir-]merge,.rsync-filter` or
    /// `+ pattern`, `- /foo/`, `H *.o`, `dir-merge,- .rsync-filter`.
    pub fn parse(token: &str) -> Option<Self> {
        let token = token.trim();
        if token.is_empty() || token.starts_with('#') {
            return None;
        }
        // merge rules: [dir-]merge,<file>  or  dir-merge,- <file>
        let lower = token.to_ascii_lowercase();
        if lower.starts_with("dir-merge") || lower.starts_with("merge") {
            // format: dir-merge,- .rsync-filter → file after the comma
            let after_comma = token.split_once(',').map(|(_, r)| r.trim()).unwrap_or("");
            let file = after_comma
                .split_whitespace()
                .last()
                .unwrap_or("")
                .to_string();
            return Some(Self {
                action: if lower.starts_with("dir-") { 'D' } else { 'm' },
                pattern: String::new(),
                dir: Direction::Both,
                perishable: false,
                merge_file: if file.is_empty() { None } else { Some(file) },
                modifiers: String::new(),
            });
        }
        let mut chars = token.chars();
        let action = chars.next()?;
        if !matches!(action, '+' | '-' | 'H' | 'S' | 'P' | 'R' | 'C') {
            // `p`/`s`/`r`/`h` are modifiers prefixing the real action
            let mut it = token.chars().peekable();
            let mut mods = String::new();
            let mut act = '\0';
            while let Some(c) = it.peek().copied() {
                if matches!(c, 's' | 'r' | 'p' | 'h' | ',') {
                    mods.push(c);
                    it.next();
                } else {
                    act = c;
                    it.next();
                    break;
                }
            }
            if act == '\0' || !matches!(act, '+' | '-' | 'H' | 'S' | 'P' | 'R' | 'C') {
                return None;
            }
            let pattern = it.collect::<String>().trim().to_string();
            let dir = if mods.contains('s') {
                Direction::Send
            } else if mods.contains('r') {
                Direction::Receive
            } else {
                Direction::Both
            };
            return Some(Self {
                action: act,
                pattern,
                dir,
                perishable: mods.contains('p') || mods.contains(','),
                merge_file: None,
                modifiers: mods,
            });
        }
        let rest = chars.as_str().trim();
        // strip trailing perishable `,`
        let (pattern, perishable) = match rest.strip_suffix(',') {
            Some(p) => (p.to_string(), true),
            None => (rest.to_string(), false),
        };
        Some(Self {
            action,
            pattern,
            dir: Direction::Both,
            perishable,
            merge_file: None,
            modifiers: String::new(),
        })
    }

    /// Does this rule apply in the given direction?
    pub fn applies(&self, dir: Direction) -> bool {
        self.dir == Direction::Both || self.dir == dir
    }
}

/// Parse a whole `.rsync-filter` file (one rule per line, `#` comments).
pub fn parse_filter_file(text: &str) -> Vec<FilterRule> {
    text.lines().filter_map(FilterRule::parse).collect()
}

// ---------- pattern matching ----------

/// Match an rsync pattern against a relative path.
/// Supports `*` (no `/`), `**` (any incl `/`), `?`, `[...]`, leading `/`
/// (anchor to root), trailing `/` (dir-only).
pub fn match_pattern(pattern: &str, path: &str) -> bool {
    let _dir_only = pattern.ends_with('/'); // dir-ness enforced by decide()
    let pat = pattern.trim_matches('/');
    let anchored = pattern.starts_with('/');
    let p = pat;
    let mut t = path.trim_end_matches('/');
    if !anchored {
        // unanchored: match against each trailing component
        loop {
            if match_here(p, t) {
                return true;
            }
            match t.find('/') {
                Some(i) => t = &t[i + 1..],
                None => return false,
            }
        }
    }
    match_here(p, t)
}

fn match_here(pat: &str, text: &str) -> bool {
    // recursive glob with ** support
    fn m(p: &[u8], t: &[u8]) -> bool {
        if p.is_empty() {
            return t.is_empty();
        }
        match p[0] {
            b'*' => {
                if p.len() > 1 && p[1] == b'*' {
                    // ** matches any including /
                    let rest = &p[2..];
                    (0..=t.len()).any(|i| m(rest, &t[i..]))
                } else {
                    // * doesn't cross /
                    let rest = &p[1..];
                    for i in 0..=t.len() {
                        if t[..i].contains(&b'/') {
                            break;
                        }
                        if m(rest, &t[i..]) {
                            return true;
                        }
                    }
                    false
                }
            }
            b'?' => !t.is_empty() && t[0] != b'/' && m(&p[1..], &t[1..]),
            b'[' => {
                // char class [abc] [a-z] [!a]
                if t.is_empty() {
                    return false;
                }
                let mut i = 1;
                let neg = p.get(i) == Some(&b'!') || p.get(i) == Some(&b'^');
                if neg {
                    i += 1;
                }
                let mut matched = false;
                let mut first = true;
                while i < p.len() && (p[i] != b']' || first) {
                    first = false;
                    if i + 2 < p.len() && p[i + 1] == b'-' {
                        if p[i] <= t[0] && t[0] <= p[i + 2] {
                            matched = true;
                        }
                        i += 3;
                    } else {
                        if p[i] == t[0] {
                            matched = true;
                        }
                        i += 1;
                    }
                }
                if i >= p.len() {
                    return false; // unterminated class
                }
                (matched != neg) && m(&p[i + 1..], &t[1..])
            }
            b'\\' if p.len() > 1 => !t.is_empty() && p[1] == t[0] && m(&p[2..], &t[1..]),
            c => !t.is_empty() && c == t[0] && m(&p[1..], &t[1..]),
        }
    }
    m(pat.as_bytes(), text.as_bytes())
}

/// Decide include/exclude for a path given ordered rules (first match wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterDecision {
    Include,
    Exclude,
    Hide,
    Show,
    Undecided,
}

/// Evaluate rules in order for a path during transfer.
pub fn decide(rules: &[FilterRule], path: &str, is_dir: bool, dir: Direction) -> FilterDecision {
    let path_slash = if is_dir && !path.ends_with('/') {
        format!("{path}/")
    } else {
        path.to_string()
    };
    for r in rules {
        if !r.applies(dir) {
            continue;
        }
        if r.action == 'C' || r.action == 'm' || r.action == 'D' {
            continue;
        }
        // trailing / in pattern = dir-only
        let pat_dir_only = r.pattern.ends_with('/');
        if pat_dir_only && !is_dir {
            continue;
        }
        if match_pattern(&r.pattern, &path_slash) || match_pattern(&r.pattern, path) {
            return match r.action {
                '+' => FilterDecision::Include,
                '-' => FilterDecision::Exclude,
                'H' => FilterDecision::Hide,
                'S' => FilterDecision::Show,
                'P' => FilterDecision::Show, // protect ≈ show for receiver
                'R' => FilterDecision::Hide, // risk ≈ hide
                _ => FilterDecision::Undecided,
            };
        }
    }
    FilterDecision::Undecided
}

/// Validate a module definition.
#[derive(Debug, Clone, PartialEq)]
pub enum ModuleIssue {
    MissingPath { module: String },
    RelativePath { module: String, path: String },
    WriteWithoutAuth { module: String },
    ChrootWithUid { module: String },
    BadModuleName { name: String },
}

pub fn validate_module(m: &Module) -> Vec<ModuleIssue> {
    let mut issues = Vec::new();
    if !m
        .name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        issues.push(ModuleIssue::BadModuleName {
            name: m.name.clone(),
        });
    }
    match &m.path {
        None => issues.push(ModuleIssue::MissingPath {
            module: m.name.clone(),
        }),
        Some(p) if !p.starts_with('/') => issues.push(ModuleIssue::RelativePath {
            module: m.name.clone(),
            path: p.clone(),
        }),
        _ => {}
    }
    if m.write_only == Some(true) && m.auth_users != Some(true) {
        issues.push(ModuleIssue::WriteWithoutAuth {
            module: m.name.clone(),
        });
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "\
# global
max connections = 200
timeout = 300

[backup]
    path = /srv/backup
    comment = Nightly backups
    read only = yes
    hosts allow = 192.168.1.0/24 10.0.0.5
    hosts deny = *

[public]
path=/srv/public
list=yes
use chroot=yes
uid = nobody
gid = nogroup
";

    #[test]
    fn conf_parse() {
        let c = parse_conf(CONF);
        assert_eq!(
            c.globals.get("max connections").map(String::as_str),
            Some("200")
        );
        assert_eq!(c.modules.len(), 2);
        let b = &c.modules[0];
        assert_eq!(b.name, "backup");
        assert_eq!(b.path.as_deref(), Some("/srv/backup"));
        assert_eq!(b.read_only, Some(true));
        assert_eq!(b.hosts_allow.len(), 2);
        assert_eq!(b.hosts_deny, vec!["*".to_string()]);
        let p = &c.modules[1];
        assert_eq!(p.use_chroot, Some(true));
        assert_eq!(p.uid.as_deref(), Some("nobody"));
    }

    #[test]
    fn filter_parse() {
        let rules = parse_filter_file("# comment\n- *.o\n+ /src/important/\nH *.tmp,\nP /protected/\nsr,- sender_only\ndir-merge,- .rsync-filter\n");
        assert_eq!(rules.len(), 6);
        assert_eq!(rules[0].action, '-');
        assert_eq!(rules[0].pattern, "*.o");
        assert_eq!(rules[1].pattern, "/src/important/");
        assert!(rules[2].perishable);
        assert_eq!(rules[3].action, 'P');
        assert_eq!(rules[4].dir, Direction::Send);
        assert_eq!(rules[5].action, 'D');
        assert_eq!(rules[5].merge_file.as_deref(), Some(".rsync-filter"));
    }

    #[test]
    fn pattern_matching() {
        assert!(match_pattern("*.o", "foo/bar.o"));
        assert!(match_pattern("*.o", "foo.o"));
        assert!(!match_pattern("*.o", "foo/bar.c"));
        assert!(match_pattern("/src/*.c", "src/main.c"));
        assert!(!match_pattern("/src/*.c", "other/src/main.c"));
        assert!(match_pattern("**/test_*", "a/b/c/test_x"));
        assert!(match_pattern("file?.txt", "file1.txt"));
        assert!(match_pattern("[abc].txt", "b.txt"));
        assert!(!match_pattern("[abc].txt", "d.txt"));
        assert!(match_pattern("src/", "src/"));
        // unanchored: matches trailing components
        assert!(match_pattern("*.tmp", "deep/nested/x.tmp"));
    }

    #[test]
    fn decide_order() {
        // first match wins: anchored include before the *.o exclude
        let rules = parse_filter_file("+ /keep.o\n- *.o\n- build/\n");
        assert_eq!(
            decide(&rules, "foo.o", false, Direction::Both),
            FilterDecision::Exclude
        );
        assert_eq!(
            decide(&rules, "keep.o", false, Direction::Both),
            FilterDecision::Include
        );
        assert_eq!(
            decide(&rules, "build/", true, Direction::Both),
            FilterDecision::Exclude
        );
        assert_eq!(
            decide(&rules, "build/x.o", false, Direction::Both),
            FilterDecision::Exclude
        );
        // dir-only pattern shouldn't exclude files named build
        assert_eq!(
            decide(&rules, "build", false, Direction::Both),
            FilterDecision::Undecided
        );
    }

    #[test]
    fn module_validation() {
        let c = parse_conf(CONF);
        assert!(validate_module(&c.modules[0]).is_empty());
        let bad = Module {
            name: "bad mod".into(),
            path: Some("relative/path".into()),
            write_only: Some(true),
            auth_users: Some(false),
            ..Default::default()
        };
        let issues = validate_module(&bad);
        assert!(issues.contains(&ModuleIssue::BadModuleName {
            name: "bad mod".into()
        }));
        assert!(issues.contains(&ModuleIssue::RelativePath {
            module: "bad mod".into(),
            path: "relative/path".into()
        }));
        assert!(issues.contains(&ModuleIssue::WriteWithoutAuth {
            module: "bad mod".into()
        }));
    }
}
