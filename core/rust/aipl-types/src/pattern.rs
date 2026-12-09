//! Action, resource and capability patterns shared by the compiler, the authority layer
//! and the decision engine. `*` is the only metacharacter and stands for any run of characters.

/// Glob match. Linear time (two-pointer with single backtrack point): hostile patterns
/// cannot trigger exponential backtracking.
pub fn glob_match(pattern: &str, value: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == value;
    }
    let p: Vec<char> = pattern.chars().collect();
    let v: Vec<char> = value.chars().collect();
    let (mut pi, mut vi) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while vi < v.len() {
        if pi < p.len() && p[pi] != '*' && p[pi] == v[vi] {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = vi;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            vi = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Sound but conservative test that every string matched by `child` is matched by `parent`.
/// Exact for literal children. For glob children it accepts only `parent == child`, `*`, or a
/// `prefix*` parent whose prefix is extended by the child's literal prefix. Anything else is
/// refused, which can only reject a valid delegation, never accept an amplifying one.
pub fn pattern_covers(parent: &str, child: &str) -> bool {
    if parent == child || parent == "*" {
        return true;
    }
    if !child.contains('*') {
        return glob_match(parent, child);
    }
    if let Some(prefix) = parent.strip_suffix('*')
        && !prefix.contains('*')
    {
        let child_literal_prefix = child.split('*').next().unwrap_or_default();
        return child_literal_prefix.starts_with(prefix);
    }
    false
}

/// True when some pattern in `patterns` matches `value`.
pub fn any_match<S: AsRef<str>>(patterns: &[S], value: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| glob_match(pattern.as_ref(), value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matching_is_linear_and_exact() {
        assert!(glob_match("invoice.*", "invoice.read"));
        assert!(glob_match("*", ""));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(!glob_match("a*b*c", "aXXbYY"));
        assert!(!glob_match("invoice.read", "invoice.reads"));
        let hostile = "a*".repeat(50) + "b";
        assert!(!glob_match(&hostile, &"a".repeat(5000)));
    }

    #[test]
    fn pattern_cover_is_sound() {
        assert!(pattern_covers("invoice.*", "invoice.read"));
        assert!(pattern_covers("invoice.*", "invoice.r*"));
        assert!(!pattern_covers("invoice.read", "invoice.*"));
        assert!(!pattern_covers("invoice.*.read", "invoice.*"));
        assert!(!pattern_covers("invoice.*", "inv*"));
        assert!(pattern_covers("*", "anything*"));
    }
}
