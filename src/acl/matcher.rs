//! Deterministic `O(n * m)` POSIX `fnmatch`-compatible wildcard matcher (ReDoS-free).

/// Matches `text` against a POSIX glob `pattern` where `*` spans path separators `/`.
///
/// Supports:
/// - `*`: zero or more of any character (including `/`, matching PHP `fnmatch` without `FNM_PATHNAME`)
/// - `?`: any single character
/// - `[abc]`, `[a-z]`, `[!a-z]`, `[^a-z]`: character classes
/// - `\x`: literal escape for special glob characters
#[must_use]
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let tokens = compile_tokens(pattern);
    let chars: Vec<char> = text.chars().collect();

    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < chars.len() {
        if pi < tokens.len() {
            match &tokens[pi] {
                Token::Star => {
                    star_pi = Some(pi);
                    star_ti = ti;
                    pi += 1;
                    continue;
                }
                token if token_matches(token, chars[ti]) => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        }

        if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }

    while pi < tokens.len() && matches!(tokens[pi], Token::Star) {
        pi += 1;
    }

    pi == tokens.len()
}

/// Matches `text` against a POSIX glob `pattern` case-insensitively using Unicode lowercase folding.
///
/// Used on case-insensitive filesystems (for example Windows and macOS local disks) so mixed-case
/// path variants cannot bypass lowercase ACL deny/allow rules.
#[must_use]
pub fn wildcard_match_case_insensitive(pattern: &str, text: &str) -> bool {
    let lower_pattern = pattern.to_lowercase();
    let lower_text = text.to_lowercase();
    wildcard_match(&lower_pattern, &lower_text)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Star,
    AnyChar,
    Literal(char),
    Class {
        negated: bool,
        items: Vec<ClassItem>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClassItem {
    Single(char),
    Range(char, char),
}

fn token_matches(token: &Token, ch: char) -> bool {
    match token {
        Token::AnyChar => true,
        Token::Literal(expected) => *expected == ch,
        Token::Class { negated, items } => {
            let matched = items.iter().any(|item| match item {
                ClassItem::Single(c) => *c == ch,
                ClassItem::Range(start, end) => *start <= ch && ch <= *end,
            });
            if *negated { !matched } else { matched }
        }
        Token::Star => true,
    }
}

fn compile_tokens(pattern: &str) -> Vec<Token> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut i = 0usize;

    while i < chars.len() {
        match chars[i] {
            '*' => {
                if !matches!(tokens.last(), Some(Token::Star)) {
                    tokens.push(Token::Star);
                }
                i += 1;
            }
            '?' => {
                tokens.push(Token::AnyChar);
                i += 1;
            }
            '\\' => {
                if i + 1 < chars.len() {
                    tokens.push(Token::Literal(chars[i + 1]));
                    i += 2;
                } else {
                    tokens.push(Token::Literal('\\'));
                    i += 1;
                }
            }
            '[' => {
                if let Some((token, next_i)) = parse_class(&chars, i) {
                    tokens.push(token);
                    i = next_i;
                } else {
                    tokens.push(Token::Literal('['));
                    i += 1;
                }
            }
            other => {
                tokens.push(Token::Literal(other));
                i += 1;
            }
        }
    }

    tokens
}

fn parse_class(chars: &[char], start: usize) -> Option<(Token, usize)> {
    let mut i = start + 1;
    if i >= chars.len() {
        return None;
    }

    let negated = if chars[i] == '!' || chars[i] == '^' {
        i += 1;
        true
    } else {
        false
    };

    let mut items = Vec::new();
    let mut first = true;
    while i < chars.len() {
        let ch = chars[i];
        if ch == ']' && !first {
            return Some((Token::Class { negated, items }, i + 1));
        }
        first = false;

        let current = if ch == '\\' && i + 1 < chars.len() {
            i += 1;
            chars[i]
        } else {
            ch
        };

        if i + 2 < chars.len() && chars[i + 1] == '-' && chars[i + 2] != ']' {
            let end = chars[i + 2];
            if current <= end {
                items.push(ClassItem::Range(current, end));
            } else {
                items.push(ClassItem::Range(end, current));
            }
            i += 3;
        } else {
            items.push(ClassItem::Single(current));
            i += 1;
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::{wildcard_match, wildcard_match_case_insensitive};

    #[test]
    fn matches_posix_fnmatch_semantics() {
        assert!(wildcard_match("*", ""));
        assert!(wildcard_match("*", "docs/nested/report.pdf"));
        assert!(wildcard_match("docs/*", "docs/nested/report.pdf"));
        assert!(!wildcard_match("docs/*", "other/report.pdf"));
        assert!(wildcard_match("file-?.txt", "file-a.txt"));
        assert!(!wildcard_match("file-?.txt", "file-ab.txt"));
        assert!(wildcard_match("img-[0-9][0-9].png", "img-42.png"));
        assert!(!wildcard_match("img-[0-9][0-9].png", "img-a2.png"));
        assert!(wildcard_match("doc-[!0-9].txt", "doc-x.txt"));
        assert!(!wildcard_match("doc-[!0-9].txt", "doc-5.txt"));
        assert!(wildcard_match(r"literal-\*.txt", "literal-*.txt"));
        assert!(!wildcard_match(r"literal-\*.txt", "literal-abc.txt"));
    }

    #[test]
    fn matches_case_insensitively() {
        assert!(wildcard_match_case_insensitive(
            "secret/*",
            "SECRET/Key.TXT"
        ));
        assert!(wildcard_match_case_insensitive(
            "docs/Report-[A-Z].pdf",
            "DOCS/report-x.PDF"
        ));
        assert!(wildcard_match_case_insensitive("café/*", "CAFÉ/Résumé.txt"));
        assert!(!wildcard_match_case_insensitive("secret/*", "public/a.txt"));
    }

    #[test]
    fn worst_case_stars_finish_fast() {
        let pattern = "a*b*c*d*e*f*g*h*i*j*k*";
        let input = "a".repeat(256) + "x";
        assert!(!wildcard_match(pattern, &input));
    }
}
