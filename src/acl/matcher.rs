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
        let last_was_star = matches!(tokens.last(), Some(Token::Star));
        let (token, next_i) = next_pattern_token(&chars, i, last_was_star);
        if let Some(tok) = token {
            tokens.push(tok);
        }
        i = next_i;
    }

    tokens
}

fn next_pattern_token(chars: &[char], i: usize, last_was_star: bool) -> (Option<Token>, usize) {
    match chars[i] {
        '*' => {
            let tok = (!last_was_star).then_some(Token::Star);
            (tok, i + 1)
        }
        '?' => (Some(Token::AnyChar), i + 1),
        '\\' if i + 1 < chars.len() => (Some(Token::Literal(chars[i + 1])), i + 2),
        '\\' => (Some(Token::Literal('\\')), i + 1),
        '[' => match parse_class(chars, i) {
            Some((token, next_i)) => (Some(token), next_i),
            None => (Some(Token::Literal('[')), i + 1),
        },
        other => (Some(Token::Literal(other)), i + 1),
    }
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
#[path = "tests_matcher.rs"]
mod tests;
