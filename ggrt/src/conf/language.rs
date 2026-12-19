// Copyright 2026 bgpgg Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Generic lexer and root parser for the ggrt config language.
//!
//! ## Grammar (root level)
//!
//! ```text
//! root         = service*
//! service      = "service" NAME '{' body '}'
//! setting      = KEY VALUE NEWLINE
//! ```
//!
//! `#` starts a line comment. The parser is context-sensitive recursive descent:
//! each scope has its own parse function with keyword dispatch.
//!
//! ## Pipeline
//!
//! ```text
//! source text -> tokenize() -> Vec<Token> -> parse() -> Root (typed AST)
//! ```

use std::fmt;
use std::ops::Range;

use crate::conf::language_bgp::{self, BgpServiceBody};

/// Root of the parsed config file.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Root {
    pub items: Vec<Item<Service>>,
}

/// A `service <kind> { ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub enum Service {
    Bgp(BgpServiceBody),
}

/// What a line of a block holds: statements, `#` comments and the ends of
/// lines, in the order written.
#[derive(Debug, Clone, PartialEq)]
pub enum Item<T> {
    Stmt(T),
    Comment(String),
    Newline,
}

impl Root {
    /// The `service bgp` block.
    pub fn bgp(&self) -> Option<&BgpServiceBody> {
        stmts(&self.items).next().map(|service| match service {
            Service::Bgp(body) => body,
        })
    }

    /// The `service bgp` block, to change in place.
    pub fn bgp_mut(&mut self) -> Option<&mut BgpServiceBody> {
        stmts_mut(&mut self.items)
            .next()
            .map(|service| match service {
                Service::Bgp(body) => body,
            })
    }
}

impl fmt::Display for Service {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Service::Bgp(body) => write!(f, "{}", body),
        }
    }
}

impl fmt::Display for Root {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_items(f, &self.items, "", true)
    }
}

/// The statements of `items`.
pub fn stmts<T>(items: &[Item<T>]) -> impl Iterator<Item = &T> {
    items.iter().filter_map(|item| match item {
        Item::Stmt(stmt) => Some(stmt),
        _ => None,
    })
}

/// The statements of `items`, to change in place.
pub fn stmts_mut<T>(items: &mut [Item<T>]) -> impl Iterator<Item = &mut T> {
    items.iter_mut().filter_map(|item| match item {
        Item::Stmt(stmt) => Some(stmt),
        _ => None,
    })
}

/// Add `stmt` on a line of its own after the last line of `items`.
pub fn push_stmt<T>(items: &mut Vec<Item<T>>, stmt: T) {
    if items.is_empty() {
        items.push(Item::Newline);
    }
    push_newline(items);
    items.push(Item::Stmt(stmt));
    items.push(Item::Newline);
}

/// Add the block `stmt` after the last line of `items`, after a blank line.
pub fn push_block<T>(items: &mut Vec<Item<T>>, stmt: T) {
    let blank = matches!(
        items.as_slice(),
        [] | [Item::Newline] | [.., Item::Newline, Item::Newline]
    );
    if !blank {
        push_newline(items);
        items.push(Item::Newline);
    }
    push_stmt(items, stmt);
}

/// Replace the first statement that matches `same` with `stmt` and remove
/// the others, or add `stmt` on a line of its own if none matches.
pub fn set_stmt<T>(items: &mut Vec<Item<T>>, stmt: T, same: impl Fn(&T) -> bool) {
    let mut seen = false;
    remove_stmts(items, |slot| {
        let again = seen && same(slot);
        seen = seen || same(slot);
        again
    });
    if let Some(slot) = stmts_mut(items).find(|slot| same(slot)) {
        *slot = stmt;
        return;
    }
    push_stmt(items, stmt);
}

/// End the last line of `items`, if it has one.
fn push_newline<T>(items: &mut Vec<Item<T>>) {
    if !matches!(items.last(), None | Some(Item::Newline)) {
        items.push(Item::Newline);
    }
}

/// Remove the statements that match `remove`, each with the rest of its
/// line and the comment lines right above it, and the blank line before it
/// if another blank line or the end follows. Returns whether any matched.
pub fn remove_stmts<T>(items: &mut Vec<Item<T>>, mut remove: impl FnMut(&T) -> bool) -> bool {
    let mut removed = false;
    let mut idx = 0;
    while idx < items.len() {
        let Item::Stmt(stmt) = &items[idx] else {
            idx += 1;
            continue;
        };
        if !remove(stmt) {
            idx += 1;
            continue;
        }
        let mut end = idx + 1;
        while let Some(item) = items.get(end) {
            end += 1;
            if matches!(item, Item::Newline) {
                break;
            }
        }
        let mut start = idx;
        while start >= 2
            && matches!(items[start - 1], Item::Newline)
            && matches!(items[start - 2], Item::Comment(_))
            && (start == 2 || matches!(items[start - 3], Item::Newline))
        {
            start -= 2;
        }
        items.drain(start..end);
        let blank_before = start >= 2
            && matches!(items[start - 1], Item::Newline)
            && matches!(items[start - 2], Item::Newline);
        let blank_after = matches!(items.get(start), None | Some(Item::Newline));
        if blank_before && blank_after {
            start -= 1;
            items.remove(start);
        }
        idx = start;
        removed = true;
    }
    removed
}

/// A list of statements, each on a line of its own.
pub fn lines<T>(stmts: impl IntoIterator<Item = T>) -> Vec<Item<T>> {
    let mut items = Vec::new();
    for stmt in stmts {
        push_stmt(&mut items, stmt);
    }
    items
}

/// Write `items`, indenting each line that starts with a statement or a
/// comment by `indent`. `line_start` says whether the first item starts a
/// line.
fn write_items<T: fmt::Display>(
    f: &mut fmt::Formatter<'_>,
    items: &[Item<T>],
    indent: &str,
    mut line_start: bool,
) -> fmt::Result {
    for item in items {
        match item {
            Item::Newline => {
                writeln!(f)?;
                line_start = true;
                continue;
            }
            _ if line_start => write!(f, "{}", indent)?,
            _ => write!(f, " ")?,
        }
        match item {
            Item::Comment(text) => write!(f, "{}", text)?,
            Item::Stmt(stmt) => {
                let text = stmt.to_string();
                for (idx, text_line) in text.split('\n').enumerate() {
                    if idx > 0 {
                        writeln!(f)?;
                        if !text_line.is_empty() {
                            write!(f, "{}", indent)?;
                        }
                    }
                    write!(f, "{}", text_line)?;
                }
            }
            Item::Newline => {}
        }
        line_start = false;
    }
    Ok(())
}

/// Write `<header> { <items> }`.
pub(crate) fn write_block<T: fmt::Display>(
    f: &mut fmt::Formatter<'_>,
    header: &str,
    items: &[Item<T>],
) -> fmt::Result {
    if items.is_empty() {
        return write!(f, "{} {{}}", header);
    }
    write!(f, "{} {{", header)?;
    write_items(f, items, "  ", false)?;
    match items.last() {
        Some(Item::Newline) => write!(f, "}}"),
        _ => write!(f, " }}"),
    }
}

/// Parse the items of a block up to and including its closing brace.
/// `stmt` gets each statement's keyword and parses the rest of it.
pub(crate) fn parse_items<T>(
    tokens: &[Token],
    pos: &mut usize,
    block: &str,
    mut stmt: impl FnMut(&str, usize, &[Token], &mut usize) -> Result<T, ParseError>,
) -> Result<Vec<Item<T>>, ParseError> {
    let mut items = Vec::new();
    loop {
        match tokens.get(*pos) {
            None => {
                return Err(parse_err(
                    current_line(tokens, *pos),
                    "unexpected end of input, expected '}'",
                ))
            }
            Some(token) => match &token.kind {
                TokenKind::CloseBrace => break,
                TokenKind::OpenBrace => {
                    return Err(parse_err(
                        token.line,
                        format!("unexpected '{{' inside {}", block),
                    ))
                }
                TokenKind::Newline => {
                    items.push(Item::Newline);
                    *pos += 1;
                }
                TokenKind::Comment(text) => {
                    items.push(Item::Comment(text.clone()));
                    *pos += 1;
                }
                TokenKind::Word(_) => {
                    let (key, line) = expect_word(tokens, pos)?;
                    items.push(Item::Stmt(stmt(&key, line, tokens, pos)?));
                }
            },
        }
    }
    expect_close_brace(tokens, pos)?;
    Ok(items)
}

/// Parse error with line number and description.
#[derive(Debug, Clone, PartialEq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ParseError {}

pub(crate) fn parse_err(line: usize, message: impl Into<String>) -> ParseError {
    ParseError {
        line,
        message: message.into(),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Token {
    pub(crate) kind: TokenKind,
    pub(crate) line: usize,
    /// Byte range in the source text.
    pub(crate) span: Range<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TokenKind {
    Word(String),
    OpenBrace,
    CloseBrace,
    Newline,
    Comment(String),
}

pub(crate) const CHAR_OPENING_BRACE: char = '{';
pub(crate) const CHAR_CLOSING_BRACE: char = '}';
pub(crate) const CHAR_COMMENT: char = '#';

/// Lexer. Produces a token stream from source text. A `#` inside
/// double-quoted strings doesn't start a comment. Rejects what can't be
/// printed back: an unterminated quote, `"` inside a word, and control
/// characters other than whitespace.
pub(crate) fn tokenize(input: &str) -> Result<Vec<Token>, ParseError> {
    let mut tokens = Vec::new();
    let mut line_start = 0;

    for (line_idx, raw) in input.split_inclusive('\n').enumerate() {
        let line_num = line_idx + 1;
        let raw_line = match raw.strip_suffix('\n') {
            Some(line) => line.strip_suffix('\r').unwrap_or(line),
            None => raw,
        };
        let (line, comment) = split_comment(raw_line);
        if line.contains(|ch: char| ch.is_control() && !ch.is_whitespace()) {
            return Err(parse_err(line_num, "control character in config"));
        }
        let push = |tokens: &mut Vec<Token>, kind: TokenKind, start: usize, end: usize| {
            tokens.push(Token {
                kind,
                line: line_num,
                span: line_start + start..line_start + end,
            });
        };

        let mut chars = line.char_indices().peekable();
        while let Some(&(start, ch)) = chars.peek() {
            if ch.is_whitespace() {
                chars.next();
                continue;
            }
            if ch == CHAR_OPENING_BRACE {
                chars.next();
                push(&mut tokens, TokenKind::OpenBrace, start, start + 1);
            } else if ch == CHAR_CLOSING_BRACE {
                chars.next();
                push(&mut tokens, TokenKind::CloseBrace, start, start + 1);
            } else if ch == '"' {
                // Quoted string: consume until the matching `"` on the same line.
                chars.next();
                let mut word = String::new();
                let mut end = None;
                for (idx, c) in chars.by_ref() {
                    if c == '"' {
                        end = Some(idx + 1);
                        break;
                    }
                    word.push(c);
                }
                let Some(end) = end else {
                    return Err(parse_err(line_num, "unterminated quoted string"));
                };
                push(&mut tokens, TokenKind::Word(word), start, end);
            } else {
                let mut word = String::new();
                let mut end = line.len();
                while let Some(&(idx, c)) = chars.peek() {
                    if c.is_whitespace() || c == CHAR_OPENING_BRACE || c == CHAR_CLOSING_BRACE {
                        end = idx;
                        break;
                    }
                    if c == '"' {
                        return Err(parse_err(line_num, "'\"' inside a word"));
                    }
                    word.push(c);
                    chars.next();
                }
                push(&mut tokens, TokenKind::Word(word), start, end);
            }
        }

        if let Some(comment) = comment {
            let start = line.len();
            push(
                &mut tokens,
                TokenKind::Comment(comment.to_string()),
                start,
                start + comment.len(),
            );
        }
        if raw.ends_with('\n') {
            push(&mut tokens, TokenKind::Newline, raw_line.len(), raw.len());
        }
        line_start += raw.len();
    }

    Ok(tokens)
}

/// Split a line into its code and its `#` comment, outside quotes.
fn split_comment(line: &str) -> (&str, Option<&str>) {
    let mut in_quote = false;
    for (i, ch) in line.char_indices() {
        if ch == '"' {
            in_quote = !in_quote;
        } else if ch == CHAR_COMMENT && !in_quote {
            return (&line[..i], Some(line[i..].trim_end()));
        }
    }
    (line, None)
}

pub(crate) fn current_line(tokens: &[Token], pos: usize) -> usize {
    if pos < tokens.len() {
        tokens[pos].line
    } else {
        tokens.last().map(|t| t.line).unwrap_or(0)
    }
}

pub(crate) fn peek_kind(tokens: &[Token], pos: usize) -> Option<&TokenKind> {
    tokens.get(pos).map(|tok| &tok.kind)
}

/// Consume one Word token, returning (word, line). Error on any other kind or EOF.
pub(crate) fn expect_word(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<(String, usize), ParseError> {
    match tokens.get(*pos) {
        Some(tok) => match &tok.kind {
            TokenKind::Word(word) => {
                let out = (word.clone(), tok.line);
                *pos += 1;
                Ok(out)
            }
            TokenKind::OpenBrace => Err(parse_err(tok.line, "expected word, got '{'")),
            TokenKind::CloseBrace => Err(parse_err(tok.line, "expected word, got '}'")),
            TokenKind::Newline | TokenKind::Comment(_) => {
                Err(parse_err(tok.line, "expected word, got end of line"))
            }
        },
        None => Err(parse_err(
            current_line(tokens, *pos),
            "unexpected end of input",
        )),
    }
}

/// If the next token is a Word, consume and return it. Otherwise leave pos unchanged.
pub(crate) fn take_word(tokens: &[Token], pos: &mut usize) -> Option<String> {
    match tokens.get(*pos) {
        Some(Token {
            kind: TokenKind::Word(word),
            ..
        }) => {
            let out = word.clone();
            *pos += 1;
            Some(out)
        }
        _ => None,
    }
}

/// Consume `{`. Caller is responsible for any leading newline skipping.
pub(crate) fn expect_open_brace(tokens: &[Token], pos: &mut usize) -> Result<(), ParseError> {
    match tokens.get(*pos) {
        Some(Token {
            kind: TokenKind::OpenBrace,
            ..
        }) => {
            *pos += 1;
            Ok(())
        }
        Some(tok) => Err(parse_err(tok.line, "expected '{'")),
        None => Err(parse_err(
            current_line(tokens, *pos),
            "unexpected end of input, expected '{'",
        )),
    }
}

/// Consume `}`.
pub(crate) fn expect_close_brace(tokens: &[Token], pos: &mut usize) -> Result<(), ParseError> {
    match tokens.get(*pos) {
        Some(Token {
            kind: TokenKind::CloseBrace,
            ..
        }) => {
            *pos += 1;
            Ok(())
        }
        Some(tok) => Err(parse_err(tok.line, "expected '}'")),
        None => Err(parse_err(
            current_line(tokens, *pos),
            "unexpected end of input, expected '}'",
        )),
    }
}

/// Check that a statement ends here: at the end of its line, a comment or
/// a `}`. Any other token is a trailing-token error.
pub(crate) fn finish_statement(tokens: &[Token], pos: &mut usize) -> Result<(), ParseError> {
    match tokens.get(*pos) {
        None => Ok(()),
        Some(tok) => match &tok.kind {
            TokenKind::Newline | TokenKind::Comment(_) | TokenKind::CloseBrace => Ok(()),
            TokenKind::Word(word) => Err(parse_err(
                tok.line,
                format!("unexpected trailing token '{}'", word),
            )),
            TokenKind::OpenBrace => Err(parse_err(tok.line, "unexpected '{'")),
        },
    }
}

pub(crate) fn skip_newlines(tokens: &[Token], pos: &mut usize) {
    while let Some(Token {
        kind: TokenKind::Newline,
        ..
    }) = tokens.get(*pos)
    {
        *pos += 1;
    }
}

/// A top-level `<header> { ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    /// Words before the opening brace, e.g. `["service", "bgp"]`.
    pub header: Vec<String>,
    /// Byte range from the first header word to the closing brace.
    pub span: Range<usize>,
}

/// The top-level blocks of `input`. Bodies are not parsed, only their
/// braces checked.
pub fn blocks(input: &str) -> Result<Vec<Block>, ParseError> {
    let tokens = tokenize(input)?;
    let mut blocks = Vec::new();
    let mut depth = 0usize;
    let mut header: Vec<&Token> = Vec::new();
    let mut open: Option<(Vec<String>, usize)> = None;
    for token in &tokens {
        match &token.kind {
            TokenKind::Word(_) if depth == 0 => header.push(token),
            TokenKind::Newline if depth == 0 => header.clear(),
            TokenKind::OpenBrace => {
                if depth == 0 {
                    let start = header
                        .first()
                        .map_or(token.span.start, |first| first.span.start);
                    let words = header
                        .drain(..)
                        .filter_map(|header_token| match &header_token.kind {
                            TokenKind::Word(word) => Some(word.clone()),
                            _ => None,
                        })
                        .collect();
                    open = Some((words, start));
                }
                depth += 1;
            }
            TokenKind::CloseBrace => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| parse_err(token.line, "unexpected '}'"))?;
                if depth == 0 {
                    if let Some((header, start)) = open.take() {
                        blocks.push(Block {
                            header,
                            span: start..token.span.end,
                        });
                    }
                }
            }
            TokenKind::Word(_) | TokenKind::Newline | TokenKind::Comment(_) => {}
        }
    }
    if depth != 0 {
        return Err(parse_err(
            current_line(&tokens, tokens.len()),
            "unclosed '{'",
        ));
    }
    Ok(blocks)
}

/// Parse ggrt config text into a typed AST.
pub fn parse(input: &str) -> Result<Root, ParseError> {
    let tokens = tokenize(input)?;
    let mut pos = 0;
    parse_root(&tokens, &mut pos)
}

fn parse_root(tokens: &[Token], pos: &mut usize) -> Result<Root, ParseError> {
    let mut root = Root::default();
    while let Some(token) = tokens.get(*pos) {
        match &token.kind {
            TokenKind::Newline => {
                root.items.push(Item::Newline);
                *pos += 1;
                continue;
            }
            TokenKind::Comment(text) => {
                root.items.push(Item::Comment(text.clone()));
                *pos += 1;
                continue;
            }
            TokenKind::OpenBrace => return Err(parse_err(token.line, "unexpected '{'")),
            TokenKind::CloseBrace => return Err(parse_err(token.line, "unexpected '}'")),
            TokenKind::Word(_) => {}
        }
        let (kw, line) = expect_word(tokens, pos)?;
        if kw != "service" {
            return Err(parse_err(line, format!("unknown top-level block '{}'", kw)));
        }
        let name = match peek_kind(tokens, *pos) {
            Some(TokenKind::Word(_)) => expect_word(tokens, pos)?.0,
            _ => return Err(parse_err(line, "service requires a name")),
        };
        skip_newlines(tokens, pos);
        expect_open_brace(tokens, pos)?;
        match name.as_str() {
            "bgp" => {
                let body = language_bgp::parse_bgp_body(tokens, pos)?;
                root.items.push(Item::Stmt(Service::Bgp(body)));
            }
            other => {
                return Err(parse_err(line, format!("unknown service '{}'", other)));
            }
        }
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::language_bgp::{BgpLsBlock, BgpLsStmt, BodyStmt, Setting};

    #[test]
    fn test_parse_empty() {
        for input in ["", "  \n\n  ", "# just comments\n# nothing else"] {
            let root = parse(input).unwrap();
            assert!(root.bgp().is_none(), "for {:?}", input);
            assert_eq!(root.to_string(), input.replace("  ", ""), "for {:?}", input);
        }
    }

    #[test]
    fn test_parse_unknown_service_errors() {
        let err = parse("service ospf { router-id 1.1.1.1 }").unwrap_err();
        assert!(err.message.contains("unknown service 'ospf'"));
    }

    #[test]
    fn test_parse_inline_block() {
        let input = "service bgp { asn 65001\nrouter-id 1.1.1.1 }";
        let root = parse(input).unwrap();
        let settings: Vec<&Setting> = root.bgp().unwrap().settings().collect();
        assert_eq!(settings[0], &Setting::Asn(65001));
    }

    #[test]
    fn test_print_keeps_comments_and_order() {
        let cases = [
            // Lines in any order, comments and blank lines.
            "# top\n\nservice bgp {\n  router-id 1.1.1.1 # id\n\n\n  # our AS\n  asn 1\n}\n",
            // Comments after `{` and `}`, and at the end of a block.
            "service bgp { # bgp\n  asn 1\n  router-id 1.1.1.1\n  peer p1 {\n    addr 10.0.0.1\n    # last\n  } # p1\n}\n",
            // Statements on the line of the brace.
            "service bgp { asn 1\n  router-id 1.1.1.1 }",
            // Nested blocks.
            "service bgp {\n  asn 1\n  router-id 1.1.1.1\n  policy p {\n    # first\n    statement s {\n      match prefix-set x # x\n      accept\n    }\n  }\n}\n",
        ];
        for input in cases {
            let root = parse(input).unwrap();
            assert_eq!(root.to_string(), input);
        }
    }

    #[test]
    fn test_remove_leaves_one_blank_line() {
        let head = "service bgp {\n  asn 1\n  router-id 1.1.1.1\n";
        let p1 = "\n  # upstream\n  peer p1 {\n    addr 10.0.0.1\n  }\n";
        let p2 = "\n  peer p2 {\n    addr 10.0.0.2\n  }\n";
        let cases = [
            // Between two blocks.
            (format!("{head}{p1}{p2}}}"), format!("{head}{p2}}}")),
            // Last in the block.
            (format!("{head}{p2}{p1}}}"), format!("{head}{p2}}}")),
            // The only block.
            (format!("{head}{p1}}}"), format!("{head}}}")),
        ];
        for (input, want) in cases {
            let mut body = parse(&input).unwrap().bgp().unwrap().clone();
            remove_stmts(
                &mut body.items,
                |stmt| matches!(stmt, BodyStmt::Peer(peer) if peer.name == "p1"),
            );
            assert_eq!(body.to_string(), want, "input: {input}");
        }
    }

    #[test]
    fn test_edit_items() {
        let parse_body = |text: &str| parse(text).unwrap().bgp().unwrap().clone();
        let input = "service bgp {\n  # our AS\n  asn 1 # public\n  router-id 1.1.1.1\n}";
        type Edit = fn(&mut BgpServiceBody);
        let cases: [(Edit, &str); 4] = [
            // Set in place: the comments stay.
            (
                |body| {
                    set_stmt(&mut body.items, BodyStmt::Setting(Setting::Asn(2)), |stmt| {
                        matches!(stmt, BodyStmt::Setting(Setting::Asn(_)))
                    })
                },
                "service bgp {\n  # our AS\n  asn 2 # public\n  router-id 1.1.1.1\n}",
            ),
            // Remove: the line and the comment above it go.
            (
                |body| {
                    remove_stmts(&mut body.items, |stmt| {
                        matches!(stmt, BodyStmt::Setting(Setting::Asn(_)))
                    });
                },
                "service bgp {\n  router-id 1.1.1.1\n}",
            ),
            // A new line goes last.
            (
                |body| push_stmt(&mut body.items, BodyStmt::Setting(Setting::HoldTime(30))),
                "service bgp {\n  # our AS\n  asn 1 # public\n  router-id 1.1.1.1\n  hold-time 30\n}",
            ),
            // A new block goes last, after a blank line.
            (
                |body| {
                    let bgp_ls = BgpLsBlock {
                        items: lines([BgpLsStmt::InstanceId(5)]),
                    };
                    push_block(&mut body.items, BodyStmt::BgpLs(bgp_ls))
                },
                "service bgp {\n  # our AS\n  asn 1 # public\n  router-id 1.1.1.1\n\n  bgp-ls {\n    instance-id 5\n  }\n}",
            ),
        ];
        for (edit, want) in cases {
            let mut body = parse_body(input);
            edit(&mut body);
            assert_eq!(body.to_string(), want);
        }
    }

    #[test]
    fn test_tokenize_quoted_strings() {
        let cases = [
            // Single quoted token preserves whitespace inside.
            ("sys-descr \"my router\"", vec!["sys-descr", "my router"]),
            // Empty quoted string yields an empty Word token.
            ("sys-name \"\"", vec!["sys-name", ""]),
            // `#` inside quotes is not a comment.
            ("sys-descr \"a#b\"", vec!["sys-descr", "a#b"]),
            // Quoted token can sit next to braces without a separator.
            ("name \"x y\"{}", vec!["name", "x y"]),
            // A `"` in a comment is fine.
            ("name x # say \"hi", vec!["name", "x"]),
        ];
        for (input, expected) in cases {
            let words: Vec<String> = tokenize(input)
                .unwrap()
                .into_iter()
                .filter_map(|t| match t.kind {
                    TokenKind::Word(w) => Some(w),
                    _ => None,
                })
                .collect();
            assert_eq!(words, expected, "for {:?}", input);
        }
    }

    #[test]
    fn test_parse_comments() {
        let input = "\
# Top-level comment
service bgp {
  asn 65001  # inline comment
  # full line comment
  router-id 1.1.1.1
}";
        let root = parse(input).unwrap();
        let settings: Vec<&Setting> = root.bgp().unwrap().settings().collect();
        assert_eq!(
            settings,
            [
                &Setting::Asn(65001),
                &Setting::RouterId("1.1.1.1".parse().unwrap())
            ]
        );
        // Comments, blank lines and the order of lines are part of the AST.
        assert_eq!(root.to_string(), input.replace("65001  #", "65001 #"));
    }

    #[test]
    fn test_parse_errors() {
        let cases = vec![
            ("service bgp {", "unexpected end of input"),
            ("}", "unexpected '}'"),
            ("{", "unexpected '{'"),
            ("service {", "service requires a name"),
            ("hostname router01", "unknown top-level block 'hostname'"),
        ];

        for (input, expected_msg) in cases {
            let err = parse(input).unwrap_err();
            assert!(
                err.message.contains(expected_msg),
                "for {:?}: expected {:?} in {:?}",
                input,
                expected_msg,
                err.message
            );
        }
    }

    #[test]
    fn test_blocks() {
        let input =
            "# top\nservice ospf {\n  area 0 { }\n}\nservice bgp {\n  # }\n  descr \"a { b\"\n}\n";
        let got = blocks(input).unwrap();
        let headers: Vec<Vec<String>> = got.iter().map(|b| b.header.clone()).collect();
        assert_eq!(
            headers,
            vec![vec!["service", "ospf"], vec!["service", "bgp"]]
        );
        assert_eq!(
            &input[got[0].span.clone()],
            "service ospf {\n  area 0 { }\n}"
        );
        assert_eq!(
            &input[got[1].span.clone()],
            "service bgp {\n  # }\n  descr \"a { b\"\n}"
        );

        for input in ["service bgp {\n", "}\n", "service bgp {\n}\n}"] {
            assert!(blocks(input).is_err(), "{:?}", input);
        }
    }

    #[test]
    fn test_peek_kind() {
        let tokens = tokenize("foo { }").unwrap();
        assert!(matches!(peek_kind(&tokens, 0), Some(TokenKind::Word(w)) if w == "foo"));
        assert!(matches!(peek_kind(&tokens, 1), Some(TokenKind::OpenBrace)));
        assert!(matches!(peek_kind(&tokens, 2), Some(TokenKind::CloseBrace)));
        assert_eq!(peek_kind(&tokens, 3), None);
    }

    #[test]
    fn test_expect_word() {
        let tokens = tokenize("foo").unwrap();
        let mut pos = 0;
        let (word, line) = expect_word(&tokens, &mut pos).unwrap();
        assert_eq!(word, "foo");
        assert_eq!(line, 1);
        assert_eq!(pos, 1, "should advance past consumed word");

        for input in &["{", "}", "", "\n"] {
            let tokens = tokenize(input).unwrap();
            let mut pos = 0;
            assert!(
                expect_word(&tokens, &mut pos).is_err(),
                "expected error for {:?}",
                input
            );
            assert_eq!(pos, 0, "pos must not advance on error for {:?}", input);
        }
    }

    #[test]
    fn test_take_word() {
        let tokens = tokenize("foo").unwrap();
        let mut pos = 0;
        assert_eq!(take_word(&tokens, &mut pos), Some("foo".to_string()));
        assert_eq!(pos, 1);

        for input in &["{", "}", "", "\n"] {
            let tokens = tokenize(input).unwrap();
            let mut pos = 0;
            assert_eq!(
                take_word(&tokens, &mut pos),
                None,
                "expected None for {:?}",
                input
            );
            assert_eq!(pos, 0, "pos must not advance for {:?}", input);
        }
    }

    #[test]
    fn test_skip_newlines() {
        let tokens = tokenize("\n\n\n").unwrap();
        let mut pos = 0;
        skip_newlines(&tokens, &mut pos);
        assert_eq!(pos, 3);

        let tokens = tokenize("\n\nfoo").unwrap();
        let mut pos = 0;
        skip_newlines(&tokens, &mut pos);
        assert_eq!(pos, 2, "should stop at first non-newline");

        let tokens = tokenize("foo").unwrap();
        let mut pos = 0;
        skip_newlines(&tokens, &mut pos);
        assert_eq!(pos, 0, "no-op when no newlines");

        let tokens: Vec<Token> = vec![];
        let mut pos = 0;
        skip_newlines(&tokens, &mut pos);
        assert_eq!(pos, 0, "no-op on empty input");
    }

    #[test]
    fn test_expect_open_brace() {
        let tokens = tokenize("{").unwrap();
        let mut pos = 0;
        expect_open_brace(&tokens, &mut pos).unwrap();
        assert_eq!(pos, 1);

        // Pure expect: does NOT skip leading newlines.
        let tokens = tokenize("\n{").unwrap();
        let mut pos = 0;
        assert!(expect_open_brace(&tokens, &mut pos).is_err());
        assert_eq!(pos, 0);

        for input in &["}", "foo", ""] {
            let tokens = tokenize(input).unwrap();
            let mut pos = 0;
            assert!(expect_open_brace(&tokens, &mut pos).is_err());
            assert_eq!(pos, 0);
        }
    }

    #[test]
    fn test_expect_close_brace() {
        let tokens = tokenize("}").unwrap();
        let mut pos = 0;
        expect_close_brace(&tokens, &mut pos).unwrap();
        assert_eq!(pos, 1);

        for input in &["{", "foo", "", "\n"] {
            let tokens = tokenize(input).unwrap();
            let mut pos = 0;
            assert!(expect_close_brace(&tokens, &mut pos).is_err());
            assert_eq!(pos, 0);
        }
    }

    #[test]
    fn test_finish_statement() {
        let tokens = tokenize("\n").unwrap();
        let mut pos = 0;
        finish_statement(&tokens, &mut pos).unwrap();
        assert_eq!(pos, 0, "newline not consumed, the block keeps it");

        let tokens = tokenize("}").unwrap();
        let mut pos = 0;
        finish_statement(&tokens, &mut pos).unwrap();
        assert_eq!(pos, 0, "close-brace not consumed — parent handles");

        let tokens: Vec<Token> = vec![];
        let mut pos = 0;
        finish_statement(&tokens, &mut pos).unwrap();
        assert_eq!(pos, 0, "EOF ok");

        let tokens = tokenize("trailing").unwrap();
        let mut pos = 0;
        let err = finish_statement(&tokens, &mut pos).unwrap_err();
        assert!(err.message.contains("unexpected trailing token 'trailing'"));
        assert_eq!(pos, 0);

        let tokens = tokenize("{").unwrap();
        let mut pos = 0;
        let err = finish_statement(&tokens, &mut pos).unwrap_err();
        assert!(err.message.contains("unexpected '{'"));
        assert_eq!(pos, 0);
    }
}
