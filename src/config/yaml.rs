//! Pure-Rust bounded YAML subset parser (`YAML -> serde_json::Value`) for `.oms/secrets.yml`.
//!
//! Never echoes raw YAML line contents in error messages so malformed lines containing secrets
//! cannot leak into logs or user diagnostics (`CS-54`, `R19`).

use std::{
    iter::{Copied, Enumerate, Peekable},
    slice,
};

use serde_json::{Map, Number, Value};

use crate::error::SecretsError;

/// Maximum nesting depth of YAML mappings and sequences (`CS-37`).
const MAX_YAML_DEPTH: usize = 64;

/// Maximum number of non-empty YAML lines accepted in a single `.oms/secrets.yml` file (`CS-37`).
const MAX_YAML_LINES: usize = 4_096;

#[derive(Debug, Clone)]
struct YamlLine {
    line_no: usize,
    indent: usize,
    content: String,
}

/// Parse an indentation-structured and/or flow YAML document into a [`serde_json::Value`].
pub(super) fn parse_yaml_to_json(yaml_src: &str) -> Result<Value, SecretsError> {
    let src = yaml_src.strip_prefix('\u{feff}').unwrap_or(yaml_src);
    let normalized = src.replace("\r\n", "\n").replace('\r', "\n");

    let mut lines: Vec<YamlLine> = Vec::new();
    for (line_no, raw_line) in (1_usize..).zip(normalized.split('\n')) {
        let without_comment = strip_yaml_comment(raw_line);
        if without_comment.trim().is_empty() {
            continue;
        }
        let trimmed_left = without_comment.trim_start_matches(' ');
        if trimmed_left.starts_with('\t') {
            return Err(SecretsError::InvalidConfig {
                reason: format!("YAML tab indentation is not permitted at line {line_no}"),
            });
        }
        let indent = without_comment.len().saturating_sub(trimmed_left.len());
        let content = trimmed_left.trim_end();
        if indent == 0 && (content == "---" || content == "...") {
            continue;
        }
        if lines.len() >= MAX_YAML_LINES {
            return Err(SecretsError::LimitExceeded {
                resource: "yaml_lines",
                limit: MAX_YAML_LINES,
            });
        }
        lines.push(YamlLine {
            line_no,
            indent,
            content: content.to_owned(),
        });
    }

    let Some(first_line) = lines.first() else {
        return Ok(Value::Object(Map::new()));
    };

    let mut position = 0_usize;
    let first_indent = first_line.indent;
    let root = parse_block(&lines, &mut position, first_indent, 0)?;
    if let Some(trailing) = lines.get(position) {
        return Err(SecretsError::InvalidConfig {
            reason: format!(
                "unexpected trailing YAML content at line {}",
                trailing.line_no
            ),
        });
    }
    Ok(root)
}

struct Unquoted<'src> {
    bytes: Peekable<Enumerate<Copied<slice::Iter<'src, u8>>>>,
    previous: Option<u8>,
    at_value_start: bool,
    open_quote: Option<u8>,
}

impl<'src> Unquoted<'src> {
    fn new(text: &'src str) -> Self {
        Self {
            bytes: text.as_bytes().iter().copied().enumerate().peekable(),
            previous: None,
            at_value_start: true,
            open_quote: None,
        }
    }

    fn next_is(&mut self, wanted: u8) -> bool {
        self.bytes.next_if(|&(_, byte)| byte == wanted).is_some()
    }
}

impl Iterator for Unquoted<'_> {
    type Item = (usize, u8);

    fn next(&mut self) -> Option<(usize, u8)> {
        loop {
            let (index, byte) = self.bytes.next()?;
            let open_quote = self.open_quote;
            match open_quote {
                Some(b'"') if byte == b'\\' => {
                    let _ = self.bytes.next();
                }
                Some(quote) if byte == quote && (quote == b'"' || !self.next_is(quote)) => {
                    self.open_quote = None;
                    self.previous = Some(byte);
                    self.at_value_start = false;
                }
                Some(_) => {}
                None if self.at_value_start && matches!(byte, b'"' | b'\'') => {
                    self.open_quote = Some(byte);
                }
                None => {
                    self.at_value_start = match byte {
                        b'[' | b'{' | b',' => true,
                        b' ' | b'\t' => self.at_value_start || self.previous == Some(b':'),
                        b'-' => self.at_value_start && matches!(self.bytes.peek(), Some((_, b' '))),
                        _ => false,
                    };
                    self.previous = Some(byte);
                    return Some((index, byte));
                }
            }
        }
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut after_space = true;
    let mut next_index = 0_usize;
    for (index, byte) in Unquoted::new(line) {
        if byte == b'#' && after_space && index == next_index {
            return line.get(..index).unwrap_or(line).trim_end();
        }
        after_space = matches!(byte, b' ' | b'\t');
        next_index = index.saturating_add(1);
    }
    line
}

fn is_sequence_line(content: &str) -> bool {
    content == "-" || content.starts_with("- ")
}

fn parse_block(
    lines: &[YamlLine],
    position: &mut usize,
    base_indent: usize,
    depth: usize,
) -> Result<Value, SecretsError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(SecretsError::LimitExceeded {
            resource: "yaml_depth",
            limit: MAX_YAML_DEPTH,
        });
    }
    let Some(current) = lines.get(*position) else {
        return Ok(Value::Null);
    };
    if is_sequence_line(&current.content) {
        parse_sequence(lines, position, base_indent, depth)
    } else if current.content.starts_with('[') || current.content.starts_with('{') {
        let line_no = current.line_no;
        let text = current.content.clone();
        *position = position.saturating_add(1);
        parse_inline_value(&text, line_no, depth)
    } else if split_key_value(&current.content).is_some() {
        parse_mapping(lines, position, base_indent, depth)
    } else {
        let line_no = current.line_no;
        let text = current.content.clone();
        *position = position.saturating_add(1);
        parse_inline_value(&text, line_no, depth)
    }
}

fn parse_sequence(
    lines: &[YamlLine],
    position: &mut usize,
    base_indent: usize,
    depth: usize,
) -> Result<Value, SecretsError> {
    let next_depth = depth.checked_add(1).ok_or(SecretsError::LimitExceeded {
        resource: "yaml_depth",
        limit: MAX_YAML_DEPTH,
    })?;
    let mut items = Vec::new();
    while let Some(line) = lines.get(*position) {
        if line.indent < base_indent {
            break;
        }
        if line.indent > base_indent {
            return Err(SecretsError::InvalidConfig {
                reason: format!("unexpected YAML indentation at line {}", line.line_no),
            });
        }
        if !is_sequence_line(&line.content) {
            break;
        }
        let line_no = line.line_no;
        let rest = line.content.strip_prefix("- ").map_or("", str::trim_start);
        let inline_indent = line.indent.saturating_add(2);
        *position = position.saturating_add(1);

        if rest.is_empty() {
            if let Some(child) = lines.get(*position) {
                if child.indent > base_indent {
                    let child_indent = child.indent;
                    items.push(parse_block(lines, position, child_indent, next_depth)?);
                    continue;
                }
            }
            items.push(Value::Null);
            continue;
        }

        if rest.starts_with('{') || rest.starts_with('[') {
            items.push(parse_inline_value(rest, line_no, next_depth)?);
        } else if let Some((key_raw, val_raw)) = split_key_value(rest) {
            let mut map = Map::new();
            let key = parse_key(key_raw, line_no)?;
            let first_val = parse_mapping_entry_value(
                val_raw,
                line_no,
                lines,
                position,
                inline_indent,
                next_depth,
            )?;
            map.insert(key, first_val);

            while let Some(next_line) = lines.get(*position) {
                if next_line.indent < inline_indent {
                    break;
                }
                if next_line.indent > inline_indent {
                    return Err(SecretsError::InvalidConfig {
                        reason: format!(
                            "unexpected YAML indentation inside sequence mapping at line {}",
                            next_line.line_no
                        ),
                    });
                }
                if is_sequence_line(&next_line.content) {
                    break;
                }
                let entry_line_no = next_line.line_no;
                let Some((entry_key_raw, entry_val_raw)) = split_key_value(&next_line.content)
                else {
                    return Err(SecretsError::InvalidConfig {
                        reason: format!(
                            "expected `key: value` mapping entry at line {entry_line_no}"
                        ),
                    });
                };
                *position = position.saturating_add(1);
                let entry_key = parse_key(entry_key_raw, entry_line_no)?;
                if map.contains_key(&entry_key) {
                    return Err(SecretsError::InvalidConfig {
                        reason: format!("duplicate YAML mapping key at line {entry_line_no}"),
                    });
                }
                let entry_val = parse_mapping_entry_value(
                    entry_val_raw,
                    entry_line_no,
                    lines,
                    position,
                    inline_indent,
                    next_depth,
                )?;
                map.insert(entry_key, entry_val);
            }
            items.push(Value::Object(map));
        } else {
            items.push(parse_inline_value(rest, line_no, next_depth)?);
        }
    }
    Ok(Value::Array(items))
}

fn parse_mapping(
    lines: &[YamlLine],
    position: &mut usize,
    base_indent: usize,
    depth: usize,
) -> Result<Value, SecretsError> {
    let next_depth = depth.checked_add(1).ok_or(SecretsError::LimitExceeded {
        resource: "yaml_depth",
        limit: MAX_YAML_DEPTH,
    })?;
    let mut map = Map::new();
    while let Some(line) = lines.get(*position) {
        if line.indent < base_indent {
            break;
        }
        if line.indent > base_indent {
            return Err(SecretsError::InvalidConfig {
                reason: format!("unexpected YAML indentation at line {}", line.line_no),
            });
        }
        if is_sequence_line(&line.content) {
            break;
        }
        let line_no = line.line_no;
        let Some((key_raw, val_raw)) = split_key_value(&line.content) else {
            return Err(SecretsError::InvalidConfig {
                reason: format!("expected `key: value` YAML mapping entry at line {line_no}"),
            });
        };
        *position = position.saturating_add(1);
        let key = parse_key(key_raw, line_no)?;
        if map.contains_key(&key) {
            return Err(SecretsError::InvalidConfig {
                reason: format!("duplicate YAML mapping key at line {line_no}"),
            });
        }
        let val =
            parse_mapping_entry_value(val_raw, line_no, lines, position, base_indent, next_depth)?;
        map.insert(key, val);
    }
    Ok(Value::Object(map))
}

fn parse_mapping_entry_value(
    val_raw: &str,
    line_no: usize,
    lines: &[YamlLine],
    position: &mut usize,
    parent_indent: usize,
    depth: usize,
) -> Result<Value, SecretsError> {
    let trimmed = val_raw.trim();
    if trimmed.is_empty() {
        if let Some(child) = lines.get(*position) {
            if child.indent > parent_indent
                || (child.indent == parent_indent && is_sequence_line(&child.content))
            {
                let child_indent = child.indent;
                return parse_block(lines, position, child_indent, depth);
            }
        }
        return Ok(Value::Null);
    }
    parse_inline_value(trimmed, line_no, depth)
}

fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    for (index, byte) in Unquoted::new(line) {
        if byte == b':' {
            let next_byte = bytes.get(index.saturating_add(1)).copied();
            if next_byte.is_none() || matches!(next_byte, Some(b' ' | b'\t')) {
                let key = line.get(..index)?.trim();
                let val = line.get(index.saturating_add(1)..).unwrap_or("").trim();
                if !key.is_empty() {
                    return Some((key, val));
                }
            }
        }
    }
    None
}

fn parse_key(raw: &str, line_no: usize) -> Result<String, SecretsError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        parse_quoted_string(trimmed, line_no)
    } else {
        Ok(trimmed.to_owned())
    }
}

fn parse_inline_value(raw: &str, line_no: usize, depth: usize) -> Result<Value, SecretsError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(SecretsError::LimitExceeded {
            resource: "yaml_depth",
            limit: MAX_YAML_DEPTH,
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || matches!(trimmed, "null" | "Null" | "NULL" | "~") {
        return Ok(Value::Null);
    }
    if matches!(trimmed, "true" | "True" | "TRUE") {
        return Ok(Value::Bool(true));
    }
    if matches!(trimmed, "false" | "False" | "FALSE") {
        return Ok(Value::Bool(false));
    }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        return Ok(Value::String(parse_quoted_string(trimmed, line_no)?));
    }
    if trimmed.starts_with('[') {
        return parse_flow_sequence(trimmed, line_no, depth.saturating_add(1));
    }
    if trimmed.starts_with('{') {
        return parse_flow_mapping(trimmed, line_no, depth.saturating_add(1));
    }
    if let Ok(int_val) = trimmed.parse::<i64>() {
        return Ok(Value::Number(Number::from(int_val)));
    }
    if let Ok(uint_val) = trimmed.parse::<u64>() {
        return Ok(Value::Number(Number::from(uint_val)));
    }
    Ok(Value::String(trimmed.to_owned()))
}

fn parse_flow_sequence(raw: &str, line_no: usize, depth: usize) -> Result<Value, SecretsError> {
    let Some(inner) = raw
        .strip_prefix('[')
        .and_then(|body| body.strip_suffix(']'))
    else {
        return Err(SecretsError::InvalidConfig {
            reason: format!("unterminated YAML flow sequence at line {line_no}"),
        });
    };
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    let parts = split_flow_items(trimmed, line_no)?;
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        out.push(parse_inline_value(part, line_no, depth)?);
    }
    Ok(Value::Array(out))
}

fn parse_flow_mapping(raw: &str, line_no: usize, depth: usize) -> Result<Value, SecretsError> {
    let Some(inner) = raw
        .strip_prefix('{')
        .and_then(|body| body.strip_suffix('}'))
    else {
        return Err(SecretsError::InvalidConfig {
            reason: format!("unterminated YAML flow mapping at line {line_no}"),
        });
    };
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let parts = split_flow_items(trimmed, line_no)?;
    let mut map = Map::new();
    for part in parts {
        let Some((key_raw, val_raw)) = split_key_value(part) else {
            return Err(SecretsError::InvalidConfig {
                reason: format!("expected `key: value` inside YAML flow mapping at line {line_no}"),
            });
        };
        let key = parse_key(key_raw, line_no)?;
        if map.contains_key(&key) {
            return Err(SecretsError::InvalidConfig {
                reason: format!("duplicate YAML flow mapping key at line {line_no}"),
            });
        }
        map.insert(key, parse_inline_value(val_raw, line_no, depth)?);
    }
    Ok(Value::Object(map))
}

fn split_flow_items(inner: &str, line_no: usize) -> Result<Vec<&str>, SecretsError> {
    let mut parts = Vec::new();
    let mut start = 0_usize;
    let mut bracket_depth = 0_usize;
    let mut brace_depth = 0_usize;
    let mut open_quote: Option<u8> = None;
    let mut escaped = false;

    for (index, byte) in inner.bytes().enumerate() {
        if let Some(quote) = open_quote {
            if quote == b'"' && escaped {
                escaped = false;
                continue;
            }
            if quote == b'"' && byte == b'\\' {
                escaped = true;
                continue;
            }
            if byte == quote {
                open_quote = None;
            }
            continue;
        }
        match byte {
            b'"' | b'\'' => open_quote = Some(byte),
            b'[' => bracket_depth = bracket_depth.saturating_add(1),
            b']' => {
                bracket_depth =
                    bracket_depth
                        .checked_sub(1)
                        .ok_or_else(|| SecretsError::InvalidConfig {
                            reason: format!(
                                "mismatched `]` in YAML flow collection at line {line_no}"
                            ),
                        })?;
            }
            b'{' => brace_depth = brace_depth.saturating_add(1),
            b'}' => {
                brace_depth =
                    brace_depth
                        .checked_sub(1)
                        .ok_or_else(|| SecretsError::InvalidConfig {
                            reason: format!(
                                "mismatched `}}` in YAML flow collection at line {line_no}"
                            ),
                        })?;
            }
            b',' if bracket_depth == 0 && brace_depth == 0 => {
                let slice = inner.get(start..index).unwrap_or("").trim();
                if !slice.is_empty() {
                    parts.push(slice);
                }
                start = index.saturating_add(1);
            }
            _ => {}
        }
    }
    if open_quote.is_some() || bracket_depth != 0 || brace_depth != 0 {
        return Err(SecretsError::InvalidConfig {
            reason: format!("unbalanced YAML flow collection at line {line_no}"),
        });
    }
    let tail = inner.get(start..).unwrap_or("").trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    Ok(parts)
}

fn parse_quoted_string(raw: &str, line_no: usize) -> Result<String, SecretsError> {
    if raw.starts_with('\'') {
        let Some(inner) = raw
            .strip_prefix('\'')
            .and_then(|body| body.strip_suffix('\''))
        else {
            return Err(SecretsError::InvalidConfig {
                reason: format!("unterminated quoted YAML string at line {line_no}"),
            });
        };
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.next() == Some('\'') {
                    out.push('\'');
                } else {
                    return Err(SecretsError::InvalidConfig {
                        reason: format!(
                            "unescaped interior single quote in YAML string at line {line_no}"
                        ),
                    });
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    let Some(inner) = raw
        .strip_prefix('"')
        .and_then(|body| body.strip_suffix('"'))
    else {
        return Err(SecretsError::InvalidConfig {
            reason: format!("unterminated quoted YAML string at line {line_no}"),
        });
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Err(SecretsError::InvalidConfig {
                reason: format!("unescaped interior double quote in YAML string at line {line_no}"),
            });
        }
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(escaped) = chars.next() else {
            return Err(SecretsError::InvalidConfig {
                reason: format!("trailing backslash in quoted YAML string at line {line_no}"),
            });
        };
        match escaped {
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            '/' => out.push('/'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => {
                return Err(SecretsError::InvalidConfig {
                    reason: format!("NUL escape is not permitted in YAML string at line {line_no}"),
                });
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    Ok(out)
}
