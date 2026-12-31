// Copyright (c) 2026 Kata Contributors
//
// SPDX-License-Identifier: Apache-2.0 or MIT
//

//! Parsing for line-oriented controller files with keyed counters.

use std::collections::HashMap;

/// A malformed record in a keyed controller file. The reading layer
/// retains the file path and full original text in
/// [`ReadFileError::Parse`](super::error::ReadFileError::Parse).
#[derive(Debug, thiserror::Error)]
#[error("line {line}, {rule}, got {input:?}")]
#[non_exhaustive]
pub struct KeyedParseError {
    /// One-based record number. A missing key points just past the last record.
    pub line: usize,
    /// Original line without its terminator, or empty at end of input.
    pub input: String,
    /// The format constraint that failed, including the key when relevant.
    pub rule: String,
    /// The original conversion error for malformed numbers.
    #[source]
    pub cause: Option<std::num::ParseIntError>,
}

pub(super) type Parsed<T> = std::result::Result<T, KeyedParseError>;

#[derive(Clone, Copy)]
pub(super) struct Record<'a> {
    line: usize,
    pub(super) input: &'a str,
}

impl<'a> Record<'a> {
    pub(super) fn invalid(self, rule: impl Into<String>) -> KeyedParseError {
        KeyedParseError {
            line: self.line,
            input: self.input.to_owned(),
            rule: rule.into(),
            cause: None,
        }
    }

    pub(super) fn number<T>(self, text: &str, rule: &'static str) -> Parsed<T>
    where
        T: std::str::FromStr<Err = std::num::ParseIntError>,
    {
        text.parse().map_err(|cause| KeyedParseError {
            cause: Some(cause),
            ..self.invalid(rule)
        })
    }

    pub(super) fn counter(self) -> Parsed<(&'a str, u64)> {
        let mut fields = self.input.split_whitespace();
        match (fields.next(), fields.next(), fields.next()) {
            (Some(key), Some(value), None) => Ok((
                key,
                self.number(value, "expected an unsigned 64-bit counter")?,
            )),
            _ => Err(self.invalid("expected exactly one key and one counter")),
        }
    }
}

pub(super) fn records(input: &str) -> impl Iterator<Item = Record<'_>> {
    input.lines().enumerate().map(|(index, input)| Record {
        line: index + 1,
        input,
    })
}

pub(super) fn missing_key(input: &str, key: &str) -> KeyedParseError {
    Record {
        line: input.lines().count() + 1,
        input: "",
    }
    .invalid(format!("missing required key {key:?}"))
}

// Kernels may add keys. Validate the entire file even when a caller
// consumes only one counter, so a malformed suffix cannot be lost.
pub(super) fn parse_counters(input: &str) -> Parsed<HashMap<String, u64>> {
    let mut raw = HashMap::new();
    for record in records(input) {
        let (key, value) = record.counter()?;
        if raw.insert(key.to_owned(), value).is_some() {
            return Err(record.invalid(format!("duplicate key {key:?}")));
        }
    }
    if raw.is_empty() {
        return Err(Record { line: 1, input }.invalid("expected at least one counter"));
    }
    Ok(raw)
}

pub(super) fn required_counter(input: &str, key: &str) -> Parsed<u64> {
    parse_counters(input)?
        .get(key)
        .copied()
        .ok_or_else(|| missing_key(input, key))
}

#[cfg(test)]
pub(super) fn keyed_error<'a>(
    error: &'a super::error::Error,
    target: &std::path::Path,
    raw: &str,
) -> &'a KeyedParseError {
    use super::error::{ErrorKind, ReadFileError};
    use std::error::Error as _;

    assert_eq!(error.kind(), &ErrorKind::ParseError);
    let context = error
        .source()
        .unwrap()
        .downcast_ref::<ReadFileError>()
        .unwrap();
    let ReadFileError::Parse { path, input, cause } = context else {
        panic!("expected a parse error, got {:?}", context);
    };
    assert_eq!(path, target);
    assert_eq!(input, raw);
    cause.downcast_ref().unwrap()
}
