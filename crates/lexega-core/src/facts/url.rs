// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A URL or path a statement names, split into scheme, host and depth.

use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use super::ddl::CloudVendor;
use super::identity::WrittenText;
use crate::lexer::token::Span;

/// A URL or a path a statement names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Url"))]
#[serde(rename_all = "snake_case")]
pub struct UrlFacts {
    /// As written, without a string's quotes.
    pub text: WrittenText,
    /// The scheme before `://`, lower-cased (`s3`, `abfss`, `https`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// The host, bucket or container after `://`, lower-cased, without a
    /// user or a port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<WrittenText>,
    /// How many folders below the host it points: `s3://bucket` is 0,
    /// `s3://bucket/raw/2024` is 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_depth: Option<u32>,
    /// The cloud whose storage the scheme names (`s3://` AWS, `gs://` Google
    /// Cloud, `abfss://` Azure), where it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_scheme: Option<CloudVendor>,
}

impl UrlFacts {
    /// The URL `text` the statement writes at `span`.
    pub(crate) fn at(text: String, span: Span) -> Self {
        let parts = url_parts(&text);
        Self {
            scheme: parts.scheme,
            host: parts.host.map(|host| WrittenText::at(host, span)),
            path_depth: parts.path_depth,
            cloud_scheme: cloud_scheme_of(&text),
            text: WrittenText::at(text, span),
        }
    }
}

/// The cloud whose storage `text`'s scheme names: `s3` AWS; `gs` and `gcs`
/// Google Cloud; `azure`, `abfss`, `abfs`, `wasbs` and `wasb` Azure. `None`
/// for any other scheme, and for text whose `://` no host or path follows.
pub(crate) fn cloud_scheme_of(text: &str) -> Option<CloudVendor> {
    let trimmed = text.trim_start();
    let (_, rest) = trimmed.split_once("://")?;
    if !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '/') {
        return None;
    }
    match url_parts(trimmed).scheme?.as_str() {
        "s3" => Some(CloudVendor::Aws),
        "gs" | "gcs" => Some(CloudVendor::GoogleCloud),
        "azure" | "abfss" | "abfs" | "wasbs" | "wasb" => Some(CloudVendor::Azure),
        _ => None,
    }
}

/// The parts of a URL as plain values; every field is `None` for text with
/// no `://`.
pub(crate) struct UrlParts {
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub path_depth: Option<u32>,
}

/// Split `text` at `://`: the lower-cased scheme, the lower-cased host
/// (user info and port dropped; an IPv6 address keeps its brackets), and
/// the count of non-empty path segments after the host, ignoring a query
/// or fragment.
pub(crate) fn url_parts(text: &str) -> UrlParts {
    let Some((scheme, rest)) = text.split_once("://") else {
        return UrlParts {
            scheme: None,
            host: None,
            path_depth: None,
        };
    };
    let scheme = scheme.trim().to_ascii_lowercase();
    let (authority_and_path, _) = rest.split_once(['?', '#']).unwrap_or((rest, ""));
    let (authority, path) = authority_and_path
        .split_once('/')
        .unwrap_or((authority_and_path, ""));
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = match host_port.strip_prefix('[') {
        Some(inner) => inner
            .split_once(']')
            .map_or(host_port, |(address, _)| &host_port[..address.len() + 2]),
        None => host_port.split(':').next().unwrap_or(host_port),
    };
    let depth = path.split('/').filter(|part| !part.is_empty()).count();
    UrlParts {
        scheme: (!scheme.is_empty()).then_some(scheme),
        host: (!host.is_empty()).then(|| host.to_ascii_lowercase()),
        path_depth: Some(u32::try_from(depth).unwrap_or(u32::MAX)),
    }
}
