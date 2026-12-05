// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Bidirectional span mapping with completeness guarantees

use crate::lexer::Span;

/// Bidirectional span mapping with completeness guarantees
///
/// Maintains forward (source → target) and reverse (target → source) mappings.
/// Enforces complete coverage invariant: every byte must be mapped.
#[derive(Debug, Clone)]
pub struct SpanMap {
    /// Forward mappings: source → target (sorted by source position)
    forward: Vec<SpanMapping>,

    /// Reverse mappings: target → source (sorted by target position)
    reverse: Vec<SpanMapping>,
}

/// A single span mapping between source and target coordinate spaces
///
/// Size: 20 bytes (4 u32s + 1 enum discriminant + padding)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanMapping {
    /// Source span
    pub source: Span,

    /// Target span (formatted output)
    pub target: Span,

    /// Mapping type (for debugging and analysis)
    pub kind: MappingKind,
}

/// Type of span mapping
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingKind {
    /// Content copied verbatim (may have whitespace changes)
    Identity,

    /// Content reformatted (indentation, line breaks, case changes)
    Reformatted,

    /// Source content removed (e.g., extra whitespace stripped)
    Deleted,

    /// Content inserted (e.g., added indentation)
    Inserted,
}

/// Errors that can occur during span map construction
#[derive(Debug, Clone)]
pub enum SpanMapError {
    /// No mappings provided for non-empty source
    EmptyMapping,

    /// Gap detected in forward mapping
    ForwardGap {
        at_offset: usize,
        next_mapping_starts: usize,
    },

    /// Gap detected in reverse mapping
    ReverseGap { at_offset: usize },

    /// Invalid mapping (end before start)
    InvalidMapping {
        mapping: SpanMapping,
        reason: &'static str,
    },

    /// Forward mapping doesn't cover entire source
    IncompleteCoverage { expected: usize, actual: usize },

    /// Reverse mapping doesn't cover entire target
    ReverseIncompleteCoverage { expected: usize, actual: usize },
}

impl SpanMap {
    /// Build span map from formatter output with validation
    ///
    /// Time: O(n log n) for sorting + O(n) for validation
    /// Space: O(n)
    ///
    /// # Errors
    ///
    /// Returns error if:
    /// - Mappings don't cover entire source (gaps detected)
    /// - Mappings don't cover entire target (reverse gaps)
    /// - Mappings are invalid (end before start)
    pub fn from_mappings(
        source_len: usize,
        target_len: usize,
        mut mappings: Vec<SpanMapping>,
        validate_reverse: bool,
    ) -> Result<Self, SpanMapError> {
        // Handle empty case
        if mappings.is_empty() {
            if source_len == 0 && target_len == 0 {
                return Ok(Self {
                    forward: Vec::new(),
                    reverse: Vec::new(),
                });
            } else {
                return Err(SpanMapError::EmptyMapping);
            }
        }

        // Sort by source position for forward mapping
        mappings.sort_by_key(|m| m.source.start);

        // Validate forward completeness
        Self::validate_forward(&mappings, source_len)?;

        // Build reverse mappings (sorted by target position)
        let mut reverse = mappings.clone();
        reverse.sort_by_key(|m| m.target.start);

        // Validate reverse completeness (only needed for Jinja templates)
        if validate_reverse {
            Self::validate_reverse(&reverse, target_len)?;
        }

        Ok(Self {
            forward: mappings,
            reverse,
        })
    }

    /// Validate forward mapping completeness
    ///
    /// Ensures every source byte is mapped with no gaps or overlaps.
    fn validate_forward(mappings: &[SpanMapping], source_len: usize) -> Result<(), SpanMapError> {
        let mut expected_pos = 0;

        for mapping in mappings.iter() {
            // Check for invalid mapping
            if mapping.source.end < mapping.source.start {
                return Err(SpanMapError::InvalidMapping {
                    mapping: *mapping,
                    reason: "source end before start",
                });
            }

            // Check for gap
            let start = mapping.source.start as usize;
            if start != expected_pos {
                return Err(SpanMapError::ForwardGap {
                    at_offset: expected_pos,
                    next_mapping_starts: start,
                });
            }

            expected_pos = mapping.source.end as usize;
        }

        // Check final position matches source length
        if expected_pos != source_len {
            return Err(SpanMapError::IncompleteCoverage {
                expected: source_len,
                actual: expected_pos,
            });
        }

        Ok(())
    }

    /// Validate reverse mapping completeness
    fn validate_reverse(mappings: &[SpanMapping], target_len: usize) -> Result<(), SpanMapError> {
        let mut expected_pos = 0;

        for mapping in mappings {
            // Check for invalid mapping
            if mapping.target.end < mapping.target.start {
                return Err(SpanMapError::InvalidMapping {
                    mapping: *mapping,
                    reason: "target end before start",
                });
            }

            // Check for gap
            let start = mapping.target.start as usize;
            if start != expected_pos {
                return Err(SpanMapError::ReverseGap {
                    at_offset: expected_pos,
                });
            }

            expected_pos = mapping.target.end as usize;
        }

        // Check final position matches target length
        if expected_pos != target_len {
            return Err(SpanMapError::ReverseIncompleteCoverage {
                expected: target_len,
                actual: expected_pos,
            });
        }

        Ok(())
    }

    /// Get forward mappings (source → target)
    pub fn forward(&self) -> &[SpanMapping] {
        &self.forward
    }

    /// Get reverse mappings (target → source)
    pub fn reverse(&self) -> &[SpanMapping] {
        &self.reverse
    }
}

impl std::fmt::Display for SpanMapError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::EmptyMapping => write!(f, "No mappings provided for non-empty source"),
            Self::ForwardGap {
                at_offset,
                next_mapping_starts,
            } => {
                write!(
                    f,
                    "Gap in forward mapping at offset {}, next mapping starts at {}",
                    at_offset, next_mapping_starts
                )
            }
            Self::ReverseGap { at_offset } => {
                write!(f, "Gap in reverse mapping at offset {}", at_offset)
            }
            Self::InvalidMapping { mapping, reason } => {
                write!(f, "Invalid mapping {:?}: {}", mapping, reason)
            }
            Self::IncompleteCoverage { expected, actual } => {
                write!(
                    f,
                    "Incomplete forward coverage: expected {} bytes, got {}",
                    expected, actual
                )
            }
            Self::ReverseIncompleteCoverage { expected, actual } => {
                write!(
                    f,
                    "Incomplete reverse coverage: expected {} bytes, got {}",
                    expected, actual
                )
            }
        }
    }
}

impl std::error::Error for SpanMapError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identity_mapping() {
        let mappings = vec![SpanMapping {
            source: Span { start: 0, end: 10 },
            target: Span { start: 0, end: 10 },
            kind: MappingKind::Identity,
        }];

        let span_map = SpanMap::from_mappings(10, 10, mappings.clone(), false).unwrap();
        assert_eq!(span_map.forward(), mappings.as_slice());
        assert_eq!(span_map.reverse(), mappings.as_slice());
    }

    #[test]
    fn test_reformatted_mapping() {
        // Source: 20 bytes → Target: 30 bytes (expanded)
        let mappings = vec![SpanMapping {
            source: Span { start: 0, end: 20 },
            target: Span { start: 0, end: 30 },
            kind: MappingKind::Reformatted,
        }];

        let span_map = SpanMap::from_mappings(20, 30, mappings.clone(), false).unwrap();
        assert_eq!(span_map.forward(), mappings.as_slice());
        assert_eq!(span_map.reverse(), mappings.as_slice());
    }

    #[test]
    fn test_gap_detection() {
        let mappings = vec![
            SpanMapping {
                source: Span { start: 0, end: 10 },
                target: Span { start: 0, end: 10 },
                kind: MappingKind::Identity,
            },
            // GAP: missing 10-15
            SpanMapping {
                source: Span { start: 15, end: 20 },
                target: Span { start: 10, end: 15 },
                kind: MappingKind::Identity,
            },
        ];

        let result = SpanMap::from_mappings(20, 15, mappings, false);
        assert!(matches!(result, Err(SpanMapError::ForwardGap { .. })));
    }

    #[test]
    fn test_multiple_mappings() {
        let mappings = vec![
            SpanMapping {
                source: Span { start: 0, end: 10 },
                target: Span { start: 0, end: 15 },
                kind: MappingKind::Reformatted,
            },
            SpanMapping {
                source: Span { start: 10, end: 20 },
                target: Span { start: 15, end: 25 },
                kind: MappingKind::Identity,
            },
        ];

        let span_map = SpanMap::from_mappings(20, 25, mappings.clone(), false).unwrap();
        assert_eq!(span_map.forward(), mappings.as_slice());
        assert_eq!(span_map.reverse(), mappings.as_slice());
    }

    #[test]
    fn test_empty_mapping() {
        let result = SpanMap::from_mappings(0, 0, vec![], false);
        assert!(result.is_ok());

        let result = SpanMap::from_mappings(10, 10, vec![], false);
        assert!(matches!(result, Err(SpanMapError::EmptyMapping)));
    }
}
