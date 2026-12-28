// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Spans of a script, looked up by what they hold: the innermost statement,
//! body or routine at a place is found without reading the others.

use crate::lexer::token::Span;

/// Spans that nest or lie apart, each with its place in the list it is from:
/// by where they start, one before those it holds, each with the last before
/// it that doesn't end before it.
#[derive(Debug, Clone, Default)]
pub struct SpanOrder {
    spans: Vec<(Span, usize)>,
    longer_before: Vec<Option<usize>>,
}

impl SpanOrder {
    /// `spans`, each by its place. Of two alike, the last given answers.
    pub fn of(spans: impl IntoIterator<Item = (usize, Span)>) -> Self {
        let mut spans: Vec<(Span, usize)> =
            spans.into_iter().map(|(at, span)| (span, at)).collect();
        spans.sort_by_key(|(span, _)| (span.start, std::cmp::Reverse(span.end)));
        let mut longer_before = Vec::with_capacity(spans.len());
        let mut open: Vec<usize> = Vec::new();
        for (i, (span, _)) in spans.iter().enumerate() {
            while open
                .last()
                .and_then(|&j| spans.get(j))
                .is_some_and(|(before, _)| before.end < span.end)
            {
                open.pop();
            }
            longer_before.push(open.last().copied());
            open.push(i);
        }
        Self {
            spans,
            longer_before,
        }
    }

    /// The spans that hold `held`, `held` itself among them, innermost first.
    pub fn holding(&self, held: Span) -> impl Iterator<Item = (Span, usize)> + '_ {
        let last = self
            .spans
            .partition_point(|(span, _)| span.start <= held.start)
            .checked_sub(1);
        std::iter::successors(last, |&at| self.longer_before.get(at).copied().flatten())
            .filter_map(|at| self.spans.get(at).copied())
            .filter(move |(span, _)| held.end <= span.end)
    }

    /// The spans that hold the byte at `position`, innermost first.
    pub fn around(&self, position: u32) -> impl Iterator<Item = (Span, usize)> + '_ {
        self.holding(Span {
            start: position,
            end: position.saturating_add(1),
        })
    }

    /// The span that starts at `start`; of several, the outermost.
    pub fn starting_at(&self, start: u32) -> Option<(Span, usize)> {
        let first = self.spans.partition_point(|(span, _)| span.start < start);
        self.spans
            .get(first)
            .copied()
            .filter(|(span, _)| span.start == start)
    }
}

/// Values each in force in a range of a script, ranges that nest or lie
/// apart: looked up by position.
#[derive(Debug, Clone)]
pub(crate) struct InRanges<T> {
    order: SpanOrder,
    values: Vec<T>,
}

impl<T> Default for InRanges<T> {
    fn default() -> Self {
        Self {
            order: SpanOrder::default(),
            values: Vec::new(),
        }
    }
}

impl<T> InRanges<T> {
    pub(crate) fn of(values: Vec<(std::ops::Range<u32>, T)>) -> Self {
        let order = SpanOrder::of(values.iter().enumerate().map(|(at, (range, _))| {
            let span = Span {
                start: range.start,
                end: range.end,
            };
            (at, span)
        }));
        Self {
            order,
            values: values.into_iter().map(|(_, value)| value).collect(),
        }
    }

    /// The value of the innermost range that holds `position`.
    pub(crate) fn at(&self, position: u32) -> Option<&T> {
        let (_, at) = self.order.around(position).next()?;
        self.values.get(at)
    }
}
