// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Each command's options, declared once.
//!
//! A command declares its options in a [`Table`] that
//! [`option_table!`](crate::option_table) writes with an enum naming them:
//! for each option, a [`Declaration`] (its spellings, the value it takes,
//! whether it may be given again, the lines its help prints) and a
//! [`Build`] that makes the command's argument of it, carrying its value
//! as the option's kind gives it. [`Parser`] reads a command line against
//! a table, so a command matches on its arguments and never on a spelling;
//! [`HelpText`] prints a help's option lines from the same table. A closed
//! set of values is a [`ValueSet`], read by the command and listed by help.
//! [`CommandTable`] is a command's tables without their types, for checks
//! over every command.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt::{Debug, Display};
use std::marker::PhantomData;
use std::process;

use crate::extension::{Capability, Extension};
use crate::types::{GivenOptions, RepeatedOption};

/// How a closed set compares what is given with its spellings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fold {
    /// As given.
    Exact,
    /// Lowercased.
    Lowercase,
    /// With ASCII letters lowercased.
    AsciiLowercase,
    /// Trimmed, with ASCII letters lowercased.
    TrimAsciiLowercase,
}

impl Fold {
    fn apply(self, text: &str) -> Cow<'_, str> {
        match self {
            Fold::Exact => Cow::Borrowed(text),
            Fold::Lowercase => Cow::Owned(text.to_lowercase()),
            Fold::AsciiLowercase => Cow::Owned(text.to_ascii_lowercase()),
            Fold::TrimAsciiLowercase => Cow::Owned(text.trim().to_ascii_lowercase()),
        }
    }
}

/// One value of a closed set: its name, the other spellings it accepts,
/// and whether help lists it.
#[derive(Debug, Clone, Copy)]
pub struct Choice {
    pub name: &'static str,
    /// Further spellings, which help leaves out.
    pub aliases: &'static [&'static str],
    pub listed: bool,
}

impl Choice {
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            aliases: &[],
            listed: true,
        }
    }

    pub const fn aliases(mut self, aliases: &'static [&'static str]) -> Self {
        self.aliases = aliases;
        self
    }

    /// Accepted, and left out of help.
    pub const fn hidden(mut self) -> Self {
        self.listed = false;
        self
    }

    fn spells(&self, folded: &str) -> bool {
        self.name == folded || self.aliases.contains(&folded)
    }
}

/// A closed set of values, each read as a `T`.
#[derive(Debug)]
pub struct ValueSet<T: 'static> {
    pub fold: Fold,
    pub choices: &'static [(T, Choice)],
}

impl<T: Copy> ValueSet<T> {
    pub const fn new(fold: Fold, choices: &'static [(T, Choice)]) -> Self {
        Self { fold, choices }
    }

    /// The value `text` spells, if any.
    pub fn read(&self, text: &str) -> Option<T> {
        let folded = self.fold.apply(text);
        self.choices
            .iter()
            .find(|(_, choice)| choice.spells(&folded))
            .map(|(value, _)| *value)
    }

    /// `text` as the set compares it with its spellings.
    pub fn folded(&self, text: &str) -> String {
        self.fold.apply(text).into_owned()
    }

    /// The names help lists, in order.
    pub fn listed(&self) -> Vec<&'static str> {
        self.choices
            .iter()
            .filter(|(_, choice)| choice.listed)
            .map(|(_, choice)| choice.name)
            .collect()
    }
}

/// A closed set of values without their type, for help and checks.
pub trait Choices: Sync + Debug {
    fn choices(&self) -> Vec<&'static Choice>;

    /// The name of the value `text` spells, if any.
    fn name_of(&self, text: &str) -> Option<&'static str>;
}

impl<T: Copy + Sync + Debug> Choices for ValueSet<T> {
    fn choices(&self) -> Vec<&'static Choice> {
        self.choices.iter().map(|(_, choice)| choice).collect()
    }

    fn name_of(&self, text: &str) -> Option<&'static str> {
        let folded = self.fold.apply(text);
        self.choices
            .iter()
            .find(|(_, choice)| choice.spells(&folded))
            .map(|(_, choice)| choice.name)
    }
}

/// The error when an option's value is missing, after `Error: `.
#[derive(Debug, Clone, Copy)]
pub enum Missing {
    /// `<spelling> requires a value`, with the spelling given.
    RequiresValue,
    Says(&'static str),
    /// The message, then the command's usage.
    SaysWithUsage(&'static str),
    /// The message the function writes.
    Composed(fn() -> String),
}

impl Missing {
    /// The message for the option given as `spelling`.
    pub fn message(self, spelling: &str) -> String {
        match self {
            Missing::RequiresValue => format!("{spelling} requires a value"),
            Missing::Says(message) | Missing::SaysWithUsage(message) => message.to_string(),
            Missing::Composed(message) => message(),
        }
    }

    /// Whether the command's usage follows the message.
    pub fn shows_usage(self) -> bool {
        match self {
            Missing::SaysWithUsage(_) => true,
            Missing::RequiresValue | Missing::Says(_) | Missing::Composed(_) => false,
        }
    }
}

/// What follows an option on the command line.
#[derive(Debug, Clone, Copy)]
pub enum Value {
    /// Nothing: the option is a flag.
    None,
    /// The next argument, whatever it is.
    Text {
        placeholder: &'static str,
        missing: Missing,
    },
    /// The next argument, which the command reads as one of `values`.
    OneOf {
        placeholder: &'static str,
        values: &'static dyn Choices,
        missing: Missing,
    },
    /// One of `values`, when the next argument is one, as the option's
    /// [`Build`] reads it; `bare` names the value of the option given
    /// alone.
    Optional {
        placeholder: &'static str,
        values: &'static dyn Choices,
        bare: &'static str,
    },
}

/// Whether the argument after an option is its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arity {
    /// Never: the option is a flag.
    Flag,
    Always,
    /// Where it is one of the option's values.
    Optional,
}

impl Arity {
    /// Whether it is `other`, where a constant asks.
    pub const fn is(self, other: Arity) -> bool {
        self as u8 == other as u8
    }
}

impl Value {
    /// Whether the option takes the next argument.
    pub const fn arity(&self) -> Arity {
        match self {
            Value::None => Arity::Flag,
            Value::Text { .. } | Value::OneOf { .. } => Arity::Always,
            Value::Optional { .. } => Arity::Optional,
        }
    }

    /// What help shows after the option's spellings.
    pub fn placeholder(self) -> Option<&'static str> {
        match self {
            Value::None => None,
            Value::Text { placeholder, .. }
            | Value::OneOf { placeholder, .. }
            | Value::Optional { placeholder, .. } => Some(placeholder),
        }
    }

    /// The closed set the value is one of, where it is one.
    pub fn values(self) -> Option<&'static dyn Choices> {
        match self {
            Value::None | Value::Text { .. } => None,
            Value::OneOf { values, .. } | Value::Optional { values, .. } => Some(values),
        }
    }

    /// The error of the option given last on the line: its own where it
    /// takes the next argument, `<spelling> requires a value` otherwise.
    pub fn missing(self) -> Missing {
        match self {
            Value::Text { missing, .. } | Value::OneOf { missing, .. } => missing,
            Value::None | Value::Optional { .. } => Missing::RequiresValue,
        }
    }
}

/// Whether help lists an option.
#[derive(Debug, Clone, Copy)]
pub enum Listing {
    Always,
    /// Where the build offers the capability.
    Offered(Capability),
    /// In debug builds only.
    DebugBuilds,
    /// Never, for the reason given.
    Never(&'static str),
}

/// The lines help prints after an option's spellings.
#[derive(Debug, Clone, Copy)]
pub enum Help {
    Lines(&'static [&'static str]),
    /// `with` where the build offers the capability, `without` where not.
    Offered {
        capability: Capability,
        with: &'static [&'static str],
        without: &'static [&'static str],
    },
    /// The lines the function writes for the build.
    Composed(fn(&dyn Extension) -> Vec<String>),
}

impl Help {
    pub fn lines(self, ext: &dyn Extension) -> Vec<String> {
        let lines = match self {
            Help::Lines(lines) => lines,
            Help::Offered {
                capability,
                with,
                without,
            } => {
                if ext.offers(capability) {
                    with
                } else {
                    without
                }
            }
            Help::Composed(lines) => return lines(ext),
        };
        lines.iter().map(|line| line.to_string()).collect()
    }
}

/// One option: its spellings, value, repetition, help and listing.
#[derive(Debug, Clone, Copy)]
pub struct Declaration {
    /// The spelling errors and the record of given values name it by.
    pub long: &'static str,
    pub short: Option<&'static str>,
    /// Further current spellings, which help lists.
    pub aliases: &'static [&'static str],
    /// Former spellings: accepted, and left out of help.
    pub former: &'static [&'static str],
    pub value: Value,
    /// Whether a second, different value is refused; otherwise the command
    /// reads every value given.
    pub once: bool,
    pub help: Help,
    pub listing: Listing,
}

impl Declaration {
    /// A flag, listed, with no help yet.
    pub const fn flag(long: &'static str) -> Self {
        Self {
            long,
            short: None,
            aliases: &[],
            former: &[],
            value: Value::None,
            once: false,
            help: Help::Lines(&[]),
            listing: Listing::Always,
        }
    }

    /// An option that takes any text.
    pub const fn text(long: &'static str, placeholder: &'static str, missing: Missing) -> Self {
        Self::flag(long).value(Value::Text {
            placeholder,
            missing,
        })
    }

    /// An option that takes one of `values`.
    pub const fn one_of(
        long: &'static str,
        placeholder: &'static str,
        values: &'static dyn Choices,
        missing: Missing,
    ) -> Self {
        Self::flag(long).value(Value::OneOf {
            placeholder,
            values,
            missing,
        })
    }

    /// An option whose value, one of `values`, may be left out; `bare`
    /// names its value given alone.
    pub const fn optional(
        long: &'static str,
        placeholder: &'static str,
        values: &'static dyn Choices,
        bare: &'static str,
    ) -> Self {
        Self::flag(long).value(Value::Optional {
            placeholder,
            values,
            bare,
        })
    }

    pub const fn value(mut self, value: Value) -> Self {
        self.value = value;
        self
    }

    pub const fn short(mut self, short: &'static str) -> Self {
        self.short = Some(short);
        self
    }

    pub const fn aliases(mut self, aliases: &'static [&'static str]) -> Self {
        self.aliases = aliases;
        self
    }

    pub const fn former(mut self, former: &'static [&'static str]) -> Self {
        self.former = former;
        self
    }

    /// A second, different value is refused.
    pub const fn once(mut self) -> Self {
        self.once = true;
        self
    }

    pub const fn help(mut self, lines: &'static [&'static str]) -> Self {
        self.help = Help::Lines(lines);
        self
    }

    pub const fn help_offered(
        mut self,
        capability: Capability,
        with: &'static [&'static str],
        without: &'static [&'static str],
    ) -> Self {
        self.help = Help::Offered {
            capability,
            with,
            without,
        };
        self
    }

    pub const fn help_composed(mut self, lines: fn(&dyn Extension) -> Vec<String>) -> Self {
        self.help = Help::Composed(lines);
        self
    }

    /// Listed where the build offers `capability`.
    pub const fn offered(mut self, capability: Capability) -> Self {
        self.listing = Listing::Offered(capability);
        self
    }

    /// Listed in debug builds only.
    pub const fn debug_builds(mut self) -> Self {
        self.listing = Listing::DebugBuilds;
        self
    }

    /// Never listed, for the reason given.
    pub const fn unlisted(mut self, why: &'static str) -> Self {
        self.listing = Listing::Never(why);
        self
    }

    /// The spellings help shows: the short one, the long one, the aliases.
    pub fn listed_spellings(&self) -> Vec<&'static str> {
        self.short
            .into_iter()
            .chain([self.long])
            .chain(self.aliases.iter().copied())
            .collect()
    }

    /// Every spelling the parser accepts.
    pub fn spellings(&self) -> Vec<&'static str> {
        let mut spellings = self.listed_spellings();
        spellings.extend(self.former.iter().copied());
        spellings
    }

    /// Whether `arg` spells this option.
    pub fn spells(&self, arg: &str) -> bool {
        self.long == arg
            || self.short == Some(arg)
            || self.aliases.contains(&arg)
            || self.former.contains(&arg)
    }

    /// Whether help lists the option in this build.
    pub fn listed(&self, ext: &dyn Extension) -> bool {
        match self.listing {
            Listing::Always => true,
            Listing::Offered(capability) => ext.offers(capability),
            Listing::DebugBuilds => cfg!(debug_assertions),
            Listing::Never(_) => false,
        }
    }
}

/// How the parser makes a command's argument `A` of an option, with the
/// value its kind takes: `option_table!` writes it from the option's kind,
/// and checks the kind against the option's [`Value`].
#[derive(Debug)]
pub enum Build<A: 'static> {
    /// A flag.
    Flag(A),
    /// The next argument.
    Text(fn(String) -> A),
    /// The next argument when `taken` reads it as a value; `bare`
    /// otherwise, and the argument is left for what follows.
    Read {
        taken: fn(&str) -> Option<A>,
        bare: A,
    },
    /// The next argument unless it starts with `-`; `bare` otherwise.
    Optional { taken: fn(String) -> A, bare: A },
}

/// One option of a table.
#[derive(Debug)]
pub struct Spec<O: 'static, A: 'static> {
    pub option: O,
    pub build: Build<A>,
    pub declaration: Declaration,
}

/// Spellings accepted only to refuse them: `why` follows the spelling in
/// the error.
#[derive(Debug, Clone, Copy)]
pub struct Refusal {
    pub spellings: &'static [&'static str],
    pub why: &'static str,
}

/// What a spelling names in a table: an option, or a refusal.
#[derive(Debug)]
pub enum Found<A: 'static> {
    Option {
        declaration: &'static Declaration,
        build: &'static Build<A>,
    },
    Refused(&'static Refusal),
}

/// A command's options, named by `O` and read as `A`, and the spellings it
/// refuses.
#[derive(Debug)]
pub struct Table<O: 'static, A: 'static> {
    pub options: &'static [Spec<O, A>],
    pub refused: &'static [Refusal],
}

impl<O: Copy + PartialEq, A> Table<O, A> {
    /// What `arg` spells, if anything.
    pub fn find(&self, arg: &str) -> Option<Found<A>> {
        if let Some(spec) = self
            .options
            .iter()
            .find(|spec| spec.declaration.spells(arg))
        {
            return Some(Found::Option {
                declaration: &spec.declaration,
                build: &spec.build,
            });
        }
        self.refused
            .iter()
            .find(|refusal| refusal.spellings.contains(&arg))
            .map(Found::Refused)
    }

    /// The option `arg` spells, if any.
    pub fn named(&self, arg: &str) -> Option<(O, &'static Declaration)> {
        let options: &'static [Spec<O, A>] = self.options;
        options
            .iter()
            .find(|spec| spec.declaration.spells(arg))
            .map(|spec| (spec.option, &spec.declaration))
    }

    /// The declaration of `option`.
    pub fn declaration(&self, option: O) -> Option<&'static Declaration> {
        let options: &'static [Spec<O, A>] = self.options;
        options
            .iter()
            .find(|spec| spec.option == option)
            .map(|spec| &spec.declaration)
    }

    /// Whether any of `args` spells `option`.
    pub fn mentions(&self, args: &[String], option: O) -> bool {
        self.declaration(option)
            .is_some_and(|declaration| args.iter().any(|arg| declaration.spells(arg)))
    }
}

/// A table without its types, for checks over every command.
pub trait OptionTable: Sync + Debug {
    /// The declarations, in table order.
    fn declarations(&self) -> Vec<&'static Declaration>;

    fn refusals(&self) -> Vec<&'static Refusal>;
}

impl<O: Sync + Debug, A: Sync + Debug> OptionTable for Table<O, A> {
    fn declarations(&self) -> Vec<&'static Declaration> {
        let options: &'static [Spec<O, A>] = self.options;
        options.iter().map(|spec| &spec.declaration).collect()
    }

    fn refusals(&self) -> Vec<&'static Refusal> {
        let refused: &'static [Refusal] = self.refused;
        refused.iter().collect()
    }
}

/// Write an enum naming a command's options and its [`Table`], one entry
/// per variant, building the command's arguments, an enum of their own:
///
/// ```text
/// option_table! {
///     pub enum ToolOption for ToolArg in TOOL_OPTIONS {
///         Verbose = Declaration::flag("--verbose").help(&["..."]),
///         Out(text) = Declaration::text("--out", "<FILE>", Missing::RequiresValue),
///         Level(read LEVELS) = Declaration::optional("--level", "[<L>]", &LEVELS, "low"),
///         Mode(optional) = Declaration::optional("--mode", "[<M>]", &MODES, "on"),
///         #[cfg(debug_assertions)]
///         Trace = Declaration::flag("--trace").help(&["..."]),
///     }
///     refused { Refusal { spellings: &["--old"], why: "is gone" } }
/// }
/// ```
///
/// A flag builds `ToolArg::Verbose`; `(text)` builds `ToolArg::Out(String)`;
/// `(read LEVELS)` builds `ToolArg::Level(Option<T>)` from the next
/// argument when the [`ValueSet`] `LEVELS` reads it, `None` given alone;
/// `(optional)` builds `ToolArg::Mode(Option<String>)` from the next
/// argument unless it starts with `-`. `for ToolArg::Setting` builds
/// `ToolArg::Setting(ToolOption::Out, String)` for each option, all
/// `(text)`, instead. Each
/// kind is checked against the option's [`Value`] when the table compiles.
#[macro_export]
macro_rules! option_table {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident for $arg:ident in $table:ident {
            $( $(#[cfg($cfg:meta)])? $variant:ident $( ( $($kind:tt)+ ) )? = $declaration:expr ),* $(,)?
        }
        $( refused { $( $refusal:expr ),* $(,)? } )?
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        $vis enum $name {
            $( $(#[cfg($cfg)])? $variant, )*
        }

        $(
            $(#[cfg($cfg)])?
            const _: () = assert!(
                $crate::option_table!(@kind ($declaration).value, $( $($kind)+ )?),
                concat!("the kind of ", stringify!($variant), " is not its value's")
            );
        )*

        $vis static $table: $crate::options::Table<$name, $arg> = $crate::options::Table {
            options: &[
                $(
                    $(#[cfg($cfg)])?
                    $crate::options::Spec {
                        option: $name::$variant,
                        build: $crate::option_table!(@build $arg $variant $( $($kind)+ )?),
                        declaration: $declaration,
                    },
                )*
            ],
            refused: &[ $( $( $refusal ),* )? ],
        };
    };
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident for $arg:ident :: $wrap:ident in $table:ident {
            $( $(#[cfg($cfg:meta)])? $variant:ident (text) = $declaration:expr ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        $vis enum $name {
            $( $(#[cfg($cfg)])? $variant, )*
        }

        $(
            $(#[cfg($cfg)])?
            const _: () = assert!(
                ($declaration).value.arity().is($crate::options::Arity::Always),
                concat!("the kind of ", stringify!($variant), " is not its value's")
            );
        )*

        $vis static $table: $crate::options::Table<$name, $arg> = $crate::options::Table {
            options: &[
                $(
                    $(#[cfg($cfg)])?
                    $crate::options::Spec {
                        option: $name::$variant,
                        build: $crate::options::Build::Text(|value| $arg::$wrap($name::$variant, value)),
                        declaration: $declaration,
                    },
                )*
            ],
            refused: &[],
        };
    };
    (@build $arg:ident $variant:ident) => {
        $crate::options::Build::Flag($arg::$variant)
    };
    (@build $arg:ident $variant:ident text) => {
        $crate::options::Build::Text(|value| $arg::$variant(value))
    };
    (@build $arg:ident $variant:ident read $set:path) => {
        $crate::options::Build::Read {
            taken: |word| $set.read(word).map(|value| $arg::$variant(Some(value))),
            bare: $arg::$variant(None),
        }
    };
    (@build $arg:ident $variant:ident optional) => {
        $crate::options::Build::Optional {
            taken: |word| $arg::$variant(Some(word)),
            bare: $arg::$variant(None),
        }
    };
    (@kind $value:expr,) => { $value.arity().is($crate::options::Arity::Flag) };
    (@kind $value:expr, text) => { $value.arity().is($crate::options::Arity::Always) };
    (@kind $value:expr, read $set:path) => {
        $value.arity().is($crate::options::Arity::Optional)
    };
    (@kind $value:expr, optional) => { $value.arity().is($crate::options::Arity::Optional) };
}

/// What a command does with `--`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndOfOptions {
    /// It ends the options: what follows is [`Parser::rest`].
    Ends,
    /// It is read as any other argument that starts with `-`.
    NotSpecial,
}

/// What a command does with an argument that starts with `-` and is none
/// of its options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unknown {
    Refused,
    /// It is read as a positional argument.
    Positional,
}

/// How a command reads what is not one of its options.
#[derive(Debug, Clone, Copy)]
pub struct Grammar {
    pub end_of_options: EndOfOptions,
    pub unknown: Unknown,
}

impl Grammar {
    /// `--` ends the options; an unknown option is refused.
    pub const STRICT: Grammar = Grammar {
        end_of_options: EndOfOptions::Ends,
        unknown: Unknown::Refused,
    };
    /// `--` is an unknown option like any other, and refused.
    pub const NO_END: Grammar = Grammar {
        end_of_options: EndOfOptions::NotSpecial,
        unknown: Unknown::Refused,
    };
    /// Anything not an option of the table is positional, `--` too.
    pub const PASS_THROUGH: Grammar = Grammar {
        end_of_options: EndOfOptions::NotSpecial,
        unknown: Unknown::Positional,
    };
    /// `--` ends the options; anything not an option of the table before
    /// it is positional.
    pub const PASS_UNKNOWN: Grammar = Grammar {
        end_of_options: EndOfOptions::Ends,
        unknown: Unknown::Positional,
    };
}

/// One argument of a command line, read against a table: the command's
/// argument of an option, or a positional argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg<'a, A> {
    Option(A),
    Positional(&'a str),
}

/// Why a command line is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError<'a> {
    /// An argument that starts with `-` and is none of the command's
    /// options.
    Unknown(&'a str),
    /// An option that takes a value, last on the line: its message, and
    /// whether the command's usage follows it.
    Missing { message: String, usage: bool },
    /// An option given twice with different values.
    Repeated(RepeatedOption),
    /// A spelling accepted only to refuse it.
    Refused {
        spelling: &'a str,
        why: &'static str,
    },
}

impl ParseError<'_> {
    /// Whether the command's usage follows the error.
    pub fn shows_usage(&self) -> bool {
        match self {
            ParseError::Missing { usage, .. } => *usage,
            ParseError::Unknown(_) | ParseError::Repeated(_) | ParseError::Refused { .. } => false,
        }
    }
}

impl Display for ParseError<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::Unknown(arg) => write!(f, "Unknown option '{arg}'"),
            ParseError::Missing { message, .. } => f.write_str(message),
            ParseError::Repeated(repeated) => Display::fmt(repeated, f),
            ParseError::Refused { spelling, why } => write!(f, "{spelling} {why}"),
        }
    }
}

impl std::error::Error for ParseError<'_> {}

/// Stop the run: `Error: <error>` on standard error, exit 1.
pub fn fail(error: impl Display) -> ! {
    eprintln!("Error: {error}");
    process::exit(1);
}

/// Stop on a command line refused: [`fail`], with the command's `usage`
/// after the error where the error asks for it.
pub fn refuse(error: &ParseError<'_>, usage: impl FnOnce()) -> ! {
    eprintln!("Error: {error}");
    if error.shows_usage() {
        usage();
    }
    process::exit(1);
}

/// Reads a command line against a table, argument by argument. A command
/// handles each item as it comes, so it refuses a line at the argument
/// that is wrong.
pub struct Parser<'a, A, F> {
    args: &'a [String],
    at: usize,
    grammar: Grammar,
    find: F,
    given: GivenOptions,
    /// An optional value to record once the command has handled it: the
    /// option's long spelling and the value's name.
    pending: Option<(&'static str, &'a str)>,
    rest: &'a [String],
    done: bool,
    arg: PhantomData<fn() -> A>,
}

impl<'a, A: Clone + 'static, F: Fn(&str) -> Option<Found<A>>> Parser<'a, A, F> {
    /// Read `args` from `start`, with `find` naming what each spelling is.
    pub fn new(args: &'a [String], start: usize, grammar: Grammar, find: F) -> Self {
        Self {
            args,
            at: start,
            grammar,
            find,
            given: GivenOptions::default(),
            pending: None,
            rest: &[],
            done: false,
            arg: PhantomData,
        }
    }

    /// The next argument not yet read.
    pub fn peek(&self) -> Option<&'a str> {
        if self.done {
            return None;
        }
        self.args.get(self.at).map(String::as_str)
    }

    /// What follows a `--` that ended the options.
    pub fn rest(&self) -> &'a [String] {
        self.rest
    }

    fn stop<T>(&mut self, error: ParseError<'a>) -> Option<Result<T, ParseError<'a>>> {
        self.done = true;
        Some(Err(error))
    }

    fn option(
        &mut self,
        declaration: &'static Declaration,
        build: &'static Build<A>,
        spelling: &'a str,
    ) -> Option<Result<Arg<'a, A>, ParseError<'a>>> {
        let next = self.args.get(self.at).map(String::as_str);
        let arg = match build {
            Build::Flag(arg) => arg.clone(),
            // Recorded before the command reads it, so a second, different
            // value is refused before it is checked.
            Build::Text(make) => {
                let Some(value) = next else {
                    let missing = declaration.value.missing();
                    return self.stop(ParseError::Missing {
                        message: missing.message(spelling),
                        usage: missing.shows_usage(),
                    });
                };
                self.at += 1;
                if declaration.once {
                    let named = match declaration.value {
                        Value::OneOf { values, .. } => values.name_of(value).unwrap_or(value),
                        Value::None | Value::Text { .. } | Value::Optional { .. } => value,
                    };
                    if let Err(repeated) = self.given.record(declaration.long, named, value) {
                        return self.stop(ParseError::Repeated(repeated));
                    }
                }
                make(value.to_string())
            }
            Build::Read { taken, bare } => match next.and_then(|word| Some((word, taken(word)?))) {
                Some((word, arg)) => {
                    self.at += 1;
                    self.hold(declaration, Some(word));
                    arg
                }
                None => {
                    self.hold(declaration, None);
                    bare.clone()
                }
            },
            Build::Optional { taken, bare } => match next.filter(|word| !word.starts_with('-')) {
                Some(word) => {
                    self.at += 1;
                    self.hold(declaration, Some(word));
                    taken(word.to_string())
                }
                None => {
                    self.hold(declaration, None);
                    bare.clone()
                }
            },
        };
        Some(Ok(Arg::Option(arg)))
    }

    /// Hold an optional value of a `once` option, given as `word` or left
    /// out, to record by the name of the value it is once the command has
    /// handled it, so the command refuses a word it reads as a value
    /// misspelled first.
    fn hold(&mut self, declaration: &'static Declaration, word: Option<&'a str>) {
        let (values, bare) = match declaration.value {
            Value::Optional { values, bare, .. } => (values, bare),
            Value::None | Value::Text { .. } | Value::OneOf { .. } => return,
        };
        if declaration.once {
            let named = word.map_or(bare, |word| values.name_of(word).unwrap_or(word));
            self.pending = Some((declaration.long, named));
        }
    }
}

impl<'a, A: Clone + 'static, F: Fn(&str) -> Option<Found<A>>> Iterator for Parser<'a, A, F> {
    type Item = Result<Arg<'a, A>, ParseError<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some((long, named)) = self.pending.take() {
            if let Err(repeated) = self.given.record(long, named, named) {
                return self.stop(ParseError::Repeated(repeated));
            }
        }
        if self.done {
            return None;
        }
        let arg = self.args.get(self.at)?.as_str();
        self.at += 1;
        match (self.find)(arg) {
            Some(Found::Option { declaration, build }) => self.option(declaration, build, arg),
            Some(Found::Refused(refusal)) => self.stop(ParseError::Refused {
                spelling: arg,
                why: refusal.why,
            }),
            None if arg == "--" && self.grammar.end_of_options == EndOfOptions::Ends => {
                self.rest = &self.args[self.at..];
                self.done = true;
                None
            }
            None if !arg.starts_with('-') => Some(Ok(Arg::Positional(arg))),
            None => match self.grammar.unknown {
                Unknown::Refused => self.stop(ParseError::Unknown(arg)),
                Unknown::Positional => Some(Ok(Arg::Positional(arg))),
            },
        }
    }
}

/// `args` up to a `--`, and what follows it where there is one.
pub fn split_at_end_of_options(args: &[String]) -> (&[String], Option<&[String]>) {
    match args.iter().position(|arg| arg == "--") {
        Some(at) => (&args[..at], Some(&args[at + 1..])),
        None => (args, None),
    }
}

/// A help text, with option lines printed from tables.
pub struct HelpText<'e> {
    text: String,
    ext: &'e dyn Extension,
    column: usize,
}

impl<'e> HelpText<'e> {
    /// Option descriptions start at `column`.
    pub fn new(ext: &'e dyn Extension, column: usize) -> Self {
        Self {
            text: String::new(),
            ext,
            column,
        }
    }

    /// Where option descriptions start from here on.
    pub fn column(&mut self, column: usize) {
        self.column = column;
    }

    pub fn line(&mut self, line: &str) {
        self.text.push_str(line);
        self.text.push('\n');
    }

    pub fn blank(&mut self) {
        self.text.push('\n');
    }

    /// The line of each of `options` the build lists, in that order.
    pub fn options<O: Copy + PartialEq, A>(&mut self, table: &Table<O, A>, options: &[O]) {
        for option in options {
            if let Some(declaration) = table.declaration(*option) {
                self.declaration(declaration);
            }
        }
    }

    /// The lines of one option, where the build lists it: its spellings and
    /// value, then its help, which starts beside them when they end two
    /// spaces or more before the column, and on the next line otherwise.
    pub fn declaration(&mut self, declaration: &Declaration) {
        if !declaration.listed(self.ext) {
            return;
        }
        let mut left = format!("  {}", declaration.listed_spellings().join(", "));
        if let Some(placeholder) = declaration.value.placeholder() {
            left.push(' ');
            left.push_str(placeholder);
        }
        let lines = declaration.help.lines(self.ext);
        let mut lines = lines.iter();
        let indent = " ".repeat(self.column);
        if left.len() + 2 <= self.column {
            match lines.next() {
                Some(first) => self.line(&format!("{left:<width$}{first}", width = self.column)),
                None => self.line(&left),
            }
        } else {
            self.line(&left);
        }
        for line in lines {
            self.line(&format!("{indent}{line}"));
        }
    }

    pub fn into_string(self) -> String {
        self.text
    }
}

/// A command's tables without their types, for checks over every command.
#[derive(Debug, Clone)]
pub struct CommandTable {
    /// The words of the command after the program, `["catalog", "pull"]`;
    /// none for the options the program takes before a command.
    pub command: &'static [&'static str],
    /// The tables the command reads its options from.
    pub tables: Vec<&'static dyn OptionTable>,
    /// The tables of the commands whose options it accepts too.
    pub inherits: Vec<&'static dyn OptionTable>,
    /// The command's help, for a program name and a build.
    pub help: fn(&str, &dyn Extension) -> String,
}

impl CommandTable {
    pub fn new(
        command: &'static [&'static str],
        table: &'static dyn OptionTable,
        help: fn(&str, &dyn Extension) -> String,
    ) -> Self {
        Self {
            command,
            tables: vec![table],
            inherits: Vec::new(),
            help,
        }
    }

    /// The command reads the options of `table` too.
    pub fn and(mut self, table: &'static dyn OptionTable) -> Self {
        self.tables.push(table);
        self
    }

    /// The command accepts the options of another command's `table` too.
    pub fn inherits(mut self, table: &'static dyn OptionTable) -> Self {
        self.inherits.push(table);
        self
    }

    /// Every option the command declares, in table order.
    pub fn options(&self) -> Vec<&'static Declaration> {
        self.tables
            .iter()
            .flat_map(|table| table.declarations())
            .collect()
    }

    /// The spellings the command accepts only to refuse them.
    pub fn refusals(&self) -> Vec<&'static Refusal> {
        self.tables
            .iter()
            .flat_map(|table| table.refusals())
            .collect()
    }

    /// The command as typed after the program.
    pub fn name(&self) -> String {
        self.command.join(" ")
    }
}

/// `-h, --help`, as every command declares it.
pub const HELP: Declaration = Declaration::flag("--help")
    .short("-h")
    .help(&["Show this help message"]);

/// The spellings of the options a help text lists: each line that starts
/// with two spaces and an option, up to the first two spaces after it.
pub fn spellings_listed_in(help: &str) -> BTreeSet<String> {
    let mut listed = BTreeSet::new();
    for line in help.lines() {
        let Some(left) = line.strip_prefix("  ") else {
            continue;
        };
        if !left.starts_with('-') {
            continue;
        }
        let left = left.split("  ").next().unwrap_or(left);
        for word in left.split([',', ' ']) {
            if is_spelling(word) {
                listed.insert(word.to_string());
            }
        }
    }
    listed
}

/// Whether `word` spells an option: `-x` or `--word`.
fn is_spelling(word: &str) -> bool {
    match word.strip_prefix("--") {
        Some(long) => long.starts_with(|c: char| c.is_ascii_alphanumeric()),
        None => {
            let mut chars = word.chars();
            chars.next() == Some('-')
                && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
                && chars.next().is_none()
        }
    }
}

/// What is wrong with the option tables of a build: a spelling a command
/// gives two options or refuses as well, a spelling that is no option's,
/// a closed set of no value or with a spelling twice, a listed option with
/// no help, and a command's help that leaves out an option its tables list
/// or lists one that neither its tables, a command sharing its help, nor a
/// table it inherits lists.
pub fn table_problems(tables: &[CommandTable], ext: &dyn Extension) -> Vec<String> {
    let mut problems = Vec::new();
    let listed_in = |declarations: Vec<&'static Declaration>| -> BTreeSet<String> {
        declarations
            .into_iter()
            .filter(|declaration| declaration.listed(ext))
            .flat_map(|declaration| declaration.listed_spellings())
            .map(str::to_string)
            .collect()
    };
    let helps: Vec<String> = tables
        .iter()
        .map(|table| (table.help)("lexega", ext))
        .collect();
    for (table, help) in tables.iter().zip(&helps) {
        let command = table.name();
        let mut seen = BTreeSet::new();
        let spellings = table
            .options()
            .into_iter()
            .flat_map(|declaration| declaration.spellings())
            .chain(
                table
                    .refusals()
                    .into_iter()
                    .flat_map(|refusal| refusal.spellings.iter().copied()),
            );
        for spelling in spellings {
            if !seen.insert(spelling) {
                problems.push(format!("`{command}` spells {spelling} twice"));
            }
            if !is_spelling(spelling) {
                problems.push(format!(
                    "`{command}` declares {spelling}, which is no option"
                ));
            }
        }
        for declaration in table.options() {
            let long = declaration.long;
            if let Some(values) = declaration.value.values() {
                let choices = values.choices();
                if !choices.iter().any(|choice| choice.listed) {
                    problems.push(format!("`{command}` {long} lists no value"));
                }
                let mut spelled = BTreeSet::new();
                for spelling in choices
                    .iter()
                    .flat_map(|choice| std::iter::once(&choice.name).chain(choice.aliases))
                {
                    if !spelled.insert(*spelling) {
                        problems.push(format!("`{command}` {long} spells '{spelling}' twice"));
                    }
                }
            }
            let listed = match declaration.listing {
                Listing::Always | Listing::Offered(_) | Listing::DebugBuilds => true,
                Listing::Never(_) => false,
            };
            let helped = match declaration.help {
                Help::Lines(lines) => !lines.is_empty(),
                Help::Offered { with, without, .. } => !with.is_empty() && !without.is_empty(),
                Help::Composed(lines) => !lines(ext).is_empty(),
            };
            if listed && !helped {
                problems.push(format!("`{command}` lists {long} with no help"));
            }
        }
        let shown = spellings_listed_in(help);
        let own = listed_in(table.options());
        for spelling in own.difference(&shown) {
            problems.push(format!("`{command} --help` leaves out {spelling}"));
        }
        let mut accepted = own.clone();
        for (other, other_help) in tables.iter().zip(&helps) {
            if other_help == help {
                accepted.extend(listed_in(other.options()));
            }
        }
        for inherited in &table.inherits {
            accepted.extend(listed_in(inherited.declarations()));
        }
        for spelling in shown.difference(&accepted) {
            problems.push(format!(
                "`{command} --help` lists {spelling}, which its tables do not list"
            ));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Level {
        Low,
        High,
    }

    const LEVELS: ValueSet<Level> = ValueSet::new(
        Fold::TrimAsciiLowercase,
        &[
            (Level::Low, Choice::new("low").aliases(&["0"])),
            (Level::High, Choice::new("high").aliases(&["1"]).hidden()),
        ],
    );

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum TestArg {
        Verbose,
        Out(String),
        Name(String),
        Kind(String),
        Level(Option<Level>),
        Mode(Option<String>),
        Setting(TestSetting, String),
    }

    option_table! {
        enum TestOption for TestArg in TEST_OPTIONS {
            Verbose = Declaration::flag("--verbose").short("-v").help(&["Talk more"]),
            Out(text) = Declaration::text("--out", "<FILE>", Missing::RequiresValue)
                .once()
                .help(&["Where to write"]),
            Name(text) = Declaration::one_of(
                "--name",
                "<NAME>",
                &LEVELS,
                Missing::SaysWithUsage("--name requires a name"),
            )
            .help(&["A name"]),
            Kind(text) = Declaration::one_of("--kind", "<K>", &LEVELS, Missing::RequiresValue)
                .once()
                .help(&["A kind"]),
            Level(read LEVELS) = Declaration::optional("--level", "[<L>]", &LEVELS, "high")
                .once()
                .help(&["How loud"]),
            Mode(optional) = Declaration::optional("--mode", "[<M>]", &LEVELS, "low")
                .once()
                .help(&["Which mode"]),
        }
        refused {
            Refusal { spellings: &["--old"], why: "is gone" },
        }
    }

    option_table! {
        enum TestSetting for TestArg::Setting in TEST_SETTINGS {
            Width(text) = Declaration::text("--width", "<N>", Missing::RequiresValue)
                .unlisted("a test setting"),
        }
    }

    fn line(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    fn find(arg: &str) -> Option<Found<TestArg>> {
        TEST_OPTIONS.find(arg).or_else(|| TEST_SETTINGS.find(arg))
    }

    /// Everything the parser yields for `args` under `grammar`, up to and
    /// with the first error, and what follows a `--` that ended it.
    fn parse(
        args: &[&str],
        grammar: Grammar,
    ) -> (
        Vec<Result<Arg<'static, TestArg>, ParseError<'static>>>,
        Vec<String>,
    ) {
        let args: &'static [String] = Vec::leak(line(args));
        let mut parser = Parser::new(args, 0, grammar, find);
        let items = parser.by_ref().collect();
        (items, parser.rest().to_vec())
    }

    #[test]
    fn each_kind_yields_its_value_and_a_flag_none() {
        let (items, _) = parse(
            &[
                "-v", "--out", "o.txt", "--name", "HIGH", "--width", "3", "x",
            ],
            Grammar::STRICT,
        );
        assert_eq!(
            items,
            vec![
                Ok(Arg::Option(TestArg::Verbose)),
                Ok(Arg::Option(TestArg::Out("o.txt".to_string()))),
                Ok(Arg::Option(TestArg::Name("HIGH".to_string()))),
                Ok(Arg::Option(TestArg::Setting(
                    TestSetting::Width,
                    "3".to_string()
                ))),
                Ok(Arg::Positional("x")),
            ]
        );
    }

    #[test]
    fn a_value_set_reads_its_names_and_hidden_aliases_folded() {
        assert_eq!(LEVELS.read(" LOW "), Some(Level::Low));
        assert_eq!(LEVELS.read("0"), Some(Level::Low));
        assert_eq!(LEVELS.read("1"), Some(Level::High));
        assert_eq!(LEVELS.read("loud"), None);
        assert_eq!(LEVELS.listed(), ["low"]);
        assert_eq!(LEVELS.name_of("1"), Some("high"));
    }

    #[test]
    fn a_read_value_is_taken_only_when_it_is_one() {
        let (items, _) = parse(&["--level", "1", "--level", "x"], Grammar::PASS_THROUGH);
        assert_eq!(
            items,
            vec![
                Ok(Arg::Option(TestArg::Level(Some(Level::High)))),
                Ok(Arg::Option(TestArg::Level(None))),
                Ok(Arg::Positional("x")),
            ]
        );
    }

    #[test]
    fn an_optional_value_is_taken_unless_it_is_an_option() {
        let (items, _) = parse(&["--mode", "0", "--mode", "-v"], Grammar::STRICT);
        assert_eq!(
            items,
            vec![
                Ok(Arg::Option(TestArg::Mode(Some("0".to_string())))),
                Ok(Arg::Option(TestArg::Mode(None))),
                Ok(Arg::Option(TestArg::Verbose)),
            ]
        );
    }

    #[test]
    fn a_second_different_value_is_refused_before_it_is_read() {
        let (items, _) = parse(&["--out", "a", "--out", "a", "--out", "b"], Grammar::STRICT);
        let repeated = RepeatedOption {
            option: "--out".to_string(),
            first: "a".to_string(),
            second: "b".to_string(),
        };
        assert_eq!(items.len(), 3);
        assert_eq!(items[2], Err(ParseError::Repeated(repeated)));
    }

    #[test]
    fn two_spellings_of_one_value_are_one_value() {
        // `0` is an alias of `low`: given both, the option has one value.
        let (items, _) = parse(&["--kind", "low", "--kind", "0"], Grammar::STRICT);
        assert!(items.iter().all(Result::is_ok), "{items:?}");
        // Two values are refused, quoting the words as given.
        let (items, _) = parse(&["--kind", "0", "--kind", "HIGH"], Grammar::STRICT);
        let repeated = RepeatedOption {
            option: "--kind".to_string(),
            first: "0".to_string(),
            second: "HIGH".to_string(),
        };
        assert_eq!(items[1], Err(ParseError::Repeated(repeated)));
    }

    #[test]
    fn an_optional_value_is_recorded_by_its_name_after_the_command_reads_it() {
        // `--level` alone is `high`, the same value as `1`.
        let (items, _) = parse(&["--level", "1", "--level"], Grammar::STRICT);
        assert!(items.iter().all(Result::is_ok), "{items:?}");
        // The value `--mode` takes unless an option follows, recorded by
        // its name: alone it is `low`, as `0` is.
        let (items, _) = parse(&["--mode", "--mode", "0"], Grammar::STRICT);
        assert!(items.iter().all(Result::is_ok), "{items:?}");
        // The command has the second `--level` before the parser refuses it.
        let (items, _) = parse(&["--level", "0", "--level", "x"], Grammar::PASS_THROUGH);
        assert_eq!(items[1], Ok(Arg::Option(TestArg::Level(None))));
        assert!(
            matches!(items[2], Err(ParseError::Repeated(_))),
            "{items:?}"
        );
        assert_eq!(items.len(), 3);
    }

    #[test]
    fn a_missing_value_says_its_message_and_whether_usage_follows() {
        let (items, _) = parse(&["--out"], Grammar::STRICT);
        let expected = ParseError::Missing {
            message: "--out requires a value".to_string(),
            usage: false,
        };
        assert_eq!(items, vec![Err(expected)]);
        let (items, _) = parse(&["--name"], Grammar::STRICT);
        let expected = ParseError::Missing {
            message: "--name requires a name".to_string(),
            usage: true,
        };
        assert_eq!(items, vec![Err(expected)]);
    }

    #[test]
    fn each_grammar_reads_end_of_options_and_unknown_options_its_way() {
        let args = &["--bogus", "--", "--out", "a"];
        let (items, rest) = parse(args, Grammar::STRICT);
        assert_eq!(items, vec![Err(ParseError::Unknown("--bogus"))]);
        assert!(rest.is_empty());

        let (items, rest) = parse(&["--", "--out", "a"], Grammar::STRICT);
        assert!(items.is_empty());
        assert_eq!(rest, line(&["--out", "a"]));

        let (items, _) = parse(&["--", "a"], Grammar::NO_END);
        assert_eq!(items, vec![Err(ParseError::Unknown("--"))]);

        let (items, rest) = parse(args, Grammar::PASS_THROUGH);
        assert_eq!(
            items,
            vec![
                Ok(Arg::Positional("--bogus")),
                Ok(Arg::Positional("--")),
                Ok(Arg::Option(TestArg::Out("a".to_string()))),
            ]
        );
        assert!(rest.is_empty());

        let (items, rest) = parse(args, Grammar::PASS_UNKNOWN);
        assert_eq!(items, vec![Ok(Arg::Positional("--bogus"))]);
        assert_eq!(rest, line(&["--out", "a"]));
    }

    #[test]
    fn a_refused_spelling_stops_the_line() {
        let (items, _) = parse(&["--old", "-v"], Grammar::PASS_THROUGH);
        let expected = ParseError::Refused {
            spelling: "--old",
            why: "is gone",
        };
        assert_eq!(items, vec![Err(expected)]);
    }

    #[test]
    fn a_table_names_its_options_and_finds_them_in_a_line() {
        assert_eq!(
            TEST_OPTIONS.named("-v").map(|(option, _)| option),
            Some(TestOption::Verbose)
        );
        assert!(TEST_OPTIONS.mentions(&line(&["a", "--verbose"]), TestOption::Verbose));
        assert!(!TEST_OPTIONS.mentions(&line(&["--out", "a"]), TestOption::Verbose));
    }
}
