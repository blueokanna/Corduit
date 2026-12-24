//! Binary readers, compact domain indexes and their construction limits.

pub mod reader;
pub mod succinct;

/// Maximum entries in a decoded rule set or GeoSite index.
pub const MAX_RULE_SET_ENTRIES: usize = 1 << 21;
/// Maximum regular expressions compiled for one rule set.
pub const MAX_RULE_SET_REGEXES: usize = 1 << 12;
/// Maximum compiled size of one regular expression, in bytes.
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;
