//! SQL and search-filter text whose values travel separately as parameters,
//! and subject tokens made from untrusted values.

use crate::{Error, SearchParam, sqlwire::SqlValue};

/// Text with bound values, for queries put together at run time. The text
/// comes only from literals (`&'static str`) and every value becomes a
/// parameter (`$1`, `$2`, …), so a value can never change the query.
///
/// Parameters are numbered when the text is read: fragments combine freely.
/// Never write `$1` in the text yourself.
///
/// ```
/// use ldp_client::{SearchFilter, SearchQuery};
///
/// let max_price: Option<f64> = Some(100.0);
/// let filter = SearchFilter::all(
///     [
///         Some(SearchFilter::new("tenantId = ").bind("t1")),
///         max_price.map(|p| SearchFilter::new("price < ").bind(p)),
///     ]
///     .into_iter()
///     .flatten(),
/// )
/// .expect("the tenant condition is always there");
/// assert_eq!(filter.text(), "((tenantId = $1) and (price < $2))");
/// let query = SearchQuery::new().filter_bound(filter);
/// ```
///
/// Text built at run time does not compile:
///
/// ```compile_fail
/// let name = String::from("x' or '1'='1");
/// ldp_client::SqlFragment::new(&format!("select * from users where name = '{name}'"));
/// ```
#[derive(Clone, Debug, PartialEq)]
pub struct Bound<P> {
    /// The text before each parameter, then the text after the last one.
    texts: Vec<String>,
    params: Vec<P>,
}

/// A search `where` or sort key with its values.
pub type SearchFilter = Bound<SearchParam>;
/// A SQL statement, or a piece of one, with its values.
pub type SqlFragment = Bound<SqlValue>;

impl<P> Bound<P> {
    pub fn new(text: &'static str) -> Self {
        Self { texts: vec![text.to_string()], params: Vec::new() }
    }

    fn last(&mut self) -> &mut String {
        self.texts.last_mut().expect("never empty")
    }

    /// Add literal text.
    pub fn push(mut self, text: &'static str) -> Self {
        self.last().push_str(text);
        self
    }

    /// Add a value, sent as a parameter.
    pub fn bind(mut self, value: impl Into<P>) -> Self {
        self.params.push(value.into());
        self.texts.push(String::new());
        self
    }

    /// Add a quoted table, column or field name. It cannot break out of the
    /// query, but it can name any column: check names from a request against a
    /// list first.
    pub fn ident(mut self, name: &str) -> Self {
        let quoted = format!("\"{}\"", name.replace('"', "\"\""));
        self.last().push_str(&quoted);
        self
    }

    /// Add another fragment with its values.
    pub fn append(mut self, other: Self) -> Self {
        let mut texts = other.texts.into_iter();
        self.last().push_str(&texts.next().expect("never empty"));
        self.texts.extend(texts);
        self.params.extend(other.params);
        self
    }

    fn combine(op: &'static str, items: impl IntoIterator<Item = Self>) -> Option<Self> {
        let mut items = items.into_iter();
        let first = Self::new("((").append(items.next()?);
        Some(items.fold(first, |acc, item| acc.push(op).append(item)).push("))"))
    }

    /// Every condition must hold; each is parenthesized. `None` for no conditions.
    pub fn all(conditions: impl IntoIterator<Item = Self>) -> Option<Self> {
        Self::combine(") and (", conditions)
    }

    /// At least one condition must hold; each is parenthesized. `None` for no
    /// conditions: decide what that means, as leaving it out matches everything.
    pub fn any(conditions: impl IntoIterator<Item = Self>) -> Option<Self> {
        Self::combine(") or (", conditions)
    }

    fn text_from(&self, bound: usize) -> String {
        let mut out = self.texts[0].clone();
        for (i, text) in self.texts[1..].iter().enumerate() {
            out.push_str(&format!("${}{text}", bound + i + 1));
        }
        out
    }

    /// The text, its parameters numbered from `$1`.
    pub fn text(&self) -> String {
        self.text_from(0)
    }

    /// The values of `$1`, `$2`, …
    pub fn params(&self) -> &[P] {
        &self.params
    }

    /// Move the values onto `params` and return the text numbered to match.
    pub(crate) fn append_to(self, params: &mut Vec<P>) -> String {
        let text = self.text_from(params.len());
        params.extend(self.params);
        text
    }
}

/// `value` as exactly one subject token, to format into a subject or pattern:
/// refused when it is empty or has a `.`, `*`, `>`, whitespace or a control
/// character, which would reach other subjects.
///
/// ```
/// use ldp_client::subject_token;
///
/// assert_eq!(format!("users.{}.>", subject_token("u1")?), "users.u1.>");
/// assert!(subject_token("*").is_err());
/// # Ok::<(), ldp_client::Error>(())
/// ```
pub fn subject_token(value: &str) -> Result<&str, Error> {
    if value.is_empty() || value.bytes().any(|b| b <= b' ' || b == 0x7f || matches!(b, b'.' | b'*' | b'>')) {
        return Err(Error::Invalid(format!(
            "not one subject token: {value:?} (it is empty, or has '.', '*', '>' or whitespace)"
        )));
    }
    Ok(value)
}

/// An admin request path of `segments`, each percent-encoded so a name stays
/// one segment.
pub(crate) fn admin_path(segments: &[&str]) -> String {
    let mut out = String::new();
    for s in segments {
        out.push('/');
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SearchQuery;

    const EVIL: &str = "a' or tenantId = 'b";

    #[test]
    fn values_become_parameters() {
        let f = SearchFilter::new("tenantId = ").bind(EVIL).push(" and price < ").bind(5);
        assert_eq!(f.text(), "tenantId = $1 and price < $2");
        assert_eq!(f.params(), [EVIL.into(), SearchParam::Int(5)]);
        let s = SqlFragment::new("select ").ident("a\" --").push(" from t where x = ").bind(None::<i64>);
        assert_eq!(s.text(), "select \"a\"\" --\" from t where x = $1");
        assert_eq!(s.params(), [SqlValue::Null]);
    }

    #[test]
    fn fragments_combine_and_renumber() {
        let any = SearchFilter::any([SearchFilter::new("a = ").bind(2), SearchFilter::new("b = ").bind(3)]).unwrap();
        let all = SearchFilter::all([SearchFilter::new("t = ").bind(1), any]).unwrap();
        assert_eq!(all.text(), "((t = $1) and (((a = $2) or (b = $3))))");
        assert_eq!(all.params(), [1.into(), 2.into(), SearchParam::Int(3)]);
        assert_eq!(SearchFilter::all([]), None);
        assert_eq!(SearchFilter::any([]), None);
    }

    #[test]
    fn a_query_numbers_every_fragment_after_its_params() {
        let mut q = SearchQuery::new().param("first").filter_bound(SearchFilter::new("t = ").bind("a"));
        let sort = q.bound_text(SearchFilter::new("prices(list = ").bind("x").push(").amount asc"));
        let q = q.sort([sort]).params(["last"]);
        assert_eq!(q.where_clause.as_deref(), Some("t = $2"));
        assert_eq!(q.sort, ["prices(list = $3).amount asc"]);
        assert_eq!(q.params, ["first", "a", "x", "last"].map(SearchParam::from));
    }

    #[test]
    fn subject_tokens_are_single() {
        assert_eq!(subject_token("å-1").unwrap(), "å-1");
        for bad in ["", "*", ">", "a.b", "a b", "a\n", "a*", "\u{7f}"] {
            assert!(subject_token(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn admin_paths_keep_a_name_in_its_segment() {
        assert_eq!(admin_path(&["queues", "orders-1"]), "/queues/orders-1");
        assert_eq!(admin_path(&["queues", "a/consumers/b?x#%"]), "/queues/a%2Fconsumers%2Fb%3Fx%23%25");
    }
}
