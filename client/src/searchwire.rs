//! Binary wire codec for native search operations (`SEARCH_REQ` / `SEARCH_RESP`
//! / `SEARCH_CHUNK`, and inter-node mesh forwarding `S_OP`).
//!
//! Fixed-width integers are big-endian (matching `proto.rs` and `sqlwire.rs`);
//! string/blob lengths and list counts use unsigned LEB128 varints (`varuint`),
//! and vector query values are packed as little-endian `f32`s for direct
//! zero-parsing handoff.

use crate::SearchFilter;
use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::proto::ProtoError;
use crate::resources::ResourceOutcome;

// --- Error codes ---

pub const SEARCH_INVALID: u8 = 1;
pub const SEARCH_NOT_FOUND: u8 = 2;
pub const SEARCH_PERMISSION: u8 = 3;
pub const SEARCH_CONFLICT: u8 = 4;
pub const SEARCH_UNAVAILABLE: u8 = 5;
pub const SEARCH_MEMORY_FULL: u8 = 6;
pub const SEARCH_INTERNAL: u8 = 7;
pub const SEARCH_PAYLOAD_TOO_LARGE: u8 = 8;
pub const SEARCH_UNKNOWN: u8 = 9;
pub const SEARCH_UNAUTHENTICATED: u8 = 10;

// --- Op tags ---

pub const OP_LIST_COLLECTIONS: u8 = 1;
pub const OP_GET_COLLECTION: u8 = 2;
pub const OP_ENSURE_COLLECTION: u8 = 3;
pub const OP_DELETE_COLLECTION: u8 = 4;
pub const OP_GET_DOC: u8 = 5;
pub const OP_UPSERT_DOC: u8 = 6;
pub const OP_PATCH_DOC: u8 = 7;
pub const OP_DELETE_DOC: u8 = 8;
pub const OP_DELETE_WHERE: u8 = 9;
pub const OP_IMPORT_DOCS: u8 = 10;
pub const OP_SEARCH: u8 = 11;
pub const OP_MULTI_SEARCH: u8 = 12;
pub const OP_DIFF_SCHEMA: u8 = 13;
pub const OP_CREATE_SNAPSHOT: u8 = 14;
pub const OP_CLOSE_SNAPSHOT: u8 = 15;

// --- Reply tags ---

pub const REPLY_ERROR: u8 = 0;
pub const REPLY_COLLECTIONS: u8 = 1;
pub const REPLY_COLLECTION: u8 = 2;
pub const REPLY_ENSURED: u8 = 3;
pub const REPLY_DELETED: u8 = 4;
pub const REPLY_DOC: u8 = 5;
pub const REPLY_DELETED_COUNT: u8 = 6;
pub const REPLY_IMPORT_RESULT: u8 = 7;
pub const REPLY_SEARCH_RESULT: u8 = 8;
pub const REPLY_MULTI_SEARCH_RESULT: u8 = 9;
pub const REPLY_SCHEMA_DIFF: u8 = 10;
pub const REPLY_SNAPSHOT: u8 = 11;

// --- Chunk flags ---

pub const SEARCH_CHUNK_FINAL: u8 = 1;

// --- Schema types ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CollationStrength {
    Primary = 1,
    Secondary = 2,
    Tertiary = 3,
    Quaternary = 4,
}

impl CollationStrength {
    pub fn as_str(self) -> &'static str {
        match self {
            CollationStrength::Primary => "primary",
            CollationStrength::Secondary => "secondary",
            CollationStrength::Tertiary => "tertiary",
            CollationStrength::Quaternary => "quaternary",
        }
    }

    pub fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            1 => Ok(CollationStrength::Primary),
            2 => Ok(CollationStrength::Secondary),
            3 => Ok(CollationStrength::Tertiary),
            4 => Ok(CollationStrength::Quaternary),
            _ => Err(ProtoError::Invalid("unknown collation strength")),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CollationSpec {
    pub strength: Option<CollationStrength>,
    pub numeric: bool,
}

/// Declaration of one indexed field in a collection schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    pub name: String,
    /// SQL-aligned type string: `text`, `keyword`, `int`, `float`, `bool`,
    /// `timestamptz`, `geopoint`, `vector(dims)`, `json[]`, or `<scalar>[]`.
    pub ty: String,
    pub required: bool,
    pub facet: bool,
    pub sort: bool,
    pub case_insensitive: bool,
    pub reference: Option<String>,
    pub locale: Option<String>,
    pub collation: Option<CollationSpec>,
    pub stem: bool,
    pub fold_accents: bool,
    /// Nested sub-fields (for `json[]`).
    pub fields: Vec<FieldSpec>,
}

impl FieldSpec {
    pub fn new(name: impl Into<String>, ty: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ty: ty.into(),
            required: false,
            facet: false,
            sort: false,
            case_insensitive: false,
            reference: None,
            locale: None,
            collation: None,
            stem: false,
            fold_accents: false,
            fields: Vec::new(),
        }
    }

    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }

    pub fn facet(mut self) -> Self {
        self.facet = true;
        self
    }

    pub fn sort(mut self) -> Self {
        self.sort = true;
        self
    }

    pub fn case_insensitive(mut self) -> Self {
        self.case_insensitive = true;
        self
    }

    pub fn reference(mut self, target: impl Into<String>) -> Self {
        self.reference = Some(target.into());
        self
    }

    pub fn locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = Some(locale.into());
        self
    }

    pub fn collation(mut self, collation: CollationSpec) -> Self {
        self.collation = Some(collation);
        self
    }

    pub fn stem(mut self) -> Self {
        self.stem = true;
        self
    }

    pub fn fold_accents(mut self) -> Self {
        self.fold_accents = true;
        self
    }

    pub fn fields(mut self, fields: impl IntoIterator<Item = FieldSpec>) -> Self {
        self.fields = fields.into_iter().collect();
        self
    }
}

/// Specification passed to `ensure_collection`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectionSpec {
    pub fields: Vec<FieldSpec>,
}

impl CollectionSpec {
    pub fn new(fields: impl IntoIterator<Item = FieldSpec>) -> Self {
        Self { fields: fields.into_iter().collect() }
    }

    pub fn field(mut self, f: FieldSpec) -> Self {
        self.fields.push(f);
        self
    }
}

/// Collection metadata and live stats returned by search operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectionInfo {
    pub name: String,
    /// UTC creation timestamp.
    pub created_at: crate::Timestamp,
    pub fields: Vec<FieldSpec>,
    pub documents: u64,
    pub segments: u32,
    pub index_bytes: u64,
    pub schema_version: u32,
    pub reindexing: bool,
    pub unfit_documents: u64,
    pub unfit_example: Option<String>,
}

/// Result of `ensure_collection`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedCollection {
    pub outcome: ResourceOutcome,
    pub collection: CollectionInfo,
}

/// One field whose schema definition differs between live and desired schemas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldChange {
    pub name: String,
    pub before: FieldSpec,
    pub after: FieldSpec,
}

/// Non-mutating diff between a live collection (if present) and a desired [`CollectionSpec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaDiff {
    pub exists: bool,
    pub in_sync: bool,
    pub schema_version: u32,
    pub added: Vec<FieldSpec>,
    pub removed: Vec<FieldSpec>,
    pub changed: Vec<FieldChange>,
    pub unchanged: Vec<String>,
    pub reindex_required: bool,
}

/// Recursively sort nested `fields` by name for order-independent field comparison.
pub fn canonicalize_field_spec(f: &mut FieldSpec) {
    if !f.fields.is_empty() {
        for sub in &mut f.fields {
            canonicalize_field_spec(sub);
        }
        f.fields.sort_by(|a, b| a.name.cmp(&b.name));
    }
}

/// Compare optional live fields + `schema_version` against desired [`FieldSpec`]s.
pub fn diff_field_specs(live: Option<(&[FieldSpec], u32)>, desired: &[FieldSpec]) -> SchemaDiff {
    let mut desired_map = std::collections::BTreeMap::new();
    for f in desired {
        let mut c = f.clone();
        canonicalize_field_spec(&mut c);
        desired_map.insert(c.name.clone(), c);
    }
    let Some((live_fields, schema_version)) = live else {
        return SchemaDiff {
            exists: false,
            in_sync: false,
            schema_version: 0,
            added: desired_map.into_values().collect(),
            removed: Vec::new(),
            changed: Vec::new(),
            unchanged: Vec::new(),
            reindex_required: false,
        };
    };
    let mut live_map = std::collections::BTreeMap::new();
    for f in live_fields {
        let mut c = f.clone();
        canonicalize_field_spec(&mut c);
        live_map.insert(c.name.clone(), c);
    }
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged = Vec::new();
    for (name, after) in &desired_map {
        match live_map.get(name) {
            None => added.push(after.clone()),
            Some(before) if before == after => unchanged.push(name.clone()),
            Some(before) => changed.push(FieldChange { name: name.clone(), before: before.clone(), after: after.clone() }),
        }
    }
    for (name, before) in &live_map {
        if !desired_map.contains_key(name) {
            removed.push(before.clone());
        }
    }
    let in_sync = added.is_empty() && removed.is_empty() && changed.is_empty();
    let reindex_required = !added.is_empty() || !changed.is_empty();
    SchemaDiff { exists: true, in_sync, schema_version, added, removed, changed, unchanged, reindex_required }
}

/// Pure comparison between an existing `CollectionInfo` (or `None` if absent) and a desired `CollectionSpec`.
pub fn diff_collection_schema(live: Option<&CollectionInfo>, desired: &CollectionSpec) -> SchemaDiff {
    match live {
        Some(info) => diff_field_specs(Some((&info.fields, info.schema_version)), &desired.fields),
        None => diff_field_specs(None, &desired.fields),
    }
}

// --- Query types ---

/// A typed positional parameter value (`$1`, `$2`, ...) or facet selection value.
#[derive(Clone, Debug, PartialEq)]
pub enum SearchParam {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<SearchParam>),
}

impl From<bool> for SearchParam {
    fn from(v: bool) -> Self {
        SearchParam::Bool(v)
    }
}
impl From<i64> for SearchParam {
    fn from(v: i64) -> Self {
        SearchParam::Int(v)
    }
}
impl From<i32> for SearchParam {
    fn from(v: i32) -> Self {
        SearchParam::Int(v as i64)
    }
}
impl From<u32> for SearchParam {
    fn from(v: u32) -> Self {
        SearchParam::Int(v as i64)
    }
}
impl From<f64> for SearchParam {
    fn from(v: f64) -> Self {
        SearchParam::Float(v)
    }
}
impl From<f32> for SearchParam {
    fn from(v: f32) -> Self {
        SearchParam::Float(v as f64)
    }
}
impl From<&str> for SearchParam {
    fn from(v: &str) -> Self {
        SearchParam::String(v.to_string())
    }
}
impl From<String> for SearchParam {
    fn from(v: String) -> Self {
        SearchParam::String(v)
    }
}
impl From<crate::Timestamp> for SearchParam {
    fn from(v: crate::Timestamp) -> Self {
        SearchParam::String(v.to_string())
    }
}
impl<T: Into<SearchParam>> From<Vec<T>> for SearchParam {
    fn from(v: Vec<T>) -> Self {
        SearchParam::Array(v.into_iter().map(Into::into).collect())
    }
}
impl<T: Clone + Into<SearchParam>> From<&[T]> for SearchParam {
    fn from(v: &[T]) -> Self {
        SearchParam::Array(v.iter().cloned().map(Into::into).collect())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct VectorQuery {
    pub field: String,
    pub values: Vec<f32>,
}

/// One entry in `SearchQuery::include`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IncludeSpec {
    /// A top-level or dotted field path.
    Field(String),
    /// A nested array-of-objects field with optional element filter and sub-field list.
    Nested {
        field: String,
        where_clause: Option<String>,
        fields: Vec<String>,
    },
}

impl From<&str> for IncludeSpec {
    fn from(s: &str) -> Self {
        IncludeSpec::Field(s.to_string())
    }
}
impl From<String> for IncludeSpec {
    fn from(s: String) -> Self {
        IncludeSpec::Field(s)
    }
}

/// Embed related documents from a referenced collection in each hit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinSpec {
    pub collection: String,
    pub where_clause: Option<String>,
    /// Empty or `["*"]` includes all fields of the related document.
    pub fields: Vec<String>,
}

impl JoinSpec {
    pub fn new(collection: impl Into<String>) -> Self {
        Self { collection: collection.into(), where_clause: None, fields: Vec::new() }
    }

    pub fn fields<I, S>(mut self, fields: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.fields = fields.into_iter().map(Into::into).collect();
        self
    }

    pub fn where_clause(mut self, clause: impl Into<String>) -> Self {
        self.where_clause = Some(clause.into());
        self
    }
}

/// Embed related documents from another catalog (or any collection without a
/// schema `reference`) onto each hit of the returned page (post-page enrichment).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkSpec {
    /// Target catalog name in the same namespace.
    pub catalog: String,
    /// Target collection name in `catalog`.
    pub collection: String,
    /// Field path on each primary hit document holding the linking key (scalar or array).
    pub from: String,
    /// Field on the target collection to match against (`None` defaults to `"id"`).
    pub to: Option<String>,
    /// Output key on each hit (`None` defaults to `collection`).
    pub as_field: Option<String>,
    /// Optional `where` filter applied to linked documents.
    pub where_clause: Option<String>,
    /// Empty or `["*"]` includes all fields of the linked document.
    pub fields: Vec<String>,
}

impl LinkSpec {
    pub fn new(
        catalog: impl Into<String>,
        collection: impl Into<String>,
        from: impl Into<String>,
    ) -> Self {
        Self {
            catalog: catalog.into(),
            collection: collection.into(),
            from: from.into(),
            to: None,
            as_field: None,
            where_clause: None,
            fields: Vec::new(),
        }
    }

    pub fn to(mut self, field: impl Into<String>) -> Self {
        self.to = Some(field.into());
        self
    }

    pub fn as_field(mut self, name: impl Into<String>) -> Self {
        self.as_field = Some(name.into());
        self
    }

    pub fn where_clause(mut self, clause: impl Into<String>) -> Self {
        self.where_clause = Some(clause.into());
        self
    }

    pub fn fields<I, S>(mut self, fields: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.fields = fields.into_iter().map(Into::into).collect();
        self
    }
}

/// One facet request, supporting disjunctive `selected` values.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FacetSpec {
    pub field: String,
    /// Optional joined collection name when faceting a related collection's field.
    pub collection: Option<String>,
    /// Selected facet values (disjunctive: applied to hits and all other facets,
    /// excluded when counting this facet itself).
    pub selected: Vec<SearchParam>,
    pub limit: Option<u32>,
    pub prefix: Option<String>,
    pub return_parent: bool,
}

impl FacetSpec {
    pub fn new(field: impl Into<String>) -> Self {
        Self { field: field.into(), ..Default::default() }
    }

    pub fn joined(collection: impl Into<String>, field: impl Into<String>) -> Self {
        Self { field: field.into(), collection: Some(collection.into()), ..Default::default() }
    }

    pub fn selected<I, V>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = V>,
        V: Into<SearchParam>,
    {
        self.selected = values.into_iter().map(Into::into).collect();
        self
    }

    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    pub fn return_parent(mut self) -> Self {
        self.return_parent = true;
        self
    }

    /// Canonical key used in `SearchResult::facets` (`field` or `collection:field`).
    pub fn key(&self) -> String {
        match &self.collection {
            Some(c) => format!("{c}:{}", self.field),
            None => self.field.clone(),
        }
    }
}

impl From<&str> for FacetSpec {
    fn from(s: &str) -> Self {
        FacetSpec::new(s)
    }
}
impl From<String> for FacetSpec {
    fn from(s: String) -> Self {
        FacetSpec::new(s)
    }
}

/// Structured search query.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SearchQuery {
    pub q: Option<String>,
    pub query_by: Vec<String>,
    pub where_clause: Option<String>,
    pub params: Vec<SearchParam>,
    pub sort: Vec<String>,
    pub vector: Option<VectorQuery>,
    pub include: Vec<IncludeSpec>,
    pub exclude: Vec<String>,
    pub join: Vec<JoinSpec>,
    pub link: Vec<LinkSpec>,
    pub facets: Vec<FacetSpec>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
    /// Search the catalog as it was when this snapshot was taken
    /// (`Catalog::snapshot`) instead of as it is now.
    pub snapshot: Option<String>,
}

impl SearchQuery {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn q(mut self, q: impl Into<String>) -> Self {
        self.q = Some(q.into());
        self
    }

    pub fn query_by<I, S>(mut self, fields: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.query_by = fields.into_iter().map(Into::into).collect();
        self
    }

    pub fn filter(mut self, where_clause: impl Into<String>) -> Self {
        self.where_clause = Some(where_clause.into());
        self
    }

    /// [`SearchQuery::filter`] with bound values: they are added to `params`
    /// and the text is numbered to match.
    pub fn filter_bound(mut self, filter: SearchFilter) -> Self {
        self.where_clause = Some(filter.append_to(&mut self.params));
        self
    }

    /// Add the values of `b` to `params` and return its text, for a sort key or
    /// the `where` of an include, join or link.
    pub fn bound_text(&mut self, b: SearchFilter) -> String {
        b.append_to(&mut self.params)
    }

    pub fn param(mut self, v: impl Into<SearchParam>) -> Self {
        self.params.push(v.into());
        self
    }

    /// Add parameter values after those already there.
    pub fn params<I, V>(mut self, params: I) -> Self
    where
        I: IntoIterator<Item = V>,
        V: Into<SearchParam>,
    {
        self.params.extend(params.into_iter().map(Into::into));
        self
    }

    pub fn sort<I, S>(mut self, specs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.sort = specs.into_iter().map(Into::into).collect();
        self
    }

    pub fn vector(mut self, field: impl Into<String>, values: Vec<f32>) -> Self {
        self.vector = Some(VectorQuery { field: field.into(), values });
        self
    }

    pub fn include<I, V>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = V>,
        V: Into<IncludeSpec>,
    {
        self.include = items.into_iter().map(Into::into).collect();
        self
    }

    pub fn exclude<I, S>(mut self, fields: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.exclude = fields.into_iter().map(Into::into).collect();
        self
    }

    pub fn join(mut self, spec: JoinSpec) -> Self {
        self.join.push(spec);
        self
    }

    pub fn link(mut self, spec: LinkSpec) -> Self {
        self.link.push(spec);
        self
    }

    pub fn facet(mut self, spec: impl Into<FacetSpec>) -> Self {
        self.facets.push(spec.into());
        self
    }

    pub fn facets<I, F>(mut self, specs: I) -> Self
    where
        I: IntoIterator<Item = F>,
        F: Into<FacetSpec>,
    {
        self.facets = specs.into_iter().map(Into::into).collect();
        self
    }

    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    pub fn offset(mut self, offset: u32) -> Self {
        self.offset = Some(offset);
        self
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MultiSearchItem {
    pub namespace: Option<String>,
    pub catalog: String,
    pub collection: String,
    pub query: SearchQuery,
}

// --- Result types ---

#[derive(Clone, Debug, PartialEq)]
pub enum FacetValue {
    String(String),
    Int(i64),
    Float(f64),
    Bool(bool),
}

#[derive(Clone, Debug, PartialEq)]
pub struct FacetCount {
    pub value: FacetValue,
    pub count: u64,
    pub selected: bool,
    pub parent: Option<Bytes>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FacetStats {
    pub min: f64,
    pub max: f64,
    pub sum: f64,
    pub avg: f64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct FacetResult {
    pub counts: Vec<FacetCount>,
    pub stats: Option<FacetStats>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchHit {
    pub document: Bytes,
    pub score: Option<f32>,
    pub vector_distance: Option<f32>,
    pub geo_distance_meters: Vec<(String, f64)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SearchResult {
    pub found: u64,
    pub search_time_ms: u64,
    pub hits: Vec<SearchHit>,
    pub facets: Vec<(String, FacetResult)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportItemResult {
    pub ok: bool,
    pub id: String,
    pub error: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchWireError {
    pub code: u8,
    pub message: String,
}

// --- Operations & Replies ---

#[derive(Clone, Debug, PartialEq)]
pub enum SearchOp {
    ListCollections {
        catalog: String,
    },
    GetCollection {
        catalog: String,
        name: String,
    },
    EnsureCollection {
        catalog: String,
        name: String,
        fields: Vec<FieldSpec>,
    },
    DeleteCollection {
        catalog: String,
        name: String,
    },
    GetDoc {
        catalog: String,
        collection: String,
        id: String,
    },
    UpsertDoc {
        catalog: String,
        collection: String,
        doc: Bytes,
    },
    PatchDoc {
        catalog: String,
        collection: String,
        id: String,
        patch: Bytes,
    },
    DeleteDoc {
        catalog: String,
        collection: String,
        id: String,
    },
    DeleteWhere {
        catalog: String,
        collection: String,
        where_clause: Option<String>,
        params: Vec<SearchParam>,
        q: Option<String>,
        query_by: Vec<String>,
    },
    ImportDocs {
        catalog: String,
        collection: String,
        docs: Vec<Bytes>,
    },
    Search {
        catalog: String,
        collection: String,
        query: SearchQuery,
    },
    MultiSearch {
        searches: Vec<MultiSearchItem>,
    },
    DiffSchema {
        catalog: String,
        name: String,
        fields: Vec<FieldSpec>,
    },
    /// Keep the catalog's collections as they are now, for searches that
    /// name the snapshot.
    CreateSnapshot {
        catalog: String,
    },
    CloseSnapshot {
        catalog: String,
        snapshot: String,
    },
}

impl SearchOp {
    /// The snapshot this operation is about: only the node that took it has it.
    pub fn snapshot(&self) -> Option<&str> {
        match self {
            SearchOp::Search { query, .. } => query.snapshot.as_deref(),
            SearchOp::CloseSnapshot { snapshot, .. } => Some(snapshot),
            _ => None,
        }
    }

    /// Target catalog name for routing (`None` for multi-search across catalogs).
    pub fn catalog(&self) -> Option<&str> {
        match self {
            SearchOp::ListCollections { catalog }
            | SearchOp::GetCollection { catalog, .. }
            | SearchOp::EnsureCollection { catalog, .. }
            | SearchOp::DeleteCollection { catalog, .. }
            | SearchOp::GetDoc { catalog, .. }
            | SearchOp::UpsertDoc { catalog, .. }
            | SearchOp::PatchDoc { catalog, .. }
            | SearchOp::DeleteDoc { catalog, .. }
            | SearchOp::DeleteWhere { catalog, .. }
            | SearchOp::ImportDocs { catalog, .. }
            | SearchOp::Search { catalog, .. }
            | SearchOp::DiffSchema { catalog, .. }
            | SearchOp::CreateSnapshot { catalog }
            | SearchOp::CloseSnapshot { catalog, .. } => Some(catalog.as_str()),
            SearchOp::MultiSearch { searches } => {
                let first = searches.first()?;
                if first.namespace.is_none()
                    && searches.iter().all(|s| s.namespace.is_none() && s.catalog == first.catalog)
                {
                    Some(first.catalog.as_str())
                } else {
                    None
                }
            }
        }
    }

    /// Whether this operation is a read (may route to any serving reader).
    pub fn is_read(&self) -> bool {
        matches!(
            self,
            SearchOp::ListCollections { .. }
                | SearchOp::GetCollection { .. }
                | SearchOp::GetDoc { .. }
                | SearchOp::Search { .. }
                | SearchOp::MultiSearch { .. }
                | SearchOp::DiffSchema { .. }
                | SearchOp::CreateSnapshot { .. }
                | SearchOp::CloseSnapshot { .. }
        )
    }

    /// Whether this operation is safe to retry automatically after a disconnect.
    pub fn is_idempotent(&self) -> bool {
        self.is_read()
            || matches!(
                self,
                SearchOp::EnsureCollection { .. }
                    | SearchOp::DeleteCollection { .. }
                    | SearchOp::DeleteDoc { .. }
            )
    }

    pub fn encode(&self) -> Bytes {
        let cap = match self {
            SearchOp::UpsertDoc { catalog, collection, doc } => 16 + catalog.len() + collection.len() + doc.len(),
            SearchOp::PatchDoc { catalog, collection, id, patch } => {
                16 + catalog.len() + collection.len() + id.len() + patch.len()
            }
            SearchOp::ImportDocs { catalog, collection, docs } => docs
                .iter()
                .map(|d| d.len() + 8)
                .sum::<usize>()
                .saturating_add(16 + catalog.len() + collection.len())
                .min(8 * 1024 * 1024),
            _ => 128,
        };
        let mut buf = BytesMut::with_capacity(cap);
        self.encode_into(&mut buf);
        buf.freeze()
    }

    pub fn encode_into(&self, buf: &mut BytesMut) {
        match self {
            SearchOp::ListCollections { catalog } => {
                buf.put_u8(OP_LIST_COLLECTIONS);
                put_vstr(buf, catalog);
            }
            SearchOp::GetCollection { catalog, name } => {
                buf.put_u8(OP_GET_COLLECTION);
                put_vstr(buf, catalog);
                put_vstr(buf, name);
            }
            SearchOp::EnsureCollection { catalog, name, fields } => {
                buf.put_u8(OP_ENSURE_COLLECTION);
                put_vstr(buf, catalog);
                put_vstr(buf, name);
                put_field_specs(buf, fields);
            }
            SearchOp::DeleteCollection { catalog, name } => {
                buf.put_u8(OP_DELETE_COLLECTION);
                put_vstr(buf, catalog);
                put_vstr(buf, name);
            }
            SearchOp::GetDoc { catalog, collection, id } => {
                buf.put_u8(OP_GET_DOC);
                put_vstr(buf, catalog);
                put_vstr(buf, collection);
                put_vstr(buf, id);
            }
            SearchOp::UpsertDoc { catalog, collection, doc } => {
                buf.put_u8(OP_UPSERT_DOC);
                put_vstr(buf, catalog);
                put_vstr(buf, collection);
                put_vbytes(buf, doc);
            }
            SearchOp::PatchDoc { catalog, collection, id, patch } => {
                buf.put_u8(OP_PATCH_DOC);
                put_vstr(buf, catalog);
                put_vstr(buf, collection);
                put_vstr(buf, id);
                put_vbytes(buf, patch);
            }
            SearchOp::DeleteDoc { catalog, collection, id } => {
                buf.put_u8(OP_DELETE_DOC);
                put_vstr(buf, catalog);
                put_vstr(buf, collection);
                put_vstr(buf, id);
            }
            SearchOp::DeleteWhere { catalog, collection, where_clause, params, q, query_by } => {
                buf.put_u8(OP_DELETE_WHERE);
                put_vstr(buf, catalog);
                put_vstr(buf, collection);
                put_opt_vstr(buf, where_clause.as_deref());
                put_params(buf, params);
                put_opt_vstr(buf, q.as_deref());
                put_vstrs(buf, query_by);
            }
            SearchOp::ImportDocs { catalog, collection, docs } => {
                buf.put_u8(OP_IMPORT_DOCS);
                put_vstr(buf, catalog);
                put_vstr(buf, collection);
                put_varuint(buf, docs.len() as u32);
                for doc in docs {
                    put_vbytes(buf, doc);
                }
            }
            SearchOp::Search { catalog, collection, query } => {
                buf.put_u8(OP_SEARCH);
                put_vstr(buf, catalog);
                put_vstr(buf, collection);
                put_search_query(buf, query);
            }
            SearchOp::MultiSearch { searches } => {
                buf.put_u8(OP_MULTI_SEARCH);
                put_varuint(buf, searches.len() as u32);
                for item in searches {
                    put_opt_vstr(buf, item.namespace.as_deref());
                    put_vstr(buf, &item.catalog);
                    put_vstr(buf, &item.collection);
                    put_search_query(buf, &item.query);
                }
            }
            SearchOp::DiffSchema { catalog, name, fields } => {
                buf.put_u8(OP_DIFF_SCHEMA);
                put_vstr(buf, catalog);
                put_vstr(buf, name);
                put_field_specs(buf, fields);
            }
            SearchOp::CreateSnapshot { catalog } => {
                buf.put_u8(OP_CREATE_SNAPSHOT);
                put_vstr(buf, catalog);
            }
            SearchOp::CloseSnapshot { catalog, snapshot } => {
                buf.put_u8(OP_CLOSE_SNAPSHOT);
                put_vstr(buf, catalog);
                put_vstr(buf, snapshot);
            }
        }
    }

    pub fn decode(mut data: Bytes) -> Result<Self, ProtoError> {
        let tag = get_u8(&mut data)?;
        let op = match tag {
            OP_LIST_COLLECTIONS => SearchOp::ListCollections { catalog: get_vstr(&mut data)? },
            OP_GET_COLLECTION => {
                SearchOp::GetCollection { catalog: get_vstr(&mut data)?, name: get_vstr(&mut data)? }
            }
            OP_ENSURE_COLLECTION => {
                let catalog = get_vstr(&mut data)?;
                let name = get_vstr(&mut data)?;
                let fields = get_field_specs(&mut data, 0)?;
                SearchOp::EnsureCollection { catalog, name, fields }
            }
            OP_DELETE_COLLECTION => {
                SearchOp::DeleteCollection { catalog: get_vstr(&mut data)?, name: get_vstr(&mut data)? }
            }
            OP_GET_DOC => SearchOp::GetDoc {
                catalog: get_vstr(&mut data)?,
                collection: get_vstr(&mut data)?,
                id: get_vstr(&mut data)?,
            },
            OP_UPSERT_DOC => SearchOp::UpsertDoc {
                catalog: get_vstr(&mut data)?,
                collection: get_vstr(&mut data)?,
                doc: get_vbytes(&mut data)?,
            },
            OP_PATCH_DOC => SearchOp::PatchDoc {
                catalog: get_vstr(&mut data)?,
                collection: get_vstr(&mut data)?,
                id: get_vstr(&mut data)?,
                patch: get_vbytes(&mut data)?,
            },
            OP_DELETE_DOC => SearchOp::DeleteDoc {
                catalog: get_vstr(&mut data)?,
                collection: get_vstr(&mut data)?,
                id: get_vstr(&mut data)?,
            },
            OP_DELETE_WHERE => SearchOp::DeleteWhere {
                catalog: get_vstr(&mut data)?,
                collection: get_vstr(&mut data)?,
                where_clause: get_opt_vstr(&mut data)?,
                params: get_params(&mut data, 0)?,
                q: get_opt_vstr(&mut data)?,
                query_by: get_vstrs(&mut data)?,
            },
            OP_IMPORT_DOCS => {
                let catalog = get_vstr(&mut data)?;
                let collection = get_vstr(&mut data)?;
                let n = get_varuint(&mut data)? as usize;
                let mut docs = Vec::with_capacity(n.min(data.remaining() / 2).min(1024));
                for _ in 0..n {
                    docs.push(get_vbytes(&mut data)?);
                }
                SearchOp::ImportDocs { catalog, collection, docs }
            }
            OP_SEARCH => SearchOp::Search {
                catalog: get_vstr(&mut data)?,
                collection: get_vstr(&mut data)?,
                query: get_search_query(&mut data)?,
            },
            OP_MULTI_SEARCH => {
                let n = get_varuint(&mut data)? as usize;
                let mut searches = Vec::with_capacity(n.min(data.remaining() / 4).min(64));
                for _ in 0..n {
                    searches.push(MultiSearchItem {
                        namespace: get_opt_vstr(&mut data)?,
                        catalog: get_vstr(&mut data)?,
                        collection: get_vstr(&mut data)?,
                        query: get_search_query(&mut data)?,
                    });
                }
                SearchOp::MultiSearch { searches }
            }
            OP_DIFF_SCHEMA => {
                let catalog = get_vstr(&mut data)?;
                let name = get_vstr(&mut data)?;
                let fields = get_field_specs(&mut data, 0)?;
                SearchOp::DiffSchema { catalog, name, fields }
            }
            OP_CREATE_SNAPSHOT => SearchOp::CreateSnapshot { catalog: get_vstr(&mut data)? },
            OP_CLOSE_SNAPSHOT => {
                SearchOp::CloseSnapshot { catalog: get_vstr(&mut data)?, snapshot: get_vstr(&mut data)? }
            }
            _ => return Err(ProtoError::Invalid("unknown search op")),
        };
        Ok(op)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum SearchReply {
    Error(SearchWireError),
    Collections(Vec<CollectionInfo>),
    Collection(CollectionInfo),
    Ensured {
        outcome: ResourceOutcome,
        collection: CollectionInfo,
    },
    Deleted {
        deleted: bool,
    },
    Doc {
        found: bool,
        doc: Bytes,
    },
    DeletedCount {
        num_deleted: u64,
    },
    ImportResult {
        results: Vec<ImportItemResult>,
    },
    SearchResult(SearchResult),
    MultiSearchResult {
        results: Vec<Result<SearchResult, SearchWireError>>,
    },
    SchemaDiff(SchemaDiff),
    /// A snapshot was taken; it ends after `idle_timeout_ms` without a request.
    Snapshot {
        id: String,
        idle_timeout_ms: u32,
    },
}

impl SearchReply {
    pub fn error(code: u8, message: impl Into<String>) -> Self {
        SearchReply::Error(SearchWireError { code, message: message.into() })
    }

    pub fn encode(&self) -> Bytes {
        let cap = match self {
            SearchReply::Error(e) => 16 + e.message.len(),
            SearchReply::Collections(cols) => cols.len().saturating_mul(64).saturating_add(16).min(1024 * 1024),
            SearchReply::Collection(_) | SearchReply::Ensured { .. } | SearchReply::SchemaDiff(_) => 256,
            SearchReply::Snapshot { id, .. } => id.len() + 8,
            SearchReply::Deleted { .. } => 8,
            SearchReply::Doc { found, doc } => if *found { doc.len().saturating_add(16) } else { 8 },
            SearchReply::DeletedCount { .. } => 16,
            SearchReply::ImportResult { results } => {
                results.len().saturating_mul(24).saturating_add(32).min(4 * 1024 * 1024)
            }
            SearchReply::SearchResult(r) => r
                .hits
                .iter()
                .map(|h| h.document.len() + 24)
                .sum::<usize>()
                .saturating_add(r.facets.len().saturating_mul(64))
                .saturating_add(64)
                .min(4 * 1024 * 1024),
            SearchReply::MultiSearchResult { results } => results
                .iter()
                .map(|r| match r {
                    Ok(res) => res
                        .hits
                        .iter()
                        .map(|h| h.document.len() + 24)
                        .sum::<usize>()
                        .saturating_add(res.facets.len().saturating_mul(64))
                        .saturating_add(64),
                    Err(e) => e.message.len() + 8,
                })
                .sum::<usize>()
                .saturating_add(16)
                .min(4 * 1024 * 1024),
        };
        let mut buf = BytesMut::with_capacity(cap);
        self.encode_into(&mut buf);
        buf.freeze()
    }

    pub fn encode_into(&self, buf: &mut BytesMut) {
        match self {
            SearchReply::Error(e) => {
                buf.put_u8(REPLY_ERROR);
                buf.put_u8(e.code);
                put_vstr(buf, &e.message);
            }
            SearchReply::Collections(cols) => {
                buf.put_u8(REPLY_COLLECTIONS);
                put_varuint(buf, cols.len() as u32);
                for c in cols {
                    put_collection_info(buf, c);
                }
            }
            SearchReply::Collection(c) => {
                buf.put_u8(REPLY_COLLECTION);
                put_collection_info(buf, c);
            }
            SearchReply::Ensured { outcome, collection } => {
                buf.put_u8(REPLY_ENSURED);
                let code = match outcome {
                    ResourceOutcome::Created => 0,
                    ResourceOutcome::Updated => 1,
                    ResourceOutcome::Unchanged => 2,
                };
                buf.put_u8(code);
                put_collection_info(buf, collection);
            }
            SearchReply::Deleted { deleted } => {
                buf.put_u8(REPLY_DELETED);
                buf.put_u8(u8::from(*deleted));
            }
            SearchReply::Doc { found, doc } => {
                buf.put_u8(REPLY_DOC);
                buf.put_u8(u8::from(*found));
                if *found {
                    put_vbytes(buf, doc);
                }
            }
            SearchReply::DeletedCount { num_deleted } => {
                buf.put_u8(REPLY_DELETED_COUNT);
                buf.put_u64(*num_deleted);
            }
            SearchReply::ImportResult { results } => {
                buf.put_u8(REPLY_IMPORT_RESULT);
                put_varuint(buf, results.len() as u32);
                for item in results {
                    buf.put_u8(u8::from(item.ok));
                    put_vstr(buf, &item.id);
                    if !item.ok {
                        put_vstr(buf, &item.error);
                    }
                }
            }
            SearchReply::SearchResult(r) => {
                buf.put_u8(REPLY_SEARCH_RESULT);
                put_search_result(buf, r);
            }
            SearchReply::MultiSearchResult { results } => {
                buf.put_u8(REPLY_MULTI_SEARCH_RESULT);
                put_varuint(buf, results.len() as u32);
                for r in results {
                    match r {
                        Ok(res) => {
                            buf.put_u8(1);
                            put_search_result(buf, res);
                        }
                        Err(err) => {
                            buf.put_u8(0);
                            buf.put_u8(err.code);
                            put_vstr(buf, &err.message);
                        }
                    }
                }
            }
            SearchReply::SchemaDiff(d) => {
                buf.put_u8(REPLY_SCHEMA_DIFF);
                let mut flags = 0u8;
                if d.exists {
                    flags |= 1 << 0;
                }
                if d.in_sync {
                    flags |= 1 << 1;
                }
                if d.reindex_required {
                    flags |= 1 << 2;
                }
                buf.put_u8(flags);
                buf.put_u32(d.schema_version);
                put_field_specs(buf, &d.added);
                put_field_specs(buf, &d.removed);
                put_varuint(buf, d.changed.len() as u32);
                for c in &d.changed {
                    put_vstr(buf, &c.name);
                    put_field_spec(buf, &c.before);
                    put_field_spec(buf, &c.after);
                }
                put_vstrs(buf, &d.unchanged);
            }
            SearchReply::Snapshot { id, idle_timeout_ms } => {
                buf.put_u8(REPLY_SNAPSHOT);
                put_vstr(buf, id);
                buf.put_u32(*idle_timeout_ms);
            }
        }
    }

    pub fn decode(mut data: Bytes) -> Result<Self, ProtoError> {
        let tag = get_u8(&mut data)?;
        let reply = match tag {
            REPLY_ERROR => {
                let code = get_u8(&mut data)?;
                let message = get_vstr(&mut data)?;
                SearchReply::Error(SearchWireError { code, message })
            }
            REPLY_COLLECTIONS => {
                let n = get_varuint(&mut data)? as usize;
                let mut cols = Vec::with_capacity(n.min(data.remaining() / 32).min(256));
                for _ in 0..n {
                    cols.push(get_collection_info(&mut data)?);
                }
                SearchReply::Collections(cols)
            }
            REPLY_COLLECTION => SearchReply::Collection(get_collection_info(&mut data)?),
            REPLY_ENSURED => {
                let outcome = match get_u8(&mut data)? {
                    0 => ResourceOutcome::Created,
                    1 => ResourceOutcome::Updated,
                    2 => ResourceOutcome::Unchanged,
                    _ => return Err(ProtoError::Invalid("unknown ensure outcome")),
                };
                let collection = get_collection_info(&mut data)?;
                SearchReply::Ensured { outcome, collection }
            }
            REPLY_DELETED => SearchReply::Deleted { deleted: get_u8(&mut data)? != 0 },
            REPLY_DOC => {
                let found = get_u8(&mut data)? != 0;
                let doc = if found { get_vbytes(&mut data)? } else { Bytes::new() };
                SearchReply::Doc { found, doc }
            }
            REPLY_DELETED_COUNT => SearchReply::DeletedCount { num_deleted: get_u64(&mut data)? },
            REPLY_IMPORT_RESULT => {
                let n = get_varuint(&mut data)? as usize;
                let mut results = Vec::with_capacity(n.min(data.remaining() / 2).min(1024));
                for _ in 0..n {
                    let ok = get_u8(&mut data)? != 0;
                    let id = get_vstr(&mut data)?;
                    let error = if ok { String::new() } else { get_vstr(&mut data)? };
                    results.push(ImportItemResult { ok, id, error });
                }
                SearchReply::ImportResult { results }
            }
            REPLY_SEARCH_RESULT => SearchReply::SearchResult(get_search_result(&mut data)?),
            REPLY_MULTI_SEARCH_RESULT => {
                let n = get_varuint(&mut data)? as usize;
                let mut results = Vec::with_capacity(n.min(data.remaining() / 3).min(64));
                for _ in 0..n {
                    let ok = get_u8(&mut data)? != 0;
                    if ok {
                        results.push(Ok(get_search_result(&mut data)?));
                    } else {
                        let code = get_u8(&mut data)?;
                        let message = get_vstr(&mut data)?;
                        results.push(Err(SearchWireError { code, message }));
                    }
                }
                SearchReply::MultiSearchResult { results }
            }
            REPLY_SCHEMA_DIFF => {
                let flags = get_u8(&mut data)?;
                let exists = (flags & (1 << 0)) != 0;
                let in_sync = (flags & (1 << 1)) != 0;
                let reindex_required = (flags & (1 << 2)) != 0;
                let schema_version = get_u32(&mut data)?;
                let added = get_field_specs(&mut data, 0)?;
                let removed = get_field_specs(&mut data, 0)?;
                let n_changed = get_varuint(&mut data)? as usize;
                let mut changed = Vec::with_capacity(n_changed.min(data.remaining() / 8).min(256));
                for _ in 0..n_changed {
                    let name = get_vstr(&mut data)?;
                    let before = get_field_spec(&mut data, 0)?;
                    let after = get_field_spec(&mut data, 0)?;
                    changed.push(FieldChange { name, before, after });
                }
                let unchanged = get_vstrs(&mut data)?;
                SearchReply::SchemaDiff(SchemaDiff {
                    exists,
                    in_sync,
                    schema_version,
                    added,
                    removed,
                    changed,
                    unchanged,
                    reindex_required,
                })
            }
            REPLY_SNAPSHOT => {
                SearchReply::Snapshot { id: get_vstr(&mut data)?, idle_timeout_ms: get_u32(&mut data)? }
            }
            _ => return Err(ProtoError::Invalid("unknown search reply")),
        };
        Ok(reply)
    }
}

// --- Low-level encoding / decoding helpers ---

fn put_varuint(buf: &mut BytesMut, mut n: u32) {
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        buf.put_u8(byte);
        if n == 0 {
            break;
        }
    }
}

fn get_varuint(data: &mut Bytes) -> Result<u32, ProtoError> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = get_u8(data)?;
        result |= ((byte & 0x7f) as u32) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(ProtoError::Invalid("varuint overflow"))
}

fn get_u8(data: &mut Bytes) -> Result<u8, ProtoError> {
    if data.remaining() < 1 {
        return Err(ProtoError::Truncated);
    }
    Ok(data.get_u8())
}

fn get_u32(data: &mut Bytes) -> Result<u32, ProtoError> {
    if data.remaining() < 4 {
        return Err(ProtoError::Truncated);
    }
    Ok(data.get_u32())
}

fn get_u64(data: &mut Bytes) -> Result<u64, ProtoError> {
    if data.remaining() < 8 {
        return Err(ProtoError::Truncated);
    }
    Ok(data.get_u64())
}

fn get_i64(data: &mut Bytes) -> Result<i64, ProtoError> {
    if data.remaining() < 8 {
        return Err(ProtoError::Truncated);
    }
    Ok(data.get_i64())
}

fn get_f32(data: &mut Bytes) -> Result<f32, ProtoError> {
    if data.remaining() < 4 {
        return Err(ProtoError::Truncated);
    }
    Ok(data.get_f32())
}

fn get_f64(data: &mut Bytes) -> Result<f64, ProtoError> {
    if data.remaining() < 8 {
        return Err(ProtoError::Truncated);
    }
    Ok(data.get_f64())
}

fn put_vbytes(buf: &mut BytesMut, b: &[u8]) {
    put_varuint(buf, b.len() as u32);
    buf.put_slice(b);
}

fn get_vbytes(data: &mut Bytes) -> Result<Bytes, ProtoError> {
    let len = get_varuint(data)? as usize;
    if data.remaining() < len {
        return Err(ProtoError::Truncated);
    }
    Ok(data.split_to(len))
}

fn put_vstr(buf: &mut BytesMut, s: &str) {
    put_vbytes(buf, s.as_bytes());
}

fn get_vstr(data: &mut Bytes) -> Result<String, ProtoError> {
    let len = get_varuint(data)? as usize;
    if data.remaining() < len {
        return Err(ProtoError::Truncated);
    }
    let s = std::str::from_utf8(&data[..len])
        .map_err(|_| ProtoError::Invalid("invalid UTF-8"))?
        .to_owned();
    data.advance(len);
    Ok(s)
}

fn put_opt_vstr(buf: &mut BytesMut, s: Option<&str>) {
    match s {
        Some(v) => {
            buf.put_u8(1);
            put_vstr(buf, v);
        }
        None => buf.put_u8(0),
    }
}

fn get_opt_vstr(data: &mut Bytes) -> Result<Option<String>, ProtoError> {
    if get_u8(data)? != 0 { Ok(Some(get_vstr(data)?)) } else { Ok(None) }
}

fn put_vstrs(buf: &mut BytesMut, items: &[String]) {
    put_varuint(buf, items.len() as u32);
    for s in items {
        put_vstr(buf, s);
    }
}

fn get_vstrs(data: &mut Bytes) -> Result<Vec<String>, ProtoError> {
    let n = get_varuint(data)? as usize;
    let mut out = Vec::with_capacity(n.min(data.remaining()).min(256));
    for _ in 0..n {
        out.push(get_vstr(data)?);
    }
    Ok(out)
}

fn put_field_spec(buf: &mut BytesMut, f: &FieldSpec) {
    put_vstr(buf, &f.name);
    put_vstr(buf, &f.ty);
    let mut flags = 0u16;
    if f.required {
        flags |= 1 << 0;
    }
    if f.facet {
        flags |= 1 << 1;
    }
    if f.sort {
        flags |= 1 << 2;
    }
    if f.case_insensitive {
        flags |= 1 << 3;
    }
    if f.reference.is_some() {
        flags |= 1 << 4;
    }
    if f.locale.is_some() {
        flags |= 1 << 5;
    }
    if f.collation.is_some() {
        flags |= 1 << 6;
    }
    if f.stem {
        flags |= 1 << 7;
    }
    if f.fold_accents {
        flags |= 1 << 8;
    }
    if !f.fields.is_empty() {
        flags |= 1 << 9;
    }
    buf.put_u16(flags);
    if let Some(r) = &f.reference {
        put_vstr(buf, r);
    }
    if let Some(l) = &f.locale {
        put_vstr(buf, l);
    }
    if let Some(c) = &f.collation {
        let s = c.strength.map(|x| x as u8).unwrap_or(0);
        buf.put_u8(s | if c.numeric { 0x80 } else { 0 });
    }
    if !f.fields.is_empty() {
        put_field_specs(buf, &f.fields);
    }
}

fn put_field_specs(buf: &mut BytesMut, fields: &[FieldSpec]) {
    put_varuint(buf, fields.len() as u32);
    for f in fields {
        put_field_spec(buf, f);
    }
}

fn get_field_spec(data: &mut Bytes, depth: u8) -> Result<FieldSpec, ProtoError> {
    if depth > 4 {
        return Err(ProtoError::Invalid("field nesting too deep"));
    }
    let name = get_vstr(data)?;
    let ty = get_vstr(data)?;
    if data.remaining() < 2 {
        return Err(ProtoError::Truncated);
    }
    let flags = data.get_u16();
    let required = (flags & (1 << 0)) != 0;
    let facet = (flags & (1 << 1)) != 0;
    let sort = (flags & (1 << 2)) != 0;
    let case_insensitive = (flags & (1 << 3)) != 0;
    let reference = if (flags & (1 << 4)) != 0 { Some(get_vstr(data)?) } else { None };
    let locale = if (flags & (1 << 5)) != 0 { Some(get_vstr(data)?) } else { None };
    let collation = if (flags & (1 << 6)) != 0 {
        let b = get_u8(data)?;
        let numeric = (b & 0x80) != 0;
        let s = b & 0x7f;
        let strength = if s == 0 { None } else { Some(CollationStrength::from_u8(s)?) };
        Some(CollationSpec { strength, numeric })
    } else {
        None
    };
    let stem = (flags & (1 << 7)) != 0;
    let fold_accents = (flags & (1 << 8)) != 0;
    let fields = if (flags & (1 << 9)) != 0 { get_field_specs(data, depth + 1)? } else { Vec::new() };
    Ok(FieldSpec {
        name,
        ty,
        required,
        facet,
        sort,
        case_insensitive,
        reference,
        locale,
        collation,
        stem,
        fold_accents,
        fields,
    })
}

fn get_field_specs(data: &mut Bytes, depth: u8) -> Result<Vec<FieldSpec>, ProtoError> {
    if depth > 4 {
        return Err(ProtoError::Invalid("field nesting too deep"));
    }
    let n = get_varuint(data)? as usize;
    let mut out = Vec::with_capacity(n.min(data.remaining() / 4).min(256));
    for _ in 0..n {
        out.push(get_field_spec(data, depth)?);
    }
    Ok(out)
}

fn put_collection_info(buf: &mut BytesMut, c: &CollectionInfo) {
    put_vstr(buf, &c.name);
    buf.put_i64(c.created_at.as_micros());
    put_field_specs(buf, &c.fields);
    buf.put_u64(c.documents);
    buf.put_u32(c.segments);
    buf.put_u64(c.index_bytes);
    buf.put_u32(c.schema_version);
    buf.put_u8(u8::from(c.reindexing));
    buf.put_u64(c.unfit_documents);
    put_opt_vstr(buf, c.unfit_example.as_deref());
}

fn get_collection_info(data: &mut Bytes) -> Result<CollectionInfo, ProtoError> {
    let name = get_vstr(data)?;
    let created_at = crate::Timestamp::from_micros(get_u64(data)? as i64);
    Ok(CollectionInfo {
        name,
        created_at,
        fields: get_field_specs(data, 0)?,
        documents: get_u64(data)?,
        segments: get_u32(data)?,
        index_bytes: get_u64(data)?,
        schema_version: get_u32(data)?,
        reindexing: get_u8(data)? != 0,
        unfit_documents: get_u64(data)?,
        unfit_example: get_opt_vstr(data)?,
    })
}

fn put_param(buf: &mut BytesMut, p: &SearchParam) {
    match p {
        SearchParam::Null => buf.put_u8(0),
        SearchParam::Bool(false) => buf.put_u8(1),
        SearchParam::Bool(true) => buf.put_u8(2),
        SearchParam::Int(i) => {
            buf.put_u8(3);
            buf.put_i64(*i);
        }
        SearchParam::Float(f) => {
            buf.put_u8(4);
            buf.put_f64(*f);
        }
        SearchParam::String(s) => {
            buf.put_u8(5);
            put_vstr(buf, s);
        }
        SearchParam::Array(items) => {
            buf.put_u8(6);
            put_varuint(buf, items.len() as u32);
            for item in items {
                put_param(buf, item);
            }
        }
    }
}

fn get_param(data: &mut Bytes, depth: u8) -> Result<SearchParam, ProtoError> {
    if depth > 4 {
        return Err(ProtoError::Invalid("parameter array nesting too deep"));
    }
    match get_u8(data)? {
        0 => Ok(SearchParam::Null),
        1 => Ok(SearchParam::Bool(false)),
        2 => Ok(SearchParam::Bool(true)),
        3 => Ok(SearchParam::Int(get_i64(data)?)),
        4 => Ok(SearchParam::Float(get_f64(data)?)),
        5 => Ok(SearchParam::String(get_vstr(data)?)),
        6 => {
            let n = get_varuint(data)? as usize;
            let mut items = Vec::with_capacity(n.min(data.remaining()).min(256));
            for _ in 0..n {
                items.push(get_param(data, depth + 1)?);
            }
            Ok(SearchParam::Array(items))
        }
        _ => Err(ProtoError::Invalid("unknown search param tag")),
    }
}

fn put_params(buf: &mut BytesMut, params: &[SearchParam]) {
    put_varuint(buf, params.len() as u32);
    for p in params {
        put_param(buf, p);
    }
}

fn get_params(data: &mut Bytes, depth: u8) -> Result<Vec<SearchParam>, ProtoError> {
    let n = get_varuint(data)? as usize;
    let mut out = Vec::with_capacity(n.min(data.remaining()).min(256));
    for _ in 0..n {
        out.push(get_param(data, depth)?);
    }
    Ok(out)
}

fn put_search_query(buf: &mut BytesMut, q: &SearchQuery) {
    let mut flags = 0u16;
    if q.q.is_some() {
        flags |= 1 << 0;
    }
    if !q.query_by.is_empty() {
        flags |= 1 << 1;
    }
    if q.where_clause.is_some() {
        flags |= 1 << 2;
    }
    if !q.params.is_empty() {
        flags |= 1 << 3;
    }
    if !q.sort.is_empty() {
        flags |= 1 << 4;
    }
    if q.vector.is_some() {
        flags |= 1 << 5;
    }
    if !q.include.is_empty() {
        flags |= 1 << 6;
    }
    if !q.exclude.is_empty() {
        flags |= 1 << 7;
    }
    if !q.join.is_empty() {
        flags |= 1 << 8;
    }
    if !q.facets.is_empty() {
        flags |= 1 << 9;
    }
    if q.limit.is_some() {
        flags |= 1 << 10;
    }
    if q.offset.is_some() {
        flags |= 1 << 11;
    }
    if !q.link.is_empty() {
        flags |= 1 << 12;
    }
    if q.snapshot.is_some() {
        flags |= 1 << 13;
    }
    buf.put_u16(flags);
    if let Some(s) = &q.q {
        put_vstr(buf, s);
    }
    if !q.query_by.is_empty() {
        put_vstrs(buf, &q.query_by);
    }
    if let Some(w) = &q.where_clause {
        put_vstr(buf, w);
    }
    if !q.params.is_empty() {
        put_params(buf, &q.params);
    }
    if !q.sort.is_empty() {
        put_vstrs(buf, &q.sort);
    }
    if let Some(v) = &q.vector {
        put_vstr(buf, &v.field);
        put_varuint(buf, v.values.len() as u32);
        for f in &v.values {
            buf.put_f32_le(*f);
        }
    }
    if !q.include.is_empty() {
        put_varuint(buf, q.include.len() as u32);
        for inc in &q.include {
            match inc {
                IncludeSpec::Field(name) => {
                    buf.put_u8(0);
                    put_vstr(buf, name);
                }
                IncludeSpec::Nested { field, where_clause, fields } => {
                    buf.put_u8(1);
                    put_vstr(buf, field);
                    put_opt_vstr(buf, where_clause.as_deref());
                    put_vstrs(buf, fields);
                }
            }
        }
    }
    if !q.exclude.is_empty() {
        put_vstrs(buf, &q.exclude);
    }
    if !q.join.is_empty() {
        put_varuint(buf, q.join.len() as u32);
        for j in &q.join {
            put_vstr(buf, &j.collection);
            put_opt_vstr(buf, j.where_clause.as_deref());
            put_vstrs(buf, &j.fields);
        }
    }
    if !q.facets.is_empty() {
        put_varuint(buf, q.facets.len() as u32);
        for f in &q.facets {
            put_vstr(buf, &f.field);
            let mut fflags = 0u8;
            if f.collection.is_some() {
                fflags |= 1 << 0;
            }
            if !f.selected.is_empty() {
                fflags |= 1 << 1;
            }
            if f.limit.is_some() {
                fflags |= 1 << 2;
            }
            if f.prefix.is_some() {
                fflags |= 1 << 3;
            }
            if f.return_parent {
                fflags |= 1 << 4;
            }
            buf.put_u8(fflags);
            if let Some(c) = &f.collection {
                put_vstr(buf, c);
            }
            if !f.selected.is_empty() {
                put_params(buf, &f.selected);
            }
            if let Some(l) = f.limit {
                put_varuint(buf, l);
            }
            if let Some(p) = &f.prefix {
                put_vstr(buf, p);
            }
        }
    }
    if let Some(l) = q.limit {
        put_varuint(buf, l);
    }
    if let Some(o) = q.offset {
        put_varuint(buf, o);
    }
    if !q.link.is_empty() {
        put_varuint(buf, q.link.len() as u32);
        for l in &q.link {
            put_vstr(buf, &l.catalog);
            put_vstr(buf, &l.collection);
            put_vstr(buf, &l.from);
            put_opt_vstr(buf, l.to.as_deref());
            put_opt_vstr(buf, l.as_field.as_deref());
            put_opt_vstr(buf, l.where_clause.as_deref());
            put_vstrs(buf, &l.fields);
        }
    }
    if let Some(s) = &q.snapshot {
        put_vstr(buf, s);
    }
}

fn get_search_query(data: &mut Bytes) -> Result<SearchQuery, ProtoError> {
    if data.remaining() < 2 {
        return Err(ProtoError::Truncated);
    }
    let flags = data.get_u16();
    let q = if (flags & (1 << 0)) != 0 { Some(get_vstr(data)?) } else { None };
    let query_by = if (flags & (1 << 1)) != 0 { get_vstrs(data)? } else { Vec::new() };
    let where_clause = if (flags & (1 << 2)) != 0 { Some(get_vstr(data)?) } else { None };
    let params = if (flags & (1 << 3)) != 0 { get_params(data, 0)? } else { Vec::new() };
    let sort = if (flags & (1 << 4)) != 0 { get_vstrs(data)? } else { Vec::new() };
    let vector = if (flags & (1 << 5)) != 0 {
        let field = get_vstr(data)?;
        let n = get_varuint(data)? as usize;
        let byte_len = n.checked_mul(4).ok_or(ProtoError::Invalid("vector length overflow"))?;
        if data.remaining() < byte_len {
            return Err(ProtoError::Truncated);
        }
        let mut values = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            values.push(data.get_f32_le());
        }
        Some(VectorQuery { field, values })
    } else {
        None
    };
    let include = if (flags & (1 << 6)) != 0 {
        let n = get_varuint(data)? as usize;
        let mut out = Vec::with_capacity(n.min(data.remaining() / 2).min(128));
        for _ in 0..n {
            match get_u8(data)? {
                0 => out.push(IncludeSpec::Field(get_vstr(data)?)),
                1 => out.push(IncludeSpec::Nested {
                    field: get_vstr(data)?,
                    where_clause: get_opt_vstr(data)?,
                    fields: get_vstrs(data)?,
                }),
                _ => return Err(ProtoError::Invalid("unknown include tag")),
            }
        }
        out
    } else {
        Vec::new()
    };
    let exclude = if (flags & (1 << 7)) != 0 { get_vstrs(data)? } else { Vec::new() };
    let join = if (flags & (1 << 8)) != 0 {
        let n = get_varuint(data)? as usize;
        let mut out = Vec::with_capacity(n.min(data.remaining() / 3).min(32));
        for _ in 0..n {
            out.push(JoinSpec {
                collection: get_vstr(data)?,
                where_clause: get_opt_vstr(data)?,
                fields: get_vstrs(data)?,
            });
        }
        out
    } else {
        Vec::new()
    };
    let facets = if (flags & (1 << 9)) != 0 {
        let n = get_varuint(data)? as usize;
        let mut out = Vec::with_capacity(n.min(data.remaining() / 2).min(64));
        for _ in 0..n {
            let field = get_vstr(data)?;
            let fflags = get_u8(data)?;
            let collection = if (fflags & (1 << 0)) != 0 { Some(get_vstr(data)?) } else { None };
            let selected = if (fflags & (1 << 1)) != 0 { get_params(data, 0)? } else { Vec::new() };
            let limit = if (fflags & (1 << 2)) != 0 { Some(get_varuint(data)?) } else { None };
            let prefix = if (fflags & (1 << 3)) != 0 { Some(get_vstr(data)?) } else { None };
            let return_parent = (fflags & (1 << 4)) != 0;
            out.push(FacetSpec { field, collection, selected, limit, prefix, return_parent });
        }
        out
    } else {
        Vec::new()
    };
    let limit = if (flags & (1 << 10)) != 0 { Some(get_varuint(data)?) } else { None };
    let offset = if (flags & (1 << 11)) != 0 { Some(get_varuint(data)?) } else { None };
    let link = if (flags & (1 << 12)) != 0 {
        let n = get_varuint(data)? as usize;
        let mut out = Vec::with_capacity(n.min(data.remaining() / 4).min(32));
        for _ in 0..n {
            out.push(LinkSpec {
                catalog: get_vstr(data)?,
                collection: get_vstr(data)?,
                from: get_vstr(data)?,
                to: get_opt_vstr(data)?,
                as_field: get_opt_vstr(data)?,
                where_clause: get_opt_vstr(data)?,
                fields: get_vstrs(data)?,
            });
        }
        out
    } else {
        Vec::new()
    };
    let snapshot = if (flags & (1 << 13)) != 0 { Some(get_vstr(data)?) } else { None };
    Ok(SearchQuery {
        q,
        query_by,
        where_clause,
        params,
        sort,
        vector,
        include,
        exclude,
        join,
        link,
        facets,
        limit,
        offset,
        snapshot,
    })
}

fn put_search_result(buf: &mut BytesMut, r: &SearchResult) {
    buf.put_u64(r.found);
    buf.put_u64(r.search_time_ms);
    put_varuint(buf, r.hits.len() as u32);
    for h in &r.hits {
        put_vbytes(buf, &h.document);
        let mut hflags = 0u8;
        if h.score.is_some() {
            hflags |= 1 << 0;
        }
        if h.vector_distance.is_some() {
            hflags |= 1 << 1;
        }
        if !h.geo_distance_meters.is_empty() {
            hflags |= 1 << 2;
        }
        buf.put_u8(hflags);
        if let Some(s) = h.score {
            buf.put_f32(s);
        }
        if let Some(d) = h.vector_distance {
            buf.put_f32(d);
        }
        if !h.geo_distance_meters.is_empty() {
            put_varuint(buf, h.geo_distance_meters.len() as u32);
            for (k, dist) in &h.geo_distance_meters {
                put_vstr(buf, k);
                buf.put_f64(*dist);
            }
        }
    }
    put_varuint(buf, r.facets.len() as u32);
    for (key, facet) in &r.facets {
        put_vstr(buf, key);
        put_varuint(buf, facet.counts.len() as u32);
        for c in &facet.counts {
            match &c.value {
                FacetValue::String(s) => {
                    buf.put_u8(0);
                    put_vstr(buf, s);
                }
                FacetValue::Int(i) => {
                    buf.put_u8(1);
                    buf.put_i64(*i);
                }
                FacetValue::Float(f) => {
                    buf.put_u8(2);
                    buf.put_f64(*f);
                }
                FacetValue::Bool(b) => {
                    buf.put_u8(3);
                    buf.put_u8(u8::from(*b));
                }
            }
            buf.put_u64(c.count);
            let mut cflags = 0u8;
            if c.selected {
                cflags |= 1 << 0;
            }
            if c.parent.is_some() {
                cflags |= 1 << 1;
            }
            buf.put_u8(cflags);
            if let Some(p) = &c.parent {
                put_vbytes(buf, p);
            }
        }
        match &facet.stats {
            Some(st) => {
                buf.put_u8(1);
                buf.put_f64(st.min);
                buf.put_f64(st.max);
                buf.put_f64(st.sum);
                buf.put_f64(st.avg);
            }
            None => buf.put_u8(0),
        }
    }
}

fn get_search_result(data: &mut Bytes) -> Result<SearchResult, ProtoError> {
    let found = get_u64(data)?;
    let search_time_ms = get_u64(data)?;
    let nhits = get_varuint(data)? as usize;
    let mut hits = Vec::with_capacity(nhits.min(data.remaining() / 2).min(256));
    for _ in 0..nhits {
        let document = get_vbytes(data)?;
        let hflags = get_u8(data)?;
        let score = if (hflags & (1 << 0)) != 0 { Some(get_f32(data)?) } else { None };
        let vector_distance = if (hflags & (1 << 1)) != 0 { Some(get_f32(data)?) } else { None };
        let geo_distance_meters = if (hflags & (1 << 2)) != 0 {
            let n = get_varuint(data)? as usize;
            let mut g = Vec::with_capacity(n.min(data.remaining() / 9).min(16));
            for _ in 0..n {
                g.push((get_vstr(data)?, get_f64(data)?));
            }
            g
        } else {
            Vec::new()
        };
        hits.push(SearchHit { document, score, vector_distance, geo_distance_meters });
    }
    let nfacets = get_varuint(data)? as usize;
    let mut facets = Vec::with_capacity(nfacets.min(data.remaining() / 3).min(64));
    for _ in 0..nfacets {
        let key = get_vstr(data)?;
        let ncounts = get_varuint(data)? as usize;
        let mut counts = Vec::with_capacity(ncounts.min(data.remaining() / 11).min(256));
        for _ in 0..ncounts {
            let value = match get_u8(data)? {
                0 => FacetValue::String(get_vstr(data)?),
                1 => FacetValue::Int(get_i64(data)?),
                2 => FacetValue::Float(get_f64(data)?),
                3 => FacetValue::Bool(get_u8(data)? != 0),
                _ => return Err(ProtoError::Invalid("unknown facet value tag")),
            };
            let count = get_u64(data)?;
            let cflags = get_u8(data)?;
            let selected = (cflags & (1 << 0)) != 0;
            let parent = if (cflags & (1 << 1)) != 0 { Some(get_vbytes(data)?) } else { None };
            counts.push(FacetCount { value, count, selected, parent });
        }
        let stats = if get_u8(data)? != 0 {
            Some(FacetStats { min: get_f64(data)?, max: get_f64(data)?, sum: get_f64(data)?, avg: get_f64(data)? })
        } else {
            None
        };
        facets.push((key, FacetResult { counts, stats }));
    }
    Ok(SearchResult { found, search_time_ms, hits, facets })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_and_reply_roundtrip() {
        let schema_op = SearchOp::EnsureCollection {
            catalog: "shop".into(),
            name: "products".into(),
            fields: vec![
                FieldSpec::new("title", "text").required().locale("en").stem(),
                FieldSpec::new("tags", "keyword[]").facet().case_insensitive(),
                FieldSpec::new("embedding", "vector(128)"),
                FieldSpec::new("prices", "json[]").fields([
                    FieldSpec::new("priceListId", "keyword").facet(),
                    FieldSpec::new("amount", "float").sort(),
                ]),
            ],
        };
        assert_eq!(SearchOp::decode(schema_op.encode()).unwrap(), schema_op);

        let query_op = SearchOp::Search {
            catalog: "shop".into(),
            collection: "products".into(),
            query: SearchQuery::new()
                .q("shoe")
                .query_by(["title"])
                .filter("prices(priceListId = $1 and amount > $2)")
                .params([SearchParam::from("eu"), SearchParam::from(50.0f64)])
                .sort(["prices(priceListId = $1).amount asc"])
                .vector("embedding", vec![0.1, -0.2, 0.3])
                .include([
                    IncludeSpec::Field("title".into()),
                    IncludeSpec::Nested {
                        field: "prices".into(),
                        where_clause: Some("priceListId = $1".into()),
                        fields: vec!["priceListId".into(), "amount".into()],
                    },
                ])
                .exclude(["embedding"])
                .join(JoinSpec::new("authors").fields(["name"]).where_clause("country = 'SE'"))
                .link(
                    LinkSpec::new("directory", "brands", "brandId")
                        .to("id")
                        .as_field("brand")
                        .where_clause("active = true")
                        .fields(["name", "logo"]),
                )
                .facet(FacetSpec::new("tags").selected(["sale"]).limit(10).prefix("sa"))
                .limit(20)
                .offset(5),
        };
        assert_eq!(SearchOp::decode(query_op.encode()).unwrap(), query_op);

        // The same bytes as the TypeScript and Bun clients' tests have.
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let in_snapshot = SearchOp::Search {
            catalog: "shop".into(),
            collection: "p".into(),
            query: SearchQuery { snapshot: Some("1-ab".into()), ..SearchQuery::new().limit(5) },
        };
        assert_eq!(hex(&in_snapshot.encode()), "0b0473686f70017024000504312d6162");
        let create = SearchOp::CreateSnapshot { catalog: "shop".into() };
        assert_eq!(hex(&create.encode()), "0e0473686f70");
        let close = SearchOp::CloseSnapshot { catalog: "shop".into(), snapshot: "1-ab".into() };
        assert_eq!(hex(&close.encode()), "0f0473686f7004312d6162");
        assert_eq!((create.snapshot(), close.snapshot(), in_snapshot.snapshot()), (None, Some("1-ab"), Some("1-ab")));
        for op in [in_snapshot, create, close] {
            assert!(op.is_read() && op.catalog() == Some("shop"));
            assert_eq!(SearchOp::decode(op.encode()).unwrap(), op);
        }
        let taken = SearchReply::Snapshot { id: "1-ab".into(), idle_timeout_ms: 60_000 };
        assert_eq!(hex(&taken.encode()), "0b04312d61620000ea60");
        assert_eq!(SearchReply::decode(taken.encode()).unwrap(), taken);

        let reply = SearchReply::SearchResult(SearchResult {
            found: 42,
            search_time_ms: 3,
            hits: vec![SearchHit {
                document: Bytes::from_static(br#"{"id":"1","title":"Shoe"}"#),
                score: Some(1.5),
                vector_distance: Some(0.12),
                geo_distance_meters: vec![("loc".into(), 420.5)],
            }],
            facets: vec![(
                "tags".into(),
                FacetResult {
                    counts: vec![FacetCount {
                        value: FacetValue::String("sale".into()),
                        count: 10,
                        selected: true,
                        parent: Some(Bytes::from_static(br#"{"id":"sale"}"#)),
                    }],
                    stats: Some(FacetStats { min: 1.0, max: 10.0, sum: 55.0, avg: 5.5 }),
                },
            )],
        });
        assert_eq!(SearchReply::decode(reply.encode()).unwrap(), reply);

        let diff_op = SearchOp::DiffSchema {
            catalog: "shop".into(),
            name: "products".into(),
            fields: vec![FieldSpec::new("title", "text").required()],
        };
        assert_eq!(diff_op.catalog(), Some("shop"));
        assert!(diff_op.is_read());
        assert!(diff_op.is_idempotent());
        assert_eq!(SearchOp::decode(diff_op.encode()).unwrap(), diff_op);

        let missing_reply = SearchReply::SchemaDiff(SchemaDiff {
            exists: false,
            in_sync: false,
            schema_version: 0,
            added: vec![FieldSpec::new("title", "text").required()],
            removed: Vec::new(),
            changed: Vec::new(),
            unchanged: Vec::new(),
            reindex_required: false,
        });
        assert_eq!(SearchReply::decode(missing_reply.encode()).unwrap(), missing_reply);

        let diff_reply = SearchReply::SchemaDiff(SchemaDiff {
            exists: true,
            in_sync: false,
            schema_version: 3,
            added: vec![FieldSpec::new("brand", "keyword").facet()],
            removed: vec![FieldSpec::new("legacy", "text")],
            changed: vec![FieldChange {
                name: "title".into(),
                before: FieldSpec::new("title", "text"),
                after: FieldSpec::new("title", "text").required().stem(),
            }],
            unchanged: vec!["price".into()],
            reindex_required: true,
        });
        assert_eq!(SearchReply::decode(diff_reply.encode()).unwrap(), diff_reply);
    }

    #[test]
    fn diff_collection_schema_behavior() {
        let desired = CollectionSpec::new([
            FieldSpec::new("price", "float").sort(),
            FieldSpec::new("title", "text").required().stem(),
            FieldSpec::new("meta", "json").fields([
                FieldSpec::new("z", "keyword"),
                FieldSpec::new("a", "int"),
            ]),
        ]);

        let absent = diff_collection_schema(None, &desired);
        assert!(!absent.exists);
        assert!(!absent.in_sync);
        assert!(!absent.reindex_required);
        assert_eq!(absent.schema_version, 0);
        assert_eq!(absent.added.len(), 3);
        assert!(absent.removed.is_empty());
        assert!(absent.changed.is_empty());
        assert!(absent.unchanged.is_empty());

        let live = CollectionInfo {
            name: "products".into(),
            created_at: crate::Timestamp::from_secs(1),
            fields: vec![
                FieldSpec::new("meta", "json").fields([
                    FieldSpec::new("a", "int"),
                    FieldSpec::new("z", "keyword"),
                ]),
                FieldSpec::new("price", "float").sort(),
                FieldSpec::new("title", "text"),
                FieldSpec::new("legacy", "keyword"),
            ],
            documents: 10,
            segments: 1,
            index_bytes: 128,
            schema_version: 4,
            reindexing: false,
            unfit_documents: 0,
            unfit_example: None,
        };
        let diff = diff_collection_schema(Some(&live), &desired);
        assert!(diff.exists);
        assert!(!diff.in_sync);
        assert!(diff.reindex_required);
        assert_eq!(diff.schema_version, 4);
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].name, "legacy");
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].name, "title");
        assert_eq!(diff.unchanged, vec!["meta", "price"]);

        let remove_only = diff_collection_schema(
            Some(&live),
            &CollectionSpec::new([
                FieldSpec::new("meta", "json").fields([
                    FieldSpec::new("z", "keyword"),
                    FieldSpec::new("a", "int"),
                ]),
                FieldSpec::new("price", "float").sort(),
                FieldSpec::new("title", "text"),
            ]),
        );
        assert!(remove_only.exists);
        assert!(!remove_only.in_sync);
        assert!(!remove_only.reindex_required);
        assert_eq!(remove_only.removed.len(), 1);
        assert_eq!(remove_only.unchanged, vec!["meta", "price", "title"]);
    }

    #[test]
    fn collection_info_round_trips_microseconds() {
        let ts = crate::Timestamp::from_micros(1_700_000_000_123_456);
        let col = CollectionInfo {
            name: "items".into(),
            created_at: ts,
            fields: vec![FieldSpec::new("title", "text")],
            documents: 5,
            segments: 1,
            index_bytes: 64,
            schema_version: 2,
            reindexing: false,
            unfit_documents: 0,
            unfit_example: None,
        };
        let reply = SearchReply::Collection(col);
        let bytes = reply.encode();
        match SearchReply::decode(bytes).unwrap() {
            SearchReply::Collection(c) => assert_eq!(c.created_at, ts),
            other => panic!("unexpected {other:?}"),
        }
    }
}
