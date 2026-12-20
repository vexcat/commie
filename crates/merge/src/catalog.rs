//! The merged result: every type once, what it derives from, and where it was seen.
//!
//! An interface lists only the methods it adds; [`Catalog::vtable`] walks its bases for the
//! whole table. References between items are indices into [`Catalog::items`].
use commie_core::is_false;
pub use commie_facts::registry::{Key, Value};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type ItemId = u32;

#[derive(Serialize, Deserialize, Default)]
pub struct Catalog {
    pub sdk: String,
    /// Windows build.
    pub build: String,
    pub components: Vec<Component>,
    pub items: Vec<Item>,
    /// Implementing classes.
    pub classes: Vec<Class>,
}

/// A Windows component that something in the catalog comes from.
#[derive(Serialize, Deserialize, Clone)]
pub struct Component {
    pub id: String,
    pub name: String,
    pub version: String,
    /// What has to be installed for it, unless it is part of the base install.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<Feature>,
    /// The editions that have it, unless all do.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub editions: Vec<String>,
    /// Only in Features on Demand.
    #[serde(default, skip_serializing_if = "is_false")]
    pub on_demand: bool,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Feature {
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Interface,
    RuntimeClass,
    Coclass,
    DispInterface,
    Typelib,
    AppId,
    /// A C++ class with a vtable that isn't a COM interface.
    VClass,
    Alias,
    DevPropKey,
    Enum,
    Guid,
    Module,
    PropertyKey,
    Record,
    Union,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Interface => "interface",
            Kind::RuntimeClass => "runtimeclass",
            Kind::Coclass => "coclass",
            Kind::DispInterface => "dispinterface",
            Kind::Typelib => "typelib",
            Kind::AppId => "appid",
            Kind::VClass => "vclass",
            Kind::Alias => "alias",
            Kind::DevPropKey => "devpropkey",
            Kind::Enum => "enum",
            Kind::Guid => "guid",
            Kind::Module => "module",
            Kind::PropertyKey => "propertykey",
            Kind::Record => "record",
            Kind::Union => "union",
        }
    }
    pub fn is_interface(self) -> bool {
        matches!(self, Kind::Interface | Kind::DispInterface)
    }
}

/// Another item, by the name it was referred to with.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Ref {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    /// The item, if it is in the catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<ItemId>,
}

impl Ref {
    pub fn new(name: impl Into<String>, guid: Option<String>) -> Ref {
        Ref { name: name.into(), guid, item: None }
    }
}

#[derive(Serialize, Deserialize, Default)]
pub struct Item {
    pub kind: Option<Kind>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    /// Other names and spellings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// What the name rests on, when only symbols near the GUID give it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_from: Option<NameEvidence>,
    /// `sdk:`, `winmd:`, `tlb:`, `win:` and a version or file.
    pub sources: Vec<String>,
    /// Headers declaring it: (header, line).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<(String, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
    /// Type library attributes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<Interface>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winrt: Option<WinRt>,
    /// Dispinterface members.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dispatch: Vec<Member>,
    /// Enum values, fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<Member>,
    /// Module functions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<Member>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_of: Option<String>,
    /// The type library describing it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typelib: Option<Ref>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library: Option<Library>,
    /// Coclasses: interfaces, with `default` / `source` / ... attributes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub implements: Vec<(Ref, Vec<String>)>,
    /// Property keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registrations: Vec<Registration>,
    /// Proxy/stub classes: how many interfaces are registered with it, and which.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_for: Vec<ItemId>,
    /// Proxies that marshal it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxies: Vec<Proxy>,
    /// Names in signatures and lists -> items.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub links: BTreeMap<String, ItemId>,
    #[serde(skip)]
    pub(crate) name_rank: u8,
    /// Metadata files declaring it: names in them mean what the same file declares.
    #[serde(skip)]
    pub(crate) metadata: Vec<u32>,
}

impl Item {
    pub fn kind(&self) -> Kind {
        self.kind.unwrap_or(Kind::Guid)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct NameEvidence {
    /// `symbol` (the GUID's own), `iid` (a generic instance's, a hash of its name), `manual`
    /// (see `note`) or the pattern most binaries follow.
    pub rule: String,
    /// Hints (a symbol in a binary) that give this name, of all hints about the IID.
    pub votes: u32,
    pub of: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The symbols that give the name, the most widespread first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<NameHint>,
    /// Symbols that give the IID other names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub against: Vec<NameHint>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct NameHint {
    /// `symbol` (the IID's own: `IID_IFoo`), `vftable` (what the class answers the IID
    /// with), `function` (code using the IID) or `class` (a XAML class whose QueryInterface
    /// answers the IID, as only it and its descendants do, with the object itself).
    pub kind: String,
    /// Demangled.
    pub symbol: String,
    /// Names of the binaries it is in: the first few.
    pub files: Vec<String>,
    /// How many binaries.
    pub count: u32,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum Extent {
    /// Declared, or counted by the proxy.
    #[default]
    Exact,
    /// Some class has it alone at an offset of its own.
    Likely,
    /// The shortest vftable: a class's own virtual functions may be counted.
    AtMost,
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum Shape {
    /// A header, metadata or type library.
    #[default]
    Declared,
    /// Put together from a proxy/stub (and implementing classes).
    Proxy,
    /// Put together from implementing classes alone.
    Implementations,
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Interface {
    /// Direct bases; the first is the one whose vtable this one extends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bases: Vec<Ref>,
    /// Methods it adds, by slot.
    pub methods: Vec<Method>,
    /// Length of the whole vtable.
    pub slots: u32,
    pub extent: Extent,
    pub shape: Shape,
    /// Implementing vftables that were read for it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub vftables: u32,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Method {
    /// Index in the vtable.
    pub slot: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// WinRT name, when overloads share it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected: Option<String>,
    /// `None`: the signature isn't known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ret: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<Param>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispid: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
    #[serde(default)]
    pub named: Named,
    #[serde(default)]
    pub typed: Typed,
    /// The slot belongs to the base, whose own methods aren't known.
    #[serde(default, skip_serializing_if = "is_false")]
    pub inherited: bool,
    /// It returns a struct or union by value, which MSVC returns through a pointer that callers pass
    /// after `this` (as C has to declare it). Only declarations say.
    #[serde(default, skip_serializing_if = "is_false")]
    pub returns_struct: bool,
}

/// What a method's name rests on.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Named {
    #[default]
    Declared,
    /// A `[call_as]` local proxy's symbol.
    CallAs,
    /// Functions in implementing vftables.
    Votes { votes: u32, of: u32 },
    Unknown,
}

/// What a method's types rest on.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Typed {
    #[default]
    Declared,
    /// The implementing functions' C++ types.
    Implementation,
    /// Structural wire types.
    Ndr,
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Param {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attrs: Vec<String>,
}

/// Type library members: dispatch members, enum values, fields, module functions.
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Member {
    pub name: String,
    /// `method`, `propget`, `propput`, `propputref`, `property`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispid: Option<i32>,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<Param>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

/// What only metadata says.
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct WinRt {
    #[serde(default, skip_serializing_if = "is_false")]
    pub delegate: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_to: Option<String>,
    /// Runtime classes from here on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extends: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statics: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub factories: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub activatable: bool,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Library {
    pub lcid: u32,
    /// (file, version)
    pub files: Vec<(String, String)>,
    pub types: Vec<(Kind, Ref)>,
}

/// An object's registry keys as components write them.
#[derive(Serialize, Deserialize, Clone)]
pub struct Registration {
    /// 64 and/or 32: the registry views that have exactly these keys.
    pub views: Vec<u8>,
    /// Indices into [`Catalog::components`].
    pub components: Vec<u32>,
    /// Verbatim.
    pub keys: Vec<Key>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Proxy {
    pub component: u32,
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idl: Option<String>,
    pub methods: u32,
}

/// What tells a class from the others in its file: the first of these that is known.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ClassId {
    /// Its scope in decorated names (`CFoo@Ns@@`), whichever symbol it comes from. An object
    /// wrapper's is that of the class in it.
    Symbol(String),
    /// What its class factory creates it for.
    Clsid(String),
    /// RVA of its main vftable.
    Vftable(u32),
}

impl ClassId {
    pub fn new(scope: Option<&str>, clsid: Option<&str>, vftable: u32) -> ClassId {
        let symbol = scope.map(|s| ClassId::Symbol(s.into()));
        symbol.or_else(|| Some(ClassId::Clsid(clsid?.into()))).unwrap_or(ClassId::Vftable(vftable))
    }
}

/// A class with a QueryInterface.
#[derive(Serialize, Deserialize)]
pub struct Class {
    pub id: ClassId,
    /// Not always unique: templates are shortened where names can't be undecorated.
    pub name: String,
    pub component: u32,
    pub file: String,
    /// RVA of its main vftable. (The linker folds identical ones: others may have it too.) `None`: where its vftables belong isn't known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vftable: Option<u32>,
    pub found: Found,
    /// The coclasses it implements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coclasses: Vec<ItemId>,
    /// The search of its code may have missed interfaces.
    #[serde(default, skip_serializing_if = "is_false")]
    pub partial: bool,
    pub interfaces: Vec<Answer>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Found {
    ComMap,
    QiSearch,
    Code,
    /// By asking an object that its class factory made.
    Object,
}

/// How a class answers a query for one interface.
#[derive(Serialize, Deserialize)]
pub struct Answer {
    /// `None`: any IID not listed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<ItemId>,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    /// The base class whose COM map has the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// Functions implementing it from slot 3 on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<Option<String>>,
}

impl Catalog {
    /// An interface's whole vtable: each method with the item that adds it.
    pub fn vtable(&self, id: ItemId) -> Vec<(ItemId, &Method)> {
        vtable(&self.items, id)
    }
}

pub(crate) fn vtable(items: &[Item], id: ItemId) -> Vec<(ItemId, &Method)> {
    let mut chain = Vec::new();
    let mut at = Some(id);
    while let Some(i) = at.filter(|i| !chain.contains(i) && chain.len() < 64) {
        chain.push(i);
        at = items[i as usize].interface.as_ref().and_then(|f| f.bases.first()).and_then(|b| b.item);
    }
    let mut out: Vec<(ItemId, &Method)> = Vec::new();
    for i in chain.into_iter().rev() {
        let Some(f) = &items[i as usize].interface else { continue };
        // (A reconstructed interface may turn out shorter than its base was thought to be.)
        if let Some(first) = f.methods.first() {
            out.retain(|(_, m)| m.slot < first.slot);
        }
        out.extend(f.methods.iter().map(|m| (i, m)));
    }
    let slots = items[id as usize].interface.as_ref().map_or(0, |f| f.slots);
    out.retain(|(_, m)| m.slot < slots);
    out
}
