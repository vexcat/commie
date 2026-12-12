//! One spelling for names that sources write in many ways.
//!
//! WinRT names are spelled as metadata has them (`Windows.Foundation.Collections.IVector<String>`),
//! whether they come from ABI headers (`ABI::Windows::...::IVector<HSTRING *>`), MIDL's C
//! names (`__FIVector_1_HSTRING`, `__x_ABI_CWindows_CFoo_CIBar`), projections
//! (`winrt::Windows::...`) or somebody's registry script.
use commie_core::msname::{self, Arg, Name, Part};

/// The name of something only known by its GUID.
pub fn placeholder(role: &str, guid: &str) -> String {
    format!("{role} {{{}}}", guid.to_ascii_uppercase())
}

/// `IFoo`, `__IFoo...`: spelled like an interface.
pub fn interface_like(id: &str) -> bool {
    let id = id.strip_prefix("__").unwrap_or(id);
    let mut c = id.chars();
    c.next() == Some('I') && c.next().is_some_and(|c| c.is_ascii_uppercase() || c == '_')
}

/// Last component of a qualified name, template arguments aside.
pub fn unqualified(n: &str) -> &str {
    let head = n.split('<').next().unwrap_or(n);
    &n[head.rfind(['.', ':']).map_or(0, |i| i + 1)..]
}

/// `Windows.Foundation.Collections` interfaces and delegates; the other generics are in
/// `Windows.Foundation`.
const COLLECTIONS: [&str; 12] = [
    "IIterable", "IIterator", "IVector", "IVectorView", "IMap", "IMapView", "IKeyValuePair", "IObservableVector", "IObservableMap",
    "IMapChangedEventArgs", "VectorChangedEventHandler", "MapChangedEventHandler",
];
const FOUNDATION: [&str; 13] = [
    "IReference", "IReferenceArray", "IAsyncOperation", "IAsyncOperationWithProgress", "IAsyncActionWithProgress", "TypedEventHandler", "EventHandler",
    "AsyncOperationCompletedHandler", "AsyncOperationProgressHandler", "AsyncOperationWithProgressCompletedHandler",
    "AsyncOperationWithProgressProgressHandler", "AsyncActionProgressHandler", "AsyncActionWithProgressCompletedHandler",
];

/// What metadata calls a basic type of the ABI.
fn primitive(t: &str) -> Option<&'static str> {
    Some(match t.trim_end_matches([' ', '*']) {
        "HSTRING" | "HSTRING__" | "String" => "String",
        "IInspectable" | "Object" => "Object",
        "GUID" | "_GUID" | "Guid" => "Guid",
        "boolean" | "bool" | "Boolean" => "Boolean",
        "BYTE" | "byte" | "unsigned char" | "UInt8" => "UInt8",
        "WCHAR" | "wchar_t" | "Char16" => "Char16",
        "INT16" | "short" | "Int16" => "Int16",
        "UINT16" | "unsigned short" | "UInt16" => "UInt16",
        "INT32" | "int" | "long" | "Int32" => "Int32",
        "UINT32" | "unsigned int" | "unsigned long" | "UInt32" => "UInt32",
        "INT64" | "long long" | "__int64" | "Int64" => "Int64",
        "UINT64" | "unsigned long long" | "unsigned __int64" | "UInt64" => "UInt64",
        "FLOAT" | "float" | "Single" => "Single",
        "DOUBLE" | "double" | "Double" => "Double",
        _ => return None,
    })
}

/// Full metadata name of a generic interface or delegate.
fn generic_head(n: &str) -> Option<String> {
    let short = foundation(n.trim_start_matches("Windows.Foundation.Collections.").trim_start_matches("Windows.Foundation."));
    let ns = if COLLECTIONS.contains(&short) {
        "Windows.Foundation.Collections"
    } else if FOUNDATION.contains(&short) {
        "Windows.Foundation"
    } else {
        return None;
    };
    Some(format!("{ns}.{short}"))
}

/// MIDL's C name of a generic instance: `__FIMap_2_HSTRING_IInspectable`.
fn midl_generic(n: &str) -> Option<String> {
    fn generic(s: &str) -> Option<(String, &str)> {
        let s = s.strip_prefix("__F").unwrap_or(s);
        let i = s.find('_')?;
        let (head, rest) = (&s[..i], &s[i + 1..]);
        let arity = rest.get(..1)?.parse::<usize>().ok().filter(|n| (1..=2).contains(n))?;
        let mut rest = &rest[1..];
        let mut args = Vec::new();
        for _ in 0..arity {
            let (a, r) = arg(rest.strip_prefix('_')?)?;
            args.push(a);
            rest = r;
        }
        Some((format!("{}<{}>", generic_head(head)?, args.join(", ")), rest))
    }
    fn arg(s: &str) -> Option<(String, &str)> {
        if s.starts_with("__F") {
            return generic(s);
        }
        // `Windows__CFoo__CBar`, `__z` for an underscore; a single one starts the next argument.
        let mut end = 0;
        loop {
            end += s[end..].find('_').unwrap_or(s.len() - end);
            if !(s[end..].starts_with("__C") || s[end..].starts_with("__z")) {
                break;
            }
            end += 3;
        }
        if end == 0 {
            return None;
        }
        let t = s[..end].replace("__C", ".").replace("__z", "_");
        Some((primitive(&t).map(String::from).unwrap_or(t), &s[end..]))
    }
    let (out, rest) = generic(n)?;
    // (`_t`, `_base`: MIDL's helpers for it.)
    (rest.is_empty() || rest == "_t").then_some(out)
}

/// An instance as C++ or a person writes it: `IVector<Windows::Foo::Bar*>`, `IVector[HSTRING]`.
fn written_generic(n: &str) -> Option<String> {
    let n = n.replace('[', "<").replace(']', ">");
    let open = n.find('<')?;
    let inner = n[open + 1..].trim_end().strip_suffix('>')?;
    let head = n[..open].trim_start_matches("ABI::").replace("::", ".");
    let head = generic_head(head.trim_start_matches("ABI."))?;
    let mut args = Vec::new();
    let (mut depth, mut start) = (0, 0);
    for (i, c) in inner.char_indices().chain([(inner.len(), ',')]) {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            ',' if depth == 0 => {
                args.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let args: Vec<String> = args
        .into_iter()
        .map(|a| {
            let a = a.trim_end_matches([' ', '*']);
            let a = a.strip_prefix("enum ").or(a.strip_prefix("struct ")).unwrap_or(a);
            primitive(a).map(String::from).unwrap_or_else(|| clean(a).replace("::", "."))
        })
        .collect();
    Some(format!("{head}<{}>", args.join(", ")))
}

/// A name from a header, proxy or registration in this catalog's spelling.
pub fn clean(raw: &str) -> String {
    let n = raw.trim();
    let n = n.strip_prefix("IID_").unwrap_or(n);
    if let Some(x) = n.strip_prefix("__x_").and_then(|_| c_name(n)) {
        return x.replace("::", ".");
    }
    if let Some(x) = midl_generic(n).or_else(|| written_generic(n)) {
        return x;
    }
    match n.strip_prefix("ABI::").or(n.strip_prefix("ABI.")) {
        Some(r) if !r.contains('<') => r.replace("::", "."),
        _ => n.to_string(),
    }
}

/// A C++ type with the WinRT names in it as metadata spells them:
/// `ABI::Windows::Foundation::IAsyncAction**` -> `Windows.Foundation.IAsyncAction**`.
pub fn clean_type(t: &str) -> String {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::new();
    let mut rest = t;
    while let Some(at) = ["ABI::", "Windows::"].iter().filter_map(|p| rest.find(p)).min() {
        out.push_str(&rest[..at]);
        let whole = !rest[..at].ends_with(|c: char| ident(c) || c == ':');
        rest = &rest[at..];
        let end = rest.char_indices().find(|&(i, c)| !ident(c) && !(c == ':' && (rest[i..].starts_with("::") || rest[..i].ends_with(':')))).map_or(rest.len(), |x| x.0);
        let mut close = end;
        if rest[end..].starts_with('<') {
            let mut depth = 0;
            for (i, c) in rest[end..].char_indices() {
                depth += (c == '<') as i32 - (c == '>') as i32;
                if depth == 0 {
                    close = end + i + 1;
                    break;
                }
            }
        }
        out.push_str(&match (whole, close > end) {
            (false, _) => rest[..close].to_string(),
            (true, true) => written_generic(&rest[..close]).unwrap_or_else(|| rest[..close].into()),
            (true, false) => rest[..end].trim_start_matches("ABI::").replace("::", "."),
        });
        rest = &rest[close..];
    }
    out + rest
}

/// A type from an implementation's decorated name, as headers spell it. `wire`: the parameter's
/// NDR type.
pub fn implementation_type(t: &str, wire: Option<&str>) -> String {
    // A parameter's own constness is the implementation's business.
    let t = t.strip_suffix("* const").map(|x| format!("{x}*")).unwrap_or_else(|| t.into());
    // `X const*` -> `const X*`.
    let t = match t.find("const*") {
        Some(i) if i > 0 && !t[..i].contains(['*', '&', '<']) => format!("const {}{}", t[..i].trim_end(), &t[i + 5..]),
        _ => t,
    };
    let t = t.replace("uint64_t", "unsigned __int64").replace("int64_t", "__int64");
    // Windows is compiled with `wchar_t` as `unsigned short`, and pointers to the latter are
    // rarely anything but strings; if they are, the wire type says so.
    let string = t.contains("unsigned short") && t.ends_with('*') && !t.contains('<') && wire.is_none_or(|w| w.trim_end_matches('*') != "unsigned short");
    clean_type(&if string { t.replace("unsigned short", "wchar_t") } else { t })
}

/// Metadata's names for what the ABI (`ITypedEventHandler`) and C++/CX (`IBox`) call otherwise.
fn foundation(id: &str) -> &str {
    match id {
        "IBox" => "IReference",
        "IBoxArray" => "IReferenceArray",
        _ if id.ends_with("Handler") => id.strip_prefix('I').unwrap_or(id),
        _ => id,
    }
}

fn winrt_arg(a: &Arg) -> String {
    match a {
        Arg::Type { name, .. } => match name.to_string().as_str() {
            "HSTRING__" | "winrt::hstring" | "Platform::String" => "String".into(),
            "IInspectable" | "Platform::Object" | "winrt::Windows::Foundation::IInspectable" => "Object".into(),
            "_GUID" | "winrt::guid" | "Platform::Guid" => "Guid".into(),
            n if n.starts_with("std::chrono::time_point<winrt::clock") => "Windows.Foundation.DateTime".into(),
            n if n.starts_with("std::chrono::duration<__int64, std::ratio<1, 10000000>") => "Windows.Foundation.TimeSpan".into(),
            _ => pretty(name).replace("::", "."),
        },
        Arg::Basic { name, .. } => match *name {
            "bool" => "Boolean",
            "wchar_t" | "char16_t" => "Char16",
            "unsigned char" => "UInt8",
            "short" => "Int16",
            "unsigned short" => "UInt16",
            "int" | "long" => "Int32",
            "unsigned int" | "unsigned long" => "UInt32",
            "__int64" => "Int64",
            "unsigned __int64" => "UInt64",
            "float" => "Single",
            "double" => "Double",
            n => n,
        }
        .into(),
        Arg::Int(v) => v.to_string(),
        Arg::Addr(n) => format!("&{n}"),
    }
}

/// The name as this database spells it: WinRT names dotted, without the projection's
/// namespaces (`ABI::`, `winrt::`), generic arguments as in metadata.
pub fn pretty(n: &Name) -> String {
    let mut parts = &n.0[..];
    let root = |p: &[Part]| p.first().map(|p| p.id.clone()).unwrap_or_default();
    let mut dotted = false;
    while parts.len() > 1 && matches!(root(parts).as_str(), "ABI" | "winrt") {
        dotted = true;
        parts = &parts[1..];
        if parts.len() > 1 && root(parts) == "impl" {
            parts = &parts[1..];
        }
    }
    let hat = parts.len() == 2 && root(parts) == "Platform" && matches!(parts[1].id.as_str(), "IBox" | "IBoxArray");
    let generic = hat || parts.len() > 2 && parts[0].id == "Windows" && parts[1].id == "Foundation" && parts.last().unwrap().args.is_some();
    dotted |= generic || matches!(root(parts).as_str(), "Windows" | "WindowsUdk");
    let mut out: Vec<String> = Vec::new();
    for p in parts {
        // ATL's `IFooVtbl<CFoo>`: IFoo with typed `this`.
        if let Some(x) = p.id.strip_suffix("Vtbl").filter(|_| p.args.is_some() && interface_like(&p.id)) {
            out.push(x.to_string());
            continue;
        }
        let args = p.args.as_deref().filter(|a| !a.is_empty());
        out.push(match args {
            Some(a) if generic => format!("{}<{}>", foundation(&p.id), a.iter().map(winrt_arg).collect::<Vec<_>>().join(", ")),
            Some(a) => format!("{}<{}>", p.id, a.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ")),
            None => p.id.clone(),
        });
    }
    if hat {
        out.splice(..1, ["Windows".to_string(), "Foundation".to_string()]);
    }
    out.join(if dotted { "." } else { "::" })
}

/// `A::B::IFoo` of a header's C name for it, `__x_ABI_CA_CB_CIFoo`.
pub fn c_name(n: &str) -> Option<String> {
    let mut out = String::new();
    let mut last = false;
    for p in n.strip_prefix("__x_")?.trim_start_matches("ABI_C").split("_C") {
        if !out.is_empty() {
            // (The interface's own name may have a `_C` too.)
            out += if last { "_C" } else { "::" };
        }
        out += p;
        last |= interface_like(p);
    }
    Some(out)
}

/// The interface an IID's own symbol names: `IID_IFoo`, C++/WinRT's `guid_v<Ns::IFoo>`.
pub fn own_name(sym: &str) -> Option<String> {
    if sym.starts_with("??$guid_v@") {
        return msname::function(sym)?.args().first()?.class().map(pretty);
    }
    let plain = sym.strip_prefix('?').map(|m| m.split('@').next().unwrap_or(m)).unwrap_or(sym);
    let x = plain.strip_prefix("IID_").or(plain.strip_prefix("DIID_")).filter(|x| !x.is_empty())?;
    Some(c_name(x).map(|x| x.replace("::", ".")).unwrap_or_else(|| x.trim_end_matches("_Deprecated").to_string()))
}

/// Comparable form of a name, whichever way it is spelled (`A.B`, `A::B`, `__x_ABI_CA_CB`).
/// `None` for names that can't be compared (`__FIIterable_1_...`).
pub fn canon(n: &str) -> Option<String> {
    if n.starts_with("__F") || n.starts_with("IID ") || n.contains("_1_") || n.contains("_2_") {
        return None;
    }
    if let Some(x) = c_name(n) {
        return Some(x);
    }
    let n = n.strip_prefix("IID_").unwrap_or(n);
    let mut n = n.replace("ABI::", "").replace("ABI.", "").replace('.', "::").replace([' ', '*'], "");
    while n.contains("__") {
        n = n.replace("__", "_");
    }
    Some(n)
}

/// A canonical name without any namespaces.
pub fn bare(n: &str) -> String {
    let mut out = String::new();
    let mut start = 0;
    for c in n.chars() {
        match c {
            ':' => out.truncate(start),
            '<' | '>' | ',' => {
                out.push(c);
                start = out.len();
            }
            c => out.push(c),
        }
    }
    // The same WinRT types, as headers, metadata and projections spell them.
    let out = out.to_ascii_lowercase().replace('_', "");
    let mut t = String::new();
    for w in out.split_inclusive(['<', '>', ',']) {
        let (w, end) = w.split_at(w.len() - w.ends_with(['<', '>', ',']) as usize);
        t += match w {
            "hstring" => "string",
            "iinspectable" => "object",
            "float" => "single",
            "bool" => "boolean",
            "byte" | "unsignedchar" => "uint8",
            "int" | "long" => "int32",
            "unsignedint" | "unsignedlong" => "uint32",
            "longlong" => "int64",
            "unsignedlonglong" => "uint64",
            "float2" => "vector2",
            "float3" => "vector3",
            "float4" => "vector4",
            // (Delegates: `IFooHandler` in the ABI, `FooHandler` elsewhere.)
            w if w.ends_with("handler") || w.ends_with("callback") => w.strip_prefix('i').unwrap_or(w),
            w => w,
        };
        t += end;
    }
    t
}

/// Whether two canonical names can be the same interface's: equal, or equal but for
/// namespaces only one of them gives.
pub fn same(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let scoped = |n: &str| n.split('<').next().unwrap_or(n).contains("::");
    bare(a) == bare(b) && (a.contains('<') || !scoped(a) || !scoped(b) || a.ends_with(&format!("::{b}")) || b.ends_with(&format!("::{a}")) || a.eq_ignore_ascii_case(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans() {
        assert_eq!(clean("__x_ABI_CWindows_CDevices_CGpio_CIGpioPin"), "Windows.Devices.Gpio.IGpioPin");
        assert_eq!(clean("__x_Windows_CDevices_CGpio_CIGpioPin"), "Windows.Devices.Gpio.IGpioPin");
        assert_eq!(clean("ABI::Windows::Foundation::IUriRuntimeClass"), "Windows.Foundation.IUriRuntimeClass");
        assert_eq!(clean("IID___FIVectorView_1_Windows__CFoo__CBar"), "Windows.Foundation.Collections.IVectorView<Windows.Foo.Bar>");
        assert_eq!(
            clean("__FIAsyncOperationCompletedHandler_1___FIMapView_2_HSTRING_Windows__CFoo__CBar"),
            "Windows.Foundation.AsyncOperationCompletedHandler<Windows.Foundation.Collections.IMapView<String, Windows.Foo.Bar>>"
        );
        assert_eq!(clean("IVector_1_HSTRING"), "Windows.Foundation.Collections.IVector<String>");
        assert_eq!(clean("IAsyncOperation[IMapView[HSTRING,Windows.Storage.IBuffer]]"), "Windows.Foundation.IAsyncOperation<Windows.Foundation.Collections.IMapView<String, Windows.Storage.IBuffer>>");
        assert_eq!(
            clean("ABI::Windows::Foundation::Collections::IKeyValuePair<HSTRING__ *,ABI::Windows::Foo::Bar *>"),
            "Windows.Foundation.Collections.IKeyValuePair<String, Windows.Foo.Bar>"
        );
        assert_eq!(clean("__FIKeyValuePair_2___z__zint64_float"), "Windows.Foundation.Collections.IKeyValuePair<Int64, Single>");
        assert_eq!(clean("IFoo_2_Bar"), "IFoo_2_Bar");
        assert_eq!(clean("IFoo"), "IFoo");
        assert_eq!(unqualified("A.B.IFoo<C.D>"), "IFoo<C.D>");
    }

    #[test]
    fn types() {
        assert_eq!(clean_type("const ABI::Windows::Foundation::Point*"), "const Windows.Foundation.Point*");
        assert_eq!(clean_type("ABI::Windows::Foundation::Collections::IVector<HSTRING__ *>**"), "Windows.Foundation.Collections.IVector<String>**");
        assert_eq!(clean_type("CFoo<Windows::UI::Bar>"), "CFoo<Windows.UI.Bar>");
        assert_eq!(clean_type("Microsoft::Windows::Foo*"), "Microsoft::Windows::Foo*");
        assert_eq!(implementation_type("const unsigned short*", None), "const wchar_t*");
        assert_eq!(implementation_type("unsigned short*", Some("unsigned short*")), "unsigned short*");
        assert_eq!(implementation_type("unsigned short", None), "unsigned short");
        assert_eq!(implementation_type("uint64_t* const", None), "unsigned __int64*");
        assert_eq!(implementation_type("unsigned long const* const", None), "const unsigned long*");
    }

    #[test]
    fn spelling() {
        let f = |s: &str| pretty(&msname::vftable(&format!("??_7C@@6B{s}@")).unwrap().1[0]);
        assert_eq!(f("IFoo@Bar@Windows@ABI@@"), "Windows.Bar.IFoo");
        assert_eq!(f("?$TypedEventHandler@PE$AAVFoo@Ns@@PE$AAVObject@Platform@@@Foundation@Windows@@"), "Windows.Foundation.TypedEventHandler<Ns.Foo, Object>");
        assert_eq!(f("?$IBox@N@Platform@@"), "Windows.Foundation.IReference<Double>");
        assert_eq!(canon("__x_ABI_CWindows_CUI_CICoreWindow_CompositionIslands").unwrap(), "Windows::UI::ICoreWindow_CompositionIslands");
        assert!(same("Windows::Foundation::IReference<HSTRING>", "IReference<String>"));
        assert!(same("A::IFoo", "IFoo") && !same("A::IFoo", "B::IFoo"));
    }

}
