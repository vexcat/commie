//! What a Microsoft decorated function name says.
use msvc_demangler::DemangleFlags;

/// Demangled qualified name, without types.
pub fn name_only(sym: &str) -> Option<String> {
    msvc_demangler::demangle(sym, DemangleFlags::NAME_ONLY).ok()
}

/// A deleting destructor (`??_G`, `??_E`).
pub fn is_deleting_dtor(sym: &str) -> bool {
    sym.starts_with("??_G") || sym.starts_with("??_E")
}

/// Method name of a decorated member function (`?Bar@CFoo@@...` -> `Bar`) and the rest.
pub fn method_of(sym: &str) -> Option<(&str, &str)> {
    let s = sym.strip_prefix('?')?;
    if s.starts_with(['?', '$']) {
        return None;
    }
    let i = s.find('@')?;
    Some((&s[..i], &s[i + 1..]))
}

/// Split a demangled `ret Class::Name(params)` into (ret, params).
pub fn signature(sym: &str, name: &str) -> Option<(String, Vec<String>)> {
    let flags = DemangleFlags::NO_ACCESS_SPECIFIERS | DemangleFlags::NO_MS_KEYWORDS | DemangleFlags::NO_MEMBER_TYPE | DemangleFlags::NO_THISTYPE | DemangleFlags::NO_CLASS_TYPE;
    let d = msvc_demangler::demangle(sym, flags).ok()?;
    let needle = format!("::{name}(");
    let at = d.find(&needle)?;
    let open = at + needle.len() - 1;
    // The class's template arguments may have spaces of their own.
    let mut depth = 0i32;
    let cut = d[..at].char_indices().rev().find(|(_, c)| {
        depth += (*c == '>') as i32 - (*c == '<') as i32;
        *c == ' ' && depth == 0
    });
    let ret = cut.map(|(i, _)| &d[..i]).unwrap_or("").trim_start_matches("[thunk]:").trim().trim_start_matches("virtual ").trim().to_string();
    let mut depth = 0i32;
    let mut close = None;
    for (i, c) in d[open..].char_indices() {
        match c {
            '(' | '<' => depth += 1,
            ')' | '>' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let inner = &d[open + 1..close?];
    let mut params = Vec::new();
    let (mut depth, mut start) = (0i32, 0);
    for (i, c) in inner.char_indices() {
        match c {
            '(' | '<' => depth += 1,
            ')' | '>' => depth -= 1,
            ',' if depth == 0 => {
                params.push(inner[start..i].to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    params.push(inner[start..].to_string());
    let params: Vec<String> = params.into_iter().map(|p| tidy(&p)).filter(|p| !p.is_empty() && p != "void").collect();
    Some((tidy(&ret), params))
}

/// `struct IFoo * __ptr64` -> `IFoo*`.
fn tidy(t: &str) -> String {
    let t = t.replace(" __ptr64", "").replace("struct ", "").replace("class ", "").replace("enum ", "").replace("union ", "");
    let t = t.trim().replace(" *", "*").replace(" &", "&");
    // `X const*` -> `const X*` (headers' spelling).
    match t.find(" const") {
        Some(i) if t[i + 6..].chars().all(|c| c == '*' || c == '&') && !t[..i].contains(['*', '&']) => format!("const {}{}", &t[..i], &t[i + 6..]),
        _ => t,
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sig() {
        let (r, p) = signature("?GetDisplayName@CShellItem@@UEAAJW4_SIGDN@@PEAPEAG@Z", "GetDisplayName").unwrap();
        assert_eq!(r, "long");
        assert_eq!(p, vec!["_SIGDN", "unsigned short**"]);
        let (r, _) = signature("?GetIids@?$A@U?$B@H@@H@@WBA@EAAJPEAKPEAPEAU_GUID@@@Z", "GetIids").unwrap();
        assert_eq!(r, "long");
    }
}
