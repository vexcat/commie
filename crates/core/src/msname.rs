//! Microsoft decorated names, parsed into their structure: scopes and template arguments.
//!
//! Covers what names interfaces (classes, vftable targets, function templates), including
//! C++/CX's hats. Function types aren't covered: a name involving one doesn't parse.
use std::fmt;

/// A qualified name, outermost scope first.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct Name(pub Vec<Part>);

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Part {
    pub id: String,
    pub args: Option<Vec<Arg>>,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Arg {
    /// A class, struct, union or enum, behind `ptr` pointers, references or hats.
    Type { name: Name, en: bool, ptr: u8 },
    Basic { name: &'static str, ptr: u8 },
    Int(i64),
    /// The address of a variable or function (its name).
    Addr(Name),
}

impl Arg {
    /// The class type itself, not a pointer to it.
    pub fn class(&self) -> Option<&Name> {
        match self {
            Arg::Type { name, en: false, ptr: 0 } => Some(name),
            _ => None,
        }
    }
}

impl fmt::Display for Arg {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Arg::Type { name, ptr, .. } => write!(f, "{name}{}", "*".repeat(*ptr as usize)),
            Arg::Basic { name, ptr } => write!(f, "{name}{}", "*".repeat(*ptr as usize)),
            Arg::Int(v) => write!(f, "{v}"),
            Arg::Addr(n) => write!(f, "&{n}"),
        }
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for (i, p) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("::")?;
            }
            f.write_str(&p.id)?;
            if let Some(a) = &p.args {
                f.write_str("<")?;
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{x}")?;
                }
                f.write_str(">")?;
            }
        }
        Ok(())
    }
}

impl Name {
    pub fn last(&self) -> &Part {
        self.0.last().unwrap()
    }
    /// Is it `scopes::id`, whatever its template arguments?
    pub fn is(&self, path: &str) -> bool {
        path.split("::").eq(self.0.iter().map(|p| p.id.as_str()))
    }
    pub fn args(&self) -> &[Arg] {
        self.last().args.as_deref().unwrap_or(&[])
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    /// Names that a digit refers back to.
    seen: Vec<Part>,
    depth: u32,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Parser { s: s.as_bytes(), i: 0, seen: vec![], depth: 0 }
    }
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn next(&mut self) -> Option<u8> {
        self.i += 1;
        self.s.get(self.i - 1).copied()
    }
    fn eat(&mut self, t: &str) -> bool {
        let hit = self.s[self.i.min(self.s.len())..].starts_with(t.as_bytes());
        if hit {
            self.i += t.len();
        }
        hit
    }
    fn remember(&mut self, p: &Part) {
        if self.seen.len() < 10 && !self.seen.contains(p) {
            self.seen.push(p.clone());
        }
    }
    /// Text up to `@`.
    fn text(&mut self) -> Option<String> {
        let n = self.s[self.i..].iter().position(|&c| c == b'@')?;
        let t = std::str::from_utf8(&self.s[self.i..self.i + n]).ok()?;
        self.i += n + 1;
        (n > 0).then(|| t.to_string())
    }

    fn part(&mut self) -> Option<Part> {
        match self.peek()? {
            d @ b'0'..=b'9' => {
                self.i += 1;
                self.seen.get((d - b'0') as usize).cloned()
            }
            _ if self.eat("?$") => {
                let p = self.template()?;
                self.remember(&p);
                Some(p)
            }
            // C++/CX's interface of a generic class: `__I?$Array@N$00PublicNonVirtuals`.
            _ if self.eat("__I?$") => {
                let rest = &self.s[self.i..];
                let suffix = [&b"PublicNonVirtuals@"[..], b"ProtectedNonVirtuals@", b"OverridableVirtuals@", b"Virtuals@"];
                let (at, suf) = suffix.iter().filter_map(|t| rest.windows(t.len()).position(|w| w == *t).map(|at| (at, t))).min()?;
                // The inner name isn't closed by `@`.
                let mut t = rest[..at].to_vec();
                t.push(b'@');
                let t = String::from_utf8(t).ok()?;
                let mut q = Parser { s: t.as_bytes(), i: 0, seen: vec![], depth: self.depth + 1 };
                let inner = q.template()?;
                self.i += at + suf.len();
                let p = Part { id: format!("__I{}{}", inner.id, std::str::from_utf8(&suf[..suf.len() - 1]).ok()?), args: inner.args };
                self.remember(&p);
                Some(p)
            }
            _ if self.eat("?A") => {
                let t = self.text().map(|_| ()).or_else(|| self.eat("@").then_some(()));
                t?;
                let p = Part { id: "`anonymous'".into(), args: None };
                self.remember(&p);
                Some(p)
            }
            // `CFoo::[IBar]::Method`, an explicit override: the interface is dropped.
            _ if self.eat("?Q") => {
                self.qualified()?;
                self.part()
            }
            b'?' | b'@' => None,
            _ => {
                let p = Part { id: self.text()?, args: None };
                self.remember(&p);
                Some(p)
            }
        }
    }

    /// After `?$`: the template's name and arguments, through the closing `@`.
    fn template(&mut self) -> Option<Part> {
        self.depth += 1;
        if self.depth > 40 {
            return None;
        }
        let outer = std::mem::take(&mut self.seen);
        let id = if self.peek()? == b'?' {
            self.i += 1;
            self.special()?
        } else {
            let id = self.text()?;
            self.seen.push(Part { id: id.clone(), args: None });
            id
        };
        let mut args = Vec::new();
        while !self.eat("@") {
            if self.eat("$$V") || self.eat("$$Z") || self.eat("$S") {
                continue;
            }
            args.push(self.arg()?);
        }
        self.seen = outer;
        self.depth -= 1;
        Some(Part { id, args: Some(args) })
    }

    /// A special member's code after `??`.
    fn special(&mut self) -> Option<String> {
        Some(match self.next()? {
            b'0' => "ctor".into(),
            b'1' => "dtor".into(),
            b'_' => format!("_{}", self.next()? as char),
            c => format!("operator{}", c as char),
        })
    }

    fn number(&mut self) -> Option<i64> {
        let neg = self.eat("?");
        let v = match self.next()? {
            d @ b'0'..=b'9' => (d - b'0') as i64 + 1,
            c => {
                let mut v = 0i64;
                let mut c = c;
                while c != b'@' {
                    if !(b'A'..=b'P').contains(&c) {
                        return None;
                    }
                    v = v.wrapping_mul(16).wrapping_add((c - b'A') as i64);
                    c = self.next()?;
                }
                v
            }
        };
        Some(if neg { -v } else { v })
    }

    fn arg(&mut self) -> Option<Arg> {
        if self.eat("$0") {
            return self.number().map(Arg::Int);
        }
        if self.eat("$1?") || self.eat("$E?") {
            let n = self.qualified()?;
            // Variables only: their type and storage follow.
            if !matches!(self.next()?, b'2' | b'3') {
                return None;
            }
            self.ty()?;
            self.eat("E");
            self.next()?;
            return Some(Arg::Addr(n));
        }
        // `auto` parameters: a type, then the value.
        if self.eat("$M") {
            self.ty()?;
            return self.arg_value();
        }
        self.ty()
    }

    fn arg_value(&mut self) -> Option<Arg> {
        self.eat("0").then(|| self.number().map(Arg::Int))?
    }

    fn ty(&mut self) -> Option<Arg> {
        for p in ["$$CB", "$$CA", "$$CC", "$$CD", "?A", "?B", "?C", "?D"] {
            if self.eat(p) {
                return self.ty();
            }
        }
        // (Pointer, reference and hat: the same here.)
        if self.eat("$$Q") || self.peek().is_some_and(|c| matches!(c, b'P' | b'Q' | b'R' | b'S' | b'A' | b'B')) && self.next().is_some() {
            self.eat("E");
            self.eat("I");
            if self.eat("$A") || self.eat("$B") || self.eat("$C") {}
            if !matches!(self.next()?, b'A'..=b'D') {
                return None;
            }
            let mut t = self.ty()?;
            match &mut t {
                Arg::Type { ptr, .. } | Arg::Basic { ptr, .. } => *ptr += 1,
                _ => return None,
            }
            return Some(t);
        }
        let name = match self.next()? {
            b'$' if self.eat("$Y") => return Some(Arg::Type { name: self.qualified()?, en: false, ptr: 0 }),
            b'T' | b'U' | b'V' => return Some(Arg::Type { name: self.qualified()?, en: false, ptr: 0 }),
            b'W' => {
                self.next()?;
                return Some(Arg::Type { name: self.qualified()?, en: true, ptr: 0 });
            }
            b'X' => "void",
            b'C' => "signed char",
            b'D' => "char",
            b'E' => "unsigned char",
            b'F' => "short",
            b'G' => "unsigned short",
            b'H' => "int",
            b'I' => "unsigned int",
            b'J' => "long",
            b'K' => "unsigned long",
            b'M' => "float",
            b'N' => "double",
            b'O' => "long double",
            b'_' => match self.next()? {
                b'J' => "__int64",
                b'K' => "unsigned __int64",
                b'N' => "bool",
                b'W' => "wchar_t",
                b'S' => "char16_t",
                b'U' => "char32_t",
                _ => return None,
            },
            b'$' if self.eat("$T") => "std::nullptr_t",
            _ => return None,
        };
        Some(Arg::Basic { name, ptr: 0 })
    }

    /// Parts, innermost first, through the closing `@`.
    fn qualified(&mut self) -> Option<Name> {
        let mut v = vec![self.part()?];
        while !self.eat("@") {
            v.push(self.part()?);
        }
        v.reverse();
        Some(Name(v))
    }
}

/// `??_7CFoo@@6BIBar@@IFoo@@@`: the class, and the bases whose subobject the vftable is for
/// (innermost first; none for the class's primary one).
pub fn vftable(sym: &str) -> Option<(Name, Vec<Name>)> {
    let mut p = Parser::new(sym.strip_prefix("??_7")?);
    let class = p.qualified()?;
    if !p.eat("6B") {
        return None;
    }
    let mut v = Vec::new();
    while !p.eat("@") {
        v.push(p.qualified()?);
    }
    Some((class, v))
}

/// The qualified name of a function (special members are `ctor`, `dtor`, `_G`, ...).
pub fn function(sym: &str) -> Option<Name> {
    let mut p = Parser::new(sym.strip_prefix('?')?);
    let head = if p.eat("?$") {
        let t = p.template()?;
        p.remember(&t);
        t
    } else if p.eat("?") {
        Part { id: p.special()?, args: None }
    } else {
        p.part()?
    };
    let mut v = vec![head];
    while !p.eat("@") {
        v.push(p.part()?);
    }
    v.reverse();
    Some(Name(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vt(s: &str) -> (String, Vec<String>) {
        let (c, v) = vftable(s).unwrap();
        (c.to_string(), v.iter().map(|n| n.to_string()).collect())
    }

    #[test]
    fn vftables() {
        assert_eq!(vt("??_7CInk@Inking@UI@@6BIInk@12@@"), ("UI::Inking::CInk".into(), vec!["UI::Inking::IInk".into()]));
        assert_eq!(vt("??_7CFoo@@6B@"), ("CFoo".into(), vec![]));
        assert_eq!(
            vt("??_7?$CustomBox@N@Details@Platform@@6BObject@2@?$IBox@N@2@@"),
            ("Platform::Details::CustomBox<double>".into(), vec!["Platform::Object".into(), "Platform::IBox<double>".into()])
        );
        assert_eq!(
            vt("??_7?$WriteOnlyArray@PE$AAUIActionCenterView@ActionCenter@@$00@Platform@@6B__I?$WriteOnlyArray@PE$AAUIActionCenterView@ActionCenter@@$00PublicNonVirtuals@1@@").1,
            vec!["Platform::__IWriteOnlyArrayPublicNonVirtuals<ActionCenter::IActionCenterView*, 1>"]
        );
        assert_eq!(
            vt("??_7CFoo@@6B?$ChainInterfaces@UIA@@UIB@@VNil@Details@WRL@Microsoft@@V3456@@WRL@Microsoft@@@").1,
            vec!["Microsoft::WRL::ChainInterfaces<IA, IB, Microsoft::WRL::Details::Nil, Microsoft::WRL::Details::Nil>"]
        );
    }

    #[test]
    fn functions() {
        let n = function("??$As@UIFoo@Ns@@@?$ComPtr@UIBar@@@WRL@Microsoft@@QEBAJV?$ComPtrRef@V?$ComPtr@UIFoo@Ns@@@WRL@Microsoft@@@Details@12@@Z").unwrap();
        assert_eq!(n.to_string(), "Microsoft::WRL::ComPtr<IBar>::As<Ns::IFoo>");
        assert_eq!(function("?QueryInterface@CFoo@@UEAAJAEBU_GUID@@PEAPEAX@Z").unwrap().to_string(), "CFoo::QueryInterface");
    }
}
