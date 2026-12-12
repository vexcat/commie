//! Paths as component manifests and the registry write them.

/// Expand manifest `$(runtime.*)` variables into the usual environment form.
pub fn expand(s: &str, bits: u8) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("$(") {
        out.push_str(&rest[..i]);
        let Some(j) = rest[i..].find(')') else { break };
        let var = rest[i + 2..i + j].to_ascii_lowercase();
        let sys = if bits == 32 { "%SystemRoot%\\SysWOW64" } else { "%SystemRoot%\\System32" };
        let pf = if bits == 32 { "%ProgramFiles(x86)%" } else { "%ProgramFiles%" };
        let cf = if bits == 32 { "%CommonProgramFiles(x86)%" } else { "%CommonProgramFiles%" };
        let rep = match var.as_str() {
            "runtime.system32" => sys.to_string(),
            "runtime.windows" => "%SystemRoot%".into(),
            "runtime.wbem" => format!("{sys}\\wbem"),
            "runtime.drivers" => "%SystemRoot%\\System32\\drivers".into(),
            "runtime.programfiles" => pf.into(),
            "runtime.programfilesx86" => "%ProgramFiles(x86)%".into(),
            "runtime.commonfiles" => cf.into(),
            "runtime.bootdrive" | "runtime.systemdrive" => "%SystemDrive%".into(),
            "runtime.programdata" => "%ProgramData%".into(),
            "runtime.fonts" => "%SystemRoot%\\Fonts".into(),
            "runtime.inf" => "%SystemRoot%\\INF".into(),
            "runtime.help" => "%SystemRoot%\\Help".into(),
            _ => rest[i..i + j + 1].to_string(),
        };
        out.push_str(&rep);
        rest = &rest[i + j + 1..];
    }
    out.push_str(rest);
    out
}

/// Canonical lowercase form of a server path, for matching registrations to
/// the files components ship.  Bare names resolve to the system directory.
pub fn canon(path: &str, bits: u8) -> String {
    let mut p = path.trim().to_string();
    if let Some(q) = p.strip_prefix('"') {
        p = q.split('"').next().unwrap_or("").to_string();
    } else if let Some(i) = p.to_ascii_lowercase().find(".exe ") {
        p.truncate(i + 4);
    }
    let mut l = p.to_ascii_lowercase().replace('/', "\\");
    for (from, to) in [
        ("%windir%", "%systemroot%"),
        ("c:\\windows", "%systemroot%"),
        ("%systemdrive%\\windows", "%systemroot%"),
        ("c:\\program files (x86)", "%programfiles(x86)%"),
        ("c:\\program files", "%programfiles%"),
        ("%programw6432%", "%programfiles%"),
    ] {
        if let Some(r) = l.strip_prefix(from) {
            l = format!("{to}{r}");
        }
    }
    // A 32-bit process sees the WOW64 views of these.
    if bits == 32 {
        for (from, to) in [
            ("%systemroot%\\system32", "%systemroot%\\syswow64"),
            ("%commonprogramfiles%", "%commonprogramfiles(x86)%"),
            ("%programfiles%", "%programfiles(x86)%"),
        ] {
            if let Some(r) = l.strip_prefix(from) {
                l = format!("{to}{r}");
            }
        }
    }
    if !l.contains('\\') {
        l = format!("{}\\{l}", if bits == 32 { "%systemroot%\\syswow64" } else { "%systemroot%\\system32" });
    }
    while l.contains("\\\\") {
        l = l.replace("\\\\", "\\");
    }
    l
}
