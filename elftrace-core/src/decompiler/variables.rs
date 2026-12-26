//! Names and types the user gives parameters and local variables.
//!
//! Neither decompiler takes them as input: the Ghidra library is a committed
//! build with no entry point for it, and the in-house engine names its values
//! itself. So they are applied to the finished listing instead. The type is
//! written into the declaration (a local's line or the parameter list) and the
//! name replaces the decompiler's one as a whole word, outside strings and
//! comments. The type does not change how the body is decompiled: casts the
//! decompiler wrote stay (ROADMAP Known limits).

use std::collections::BTreeMap;

/// What one variable is called and, if the user said, its type.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Variable {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "type")]
    pub ty: Option<String>,
}

/// By function start, then by the name the decompiler gave the variable.
pub type Variables = BTreeMap<u64, BTreeMap<String, Variable>>;

/// At most this many named variables in one session, so a client cannot grow
/// the map without end.
pub const MAX_VARIABLES: usize = 100_000;

const KEYWORDS: &[&str] = &[
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else",
    "enum", "extern", "float", "for", "goto", "if", "int", "long", "register", "return", "short",
    "signed", "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void",
    "volatile", "while", "bool", "true", "false",
];

/// A C identifier of at most 128 characters that is not a keyword.
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.len() <= 128
        && !KEYWORDS.contains(&name)
}

/// A type as C writes it: words, `*`, `&`, `::`, `<>` and spaces, at most 128
/// characters, starting with a word.
pub fn valid_type(ty: &str) -> bool {
    !ty.is_empty()
        && ty.len() <= 128
        && ty.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && ty
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " _*&:<>,".contains(c))
}

/// Record a name and type, or forget the variable (empty name, no type).
pub fn set(
    vars: &mut Variables,
    function: u64,
    original: &str,
    name: &str,
    ty: Option<&str>,
) -> Result<(), String> {
    let original = original.trim();
    let name = name.trim();
    let ty = ty.map(str::trim).filter(|t| !t.is_empty());
    if !valid_name(original) {
        return Err(format!(
            "'{original}' is not a variable name the listing could have"
        ));
    }
    if name.is_empty() && ty.is_none() {
        if let Some(of) = vars.get_mut(&function) {
            of.remove(original);
            if of.is_empty() {
                vars.remove(&function);
            }
        }
        return Ok(());
    }
    let name = if name.is_empty() { original } else { name };
    if !valid_name(name) {
        return Err(format!(
            "'{name}' is not a C name: use letters, digits and _, not starting with a digit, at most 128 characters and not a keyword"
        ));
    }
    if let Some(ty) = ty {
        if !valid_type(ty) {
            return Err(format!(
                "'{ty}' is not a type: use words, *, &, :: and <>, at most 128 characters"
            ));
        }
    }
    let count: usize = vars.values().map(BTreeMap::len).sum();
    let exists = vars
        .get(&function)
        .is_some_and(|of| of.contains_key(original));
    if !exists && count >= MAX_VARIABLES {
        return Err(format!("at most {MAX_VARIABLES} variables can be named"));
    }
    if let Some((taken, _)) = vars
        .get(&function)
        .and_then(|of| of.iter().find(|(o, v)| *o != original && v.name == name))
    {
        return Err(format!(
            "'{taken}' is already called '{name}' in this function"
        ));
    }
    vars.entry(function).or_default().insert(
        original.to_string(),
        Variable {
            name: name.to_string(),
            ty: ty.map(|t| t.split_whitespace().collect::<Vec<_>>().join(" ")),
        },
    );
    Ok(())
}

/// The listing with the user's types in the declarations and their names in
/// place of the decompiler's.
pub fn apply(text: &str, vars: &BTreeMap<String, Variable>) -> String {
    if vars.is_empty() {
        return text.to_string();
    }
    let typed = retype(text, vars);
    rename(&typed, vars)
}

fn join_type(ty: &str, name: &str) -> String {
    if ty.ends_with('*') || ty.ends_with('&') {
        format!("{ty}{name}")
    } else {
        format!("{ty} {name}")
    }
}

/// The identifier at the end of a declaration and what comes before it, with
/// the pointer stars that belong to the name dropped.
fn declared(decl: &str) -> Option<(&str, &str)> {
    let decl = decl.trim_end();
    let start = decl
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_alphanumeric() || *c == '_')
        .last()?
        .0;
    let name = &decl[start..];
    let before = decl[..start].trim_end_matches([' ', '*', '&']).trim_end();
    if before.is_empty() || !valid_name(name) {
        return None;
    }
    Some((before, name))
}

fn retype(text: &str, vars: &BTreeMap<String, Variable>) -> String {
    let mut out = String::with_capacity(text.len() + 64);
    let mut in_body = false;
    let mut signature_done = false;
    for line in text.split_inclusive('\n') {
        let (body, newline) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let trimmed = body.trim_start();
        if !in_body
            && !signature_done
            && body.contains('(')
            && !trimmed.starts_with("/*")
            && !trimmed.starts_with("//")
        {
            out.push_str(&retype_parameters(body, vars));
            out.push_str(newline);
            signature_done = body.contains(')');
            if body.contains('{') {
                in_body = true;
            }
            continue;
        }
        if body.contains('{') {
            in_body = true;
        }
        if in_body {
            if let Some(new) = retype_local(body, vars) {
                out.push_str(&new);
                out.push_str(newline);
                continue;
            }
        }
        out.push_str(line);
    }
    out
}

/// `type name;` or `type name [16];` on a line of its own.
fn retype_local(line: &str, vars: &BTreeMap<String, Variable>) -> Option<String> {
    let indent = &line[..line.len() - line.trim_start().len()];
    let decl = line.trim().strip_suffix(';')?;
    if decl.contains(['=', '(', ')', '{', '}', '"', ',']) || decl.starts_with("return") {
        return None;
    }
    let decl_no_array = match decl.find('[') {
        Some(at) => decl[..at].trim_end(),
        None => decl,
    };
    let (_, name) = declared(decl_no_array)?;
    let ty = vars.get(name)?.ty.as_deref()?;
    Some(format!("{indent}{};", join_type(ty, name)))
}

fn retype_parameters(line: &str, vars: &BTreeMap<String, Variable>) -> String {
    if !vars.values().any(|v| v.ty.is_some()) {
        return line.to_string();
    }
    let Some(open) = line.find('(') else {
        return line.to_string();
    };
    // The list ends at the parenthesis that closes the first one.
    let mut depth = 0;
    let mut close = None;
    for (i, c) in line[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = close.unwrap_or(line.len());
    let list = &line[open + 1..end];
    let mut params = Vec::new();
    let (mut depth, mut from) = (0, 0);
    for (i, c) in list.char_indices() {
        match c {
            '(' | '<' | '[' => depth += 1,
            ')' | '>' | ']' => depth -= 1,
            ',' if depth == 0 => {
                params.push(&list[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    params.push(&list[from..]);
    let rewritten: Vec<String> = params
        .iter()
        .map(|param| {
            let lead = &param[..param.len() - param.trim_start().len()];
            match declared(param).and_then(|(_, name)| Some((name, vars.get(name)?.ty.as_deref()?)))
            {
                Some((name, ty)) => format!("{lead}{}", join_type(ty, name)),
                None => param.to_string(),
            }
        })
        .collect();
    format!("{}{}{}", &line[..=open], rewritten.join(","), &line[end..])
}

/// Whole identifiers outside string and character literals and comments.
fn rename(text: &str, vars: &BTreeMap<String, Variable>) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len() + 64);
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = text[i..].find('\n').map_or(text.len(), |n| i + n);
            out.push_str(&text[i..end]);
            i = end;
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = text[i + 2..]
                .find("*/")
                .map_or(text.len(), |n| i + 2 + n + 2);
            out.push_str(&text[i..end]);
            i = end;
        } else if c == b'"' || c == b'\'' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != c && bytes[j] != b'\n' {
                j += if bytes[j] == b'\\' { 2 } else { 1 };
            }
            let end = (j + 1).min(bytes.len());
            out.push_str(&text[i..end]);
            i = end;
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let mut j = i;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            let word = &text[i..j];
            // A field after `.` or `->` keeps its name.
            let field = out.ends_with('.') || out.ends_with("->");
            match vars.get(word) {
                Some(v) if !field => out.push_str(&v.name),
                _ => out.push_str(word),
            }
            i = j;
        } else if c.is_ascii_digit() {
            // A number such as 0x1fUL is one token, not the start of a name.
            let mut j = i;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            out.push_str(&text[i..j]);
            i = j;
        } else {
            let len = text[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&text[i..i + len]);
            i += len;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "int check(int param_1,char *param_2)\n\n{\n  int iVar1;\n  unsigned char auStack_28 [16];\n  \n  /* iVar1 in a comment */\n  iVar1 = strcmp(param_2,\"iVar1\");\n  if (iVar1 == 0) {\n    return param_1->iVar1 + 0x1fUL;\n  }\n  return iVar1;\n}\n";

    fn vars(list: &[(&str, &str, Option<&str>)]) -> BTreeMap<String, Variable> {
        list.iter()
            .map(|(o, n, t)| {
                (
                    o.to_string(),
                    Variable {
                        name: n.to_string(),
                        ty: t.map(str::to_string),
                    },
                )
            })
            .collect()
    }

    #[test]
    fn names_replace_whole_words_outside_strings_comments_and_fields() {
        let out = apply(
            LISTING,
            &vars(&[("iVar1", "result", None), ("param_2", "key", None)]),
        );
        assert!(out.contains("int result;"), "{out}");
        assert!(out.contains("result = strcmp(key,\"iVar1\");"), "{out}");
        assert!(out.contains("/* iVar1 in a comment */"), "{out}");
        assert!(out.contains("param_1->iVar1"), "{out}");
        assert!(out.contains("return result;"), "{out}");
        assert!(out.starts_with("int check(int param_1,char *key)"), "{out}");
    }

    #[test]
    fn types_go_into_declarations_and_parameters() {
        let out = apply(
            LISTING,
            &vars(&[
                ("param_1", "ctx", Some("struct session *")),
                ("auStack_28", "digest", Some("uint8_t")),
                ("iVar1", "iVar1", Some("bool")),
            ]),
        );
        assert!(
            out.starts_with("int check(struct session *ctx,char *param_2)"),
            "{out}"
        );
        assert!(out.contains("  uint8_t digest;\n"), "{out}");
        assert!(out.contains("  bool iVar1;\n"), "{out}");
        assert!(out.contains("return ctx->iVar1 + 0x1fUL;"), "{out}");
    }

    #[test]
    fn set_checks_names_and_types_and_forgets() {
        let mut all = Variables::new();
        assert!(set(&mut all, 0x10, "iVar1", "2bad", None).is_err());
        assert!(set(&mut all, 0x10, "iVar1", "int", None).is_err());
        assert!(set(&mut all, 0x10, "iVar1", "ok", Some("char; system(")).is_err());
        set(&mut all, 0x10, "iVar1", "len", Some("size_t")).unwrap();
        let taken = set(&mut all, 0x10, "uVar2", "len", None).unwrap_err();
        assert!(taken.contains("already called 'len'"), "{taken}");
        // A type alone keeps the decompiler's name.
        set(&mut all, 0x10, "uVar2", "", Some("unsigned   long")).unwrap();
        assert_eq!(
            all[&0x10]["uVar2"],
            Variable {
                name: "uVar2".into(),
                ty: Some("unsigned long".into())
            }
        );
        set(&mut all, 0x10, "iVar1", "", None).unwrap();
        set(&mut all, 0x10, "uVar2", "", None).unwrap();
        assert!(all.is_empty());
    }
}
