//! An argv as the one string `CreateProcessW` takes, quoted as `std::process::Command` quotes it.
//! The container's API takes that string, so std cannot do it here.

use crate::error::{Error, Result};

pub(super) fn of(program: &str, args: &[String]) -> Result<String> {
    if std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .any(|arg| arg.contains('\0'))
    {
        return Err(Error::invalid_params("argv contains NUL"));
    }
    // Windows ignores dots and spaces at the end of a name.
    let extension = program
        .trim_end_matches(['.', ' '])
        .rsplit_once('.')
        .map(|(_, extension)| extension);
    if extension.is_some_and(|e| e.eq_ignore_ascii_case("bat") || e.eq_ignore_ascii_case("cmd")) {
        return batch(program, args);
    }
    let mut line = format!("\"{program}\"");
    for arg in args {
        line.push(' ');
        let quote = arg.is_empty() || arg.contains([' ', '\t']);
        push(&mut line, arg, quote, "\\\"");
    }
    Ok(line)
}

/// A batch file runs through `cmd.exe`, which reads the line before the file does: every argument
/// is quoted, and what it would expand or end the line at is not let through.
fn batch(script: &str, args: &[String]) -> Result<String> {
    if script.contains('"')
        || script.ends_with('\\')
        || args.iter().any(|arg| arg.contains(['\r', '\n']))
    {
        return Err(Error::invalid_params("batch file arguments are invalid"));
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let mut line = format!("\"{root}\\System32\\cmd.exe\" /e:ON /v:OFF /d /c \"\"{script}\"");
    for arg in args {
        line.push(' ');
        // `%%cd:~,%` expands to a percent sign and nothing, so `%NAME%` stays as written.
        push(&mut line, &arg.replace('%', "%%cd:~,%"), true, "\"\"");
    }
    line.push('"');
    Ok(line)
}

/// Appends `arg`, with a quote in it as `escaped` and the backslashes before a quote doubled, as
/// `CommandLineToArgvW` reads them.
fn push(line: &mut String, arg: &str, quote: bool, escaped: &str) {
    if quote {
        line.push('"');
    }
    let mut backslashes = 0;
    for c in arg.chars() {
        if c == '"' {
            line.extend(std::iter::repeat_n('\\', backslashes));
            line.push_str(escaped);
        } else {
            line.push(c);
        }
        backslashes = if c == '\\' { backslashes + 1 } else { 0 };
    }
    if quote {
        line.extend(std::iter::repeat_n('\\', backslashes));
        line.push('"');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(argv: &[&str]) -> String {
        let args: Vec<String> = argv[1..].iter().map(|arg| arg.to_string()).collect();
        of(argv[0], &args).unwrap()
    }

    #[test]
    fn programs_get_the_quoting_commandlinetoargvw_reads() {
        assert_eq!(
            line(&[r"C:\a b\x.exe", "one", ""]),
            r#""C:\a b\x.exe" one """#
        );
        assert_eq!(
            line(&["x.exe", "two words", r"C:\dir\"]),
            r#""x.exe" "two words" C:\dir\"#
        );
        assert_eq!(line(&["x.exe", r#"say "hi""#]), r#""x.exe" "say \"hi\"""#);
        assert_eq!(line(&["x.exe", r"C:\a b\"]), r#""x.exe" "C:\a b\\""#);
        assert_eq!(line(&["x.exe", r#"a\"b"#]), r#""x.exe" a\\\"b"#);
    }

    #[test]
    fn batch_files_run_through_cmd_with_nothing_expanded() {
        let root = std::env::var("SystemRoot").unwrap();
        assert_eq!(
            line(&[r"C:\n\npm.cmd", "run", "a&b", "%PATH%", r#"q"q"#]),
            format!(
                r#""{root}\System32\cmd.exe" /e:ON /v:OFF /d /c ""C:\n\npm.cmd" "run" "a&b" "%%cd:~,%PATH%%cd:~,%" "q""q"""#
            )
        );
        assert!(of("x.cmd", &["a\nb".to_string()]).is_err());
    }
}
