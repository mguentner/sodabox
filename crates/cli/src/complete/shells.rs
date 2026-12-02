//! Shell stubs that differ from clap_complete's.
//!
//! Bash splits words at every `:` in `COMP_WORDBREAKS`, so `soda cp web:/etc/ho`
//! reaches the completer as `web`, `:`, `/etc/ho` and the operands no longer
//! line up. [`Bash`] is clap's bash completer with a registration script that
//! joins those pieces back together (like bash-completion's
//! `_get_comp_words_by_ref -n :`) and trims the replies to the part after the
//! last `:`, which is all readline replaces.
//!
//! zsh keeps `web:/etc/ho` as one word, but clap's zsh stub splits value from
//! description at the first `:` even when it is escaped (`web\:/etc/`), so
//! remote dirs and `<vm>:` got a trailing space. [`Zsh`] splits at the first
//! unescaped `:` and adds no suffix after a value ending in `:`.
//!
//! [`FlagsOnDash`] wraps any of them so flags are only offered once the word
//! under the cursor starts with `-`.

use std::ffi::OsString;
use std::path::Path;

use clap::Command;
use clap_complete::env::EnvCompleter;

/// Holds flags back until the word under the cursor starts with `-`. They are
/// marked hidden, and clap drops hidden candidates whenever anything else
/// matches, so a word with nothing else to offer still lists them.
pub struct FlagsOnDash<S>(pub S);

impl<S: EnvCompleter> EnvCompleter for FlagsOnDash<S> {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn is(&self, name: &str) -> bool {
        self.0.is(name)
    }

    fn write_registration(
        &self,
        var: &str,
        name: &str,
        bin: &str,
        completer: &str,
        buf: &mut dyn std::io::Write,
    ) -> Result<(), std::io::Error> {
        self.0.write_registration(var, name, bin, completer, buf)
    }

    fn write_complete(
        &self,
        cmd: &mut Command,
        args: Vec<OsString>,
        current_dir: Option<&Path>,
        buf: &mut dyn std::io::Write,
    ) -> Result<(), std::io::Error> {
        if !current_word(&args).as_encoded_bytes().starts_with(b"-") {
            // Build first so the generated --help/--version are there to hide.
            cmd.build();
            *cmd = hide_flags(std::mem::take(cmd));
        }
        self.0.write_complete(cmd, args, current_dir, buf)
    }
}

/// The word being completed: `_CLAP_COMPLETE_INDEX` where the stub sets it
/// (zsh leaves an empty word out, hence the default), else the last argument.
fn current_word(args: &[OsString]) -> OsString {
    let index = std::env::var("_CLAP_COMPLETE_INDEX")
        .ok()
        .and_then(|i| i.parse::<usize>().ok())
        .unwrap_or(args.len().saturating_sub(1));
    args.get(index).cloned().unwrap_or_default()
}

/// `cmd` with every non-positional argument hidden, in all subcommands.
fn hide_flags(cmd: Command) -> Command {
    cmd.mut_args(|a| if a.is_positional() { a } else { a.hide(true) })
        .mut_subcommands(hide_flags)
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Bash;

impl EnvCompleter for Bash {
    fn name(&self) -> &'static str {
        clap_complete::env::Bash.name()
    }

    fn is(&self, name: &str) -> bool {
        clap_complete::env::Bash.is(name)
    }

    fn write_registration(
        &self,
        var: &str,
        name: &str,
        bin: &str,
        completer: &str,
        buf: &mut dyn std::io::Write,
    ) -> Result<(), std::io::Error> {
        let script = BASH_REGISTRATION
            .replace("NAME", &name.replace('-', "_"))
            .replace("BIN", bin)
            .replace("COMPLETER", &super::sh_quote(completer))
            .replace("VAR", var);
        writeln!(buf, "{script}")
    }

    fn write_complete(
        &self,
        cmd: &mut clap::Command,
        args: Vec<OsString>,
        current_dir: Option<&Path>,
        buf: &mut dyn std::io::Write,
    ) -> Result<(), std::io::Error> {
        clap_complete::env::Bash.write_complete(cmd, args, current_dir, buf)
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Zsh;

impl EnvCompleter for Zsh {
    fn name(&self) -> &'static str {
        clap_complete::env::Zsh.name()
    }

    fn is(&self, name: &str) -> bool {
        clap_complete::env::Zsh.is(name)
    }

    fn write_registration(
        &self,
        var: &str,
        name: &str,
        bin: &str,
        completer: &str,
        buf: &mut dyn std::io::Write,
    ) -> Result<(), std::io::Error> {
        let script = ZSH_REGISTRATION
            .replace("NAME", &name.replace('-', "_"))
            .replace("COMPLETER", &super::sh_quote(completer))
            .replace("BIN", bin)
            .replace("VAR", var);
        writeln!(buf, "{script}")
    }

    fn write_complete(
        &self,
        cmd: &mut clap::Command,
        args: Vec<OsString>,
        current_dir: Option<&Path>,
        buf: &mut dyn std::io::Write,
    ) -> Result<(), std::io::Error> {
        clap_complete::env::Zsh.write_complete(cmd, args, current_dir, buf)
    }
}

/// clap_complete's zsh script, splitting at the first unescaped `:`.
/// `nix/package.nix` calls `_clap_dynamic_completer_NAME` by name.
const ZSH_REGISTRATION: &str = r#"#compdef BIN
function _clap_dynamic_completer_NAME() {
    local _CLAP_COMPLETE_INDEX=$(expr $CURRENT - 1)
    local _CLAP_IFS=$'\n'

    local completions=("${(@f)$( \
        _CLAP_IFS="$_CLAP_IFS" \
        _CLAP_COMPLETE_INDEX="$_CLAP_COMPLETE_INDEX" \
        VAR="zsh" \
        COMPLETER -- "${words[@]}" 2>/dev/null \
    )}")

    if [[ -n $completions ]]; then
        local -a dirs=() colons=() other=()
        local completion masked value desc
        # Values arrive with `\` and `:` escaped; mask both escapes so the
        # first `:` left is the value/description separator.
        local bs='\\' ec='\:' m1=$'\1' m2=$'\2'
        for completion in $completions; do
            masked="${${completion//$bs/$m1}//$ec/$m2}"
            value="${masked%%:*}"
            desc=""
            [[ "$masked" == *:* ]] && desc=":${masked#*:}"
            if [[ "$value" == */ ]]; then
                dirs+=("${value%/}$desc")
            elif [[ "$value" == *$m2 ]]; then
                colons+=("$value$desc")
            else
                other+=("$value$desc")
            fi
        done
        dirs=("${(@)${(@)dirs//$m2/$ec}//$m1/$bs}")
        colons=("${(@)${(@)colons//$m2/$ec}//$m1/$bs}")
        other=("${(@)${(@)other//$m2/$ec}//$m1/$bs}")
        [[ -n $dirs ]] && _describe -V 'values' dirs -S '/' -r '/'
        [[ -n $colons ]] && _describe -V 'values' colons -S ''
        [[ -n $other ]] && _describe -V 'values' other
    fi
}

compdef _clap_dynamic_completer_NAME BIN"#;

/// clap_complete's bash script, plus the colon handling described above.
const BASH_REGISTRATION: &str = r#"
_clap_complete_NAME() {
    local IFS=$'\013'
    local _CLAP_COMPLETE_COMP_TYPE=${COMP_TYPE}
    if compopt +o nospace 2> /dev/null; then
        local _CLAP_COMPLETE_SPACE=false
    else
        local _CLAP_COMPLETE_SPACE=true
    fi
    # Rejoin words bash split at `:`: a `:` word, or the word after one, joins
    # the previous word unless whitespace separates them on the line. The word
    # under the cursor is cut at the cursor.
    local -a words=()
    local line="$COMP_LINE" rest pos=0 ws cur i n=-1 cword=0
    for ((i = 0; i < ${#COMP_WORDS[@]}; i++)); do
        rest="${line#"${line%%[![:space:]]*}"}"
        ws=$(( ${#line} - ${#rest} ))
        pos=$(( pos + ws ))
        cur="${COMP_WORDS[i]}"
        if (( i == COMP_CWORD )); then
            cur="${COMP_LINE:pos:$(( COMP_POINT > pos ? COMP_POINT - pos : 0 ))}"
        fi
        if (( n >= 0 && ws == 0 )) && [[ "${COMP_WORDS[i]}" == ":" || "${words[n]}" == *: ]]; then
            words[n]+="$cur"
        else
            words[++n]="$cur"
        fi
        (( i == COMP_CWORD )) && cword=$n
        line="${rest:${#COMP_WORDS[i]}}"
        pos=$(( pos + ${#COMP_WORDS[i]} ))
    done
    COMPREPLY=( $( \
        _CLAP_IFS="$IFS" \
        _CLAP_COMPLETE_INDEX="$cword" \
        _CLAP_COMPLETE_COMP_TYPE="$_CLAP_COMPLETE_COMP_TYPE" \
        _CLAP_COMPLETE_SPACE="$_CLAP_COMPLETE_SPACE" \
        VAR="bash" \
        COMPLETER -- "${words[@]}" \
    ) )
    if [[ $? != 0 ]]; then
        unset COMPREPLY
        return
    fi
    cur="${words[cword]}"
    if [[ "$cur" == *:* ]]; then
        local colon_prefix="${cur%"${cur##*:}"}"
        COMPREPLY=( "${COMPREPLY[@]#"$colon_prefix"}" )
    fi
    if [[ $_CLAP_COMPLETE_SPACE == false ]] && [[ "${COMPREPLY-}" =~ [=/:]$ ]]; then
        compopt -o nospace
    fi
}
if [[ "${BASH_VERSINFO[0]}" -eq 4 && "${BASH_VERSINFO[1]}" -ge 4 || "${BASH_VERSINFO[0]}" -gt 4 ]]; then
    complete -o nospace -o bashdefault -o nosort -F _clap_complete_NAME BIN
else
    complete -o nospace -o bashdefault -F _clap_complete_NAME BIN
fi
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Arg, ArgAction};

    fn cli() -> Command {
        Command::new("soda")
            .subcommand(
                Command::new("rm")
                    .arg(Arg::new("name").value_parser(["web"]))
                    .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue)),
            )
            .subcommand(Command::new("ls"))
    }

    /// Candidates for the last of `args`, flags hidden as `FlagsOnDash` does.
    fn hidden(args: &[&str]) -> Vec<String> {
        let mut cmd = cli();
        cmd.build();
        let mut cmd = hide_flags(cmd);
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let index = args.len() - 1;
        clap_complete::engine::complete(&mut cmd, args, index, None)
            .unwrap()
            .iter()
            .map(|c| c.get_value().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn flags_give_way_to_anything_else() {
        assert_eq!(hidden(&["soda", "rm", ""]), ["web"]);
        assert!(hidden(&["soda", ""]).iter().all(|v| !v.starts_with('-')));
    }

    #[test]
    fn hidden_flags_still_complete_after_a_dash() {
        assert!(hidden(&["soda", "rm", "--"]).contains(&"--yes".to_string()));
    }

    #[test]
    fn current_word_falls_back_to_the_last_argument() {
        let args: Vec<OsString> = ["soda", "rm", "-"].iter().map(OsString::from).collect();
        // Not set by `cargo test`; fish and powershell don't set it either.
        if std::env::var_os("_CLAP_COMPLETE_INDEX").is_none() {
            assert_eq!(current_word(&args), "-");
        }
    }
}
