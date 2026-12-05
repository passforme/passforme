use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use clap::{Args, Parser, Subcommand, ValueEnum};
use getrandom::SysRng;
use passforme_core::generator::{self, Generated, Language, PassphraseSpec, PasswordSpec};
use passforme_core::item::{Attachment, Field, Item, Origin};
use passforme_core::journal;
use passforme_core::kdf::{KdfParams, SecretKey};
use passforme_core::kind::{Kind, Slot};
use passforme_core::seal::ItemId;
use passforme_core::totp::Totp;
use passforme_core::vault::UnlockedVault;
use rand_core::UnwrapErr;
use secrecy::{ExposeSecret, SecretString};

mod agent;
mod clipboard;
mod config;
mod error;
mod keeper;
mod kinds;
mod prompt;
mod remote;
mod session;
mod store;
mod sync;
mod table;

use error::Result;
use session::Session;
use store::Store;

/// Minimum master password length, in characters. The Secret Key protects
/// against guessing from stolen server data; this protects a stolen laptop,
/// where the Secret Key file sits next to the vault.
const MIN_MASTER_CHARS: usize = 12;

/// A personal password manager.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the vault and print the Emergency Kit.
    Init,
    /// Generate a password or passphrase and print it.
    Generate {
        #[command(flatten)]
        spec: GenArgs,
        /// Copy to the clipboard instead of printing.
        #[arg(long)]
        copy: bool,
    },
    /// Add an item; asks for its secret (password, API key, token) unless one
    /// is generated. Other kinds (`--kind card`, `pin`, `crypto-seed`…) ask
    /// for each of their fields.
    Add {
        title: String,
        /// What it is: login (default), card, pin, recovery-codes… — see
        /// `passforme kinds`.
        #[arg(long, default_value = "login", value_parser = kind_names())]
        kind: String,
        /// Read the main secret from this file (a private key).
        #[arg(long, value_name = "PATH", conflicts_with = "generate")]
        file: Option<std::path::PathBuf>,
        #[arg(long)]
        username: Option<String>,
        /// Repeat for several addresses.
        #[arg(long)]
        url: Vec<String>,
        /// Generate the password (see the generator options) and copy it.
        #[arg(long)]
        generate: bool,
        #[command(flatten)]
        spec: GenArgs,
        /// Make it readable by programs through the unlock agent.
        #[arg(long)]
        agent: bool,
        /// For programs: add it through a writable unlock agent, without
        /// the master password (`unlock --writable`). Prompts read one
        /// line each from stdin.
        #[arg(long, conflicts_with = "agent")]
        agent_space: bool,
    },
    /// Add several items in a row, a label and a secret each, unlocking the
    /// vault once; an empty label finishes.
    AddMany,
    /// List the kinds of item and what each holds.
    Kinds,
    /// Print the shell completion script, so Tab completes commands and
    /// options (`source <(passforme completions bash)` in ~/.bashrc).
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Copy the next unused recovery code and mark it used.
    Codes {
        /// Title, or part of it.
        query: String,
        /// Show every code and which are used, instead.
        #[arg(long)]
        list: bool,
        /// Print the code alone (no newline) instead of copying it: for
        /// programs. Through a writable unlock agent it needs no master
        /// password, for the items programs made.
        #[arg(long, conflicts_with = "list")]
        stdout: bool,
    },
    /// List the items.
    List {
        /// Only the items with this text in a column (title, kind,
        /// username, URL…), in any case.
        filter: Option<String>,
        /// What the unlock agent holds instead, without the master
        /// password: for programs.
        #[arg(long)]
        agent_space: bool,
    },
    /// Show an item; secrets are masked unless --reveal.
    Show {
        /// Title, or part of it.
        query: String,
        #[arg(long)]
        reveal: bool,
    },
    /// Copy a field of an item to the clipboard, cleared after 30 s.
    Get {
        /// Title, or part of it.
        query: String,
        /// Which field: password (the default: the item's main secret),
        /// username, url, totp, the kind's own (pin, cvv, number, words…)
        /// or any extra field, by name.
        #[arg(long)]
        field: Option<String>,
        /// Print the value alone (no newline) instead: for programs. Served
        /// by the agent without a password; without an agent it asks for the
        /// master password on a terminal and fails at once otherwise.
        #[arg(long)]
        stdout: bool,
        /// Save an attached file instead (`edit --attach`), by its name.
        #[arg(long, value_name = "NAME", conflicts_with_all = ["field", "stdout"])]
        attachment: Option<String>,
        /// Where to save the attachment: a file or a directory; by default
        /// the current directory. An existing file is never overwritten.
        #[arg(long, value_name = "PATH", requires = "attachment")]
        output: Option<std::path::PathBuf>,
    },
    /// Hand the items marked `--agent` to the unlock agent, so programs can
    /// read them with `get --stdout` without the master password.
    Unlock {
        /// Only these items (titles or parts of them; each must be marked
        /// `--agent`). Without any, every marked item, including ones
        /// marked later.
        #[arg(value_name = "ITEM")]
        items: Vec<String>,
        /// How long the agent keeps them: like 30m, 8h, 2d (at most 7d), or
        /// `forever` to keep them until `passforme lock` (or the session ends).
        #[arg(long = "for", value_name = "DURATION", default_value = "8h")]
        duration: String,
        /// Also let programs add items (`add --agent-space`) and change
        /// the ones they added; never the ones you created.
        #[arg(long)]
        writable: bool,
    },
    /// Lock now: close the session and empty the unlock agent.
    Lock,
    /// Show the unlock agent and the sync link.
    Status,
    /// Change fields of an item; secrets are prompted for, never passed
    /// as arguments.
    Edit {
        /// Title, or part of it.
        query: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        username: Option<String>,
        /// Add an address (repeatable).
        #[arg(long)]
        url: Vec<String>,
        /// Remove an address (repeatable).
        #[arg(long)]
        rm_url: Vec<String>,
        /// Type a new secret (password, API key, token).
        #[arg(long, conflicts_with = "generate")]
        password: bool,
        /// Generate a new password (see the generator options) and copy it.
        #[arg(long)]
        generate: bool,
        #[command(flatten)]
        spec: GenArgs,
        /// Type new notes (several lines; empty removes them).
        #[arg(long)]
        notes: bool,
        /// Paste the TOTP secret or otpauth:// URI (empty removes it).
        #[arg(long)]
        totp: bool,
        /// Set a visible extra field, typed at a prompt.
        #[arg(long = "set-field", value_name = "NAME")]
        field: Vec<String>,
        /// Set a concealed extra field (like a PIN), typed without echo.
        #[arg(long = "set-secret-field", value_name = "NAME")]
        secret_field: Vec<String>,
        /// Remove an extra field.
        #[arg(long, value_name = "NAME")]
        rm_field: Vec<String>,
        /// Make it readable by programs through the unlock agent.
        #[arg(long, conflicts_with = "no_agent")]
        agent: bool,
        /// Stop handing it to the unlock agent.
        #[arg(long)]
        no_agent: bool,
        /// Replace the recovery codes (pasted, one per line).
        #[arg(long)]
        codes: bool,
        /// Keep a small file inside the item (repeatable; at most 512 KiB in
        /// all); one with the same name is replaced.
        #[arg(long, value_name = "PATH")]
        attach: Vec<std::path::PathBuf>,
        /// Remove an attached file, by its name.
        #[arg(long, value_name = "NAME")]
        rm_attachment: Vec<String>,
        /// Change what the item is (`passforme kinds`); its fields stay.
        #[arg(long, value_parser = kind_names())]
        kind: Option<String>,
        /// For programs: change an item they added, through a writable
        /// unlock agent, without the master password. Prompts read one
        /// line each from stdin.
        #[arg(long, conflicts_with_all = ["agent", "no_agent", "attach", "rm_attachment"])]
        agent_space: bool,
    },
    /// Print the current TOTP code of an item.
    Totp {
        /// Title, or part of it.
        query: String,
    },
    /// Change the master password (and rotate the vault key).
    Passwd,
    /// Put this vault on an empty sync server and link it.
    Register {
        /// The server's address, like `https://pfm.example.com`.
        url: String,
    },
    /// Set up this device from a sync server.
    Login {
        /// The server's address, like `https://pfm.example.com`.
        url: String,
    },
    /// Exchange changes with the sync server.
    Sync,
    /// Delete an item.
    Rm {
        /// Title, or part of it.
        query: String,
    },
    /// Internal: the unlock agent (spawned by `unlock`).
    #[command(name = "__agent", hide = true)]
    Agent { secs: u64 },
    /// Internal: the session keeper (spawned after the master password is
    /// typed at a terminal).
    #[command(name = "__session", hide = true)]
    Session { idle_secs: u64 },
    /// Internal: clear the clipboard later (spawned by `get`).
    #[command(name = "__clear-clipboard", hide = true)]
    ClearClipboard { after_secs: u64 },
}

#[derive(Args)]
#[allow(clippy::struct_excessive_bools)] // one switch per character class, as on the command line
struct GenArgs {
    /// Password length [default: 29].
    // An Option, not a clap default, so `add --length 29` without
    // `--generate` is seen as given and refused.
    #[arg(long, conflicts_with = "words")]
    length: Option<usize>,
    #[arg(long, conflicts_with = "words")]
    no_lowercase: bool,
    #[arg(long, conflicts_with = "words")]
    no_uppercase: bool,
    #[arg(long, conflicts_with = "words")]
    no_digits: bool,
    /// Add symbols (!#$%…), for sites that demand one; off by default.
    #[arg(long, conflicts_with = "words")]
    symbols: bool,
    /// Leave out characters easily confused, like l, 1, O and 0.
    #[arg(long, conflicts_with = "words")]
    avoid_ambiguous: bool,
    /// A passphrase of this many words instead of random characters.
    #[arg(long)]
    words: Option<usize>,
    /// Between passphrase words [default: -].
    #[arg(long, requires = "words")]
    separator: Option<String>,
    /// Language of the passphrase words; by default the system's (`LANG`),
    /// Portuguese when it starts with `pt`, English otherwise.
    #[arg(long, value_enum, requires = "words")]
    lang: Option<LangArg>,
}

#[derive(Clone, Copy, ValueEnum)]
enum LangArg {
    En,
    #[value(name = "pt-br")]
    PtBr,
}

impl LangArg {
    /// The first of `LC_ALL`, `LC_MESSAGES`, `LANG` that is set, as gettext
    /// does; `pt_BR.UTF-8`, `pt_PT` and `pt` all mean Portuguese.
    fn from_env() -> Self {
        let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
            .unwrap_or_default();
        if locale.starts_with("pt") {
            Self::PtBr
        } else {
            Self::En
        }
    }
}

impl GenArgs {
    /// Generator options mean nothing without `--generate` in `add` and
    /// `edit`; refused rather than silently ignored.
    fn only_with_generate(&self, generate: bool) -> Result<()> {
        let given = self.length.is_some()
            || self.no_lowercase
            || self.no_uppercase
            || self.no_digits
            || self.symbols
            || self.avoid_ambiguous
            || self.words.is_some()
            || self.separator.is_some()
            || self.lang.is_some();
        if given && !generate {
            return Err(
                "the generator options (--symbols, --length, --words…) need --generate".into(),
            );
        }
        Ok(())
    }

    fn generate(&self) -> Result<Generated> {
        let mut rng = UnwrapErr(SysRng);
        Ok(match self.words {
            Some(words) => generator::generate_passphrase(
                &PassphraseSpec {
                    words,
                    separator: self.separator.clone().unwrap_or_else(|| "-".to_owned()),
                    language: match self.lang.unwrap_or_else(LangArg::from_env) {
                        LangArg::En => Language::English,
                        LangArg::PtBr => Language::PortugueseBr,
                    },
                },
                &mut rng,
            )?,
            None => generator::generate_password(
                &PasswordSpec {
                    length: self.length.unwrap_or(PasswordSpec::default().length),
                    lowercase: !self.no_lowercase,
                    uppercase: !self.no_uppercase,
                    digits: !self.no_digits,
                    symbols: self.symbols,
                    avoid_ambiguous: self.avoid_ambiguous,
                },
                &mut rng,
            )?,
        })
    }
}

fn main() -> ExitCode {
    harden();
    if let Some(hint) = retired_option() {
        eprintln!("passforme: {hint}");
        return ExitCode::from(2);
    }
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("passforme: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Every option is long only, so commands read the same everywhere. A short
/// form typed from habit gets the long name rather than a bare "unexpected
/// argument".
const RETIRED: &[(&str, &str)] = &[
    ("-u", "--username"),
    ("-g", "--generate"),
    ("-k", "--kind"),
    ("-s", "--symbols"),
    ("-l", "--length"),
    ("-w", "--words"),
    ("-f", "--field"),
];

fn retired_option() -> Option<String> {
    let args: Vec<String> = std::env::args().skip(1).take_while(|a| a != "--").collect();
    for arg in &args {
        if let Some((short, long)) = RETIRED.iter().find(|(short, _)| arg == short) {
            return Some(format!(
                "use {long} instead of {short} (options are long only)"
            ));
        }
    }
    let in_edit = args.first().is_some_and(|c| c == "edit");
    for (old, new) in [
        ("--field", "--set-field"),
        ("--secret-field", "--set-secret-field"),
    ] {
        if in_edit
            && args
                .iter()
                .any(|a| a == old || a.starts_with(&format!("{old}=")))
        {
            return Some(format!("in `edit`, use {new} instead of {old}"));
        }
    }
    None
}

/// The kinds as the parser's possible values: Tab completes them, and a
/// wrong one is answered with the list.
fn kind_names() -> clap::builder::PossibleValuesParser {
    clap::builder::PossibleValuesParser::new(Kind::ALL.map(Kind::name))
}

/// The script for both names, `passforme` and its `pfm` link, where the
/// shell's format allows two in one file. The internal commands (`__agent`,
/// `__session`, `__clear-clipboard`) are hidden from help but `clap_complete`
/// still offers them, so they are taken out of the bash and fish word lists.
fn completions(shell: clap_complete::Shell) {
    use clap::CommandFactory;
    use clap_complete::Shell;
    let names: &[&str] = match shell {
        Shell::Bash | Shell::Fish => &["passforme", "pfm"],
        _ => &["passforme"],
    };
    let mut script = Vec::new();
    for name in names {
        clap_complete::generate(shell, &mut Cli::command(), *name, &mut script);
    }
    let script = String::from_utf8(script).expect("clap_complete writes UTF-8");
    for line in script.lines() {
        if line.trim_start().starts_with("opts=\"") {
            let words: Vec<&str> = line.split(' ').filter(|w| !w.starts_with("__")).collect();
            println!("{}", words.join(" "));
        } else if !(shell == Shell::Fish && line.contains("-a \"__")) {
            println!("{line}");
        }
    }
}

/// No core dumps (they would write the decrypted vault to disk), and not
/// dumpable, which also stops other processes of the same user from
/// attaching with ptrace or reading `/proc/<pid>/mem`.
fn harden() {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
    let no_core = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    if setrlimit(Resource::Core, no_core).is_err()
        || set_dumpable_behavior(DumpableBehavior::NotDumpable).is_err()
    {
        eprintln!("passforme: warning: could not disable core dumps");
    }
}

#[allow(clippy::too_many_lines)] // one arm per command, nothing else
fn run(command: Command) -> Result<()> {
    match command {
        Command::Init => init(),
        Command::Generate { spec, copy } => generate(&spec, copy),
        Command::Add {
            title,
            kind,
            file,
            username,
            url,
            generate,
            spec,
            agent,
            agent_space,
        } => {
            spec.only_with_generate(generate)?;
            let kind = kinds::parse(&kind)?;
            let given = kinds::Given {
                username,
                urls: url,
                generate: generate.then_some(&spec),
                file: file.as_deref(),
            };
            if agent_space {
                add_through_agent(title, kind, given)
            } else {
                add(title, kind, given, agent)
            }
        }
        Command::AddMany => add_many(),
        Command::Kinds => {
            kinds::print_all();
            Ok(())
        }
        Command::Completions { shell } => {
            completions(shell);
            Ok(())
        }
        Command::Codes {
            query,
            list,
            stdout,
        } => {
            if stdout {
                codes_stdout(&query)
            } else {
                codes(&query, list, false)
            }
        }
        Command::List {
            filter,
            agent_space: true,
        } => list_through_agent(filter.as_deref()),
        Command::List {
            filter,
            agent_space: false,
        } => list(filter.as_deref()),
        Command::Show { query, reveal } => show(&query, reveal),
        Command::Get {
            query,
            field,
            stdout,
            attachment,
            output,
        } => {
            if let Some(name) = attachment {
                save_attachment(&query, &name, output.as_deref())
            } else if stdout {
                get_stdout(&query, field.as_deref())
            } else {
                get(&query, field.as_deref())
            }
        }
        Command::Unlock {
            duration,
            items,
            writable,
        } => unlock_agent(&duration, &items, writable),
        Command::Lock => lock(),
        Command::Status => status(),
        Command::Agent { secs } => agent::serve(secs),
        Command::Session { idle_secs } => keeper::serve(idle_secs),
        Command::Edit {
            query,
            title,
            username,
            url,
            rm_url,
            password,
            generate,
            spec,
            notes,
            totp,
            field,
            secret_field,
            rm_field,
            agent,
            no_agent,
            codes,
            attach,
            rm_attachment,
            kind,
            agent_space,
        } => {
            spec.only_with_generate(generate)?;
            let edit = if agent_space {
                edit_through_agent
            } else {
                edit
            };
            edit(
                &query,
                &Edit {
                    title,
                    username,
                    add_urls: url,
                    rm_urls: rm_url,
                    password: if generate {
                        NewPassword::Generate(spec)
                    } else if password {
                        NewPassword::Prompt
                    } else {
                        NewPassword::Keep
                    },
                    notes,
                    totp,
                    fields: field,
                    secret_fields: secret_field,
                    rm_fields: rm_field,
                    agent: if agent {
                        Some(true)
                    } else if no_agent {
                        Some(false)
                    } else {
                        None
                    },
                    codes,
                    attach,
                    rm_attachments: rm_attachment,
                    kind: kind.as_deref().map(kinds::parse).transpose()?,
                },
            )
        }
        Command::Totp { query } => totp(&query),
        Command::Passwd => passwd(),
        Command::Register { url } => sync::register(&url),
        Command::Login { url } => sync::login(&url),
        Command::Sync => {
            let mut session = Session::open()?;
            sync::sync(&mut session)?.print();
            Ok(())
        }
        Command::Rm { query } => remove(&query),
        Command::ClearClipboard { after_secs } => clipboard::clear_later(after_secs),
    }
}

fn generate(spec: &GenArgs, copy: bool) -> Result<()> {
    let generated = spec.generate()?;
    if copy {
        clipboard::copy_and_clear_later(generated.secret.expose_secret().as_bytes())?;
        eprintln!(
            "Copied ({:.0} bits); cleared in {} s.",
            generated.entropy_bits,
            clipboard::CLEAR_AFTER_SECS
        );
    } else {
        println!("{}", generated.secret.expose_secret());
        eprintln!("{:.0} bits", generated.entropy_bits);
    }
    Ok(())
}

fn lock() -> Result<()> {
    let session = keeper::lock()?;
    let agent = agent::request(&agent::Request::Lock)?.is_some();
    eprintln!(
        "{}",
        match (session, agent) {
            (true, true) => "Session closed and agent emptied.",
            (true, false) => "Session closed.",
            (false, true) => "Agent emptied.",
            (false, false) => "Nothing was unlocked.",
        }
    );
    Ok(())
}

fn status() -> Result<()> {
    match agent::request(&agent::Request::Status)? {
        Some(response) => {
            let time = match response.expires {
                Some(at) => format!("{} min left", at.saturating_sub(now()).div_ceil(60)),
                None => "no time limit".to_owned(),
            };
            let scope = if response.selection.is_some() {
                "chosen items"
            } else {
                "every marked item"
            };
            let scope = if response.writable {
                format!(
                    "writable ({} change(s) waiting for the vault), {scope}",
                    response.pending.unwrap_or(0)
                )
            } else {
                scope.to_owned()
            };
            let items = response
                .titles
                .map_or(response.items.unwrap_or(0), |titles| titles.len());
            println!("Agent:  unlocked, {time}, {scope}: {items} item(s)");
        }
        None => println!("Agent:  locked"),
    }
    match keeper::status()? {
        Some((expires, idle)) => println!(
            "Session: open, locks in {} unless used (after {} idle)",
            human_secs(expires.saturating_sub(now())),
            human_secs(idle)
        ),
        None => println!("Session: closed (the next command asks for the master password)"),
    }
    let store = Store::locate()?;
    match store.sync_state()? {
        Some(state) => println!("Sync:   {} (revision {})", state.url, state.revision),
        None => println!("Sync:   not linked (only on this device; see `passforme register`)"),
    }
    println!("Vault:  {}", store.vault_path().display());
    Ok(())
}

fn init() -> Result<()> {
    let store = Store::locate()?;
    if store.exists() {
        return Err(format!("a vault already exists at {}", store.vault_path().display()).into());
    }
    let password = new_master_password()?;

    let mut rng = UnwrapErr(SysRng);
    let secret_key = SecretKey::generate(&mut rng);
    eprintln!("Deriving keys...");
    let vault = UnlockedVault::create(&password, &secret_key, &KdfParams::DEFAULT, &mut rng)?;
    store.create_secret_key(&secret_key)?;
    store.save_vault(vault.file())?;

    println!(
        "\nVault created at {}.\n\n\
         EMERGENCY KIT: write this down or print it, and keep it offline.\n\
         Opening the vault on a new device needs this Secret Key AND the master\n\
         password. Lose either one and nobody, not even you, can open the vault.\n\n\
         \x20   Secret Key: {}\n\n\
         This device keeps a copy next to the vault; the master password is\n\
         stored nowhere.",
        store.vault_path().display(),
        *secret_key.to_kit()
    );
    Ok(())
}

/// Asks for a new master password twice and checks its length.
fn new_master_password() -> Result<SecretString> {
    eprintln!(
        "Choose a master password of at least {MIN_MASTER_CHARS} characters. It cannot be \
         recovered;\n`passforme generate --words 6` makes a good one to memorize."
    );
    let password = prompt::secret("New master password: ")?;
    if password.expose_secret().chars().count() < MIN_MASTER_CHARS {
        return Err(
            format!("the master password needs at least {MIN_MASTER_CHARS} characters").into(),
        );
    }
    let again = prompt::secret("Repeat it: ")?;
    if again.expose_secret() != password.expose_secret() {
        return Err("the passwords do not match".into());
    }
    Ok(password)
}

/// For commands that only read.
fn unlock() -> Result<UnlockedVault> {
    Ok(Session::open()?.vault)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn add(title: String, kind: Kind, given: kinds::Given<'_>, agent: bool) -> Result<()> {
    kinds::check_given(kind, &given)?;
    let mut session = Session::open()?;
    let vault = &mut session.vault;
    if vault
        .items()?
        .iter()
        .any(|(_, item)| item.title.eq_ignore_ascii_case(&title))
    {
        return Err(format!("an item called '{title}' already exists").into());
    }

    let mut item = Item::default();
    item.title = title;
    item.kind = kind;
    let generated = if kind == Kind::Login && given.file.is_none() {
        fill_login(&mut item, given, true)?
    } else {
        kinds::fill(&mut item, given)?
    };
    item.agent = agent;
    item.created = now();
    item.modified = item.created;
    vault.add(&item, &mut UnwrapErr(SysRng))?;
    eprintln!("Added '{}'.", item.title);
    session.commit()?;
    if let Some(g) = generated {
        clipboard::copy_and_clear_later(g.secret.expose_secret().as_bytes())?;
        eprintln!(
            "Generated password ({:.0} bits) copied; cleared in {} s.",
            g.entropy_bits,
            clipboard::CLEAR_AFTER_SECS
        );
    }
    Ok(())
}

/// A login as it always was: the secret asked twice when it is typed
/// (`repeat`; a program sends it once), the username and URLs only from
/// the command line.
fn fill_login(item: &mut Item, given: kinds::Given<'_>, repeat: bool) -> Result<Option<Generated>> {
    let generated = given.generate.map(GenArgs::generate).transpose()?;
    let password = if let Some(g) = &generated {
        g.secret.clone()
    } else {
        let first =
            prompt::secret("Secret for the item (password, API key, token; empty for none): ")?;
        if repeat && !first.expose_secret().is_empty() {
            let again = prompt::secret("Repeat the secret: ")?;
            if again.expose_secret() != first.expose_secret() {
                return Err("the passwords do not match".into());
            }
        }
        first
    };
    item.username = given.username.unwrap_or_default();
    password.expose_secret().clone_into(&mut item.password);
    item.urls = given.urls;
    Ok(generated)
}

/// For moving many passwords in by hand: the secret is asked once (no
/// repeat), since it is pasted rather than typed. The vault is saved after
/// every item, so stopping halfway loses nothing; the sync runs once at the
/// end.
fn add_many() -> Result<()> {
    let mut session = Session::open()?;
    eprintln!("A label and its secret per item; an empty label finishes.");
    let mut added = 0usize;
    loop {
        let label = prompt::line("Label: ")?;
        let label = label.trim();
        if label.is_empty() {
            break;
        }
        if session
            .vault
            .items()?
            .iter()
            .any(|(_, item)| item.title.eq_ignore_ascii_case(label))
        {
            eprintln!("'{label}' already exists; skipped.");
            continue;
        }
        let secret = prompt::secret("Secret: ")?;
        if secret.expose_secret().is_empty() {
            eprintln!("Empty secret; '{label}' skipped.");
            continue;
        }
        let mut item = Item::default();
        label.clone_into(&mut item.title);
        secret.expose_secret().clone_into(&mut item.password);
        item.created = now();
        item.modified = item.created;
        session.vault.add(&item, &mut UnwrapErr(SysRng))?;
        session.store.save_vault(session.vault.file())?;
        added += 1;
        eprintln!("Added '{label}'.");
    }
    eprintln!("{added} item(s) added.");
    if added > 0 {
        session.commit()?;
    }
    Ok(())
}

/// Every item with what it holds — never the secrets themselves.
fn list(filter: Option<&str>) -> Result<()> {
    let vault = unlock()?;
    let mut items = vault.items()?;
    items.sort_by_key(|(_, item)| item.title.to_lowercase());
    if items.is_empty() {
        eprintln!("The vault is empty; add an item with `passforme add`.");
        return Ok(());
    }
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|(_, item)| list_row(item).to_vec())
        .collect();
    let marked = items.iter().filter(|(_, i)| i.agent).count();
    let total = format!(
        "{} item(s); {marked} marked for the agent (`passforme unlock`).",
        items.len()
    );
    print_table(rows, filter, &total);
    Ok(())
}

/// One row of `list` for an item: what it holds, never the secrets. Shared
/// with the agent (`list --agent-space`).
fn list_row(item: &Item) -> [String; 6] {
    let mut also = Vec::new();
    if item.password.is_empty() && item.kind.password_label().is_some() {
        also.push("no secret".to_owned());
    }
    if item.urls.len() > 1 {
        also.push(format!("+{} URL", item.urls.len() - 1));
    }
    if !item.totp.is_empty() {
        also.push("TOTP".to_owned());
    }
    if !item.notes.is_empty() {
        also.push("notes".to_owned());
    }
    if !item.fields.is_empty() {
        also.push(format!("{} field(s)", item.fields.len()));
    }
    if !item.codes.is_empty() {
        let left = item.codes.iter().filter(|c| !c.used).count();
        also.push(format!("{left}/{} codes", item.codes.len()));
    }
    if !item.attachments.is_empty() {
        also.push(format!("{} file(s)", item.attachments.len()));
    }
    let agent = match (item.origin, item.agent) {
        (Origin::Agent, true) => "agent-made",
        (Origin::Agent, false) => "agent-made, unmarked",
        (_, true) => "yes",
        (_, false) => "",
    };
    [
        item.title.clone(),
        item.kind.name().to_owned(),
        item.username.clone(),
        item.urls.first().cloned().unwrap_or_default(),
        agent.to_owned(),
        also.join(", "),
    ]
}

/// The rows of `list_row` under their header, the ones matching `filter`
/// when there is one, then a line of totals. At a terminal the table is
/// made to fit its width: the URL loses `https://` and is cut first, then
/// what else the item holds, the username and the title. Piped, nothing
/// is cut, so that a program reads every value whole.
fn print_table(mut rows: Vec<Vec<String>>, filter: Option<&str>, total: &str) {
    const HEADER: [&str; 6] = ["TITLE", "KIND", "USERNAME", "URL", "AGENT", "ALSO"];
    const URL: usize = 3;
    let all = rows.len();
    if let Some(filter) = filter {
        let needle = filter.to_lowercase();
        rows.retain(|row| row.iter().any(|cell| cell.to_lowercase().contains(&needle)));
        if rows.is_empty() {
            eprintln!("None of the {all} item(s) has '{filter}' in a column.");
            return;
        }
    }
    let width = table::terminal_width(std::io::stdout());
    if width.is_some() {
        for row in &mut rows {
            if let Some(url) = row.get_mut(URL) {
                let short = url.strip_prefix("https://").unwrap_or(url);
                *url = short.strip_suffix('/').unwrap_or(short).to_owned();
            }
        }
    }
    for line in table::table(
        &HEADER,
        &rows,
        &[(URL, 20), (5, 12), (2, 16), (0, 20)],
        width,
    ) {
        println!("{line}");
    }
    match filter {
        Some(filter) => eprintln!(
            "{} of {all} item(s) have '{filter}' in a column.",
            rows.len()
        ),
        None => eprintln!("{total}"),
    }
}

/// `list --agent-space`: what the unlock agent holds, asked of the agent.
fn list_through_agent(filter: Option<&str>) -> Result<()> {
    let response = ask_agent(&agent::Request::List)?;
    let mut rows = response.rows.unwrap_or_default();
    rows.sort_by_key(|row| row.first().map(|title| title.to_lowercase()));
    if rows.is_empty() {
        eprintln!("The agent holds no item.");
    } else {
        let total = format!("The agent holds {} item(s).", rows.len());
        print_table(rows, filter, &total);
    }
    Ok(())
}

/// What `query` means among `titles`, when it means anything.
enum Picked {
    One(usize),
    None,
    Several(Vec<usize>),
}

/// An exact (case-insensitive) title wins, otherwise the only title
/// containing the query.
fn pick_among(titles: &[&str], query: &str) -> Picked {
    let needle = query.to_lowercase();
    if let Some(index) = titles.iter().position(|t| t.to_lowercase() == needle) {
        return Picked::One(index);
    }
    let matches: Vec<usize> = (0..titles.len())
        .filter(|&i| titles[i].to_lowercase().contains(&needle))
        .collect();
    match matches[..] {
        [] => Picked::None,
        [index] => Picked::One(index),
        _ => Picked::Several(matches),
    }
}

/// Which of `titles` `query` means. The owner's items are searched first,
/// and the agent-made ones (`made`) only when none of the owner's matches:
/// an item a program stored can neither take a query over from one of the
/// owner's nor make it ambiguous. Shared with the agent, so both resolve a
/// query the same way.
fn pick_tiered(titles: &[&str], made: &[bool], query: &str) -> Result<usize> {
    for tier in [false, true] {
        let indices: Vec<usize> = (0..titles.len()).filter(|&i| made[i] == tier).collect();
        let tier_titles: Vec<&str> = indices.iter().map(|&i| titles[i]).collect();
        match pick_among(&tier_titles, query) {
            Picked::One(index) => return Ok(indices[index]),
            Picked::None => {}
            Picked::Several(matches) => {
                let names: Vec<&str> = matches.iter().map(|&i| tier_titles[i]).collect();
                return Err(
                    format!("'{query}' matches several items: {}", names.join(", ")).into(),
                );
            }
        }
    }
    Err(format!("no item matches '{query}'").into())
}

/// `pick_tiered` over items with their ids.
fn pick_item(items: &[(ItemId, Item)], query: &str) -> Result<usize> {
    let titles: Vec<&str> = items.iter().map(|(_, i)| i.title.as_str()).collect();
    let made: Vec<bool> = items
        .iter()
        .map(|(_, i)| i.origin == Origin::Agent)
        .collect();
    pick_tiered(&titles, &made, query)
}

fn find(vault: &UnlockedVault, query: &str) -> Result<(ItemId, Item)> {
    let mut items = vault.items()?;
    let index = pick_item(&items, query)?;
    Ok(items.swap_remove(index))
}

fn show(query: &str, reveal: bool) -> Result<()> {
    let vault = unlock()?;
    let (_, item) = find(&vault, query)?;
    let kind = item.kind;
    let mask = |value: &str, concealed: bool| {
        if concealed && !reveal {
            "********".to_owned()
        } else {
            value.to_owned()
        }
    };
    let mut rows: Vec<(String, String)> = vec![("Title".into(), item.title.clone())];
    if kind != Kind::Login {
        rows.push(("Kind".into(), kind.name().into()));
    }
    // In the order the kind asks for them; then whatever else it holds
    // (a field added with `edit`, a slot of another kind after `--kind`).
    let mut shown_fields = Vec::new();
    let mut username_shown = false;
    let mut password_shown = false;
    let mut urls_shown = false;
    for slot in kind.slots() {
        match *slot {
            Slot::Username(label) if !item.username.is_empty() => {
                rows.push((label.into(), item.username.clone()));
                username_shown = true;
            }
            Slot::Password(label) if !item.password.is_empty() => {
                rows.push((label.into(), mask(&item.password, true)));
                password_shown = true;
            }
            Slot::Urls => {
                rows.extend(item.urls.iter().map(|u| ("URL".into(), u.clone())));
                urls_shown = true;
            }
            Slot::Field { name, .. } => {
                if let Some(f) = item.fields.iter().find(|f| f.name == name) {
                    rows.push((f.name.clone(), mask(&f.value, f.concealed)));
                    shown_fields.push(name);
                }
            }
            _ => {}
        }
    }
    if !username_shown && !item.username.is_empty() {
        rows.push(("Username".into(), item.username.clone()));
    }
    if !password_shown && !item.password.is_empty() {
        rows.push(("Password".into(), mask(&item.password, true)));
    }
    if !urls_shown {
        rows.extend(item.urls.iter().map(|u| ("URL".into(), u.clone())));
    }
    if !item.totp.is_empty() {
        let line = match Totp::parse(&item.totp) {
            Ok(totp) => {
                let now = now();
                format!("{}  (valid {} s)", *totp.code_at(now), totp.remaining(now))
            }
            Err(e) => format!("unusable: {e}"),
        };
        rows.push(("TOTP".into(), line));
        if reveal {
            rows.push(("TOTP key".into(), item.totp.clone()));
        }
    }
    for field in item
        .fields
        .iter()
        .filter(|f| !shown_fields.contains(&f.name.as_str()))
    {
        rows.push((field.name.clone(), mask(&field.value, field.concealed)));
    }
    if !item.codes.is_empty() {
        let left = item.codes.iter().filter(|c| !c.used).count();
        rows.push((
            "Codes".into(),
            format!("{left} of {} unused (`passforme codes`)", item.codes.len()),
        ));
    }
    for attachment in &item.attachments {
        rows.push((
            "Attachment".into(),
            format!(
                "{} ({})",
                attachment.name,
                human_bytes(attachment_len(attachment))
            ),
        ));
    }
    if let Some(note) = agent_note(&item) {
        rows.push(("Agent".into(), note.into()));
    }
    print_rows(&rows);
    if !item.notes.is_empty() {
        println!("Notes:\n{}", item.notes);
    }
    Ok(())
}

/// What `show` says about an item and the unlock agent, if anything.
fn agent_note(item: &Item) -> Option<&'static str> {
    match (item.origin, item.agent) {
        (Origin::Agent, true) => Some(
            "made by a program (`--agent-space`); readable and changeable by programs \
             while `passforme unlock --writable` is active",
        ),
        (Origin::Agent, false) => Some("made by a program (`--agent-space`); unmarked since"),
        (_, true) => Some("readable by programs while `passforme unlock` is active"),
        (_, false) => None,
    }
}

/// Labels padded to a common width; a multi-line value (a private key)
/// starts on its own line.
fn print_rows(rows: &[(String, String)]) {
    let width = rows
        .iter()
        .map(|(l, _)| l.chars().count())
        .max()
        .unwrap_or(0)
        + 1;
    for (label, value) in rows {
        let label = format!("{label}:");
        if value.contains('\n') {
            println!("{label}\n{}", value.trim_end());
        } else {
            println!("{label:width$} {value}");
        }
    }
}

/// `codes --stdout`: through the agent for the items programs made;
/// otherwise the master password on a terminal, and an immediate failure
/// anywhere else, as with `get --stdout`.
fn codes_stdout(query: &str) -> Result<()> {
    use std::io::{IsTerminal, Write};
    let request = agent::Request::Code {
        query: query.to_owned(),
    };
    let at_terminal = std::io::stdin().is_terminal();
    match try_agent(&request)? {
        Some(agent::Response {
            ok: true,
            value: Some(value),
            left,
            ..
        }) => {
            let value = zeroize::Zeroizing::new(value);
            let mut out = std::io::stdout().lock();
            out.write_all(value.as_bytes())?;
            out.flush()?;
            if let Some(left) = left {
                eprintln!("Marked used; {left} left.");
            }
            Ok(())
        }
        Some(response) if !at_terminal => Err(response
            .error
            .unwrap_or_else(|| "the agent refused".into())
            .into()),
        None if !at_terminal => {
            Err("the vault is locked: run `passforme unlock --writable` in a terminal".into())
        }
        _ => codes(query, false, true),
    }
}

/// Copies the next unused recovery code (or prints it alone, `to_stdout`)
/// and marks it used, or lists them.
fn codes(query: &str, list: bool, to_stdout: bool) -> Result<()> {
    let mut session = Session::open()?;
    let (id, mut item) = find(&session.vault, query)?;
    if item.codes.is_empty() {
        return Err(format!(
            "'{}' has no recovery codes; add them with `passforme edit '{}' --codes`",
            item.title, item.title
        )
        .into());
    }
    let total = item.codes.len();
    if list {
        for (n, code) in item.codes.iter().enumerate() {
            let used = if code.used { "  (used)" } else { "" };
            println!("{:>2}. {}{used}", n + 1, code.code);
        }
        return Ok(());
    }
    let Some(n) = item.codes.iter().position(|c| !c.used) else {
        return Err(format!(
            "all {total} codes of '{}' are used: make new ones on the site, then \
             `passforme edit '{}' --codes`",
            item.title, item.title
        )
        .into());
    };
    // Handed over before saving: if that fails, the code stays unused.
    if to_stdout {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        out.write_all(item.codes[n].code.as_bytes())?;
        out.flush()?;
    } else {
        clipboard::copy_and_clear_later(item.codes[n].code.as_bytes())?;
    }
    item.codes[n].used = true;
    item.modified = now();
    session.vault.update(&id, &item, &mut UnwrapErr(SysRng))?;
    let left = item.codes.iter().filter(|c| !c.used).count();
    if to_stdout {
        eprintln!(
            "Code {} of {total} from '{}', now marked used; {left} left.",
            n + 1,
            item.title
        );
    } else {
        eprintln!(
            "Copied code {} of {total} from '{}', now marked used; {left} left. Cleared in {} s.",
            n + 1,
            item.title,
            clipboard::CLEAR_AFTER_SECS
        );
    }
    match left {
        0 => eprintln!("That was the last one: make new codes on the site."),
        1 | 2 => eprintln!("Few codes left: make new ones on the site soon."),
        _ => {}
    }
    session.commit()
}

/// A field's name (for messages) and value; the TOTP field is the current
/// code. Shared with the agent.
fn field_value(item: &Item, field: Option<&str>) -> Result<(String, zeroize::Zeroizing<String>)> {
    kinds::lookup(item, field)
}

fn get(query: &str, field: Option<&str>) -> Result<()> {
    let vault = unlock()?;
    let (_, item) = find(&vault, query)?;
    let (name, value) = field_value(&item, field)?;
    clipboard::copy_and_clear_later(value.as_bytes())?;
    eprintln!(
        "Copied the {name} of '{}'; cleared in {} s.",
        item.title,
        clipboard::CLEAR_AFTER_SECS
    );
    Ok(())
}

/// `get --stdout`: the agent first; without one, the master password on a
/// terminal, and an immediate failure anywhere else (a program must never be
/// left waiting on a prompt it cannot answer).
fn get_stdout(query: &str, field: Option<&str>) -> Result<()> {
    use std::io::{IsTerminal, Write};
    // "password" when none was asked: what agents started by older
    // binaries expect, and the main secret of every kind that has one.
    let field_name = field.unwrap_or("password").to_owned();
    let request = agent::Request::Get {
        query: query.to_owned(),
        field: field_name,
    };
    let value = match agent::request(&request)? {
        Some(agent::Response {
            ok: true,
            value: Some(value),
            ..
        }) => zeroize::Zeroizing::new(value),
        Some(response) if !std::io::stdin().is_terminal() => {
            return Err(response
                .error
                .unwrap_or_else(|| "the agent refused".into())
                .into());
        }
        None if !std::io::stdin().is_terminal() => {
            return Err("the vault is locked: run `passforme unlock` in a terminal".into());
        }
        _ => {
            let vault = unlock()?;
            let (_, item) = find(&vault, query)?;
            field_value(&item, field)?.1
        }
    };
    let mut out = std::io::stdout().lock();
    out.write_all(value.as_bytes())?;
    out.flush()?;
    Ok(())
}

/// `--for` in seconds: `30m`, `8h`, `2d`, plain seconds, or `forever`
/// (`None`, no limit).
/// "45 s", "15 min", "2 h 5 min".
fn human_secs(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s"),
        60..3600 => format!("{} min", secs.div_ceil(60)),
        _ => match (secs / 3600, (secs % 3600) / 60) {
            (h, 0) => format!("{h} h"),
            (h, m) => format!("{h} h {m} min"),
        },
    }
}

fn parse_duration(text: &str) -> Result<Option<u64>> {
    let text = text.trim();
    if text.eq_ignore_ascii_case("forever") {
        return Ok(None);
    }
    let (number, unit) = match text.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&text[..i], c),
        _ => (text, 's'),
    };
    let multiplier = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        _ => return Err(format!("'{text}': use s, m, h, d or forever").into()),
    };
    let secs = number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(multiplier))
        .filter(|&s| (1..=agent::MAX_SECS).contains(&s))
        .ok_or_else(|| format!("'{text}' is not a duration between 1s and 7d (or forever)"))?;
    Ok(Some(secs))
}

fn unlock_agent(duration: &str, names: &[String], writable: bool) -> Result<()> {
    let secs = parse_duration(duration)?;
    let mut session = Session::open()?;
    if session.store.sync_state()?.is_some() {
        match sync::sync(&mut session) {
            Ok(summary) => summary.print(),
            Err(e) => eprintln!("Sync failed ({e}); using this device's copy."),
        }
    }
    let selection = if names.is_empty() {
        None
    } else {
        let all = session.vault.items()?;
        let mut ids = Vec::new();
        for name in names {
            let (id, item) = &all[pick_item(&all, name)?];
            if !item.agent {
                return Err(format!(
                    "'{}' is not marked for the agent; mark it first with \
                     `passforme edit '{}' --agent`",
                    item.title, item.title
                )
                .into());
            }
            let id = Base64::encode_string(id.as_bytes());
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        Some(ids)
    };
    let plan = AgentPlan {
        secs,
        selection,
        writable,
    };
    let mut settled = settle_agent(&mut session, Restart::Start(plan))?;
    if settled.imported {
        session.sync_or_warn();
    }
    let how_long = if secs.is_some() {
        format!("for {duration}")
    } else {
        "with no time limit (until a reboot or logout)".to_owned()
    };
    let mode = if writable { ", writable" } else { "" };
    let count = settled.held.len() + settled.made.len();
    let width = table::terminal_width(std::io::stderr()).unwrap_or(80);
    if count == 0 {
        eprintln!("Agent unlocked {how_long}{mode}. It holds no item yet.");
    } else {
        eprintln!("Agent unlocked {how_long}{mode}. It holds {count} item(s):");
    }
    for (heading, titles) in [
        ("Marked by you", &mut settled.held),
        ("Made by programs", &mut settled.made),
    ] {
        if titles.is_empty() {
            continue;
        }
        titles.sort_by_key(|title| title.to_lowercase());
        eprintln!("\n{heading} ({}):\n", titles.len());
        for line in table::columns(titles, width) {
            eprintln!("{line}");
        }
    }
    eprintln!();
    eprintln!("Programs read a value with `passforme get TITLE --stdout`.");
    if writable {
        eprintln!("They add items with `passforme add TITLE --agent-space` and change");
        eprintln!("only the ones they added, never yours.");
    }
    eprintln!("`passforme lock` empties the agent.");
    Ok(())
}

/// The marked items, limited to `selection` (base64 ids) when given. A
/// writable agent holds every agent-made item whatever the selection: they
/// are what programs come back for.
fn agent_items(
    vault: &UnlockedVault,
    selection: Option<&[String]>,
    writable: bool,
) -> Result<Vec<agent::Held>> {
    Ok(vault
        .items()?
        .into_iter()
        .map(|(id, item)| (Base64::encode_string(id.as_bytes()), item))
        .filter(|(id, item)| {
            item.agent
                && (selection.is_none_or(|ids| ids.contains(id))
                    || (writable && item.origin == Origin::Agent))
        })
        // Programs read values, not files: attachments stay out of the agent.
        .map(|(id, mut item)| {
            item.attachments.clear();
            agent::Held { id, item }
        })
        .collect())
}

/// How an unlock agent is to run.
struct AgentPlan {
    secs: Option<u64>,
    selection: Option<Vec<String>>,
    writable: bool,
}

/// When `settle_agent` (re)starts the agent.
enum Restart {
    /// `unlock`: start one like this.
    Start(AgentPlan),
    /// After a change to the vault: rebuild a running agent as it was.
    Refresh,
    /// Before a command: only when the journal holds something.
    IfWaiting,
    /// Before the vault key changes: bring the journal in and remove it,
    /// so that a writable agent refuses writes until the `Refresh` after.
    Pause,
}

#[derive(Default)]
struct Settled {
    /// Whether the journal changed the vault (saved already).
    imported: bool,
    /// Titles of the owner's items the (re)started agent holds.
    held: Vec<String>,
    /// Titles of the agent-made items it holds.
    made: Vec<String>,
}

/// Brings the agent journal into the vault and, as `restart` says,
/// (re)starts the agent from the vault with a fresh journal. The one place
/// where the two meet: the journal stays locked from the moment it is read
/// until it is removed or replaced, so no write of the agent's falls in
/// between, and only a command that has just opened the vault with the
/// master password ever gets here.
fn settle_agent(session: &mut Session, restart: Restart) -> Result<Settled> {
    // Asked before the journal is locked: an agent in the middle of an
    // append waits for that lock and answers nobody meanwhile.
    let running = match restart {
        Restart::Start(_) | Restart::Pause => None,
        Restart::Refresh | Restart::IfWaiting => agent::request(&agent::Request::Status)?,
    };
    let mut settled = Settled::default();
    let journal = session.store.lock_journal()?;
    let waiting = match &journal {
        Some((_, text)) => {
            let (waiting, imported) = import_journal(session, text)?;
            settled.imported = imported;
            waiting
        }
        None => false,
    };
    let starting = matches!(restart, Restart::Start(_));
    let plan = match restart {
        Restart::IfWaiting if !waiting => return Ok(settled),
        Restart::Start(plan) => Some(plan),
        Restart::Pause => None,
        Restart::Refresh | Restart::IfWaiting => running.and_then(|status| {
            let secs = match status.expires {
                Some(at) if at <= now() => return None,
                Some(at) => Some(at - now()),
                None => None,
            };
            Some(AgentPlan {
                secs,
                selection: status.selection,
                writable: status.writable,
            })
        }),
    };
    let Some(plan) = plan else {
        // No agent to carry on with it.
        if journal.is_some() {
            session.store.remove_journal()?;
        }
        return Ok(settled);
    };

    let items = agent_items(&session.vault, plan.selection.as_deref(), plan.writable)?;
    if items.is_empty() && !plan.writable {
        if journal.is_some() {
            session.store.remove_journal()?;
        }
        drop(journal);
        if starting {
            return Err(
                "no item is marked for the agent; mark one with `passforme edit ITEM --agent`"
                    .into(),
            );
        }
        agent::request(&agent::Request::Lock)?;
        eprintln!("The agent had no marked item left and was emptied.");
        return Ok(settled);
    }
    let journal_load = if plan.writable {
        let (head, key) = journal::Head::create(&session.vault, &mut UnwrapErr(SysRng));
        session.store.start_journal(&head.to_line())?;
        let path = session.store.journal_path();
        Some(agent::JournalLoad {
            path: std::fs::canonicalize(&path).unwrap_or(path),
            account_id: Base64::encode_string(head.account_id.as_bytes()),
            journal_id: Base64::encode_string(head.journal_id.as_bytes()),
            key: Base64::encode_string(key.as_bytes()),
        })
    } else {
        if journal.is_some() {
            session.store.remove_journal()?;
        }
        None
    };
    // Unlocked only now that the old journal is gone from its path: an
    // agent that was waiting to append finds that out and refuses.
    drop(journal);
    for held in &items {
        let titles = if held.item.origin == Origin::Agent {
            &mut settled.made
        } else {
            &mut settled.held
        };
        titles.push(held.item.title.clone());
    }
    agent::start(
        &agent::Load {
            selection: plan.selection,
            items,
            journal: journal_load,
        },
        plan.secs,
    )?;
    if !starting {
        eprintln!(
            "Agent refreshed: {} item(s).",
            settled.held.len() + settled.made.len()
        );
    }
    Ok(settled)
}

/// Applies the entries of a journal to the vault and saves it. Returns
/// whether the journal held any entry, and whether the vault changed.
fn import_journal(session: &mut Session, text: &str) -> Result<(bool, bool)> {
    let mut lines = text.lines();
    let head_line = lines.next().unwrap_or_default();
    let entry_lines: Vec<&str> = lines.filter(|l| !l.trim().is_empty()).collect();
    if entry_lines.is_empty() {
        return Ok((false, false));
    }
    let opened = journal::Head::from_line(head_line)
        .and_then(|head| head.unwrap_key(&session.vault).map(|key| (head, key)));
    let (head, key) = match opened {
        Ok(opened) => opened,
        Err(e) => {
            let kept = session.store.keep_rejected_journal()?;
            eprintln!(
                "What programs wrote through the agent was not imported: {e}. \
                 Kept as {}.",
                kept.display()
            );
            return Ok((true, false));
        }
    };
    // A line that does not open as the next entry is passed over (half a
    // line after a crash, something another process appended): the entries
    // after it still open at their places. A removed entry cannot be
    // passed over, and takes the ones after it along.
    let mut entries = Vec::with_capacity(entry_lines.len());
    for line in &entry_lines {
        let sequence = entries.len() as u64;
        if let Some(entry) =
            journal::open_entry(line, &key, &head.account_id, &head.journal_id, sequence)
        {
            entries.push(entry);
        }
    }
    if entries.len() < entry_lines.len() {
        let kept = session.store.keep_rejected_journal()?;
        eprintln!(
            "{} of the {} lines of the agent journal are damaged and were not imported. \
             Kept as {}.",
            entry_lines.len() - entries.len(),
            entry_lines.len(),
            kept.display()
        );
    }
    let applied = journal::apply(&mut session.vault, entries, &mut UnwrapErr(SysRng))?;
    for skipped in &applied.skipped {
        eprintln!("From the agent: {skipped}.");
    }
    if applied.changed.is_empty() {
        return Ok((true, false));
    }
    session.store.save_vault(session.vault.file())?;
    eprintln!(
        "Imported what programs wrote through the agent: {}.",
        applied.changed.join(", ")
    );
    Ok((true, true))
}

/// One request to the unlock agent, tried again for a moment while the
/// agent is being restarted. `None` when no agent is running.
fn try_agent(request: &agent::Request) -> Result<Option<agent::Response>> {
    let mut tries = 0;
    loop {
        match agent::request(request)? {
            Some(response) if response.retry && tries < 8 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            other => return Ok(other),
        }
    }
}

/// A request that must succeed: for the commands of `--agent-space`.
fn ask_agent(request: &agent::Request) -> Result<agent::Response> {
    match try_agent(request)? {
        Some(response) if response.ok => Ok(response),
        Some(response) => Err(response
            .error
            .unwrap_or_else(|| "the agent refused".into())
            .into()),
        None => Err(
            "the vault is locked: the owner runs `passforme unlock --writable` \
                     in a terminal"
                .into(),
        ),
    }
}

/// Refuses early, before anything is read from stdin, when no writable
/// agent runs.
fn need_writable_agent() -> Result<()> {
    if ask_agent(&agent::Request::Status)?.writable {
        Ok(())
    } else {
        Err("the agent is read-only; the owner makes it writable with \
             `passforme unlock --writable`"
            .into())
    }
}

/// `add --agent-space`: the item is built here as `add` builds it, each
/// prompt reading a line of stdin, and handed to the agent, which keeps it
/// and writes it to its journal.
fn add_through_agent(title: String, kind: Kind, given: kinds::Given<'_>) -> Result<()> {
    kinds::check_given(kind, &given)?;
    need_writable_agent()?;
    let mut item = Item::default();
    item.title = title;
    item.kind = kind;
    let generated = if kind == Kind::Login && given.file.is_none() {
        fill_login(&mut item, given, false)?
    } else {
        kinds::fill(&mut item, given)?
    };
    let title = item.title.clone();
    ask_agent(&agent::Request::Create { item })?;
    eprintln!("Added '{title}' to the agent space.");
    if let Some(g) = generated {
        eprintln!(
            "Generated password ({:.0} bits) stored; read it with \
             `passforme get '{title}' --stdout`.",
            g.entropy_bits
        );
    }
    Ok(())
}

/// `edit --agent-space`: fetches an agent-made item from the agent, changes
/// it as `edit` does, and hands it back.
fn edit_through_agent(query: &str, change: &Edit) -> Result<()> {
    if change.is_empty() {
        return Err("nothing to change; see `passforme edit --help`".into());
    }
    need_writable_agent()?;
    let fetched = ask_agent(&agent::Request::Fetch {
        query: query.to_owned(),
    })?;
    let (Some(id), Some(mut item)) = (fetched.id, fetched.item) else {
        return Err("unexpected answer from the agent".into());
    };
    let generated = apply_edit(&mut item, change, false)?;
    let title = item.title.clone();
    ask_agent(&agent::Request::Replace { id, item })?;
    eprintln!("Updated '{title}' in the agent space.");
    if let Some(g) = generated {
        eprintln!(
            "New password ({:.0} bits) stored; read it with `passforme get '{title}' --stdout`.",
            g.entropy_bits
        );
    }
    Ok(())
}

fn remove(query: &str) -> Result<()> {
    let mut session = Session::open()?;
    let vault = &mut session.vault;
    let (id, item) = find(vault, query)?;
    let answer = prompt::line(&format!(
        "This deletes '{}' for good. Type the title to confirm: ",
        item.title
    ))?;
    if answer != item.title {
        return Err("not confirmed; nothing deleted".into());
    }
    vault.remove(&id)?;
    eprintln!("Deleted '{}'.", item.title);
    session.commit()?;
    Ok(())
}

enum NewPassword {
    Keep,
    Prompt,
    Generate(GenArgs),
}

struct Edit {
    title: Option<String>,
    username: Option<String>,
    add_urls: Vec<String>,
    rm_urls: Vec<String>,
    password: NewPassword,
    notes: bool,
    totp: bool,
    fields: Vec<String>,
    secret_fields: Vec<String>,
    rm_fields: Vec<String>,
    agent: Option<bool>,
    codes: bool,
    attach: Vec<std::path::PathBuf>,
    rm_attachments: Vec<String>,
    kind: Option<Kind>,
}

impl Edit {
    fn is_empty(&self) -> bool {
        self.title.is_none()
            && self.username.is_none()
            && self.add_urls.is_empty()
            && self.rm_urls.is_empty()
            && matches!(self.password, NewPassword::Keep)
            && !self.notes
            && !self.totp
            && self.fields.is_empty()
            && self.secret_fields.is_empty()
            && self.rm_fields.is_empty()
            && self.agent.is_none()
            && !self.codes
            && self.attach.is_empty()
            && self.rm_attachments.is_empty()
            && self.kind.is_none()
    }
}

fn edit(query: &str, change: &Edit) -> Result<()> {
    if change.is_empty() {
        return Err("nothing to change; see `passforme edit --help`".into());
    }
    let mut session = Session::open()?;
    let vault = &mut session.vault;
    let (id, mut item) = find(vault, query)?;

    if let Some(title) = &change.title {
        let taken = vault
            .items()?
            .iter()
            .any(|(other, i)| *other != id && i.title.eq_ignore_ascii_case(title));
        if taken {
            return Err(format!("an item called '{title}' already exists").into());
        }
    }
    let generated = apply_edit(&mut item, change, true)?;
    item.modified = now();
    vault.update(&id, &item, &mut UnwrapErr(SysRng))?;
    eprintln!("Updated '{}'.", item.title);
    session.commit()?;
    if let Some(g) = generated {
        clipboard::copy_and_clear_later(g.secret.expose_secret().as_bytes())?;
        eprintln!(
            "New password ({:.0} bits) copied; cleared in {} s.",
            g.entropy_bits,
            clipboard::CLEAR_AFTER_SECS
        );
    }
    Ok(())
}

/// Changes `item` as `change` says, asking for what it needs. A typed
/// secret is asked twice (`repeat`), except from a program. Returns the
/// generated password, if one was asked for.
fn apply_edit(item: &mut Item, change: &Edit, repeat: bool) -> Result<Option<Generated>> {
    if let Some(title) = &change.title {
        item.title.clone_from(title);
    }
    if let Some(username) = &change.username {
        item.username.clone_from(username);
    }
    for url in &change.rm_urls {
        let before = item.urls.len();
        item.urls.retain(|u| u != url);
        if item.urls.len() == before {
            return Err(format!("'{}' has no URL {url}", item.title).into());
        }
    }
    for url in &change.add_urls {
        if !item.urls.contains(url) {
            item.urls.push(url.clone());
        }
    }
    let mut generated = None;
    match &change.password {
        NewPassword::Keep => {}
        NewPassword::Prompt => {
            let password = prompt::secret("New secret for the item (password, API key, token): ")?;
            if repeat {
                let again = prompt::secret("Repeat the secret: ")?;
                if again.expose_secret() != password.expose_secret() {
                    return Err("the passwords do not match".into());
                }
            }
            password.expose_secret().clone_into(&mut item.password);
        }
        NewPassword::Generate(spec) => {
            if !kinds::generates(item.kind) {
                return Err(format!(
                    "{} items have no password to generate; use --password to type the secret",
                    item.kind.name()
                )
                .into());
            }
            let g = spec.generate()?;
            g.secret.expose_secret().clone_into(&mut item.password);
            generated = Some(g);
        }
    }
    if change.totp {
        let text = prompt::secret("TOTP secret or otpauth:// URI (empty removes it): ")?;
        if !text.expose_secret().trim().is_empty() {
            Totp::parse(text.expose_secret()).map_err(|e| e.to_string())?;
        }
        text.expose_secret().trim().clone_into(&mut item.totp);
    }
    apply_fields(item, change)?;
    apply_attachments(item, change)?;
    if let Some(agent) = change.agent {
        item.agent = agent;
    }
    if let Some(kind) = change.kind {
        item.kind = kind;
    }
    if change.codes {
        item.codes = kinds::read_codes()?;
    }
    // Last: it reads up to the end of input.
    if change.notes {
        prompt::multiline("Notes (finish with Ctrl-D on an empty line):")?
            .trim_end()
            .clone_into(&mut item.notes);
    }
    Ok(generated)
}

/// Removes, then sets the extra fields named in `change`.
fn apply_fields(item: &mut Item, change: &Edit) -> Result<()> {
    for name in &change.rm_fields {
        let before = item.fields.len();
        item.fields.retain(|f| !f.name.eq_ignore_ascii_case(name));
        if item.fields.len() == before {
            return Err(format!("'{}' has no field {name}", item.title).into());
        }
    }
    let new_fields = change
        .fields
        .iter()
        .map(|n| (n, false))
        .chain(change.secret_fields.iter().map(|n| (n, true)));
    for (name, concealed) in new_fields {
        let prompt_text = format!("{name}: ");
        let value = if concealed {
            prompt::secret(&prompt_text)?.expose_secret().to_owned()
        } else {
            prompt::line(&prompt_text)?
        };
        if let Some(existing) = item
            .fields
            .iter_mut()
            .find(|f| f.name.eq_ignore_ascii_case(name))
        {
            existing.value = value;
            existing.concealed = concealed;
        } else {
            item.fields.push(Field {
                name: name.clone(),
                value,
                concealed,
            });
        }
    }
    Ok(())
}

/// The most an item's attachments may hold, raw. Base64 makes it 683 KiB,
/// inside the 1 MiB an item may be; the whole vault also travels to the
/// sync server on every change, so files belong here only when small.
const ATTACHMENTS_MAX: usize = 512 * 1024;

/// Removes, then attaches the files named in `change`.
fn apply_attachments(item: &mut Item, change: &Edit) -> Result<()> {
    for name in &change.rm_attachments {
        let before = item.attachments.len();
        item.attachments.retain(|a| a.name != *name);
        if item.attachments.len() == before {
            return Err(format!("'{}' has no attachment {name}", item.title).into());
        }
    }
    for path in &change.attach {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("{} has no usable file name", path.display()))?
            .to_owned();
        let io = |e| error::Error::Io(path.clone(), e);
        let len = std::fs::metadata(path).map_err(io)?.len();
        let held: usize = item
            .attachments
            .iter()
            .filter(|a| a.name != name)
            .map(attachment_len)
            .sum();
        if usize::try_from(len).map_or(true, |len| held + len > ATTACHMENTS_MAX) {
            return Err(format!(
                "{name} would make the attachments of '{}' larger than {}; \
                 the whole vault travels on every sync, so only small files fit",
                item.title,
                human_bytes(ATTACHMENTS_MAX)
            )
            .into());
        }
        let bytes = zeroize::Zeroizing::new(std::fs::read(path).map_err(io)?);
        let data = Base64::encode_string(&bytes);
        let size = human_bytes(bytes.len());
        if let Some(existing) = item.attachments.iter_mut().find(|a| a.name == name) {
            existing.data = data;
            eprintln!("Replaced the attachment {name} ({size}).");
        } else {
            item.attachments.push(Attachment {
                name: name.clone(),
                data,
            });
            eprintln!("Attached {name} ({size}).");
        }
    }
    Ok(())
}

/// The raw size of an attachment, from its base64 length.
fn attachment_len(attachment: &Attachment) -> usize {
    let padding = attachment
        .data
        .bytes()
        .rev()
        .take_while(|&b| b == b'=')
        .count();
    attachment.data.len() / 4 * 3 - padding
}

fn human_bytes(n: usize) -> String {
    #[allow(clippy::cast_precision_loss)] // sizes far below 2^52
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KiB", n as f64 / 1024.0),
        _ => format!("{:.1} MiB", n as f64 / 1_048_576.0),
    }
}

/// `get --attachment`: writes the file, readable by this user only, to
/// `output` (a file, or a directory to put it in) or the current
/// directory. Never overwrites.
fn save_attachment(query: &str, name: &str, output: Option<&std::path::Path>) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let vault = unlock()?;
    let (_, item) = find(&vault, query)?;
    let Some(attachment) = item.attachments.iter().find(|a| a.name == name) else {
        let names: Vec<&str> = item.attachments.iter().map(|a| a.name.as_str()).collect();
        return Err(if names.is_empty() {
            format!("'{}' has no attachments", item.title)
        } else {
            format!(
                "'{}' has no attachment {name}; it has: {}",
                item.title,
                names.join(", ")
            )
        }
        .into());
    };
    let bytes = zeroize::Zeroizing::new(
        Base64::decode_vec(&attachment.data)
            .map_err(|_| format!("the attachment {name} is damaged"))?,
    );
    let path = match output {
        Some(p) if p.is_dir() => p.join(name),
        Some(p) => p.to_owned(),
        None => std::path::PathBuf::from(name),
    };
    let io = |e| error::Error::Io(path.clone(), e);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!(
                    "{} already exists; choose another place with --output",
                    path.display()
                )
                .into()
            } else {
                io(e)
            }
        })?;
    file.write_all(&bytes).map_err(io)?;
    file.sync_all().map_err(io)?;
    eprintln!(
        "Saved {name} ({}) to {}, readable by you only.",
        human_bytes(bytes.len()),
        path.display()
    );
    Ok(())
}

/// The current code of an item and the seconds it stays valid.
fn totp_code(item: &Item) -> Result<(zeroize::Zeroizing<String>, u64)> {
    if item.totp.is_empty() {
        return Err(format!(
            "'{}' has no TOTP; add it with `passforme edit '{}' --totp`",
            item.title, item.title
        )
        .into());
    }
    let totp = Totp::parse(&item.totp).map_err(|e| e.to_string())?;
    let now = now();
    Ok((totp.code_at(now), totp.remaining(now)))
}

fn totp(query: &str) -> Result<()> {
    let vault = unlock()?;
    let (_, item) = find(&vault, query)?;
    let (code, remaining) = totp_code(&item)?;
    println!("{}", *code);
    eprintln!("valid for {remaining} s");
    Ok(())
}

fn passwd() -> Result<()> {
    let mut session = Session::open()?;
    let password = new_master_password()?;
    // The journal's key is wrapped under the vault key about to be replaced.
    settle_agent(&mut session, Restart::Pause)?;
    if session.store.sync_state()?.is_some() {
        sync::change_password(&mut session, &password, &KdfParams::DEFAULT)?;
    } else {
        eprintln!("Re-encrypting the vault under a new key...");
        session.vault.change_password(
            &password,
            &session.secret_key,
            &KdfParams::DEFAULT,
            &mut UnwrapErr(SysRng),
        )?;
        session.store.save_vault(session.vault.file())?;
    }
    // The backup would still open with the old password.
    session.store.remove_backup()?;
    // So would the open session.
    keeper::lock()?;
    if let Err(e) = settle_agent(&mut session, Restart::Refresh) {
        eprintln!("Could not refresh the agent ({e}); run `passforme unlock`.");
    }
    eprintln!(
        "Master password changed. The Secret Key is unchanged. Older copies of the vault\n\
         file (backups) still open with the old password, but only as they were then."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attachment_len_matches_the_decoded_bytes() {
        for len in 0..40 {
            let data = vec![7u8; len];
            let attachment = Attachment {
                name: "f".into(),
                data: Base64::encode_string(&data),
            };
            assert_eq!(attachment_len(&attachment), len);
        }
    }

    #[test]
    fn the_owners_items_are_picked_before_agent_made_ones() {
        let titles = ["OpenRouter", "router", "Bank", "acme admin", "acme user"];
        let made = [false, true, false, true, true];
        let pick = |query| pick_tiered(&titles, &made, query).map_err(|e| e.to_string());
        // An agent-made exact title does not take over a query of the owner's.
        assert_eq!(pick("router"), Ok(0));
        assert_eq!(pick("ROUTER"), Ok(0));
        assert_eq!(pick("bank"), Ok(2));
        // Agent-made items answer only what no item of the owner's matches.
        assert_eq!(pick("acme admin"), Ok(3));
        assert_eq!(pick("admin"), Ok(3));
        assert!(pick("acme").unwrap_err().contains("several"));
        assert!(pick("nothing").unwrap_err().contains("no item matches"));
        // Nor can one make a query of the owner's ambiguous.
        let titles = ["OpenRouter", "OpenRouter test"];
        assert_eq!(pick_tiered(&titles, &[false, true], "open").unwrap(), 0);
        assert!(pick_tiered(&titles, &[false, false], "open").is_err());
    }

    #[test]
    fn human_bytes_units() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2150), "2.1 KiB");
        assert_eq!(human_bytes(ATTACHMENTS_MAX), "512.0 KiB");
    }
}
