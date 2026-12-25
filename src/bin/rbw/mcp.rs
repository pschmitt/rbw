// `rbw mcp`: a Model Context Protocol server on stdin/stdout, so an AI agent
// can search, read and change the vault without a shell.
//
// Each tool runs this same `rbw` binary as a subprocess with the matching
// command line, so the agent gets exactly the CLI's behavior (account
// routing, sync, password history, confirmation-free writes with `-y`) and
// nothing a command prints can corrupt the JSON-RPC stream on stdout.
//
// Secrets stay out of the agent's context by default: every command runs
// with `--redact`, secret values are handed to `rbw` through environment
// variables or stdin rather than argv, and the tools that need a secret
// (`secret_to_file`, `generate`, `attachment_download`) write it to a file
// and only report its size. `--allow-secrets` lets `get`, `history`, `code`
// and `generate` return plaintext when asked to (`reveal`), and
// `--read-only` removes every tool that changes something.

use std::io::{Read as _, Write as _};
use std::str::FromStr as _;

use anyhow::Context as _;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock,
    Implementation, ListToolsResult, PaginatedRequestParams,
    ServerCapabilities, ServerConfig, ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer, ServiceExt as _};
use serde_json::{json, Map, Value};
const MASKED_SECRET: &str = "••••••••";
const MAX_OUTPUT: usize = 256 * 1024;
const DEFAULT_LIST_LIMIT: u64 = 500;
const POLICY_TOOL_NAME: &str = "read_granted_field";
const POLICY_API_INSTRUCTIONS: &str = "rbw policy-only MCP server. It exposes one read-only field API tool. Server-side client identity and field grants decide which fields this client can read. No local vault commands or fallback tools are available. Sensitive values are masked unless the call asks for `reveal: true` and this server was started with `--allow-secrets`.";

const INSTRUCTIONS: &str = "\
rbw: a Bitwarden/Vaultwarden vault (unofficial `rbw` CLI).

- Output is redacted: passwords, TOTP seeds, notes, hidden fields, card \
numbers and keys show as ••••••••. Never write a masked value back; `update` \
and `edit` only change what you pass and refuse the mask.
- To use a secret without seeing it, `secret_to_file` writes one field (or \
the current TOTP code) to a 0600 file; read it from your shell with \
\"$(cat FILE)\" and delete the file afterwards. Never print it.
- Entries are matched like `rbw get`: `entry` is a name, URI or UUID (or an \
array of terms that must all match); narrow with `user`, `folder`, `exact`. \
Prefer the UUID once you know it. Several matches is an error.
- Every tool takes `account` for a multi-account setup; reads look in every \
unlocked account, writes act on the account that holds the entry.
- If a tool fails with a locked vault, call `unlock` (it may prompt the user \
on their desktop or phone) or ask the user to unlock rbw.
- `delete` moves to the trash (undo with `restore`); `permanent: true` \
cannot be undone.
- `rbw` runs any other rbw command line (redacted) for what the typed tools \
don't cover: sends, organizations, collections, import/export, config.";

pub fn run(
    allow_secrets: bool,
    read_only: bool,
    timeout: u64,
    policy_api: Option<&PolicyApiOptions>,
    cli: Option<std::path::PathBuf>,
) -> anyhow::Result<()> {
    let policy_api = policy_api.map(PolicyApi::new).transpose()?;
    // Each tool call runs `cli` afresh, so a symlink an upgrade updates
    // (a profile's bin/rbw) keeps a long-running server on the installed
    // rbw instead of the one it started with.
    let exe = if policy_api.is_none() {
        Some(match cli {
            Some(cli) => cli,
            None => std::env::current_exe()?,
        })
    } else {
        None
    };
    let server = Server {
        exe,
        allow_secrets,
        read_only,
        timeout: std::time::Duration::from_secs(timeout),
        policy_api,
    };
    tokio::runtime::Runtime::new()?.block_on(async {
        let service = server
            .serve(rmcp::transport::stdio_pipes())
            .await
            .map_err(|e| anyhow::anyhow!("MCP initialization failed: {e}"))?;
        service.waiting().await?;
        Ok(())
    })
}

fn policy_tool_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "item_id": string("Vault item UUID"),
            "field": string("Field token granted by rbw policy: name, username, password, totp, notes, uri/0, custom/Exact name, card_number, identity/first_name, bank_account/iban, passport/passport_number, drivers_license/license_number, ssh_private_key, and related supported fields"),
            "reveal": boolean("Return a sensitive value in plain text (requires --allow-secrets); otherwise sensitive values are masked"),
        },
        "required": ["item_id", "field"],
        "additionalProperties": false,
    })
}

fn policy_read_field(
    api: &PolicyApi,
    allow_secrets: bool,
    args: &Args,
) -> anyhow::Result<String> {
    let item_id = args.require("item_id")?.to_owned();
    let field = rbw::remote_api::FieldRef::from_str(args.require("field")?)
        .map_err(|_| anyhow::anyhow!("unsupported field token"))?;
    let request = rbw::remote_api::FieldReadRequest { item_id, field };
    api.read_field(&request, allow_secrets, args.bool("reveal"))
}

fn policy_tool_name_allowed(name: &str) -> bool {
    name == POLICY_TOOL_NAME
}

fn policy_error_message(error: &rbw::remote_api::ApiError) -> String {
    // Do not echo a server-supplied error message into the MCP transcript.
    // The stable code is sufficient for the caller and cannot carry vault data.
    format!("remote API error {:?}", error.code)
}

fn read_private_key(
    path: &std::path::Path,
) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut file = std::fs::File::open(path).with_context(|| {
        format!("failed to read client key {}", path.display())
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = file.metadata()?.permissions().mode();
        anyhow::ensure!(
            mode.trailing_zeros() >= 6,
            "client key {} is accessible by other users; refusing to use it",
            path.display()
        );
    }
    let mut key = zeroize::Zeroizing::new(Vec::new());
    file.read_to_end(&mut key).with_context(|| {
        format!("failed to read client key {}", path.display())
    })?;
    Ok(key)
}

pub struct PolicyApiOptions {
    pub url: String,
    pub ca_cert: std::path::PathBuf,
    pub client_cert: std::path::PathBuf,
    pub client_key: std::path::PathBuf,
}

#[derive(Clone)]
struct PolicyApi {
    base_url: url::Url,
    client: reqwest::blocking::Client,
}

impl PolicyApi {
    fn new(options: &PolicyApiOptions) -> anyhow::Result<Self> {
        let mut base_url = url::Url::parse(&options.url)
            .context("invalid remote API URL")?;
        anyhow::ensure!(
            base_url.scheme() == "https"
                && base_url.host_str().is_some()
                && base_url.username().is_empty()
                && base_url.password().is_none()
                && base_url.query().is_none()
                && base_url.fragment().is_none()
                && base_url.path() == "/",
            "remote API URL must be an HTTPS origin without credentials, path, query or fragment"
        );

        let ca_pem = std::fs::read(&options.ca_cert).with_context(|| {
            format!(
                "failed to read CA certificate {}",
                options.ca_cert.display()
            )
        })?;
        let ca = reqwest::Certificate::from_pem(&ca_pem)
            .context("invalid remote API CA certificate")?;
        let cert =
            std::fs::read(&options.client_cert).with_context(|| {
                format!(
                    "failed to read client certificate {}",
                    options.client_cert.display()
                )
            })?;
        let key = read_private_key(&options.client_key)?;
        let mut identity_pem = zeroize::Zeroizing::new(cert);
        identity_pem.extend_from_slice(b"\n");
        identity_pem.extend_from_slice(key.as_slice());
        let identity =
            reqwest::Identity::from_pem(identity_pem.as_slice())
                .context("invalid remote API client certificate/key pair")?;
        let client = reqwest::blocking::Client::builder()
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca)
            .identity(identity)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .context("failed to configure remote API client")?;
        // `path_segments_mut` accepts only hierarchical URLs; the HTTPS
        // origin validation above guarantees that this URL is hierarchical.
        base_url.set_path("/");
        Ok(Self { base_url, client })
    }

    fn read_field(
        &self,
        request: &rbw::remote_api::FieldReadRequest,
        allow_secrets: bool,
        reveal: bool,
    ) -> anyhow::Result<String> {
        anyhow::ensure!(
            !reveal || allow_secrets,
            "`reveal` is disabled: this server was started without --allow-secrets"
        );
        let mut url = self.base_url.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|()| anyhow::anyhow!("invalid remote API URL"))?;
            segments.clear();
            segments.extend([
                "v1",
                "items",
                request.item_id.as_str(),
                "fields",
            ]);
            segments.extend(request.field.path_token().split('/'));
        }
        let response = self.client.get(url).send()?;
        let status = response.status();
        let no_store = response
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|header| header.to_str().ok())
            .is_some_and(|header| {
                header.split(',').any(|directive| {
                    directive.trim().eq_ignore_ascii_case("no-store")
                })
            });
        anyhow::ensure!(
            no_store,
            "remote API response omitted required Cache-Control: no-store"
        );
        if !status.is_success() {
            let error: rbw::remote_api::ApiError = response
                .json()
                .context("remote API returned an invalid error response")?;
            anyhow::bail!("{}", policy_error_message(&error));
        }
        let response: rbw::remote_api::FieldReadResponse = response
            .json()
            .context("remote API returned an invalid field response")?;
        format_policy_response(request, response, reveal)
    }
}

fn format_policy_response(
    request: &rbw::remote_api::FieldReadRequest,
    response: rbw::remote_api::FieldReadResponse,
    reveal: bool,
) -> anyhow::Result<String> {
    anyhow::ensure!(
        response.field == request.field,
        "remote API returned a different field than requested"
    );
    let sensitive = response.sensitive || request.field.is_sensitive();
    let value = if sensitive && !reveal {
        response.value.map(|_| MASKED_SECRET.to_owned())
    } else {
        response.value
    };
    Ok(serde_json::to_string_pretty(&json!({
        "item_id": request.item_id,
        "field": request.field.path_token(),
        "value": value,
        "sensitive": sensitive,
    }))?)
}

#[derive(Clone)]
struct Server {
    exe: Option<std::path::PathBuf>,
    allow_secrets: bool,
    read_only: bool,
    timeout: std::time::Duration,
    policy_api: Option<PolicyApi>,
}

impl rmcp::ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        let mut instructions = if self.policy_api.is_some() {
            POLICY_API_INSTRUCTIONS.to_owned()
        } else {
            INSTRUCTIONS.to_string()
        };
        if self.allow_secrets {
            if self.policy_api.is_some() {
                instructions.push_str(
                    "\n- This server allows `reveal: true` on \
                     read_granted_field. Only reveal the field the task \
                     needs.",
                );
            } else {
                instructions.push_str(
                    "\n- This server allows `reveal: true` on \
                     get/history/code and returning generated passwords. \
                     Only reveal what the task needs.",
                );
            }
        }
        if self.read_only {
            instructions.push_str(
                "\n- This server is read-only: no tool changes the vault.",
            );
        }
        ServerConfig::new(
            ServerCapabilities::builder().enable_tools().build(),
        )
        .with_server_info(
            Implementation::new("rbw", env!("CARGO_PKG_VERSION"))
                .with_title("rbw (Bitwarden)"),
        )
        .with_instructions(instructions)
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListToolsResult, ErrorData>>
           + Send
           + '_ {
        std::future::ready(Ok(ListToolsResult::with_all_items(
            self.tool_list(),
        )))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if self.policy_api.is_some() {
            if !policy_tool_name_allowed(&request.name) {
                return Err(ErrorData::invalid_params(
                    format!("unknown tool {}", request.name),
                    None,
                ));
            }
        } else if self.tool(&request.name).is_none() {
            return Err(ErrorData::invalid_params(
                format!("unknown tool {}", request.name),
                None,
            ));
        }
        let arguments = request.arguments.unwrap_or_default();
        // The tools run `rbw` and wait for it; keep that off the runtime.
        let server = self.clone();
        let tool_name = request.name;
        let result = tokio::task::spawn_blocking(move || {
            if let Some(policy_api) = &server.policy_api {
                policy_read_field(
                    policy_api,
                    server.allow_secrets,
                    &Args(&arguments),
                )
            } else {
                let tool = server.tool(&tool_name).ok_or_else(|| {
                    anyhow::anyhow!("unknown tool {tool_name}")
                })?;
                (tool.handler)(&server, &Args(&arguments))
            }
        })
        .await
        .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        Ok(match result {
            Ok(text) => CallToolResult::success(vec![ContentBlock::text(
                truncate(text),
            )]),
            Err(e) => CallToolResult::error(vec![ContentBlock::text(
                truncate(format!("{e:#}")),
            )]),
        }
        .into())
    }
}

impl Server {
    fn tool(&self, name: &str) -> Option<&'static Tool> {
        if self.policy_api.is_some() {
            return None;
        }
        TOOLS
            .iter()
            .find(|t| t.name == name)
            .filter(|t| !(self.read_only && t.kind.writes()))
    }

    fn tool_list(&self) -> Vec<rmcp::model::Tool> {
        if self.policy_api.is_some() {
            let Value::Object(schema) = policy_tool_schema() else {
                unreachable!("policy tool schema is an object")
            };
            return vec![rmcp::model::Tool::new(
                POLICY_TOOL_NAME,
                "Read one field from an item authorized by the rbw remote API policy.",
                schema,
            )
            .with_annotations(
                ToolAnnotations::with_title("Read granted field")
                    .read_only(true)
                    .destructive(false)
                    .idempotent(false)
                    .open_world(false),
            )];
        }
        TOOLS
            .iter()
            .filter(|tool| !(self.read_only && tool.kind.writes()))
            .map(|tool| {
                let Value::Object(schema) = (tool.schema)() else {
                    unreachable!("tool schemas are objects")
                };
                rmcp::model::Tool::new(tool.name, tool.description, schema)
                    .with_annotations(tool.kind.annotations(tool.name))
            })
            .collect()
    }

    fn reveal(&self, args: &Args) -> anyhow::Result<bool> {
        let reveal = args.bool("reveal");
        anyhow::ensure!(
            !reveal || self.allow_secrets,
            "`reveal` is disabled: this server was started without \
             --allow-secrets. Use `secret_to_file` to use a secret without \
             reading it."
        );
        Ok(reveal)
    }

    fn rbw(&self, cmd: Cmd) -> anyhow::Result<Output> {
        let exe = self
            .exe
            .as_ref()
            .context("local rbw tools are disabled in policy-only mode")?;
        let mut command = std::process::Command::new(exe);
        if cmd.redact {
            command.arg("--redact");
        }
        command
            .args(&cmd.args)
            .envs(cmd.env.iter().map(|(k, v)| (k, v)))
            .env("NO_COLOR", "1")
            .env_remove("RBW_FZF_OPTS")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = command.spawn()?;
        let stdin = cmd.stdin.unwrap_or_default();
        let mut child_stdin = child.stdin.take().unwrap();
        let writer = std::thread::spawn(move || {
            // A command that doesn't read stdin closes it early; ignore that.
            let _ = child_stdin.write_all(stdin.as_bytes());
        });
        let mut child_stdout = child.stdout.take().unwrap();
        let mut child_stderr = child.stderr.take().unwrap();
        let out_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = child_stdout.read_to_end(&mut buf);
            buf
        });
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = child_stderr.read_to_end(&mut buf);
            buf
        });
        let timeout = cmd.timeout.unwrap_or(self.timeout);
        let start = std::time::Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break Some(status);
            }
            if start.elapsed() > timeout {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let _ = writer.join();
        let stdout =
            String::from_utf8_lossy(&out_reader.join().unwrap_or_default())
                .into_owned();
        let stderr =
            String::from_utf8_lossy(&err_reader.join().unwrap_or_default())
                .into_owned();
        let Some(status) = status else {
            anyhow::bail!(
                "`rbw {}` timed out after {}s",
                cmd.args.first().map_or("", String::as_str),
                timeout.as_secs()
            );
        };
        Ok(Output {
            success: status.success(),
            stdout,
            stderr,
        })
    }

    // Runs a command whose output may be shown: stdout on success (plus
    // stderr, which carries notices such as "entry updated"), stderr as the
    // error otherwise.
    fn shown(&self, cmd: Cmd) -> anyhow::Result<String> {
        let redact = cmd.redact;
        let out = self.rbw(cmd)?;
        if !out.success {
            anyhow::bail!("{}", out.failure(redact));
        }
        Ok(join_output(&out.stdout, &out.stderr))
    }

    // Runs an unredacted command whose stdout is a secret: returned to the
    // caller to store, never shown, not even on failure.
    fn secret(&self, args: Vec<String>) -> anyhow::Result<String> {
        let out = self.rbw(Cmd::new(args).unredacted())?;
        if !out.success {
            anyhow::bail!("{}", out.failure(false));
        }
        anyhow::ensure!(
            out.stdout.trim() != MASKED_SECRET,
            "rbw returned a masked value: redaction is enabled for it \
             (RBW_REDACT or the `redact` config option)"
        );
        Ok(out.stdout)
    }

    // The entry a selector names, redacted.
    fn find(&self, args: &Args) -> anyhow::Result<Value> {
        let mut argv = account_args(args);
        argv.extend(["get".to_string(), "--json".to_string()]);
        selector_args(args, &mut argv)?;
        let out = self.shown(Cmd::new(argv))?;
        Ok(serde_json::from_str(&out)?)
    }

    // An empty `list`/`search` result. Those skip locked accounts, so say
    // which are locked: "nothing found" may only mean "not unlocked".
    fn no_entries(&self, args: &Args) -> anyhow::Result<String> {
        let mut result = json!({ "count": 0, "entries": [] });
        let mut argv = account_args(args);
        argv.extend(["status", "--json"].map(String::from));
        let locked: Vec<Value> = self
            .shown(Cmd::new(argv))
            .ok()
            .and_then(|out| serde_json::from_str::<Value>(&out).ok())
            .and_then(|status| status["accounts"].as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a["unlocked"] == json!(false))
            .filter_map(|a| a.get("name").cloned())
            .collect();
        if !locked.is_empty() {
            result["locked_accounts"] = json!(locked);
            result["hint"] = json!(
                "locked accounts aren't searched; call `unlock` (or \
                 `all_accounts: true`) and retry"
            );
        }
        Ok(serde_json::to_string_pretty(&result)?)
    }

    // Redacted JSON of the entry with this id.
    fn entry_by_id(&self, args: &Args, id: &str) -> anyhow::Result<String> {
        let mut argv = account_args(args);
        argv.extend(["get", "--json", "--", id].map(String::from));
        self.shown(Cmd::new(argv))
    }
}

struct Cmd {
    args: Vec<String>,
    stdin: Option<String>,
    env: Vec<(String, String)>,
    redact: bool,
    timeout: Option<std::time::Duration>,
}

impl Cmd {
    fn new(args: Vec<String>) -> Self {
        Self {
            args,
            stdin: None,
            env: Vec::new(),
            redact: true,
            timeout: None,
        }
    }

    fn unredacted(mut self) -> Self {
        self.redact = false;
        self
    }

    fn stdin(mut self, stdin: String) -> Self {
        self.stdin = Some(stdin);
        self
    }
}

struct Output {
    success: bool,
    stdout: String,
    stderr: String,
}

impl Output {
    fn failure(&self, show_stdout: bool) -> String {
        let stderr = self.stderr.trim();
        if stderr.is_empty() {
            if show_stdout && !self.stdout.trim().is_empty() {
                return self.stdout.trim().to_string();
            }
            return "rbw failed without an error message".to_string();
        }
        stderr.to_string()
    }
}

fn join_output(stdout: &str, stderr: &str) -> String {
    match (stdout.trim_end(), stderr.trim()) {
        (out, "") => out.to_string(),
        ("", err) => err.to_string(),
        (out, err) => format!("{out}\n\n{err}"),
    }
}

fn truncate(mut text: String) -> String {
    if text.len() > MAX_OUTPUT {
        let mut end = MAX_OUTPUT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        // Never hand back JSON cut off mid-structure: wrap the start of it
        // in a valid document that says it was cut.
        if serde_json::from_str::<Value>(&text).is_ok() {
            let preview_end = {
                let mut e = end / 2;
                while !text.is_char_boundary(e) {
                    e -= 1;
                }
                e
            };
            return json!({
                "truncated": "output too large; narrow the query",
                "preview": &text[..preview_end],
            })
            .to_string();
        }
        text.truncate(end);
        text.push_str("\n… (output truncated; narrow the query)");
    }
    if text.is_empty() {
        text.push_str("ok");
    }
    text
}

struct Args<'a>(&'a Map<String, Value>);

impl Args<'_> {
    fn str(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(Value::as_str)
    }

    fn require(&self, key: &str) -> anyhow::Result<&str> {
        self.str(key).filter(|s| !s.is_empty()).ok_or_else(|| {
            anyhow::anyhow!("missing required argument `{key}`")
        })
    }

    fn bool(&self, key: &str) -> bool {
        self.0.get(key).and_then(Value::as_bool).unwrap_or(false)
    }

    fn u64(&self, key: &str) -> Option<u64> {
        self.0.get(key).and_then(Value::as_u64)
    }

    // A string or an array of strings.
    fn strs(&self, key: &str) -> Vec<String> {
        match self.0.get(key) {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(values)) => values
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect(),
            _ => Vec::new(),
        }
    }

    fn object(&self, key: &str) -> Option<&Map<String, Value>> {
        self.0.get(key).and_then(Value::as_object)
    }
}

fn account_args(args: &Args) -> Vec<String> {
    args.str("account")
        .filter(|a| !a.is_empty())
        .map(|a| vec!["--account".to_string(), a.to_string()])
        .unwrap_or_default()
}

fn flag(argv: &mut Vec<String>, args: &Args, key: &str, flag: &str) {
    if args.bool(key) {
        argv.push(flag.to_string());
    }
}

fn opt(argv: &mut Vec<String>, args: &Args, key: &str, flag: &str) {
    if let Some(value) = args.str(key).filter(|v| !v.is_empty()) {
        argv.push(flag.to_string());
        argv.push(value.to_string());
    }
}

// The entry-matching flags followed by the needles, after `--` so an entry
// name starting with `-` isn't taken for a flag.
fn selector_args(args: &Args, argv: &mut Vec<String>) -> anyhow::Result<()> {
    selector_flags(args, argv);
    let needles = args.strs("entry");
    anyhow::ensure!(
        !needles.is_empty(),
        "missing required argument `entry` (name, URI or UUID)"
    );
    argv.push("--".to_string());
    argv.extend(needles);
    Ok(())
}

fn selector_flags(args: &Args, argv: &mut Vec<String>) {
    opt(argv, args, "user", "--user");
    opt(argv, args, "folder", "--folder");
    opt(argv, args, "collection", "--collection");
    opt(argv, args, "org", "--org");
    flag(argv, args, "exact", "--exact");
    flag(argv, args, "ignorecase", "--ignorecase");
}

// The generator options that take a number or a string rather than a bare
// option key, for "did the caller ask for generation".
const PWGEN_TOGGLES: [&str; 4] =
    ["uppercase", "lowercase", "numbers", "special"];
const PWGEN_KEYS: [&str; 16] = [
    "length",
    "no_symbols",
    "only_numbers",
    "nonconfusables",
    "diceware",
    "uppercase",
    "lowercase",
    "numbers",
    "special",
    "min_numbers",
    "min_special",
    "avoid_ambiguous",
    "words",
    "separator",
    "capitalize",
    "include_number",
];

fn usize_arg(args: &Args, key: &str) -> Option<usize> {
    args.u64(key).and_then(|n| usize::try_from(n).ok())
}

// `Some(true)`/`Some(false)` when the caller passed the option at all.
fn toggle_arg(args: &Args, key: &str) -> Option<bool> {
    args.0.get(key).and_then(Value::as_bool)
}

fn pwgen_args(args: &Args) -> super::PasswordGenArgs {
    let on = |key| toggle_arg(args, key) == Some(true);
    let off = |key| toggle_arg(args, key) == Some(false);
    super::PasswordGenArgs {
        length: usize_arg(args, "length"),
        no_symbols: args.bool("no_symbols"),
        only_numbers: args.bool("only_numbers"),
        nonconfusables: args.bool("nonconfusables"),
        diceware: args.bool("diceware"),
        uppercase: on("uppercase"),
        no_uppercase: off("uppercase"),
        lowercase: on("lowercase"),
        no_lowercase: off("lowercase"),
        numbers: on("numbers"),
        no_numbers: off("numbers"),
        special: on("special"),
        no_special: off("special"),
        min_numbers: usize_arg(args, "min_numbers"),
        min_special: usize_arg(args, "min_special"),
        avoid_ambiguous: args.bool("avoid_ambiguous"),
        words: usize_arg(args, "words"),
        separator: args.str("separator").map(str::to_string),
        capitalize: args.bool("capitalize"),
        include_number: args.bool("include_number"),
    }
}

fn has_pwgen_args(args: &Args) -> bool {
    PWGEN_KEYS.iter().any(|k| args.0.contains_key(*k))
}

fn pwgen_flags(args: &Args, argv: &mut Vec<String>) {
    for key in ["length", "min_numbers", "min_special", "words"] {
        if let Some(n) = args.u64(key) {
            argv.push(format!("--{}", key.replace('_', "-")));
            argv.push(n.to_string());
        }
    }
    for key in PWGEN_TOGGLES {
        match toggle_arg(args, key) {
            Some(true) => argv.push(format!("--{key}")),
            Some(false) => argv.push(format!("--no-{key}")),
            None => {}
        }
    }
    flag(argv, args, "no_symbols", "--no-symbols");
    flag(argv, args, "only_numbers", "--only-numbers");
    flag(argv, args, "nonconfusables", "--nonconfusables");
    flag(argv, args, "diceware", "--diceware");
    flag(argv, args, "avoid_ambiguous", "--avoid-ambiguous");
    flag(argv, args, "capitalize", "--capitalize");
    flag(argv, args, "include_number", "--include-number");
    // `=` so that a separator such as `-` is not taken for a flag, and an
    // empty one still counts.
    if let Some(separator) = args.str("separator") {
        argv.push(format!("--separator={separator}"));
    }
}

fn generate_password(args: &Args) -> anyhow::Result<String> {
    Ok(super::resolve_pwgen(&pwgen_args(args)).generate()?)
}

// Writes a secret to a new 0600 file; the path is all that's reported.
fn write_secret_file(path: &str, secret: &str) -> anyhow::Result<String> {
    use std::os::unix::fs::OpenOptionsExt as _;

    anyhow::ensure!(
        path != "-" && !path.is_empty(),
        "an output file path is required (not stdout)"
    );
    // A new file only: never follow a symlink or overwrite what is there.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow::anyhow!(
                    "{path} already exists; choose a new file name (an \
                     existing file or symlink is never overwritten)"
                )
            } else {
                anyhow::anyhow!("couldn't write {path}: {e}")
            }
        })?;
    file.write_all(secret.as_bytes())?;
    Ok(format!(
        "wrote {} characters to {path} (mode 0600); use it as \"$(cat \
         {path})\" without printing it, and delete the file when done",
        secret.chars().count()
    ))
}

fn read_file(path: &str) -> anyhow::Result<String> {
    let mut contents = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("couldn't read {path}: {e}"))?;
    if contents.ends_with('\n') {
        contents.pop();
        if contents.ends_with('\r') {
            contents.pop();
        }
    }
    Ok(contents)
}

fn ensure_unmasked(value: &Value) -> anyhow::Result<()> {
    let masked = match value {
        Value::String(s) => s == MASKED_SECRET,
        Value::Array(values) => {
            return values.iter().try_for_each(ensure_unmasked);
        }
        Value::Object(map) => {
            return map.values().try_for_each(ensure_unmasked);
        }
        _ => false,
    };
    anyhow::ensure!(
        !masked,
        "refusing to store the redaction mask {MASKED_SECRET:?}; leave \
         fields you don't want to change out"
    );
    Ok(())
}

// A compact summary of a `list`/`search --json` entry, so listing a vault of
// thousands of entries stays readable.
fn summarize(entry: &Value) -> Value {
    let data = &entry["data"];
    let mut summary = Map::new();
    for key in ["id", "name", "folder", "account"] {
        if let Some(value) = entry.get(key).filter(|v| !v.is_null()) {
            summary.insert(key.to_string(), value.clone());
        }
    }
    if let Some(ty) = data.get("type").and_then(Value::as_str) {
        summary.insert("type".to_string(), json!(type_name(ty)));
    }
    if let Some(user) = data.get("username").filter(|v| !v.is_null()) {
        summary.insert("user".to_string(), user.clone());
    }
    if let Some(uris) = data.get("uris").and_then(Value::as_array) {
        let uris: Vec<&Value> = uris
            .iter()
            .filter_map(|u| u.get("uri"))
            .filter(|u| !u.is_null())
            .collect();
        if !uris.is_empty() {
            summary.insert("uris".to_string(), json!(uris));
        }
    }
    if data.get("totp").is_some_and(|t| !t.is_null()) {
        summary.insert("has_totp".to_string(), json!(true));
    }
    let attachments = entry
        .get("attachments")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    if attachments > 0 {
        summary.insert("attachments".to_string(), json!(attachments));
    }
    for key in ["archived", "deleted"] {
        if entry.get(key).and_then(Value::as_bool) == Some(true) {
            summary.insert(key.to_string(), json!(true));
        }
    }
    if let Some(date) = entry.get("revision_date").filter(|v| !v.is_null()) {
        summary.insert("modified".to_string(), date.clone());
    }
    Value::Object(summary)
}

// `get --json` names types the way the API does; `edit --json` and `create`
// use snake case.
fn type_name(ty: &str) -> &str {
    match ty {
        "Login" => "login",
        "Card" => "card",
        "Identity" => "identity",
        "SecureNote" => "secure_note",
        "SshKey" => "ssh_key",
        "BankAccount" => "bank_account",
        "DriversLicense" => "drivers_license",
        "Passport" => "passport",
        other => other,
    }
}

// `list`/`search` fail when nothing matches; for a tool that is just an
// empty result.
fn no_match_is_empty(
    result: anyhow::Result<String>,
) -> anyhow::Result<Option<String>> {
    match result {
        Err(e) if format!("{e:#}").contains("no entries found") => Ok(None),
        other => other.map(Some),
    }
}

fn is_redaction_refusal(message: &str) -> bool {
    message.contains("would show secret material")
}

fn is_empty_array(out: &str) -> bool {
    serde_json::from_str::<Value>(out)
        .is_ok_and(|v| v.as_array().is_some_and(Vec::is_empty))
}

fn summarize_list(
    out: &str,
    limit: u64,
    full: bool,
) -> anyhow::Result<String> {
    let entries: Value = serde_json::from_str(out)?;
    let Value::Array(entries) = entries else {
        return Ok(out.to_string());
    };
    let total = entries.len();
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let shown: Vec<Value> = entries
        .iter()
        .take(limit)
        .map(|e| if full { e.clone() } else { summarize(e) })
        .collect();
    let mut result = json!({ "count": total, "entries": shown });
    if total > limit {
        result["truncated"] = json!(format!(
            "showing {limit} of {total}; narrow the query or raise `limit`"
        ));
    }
    Ok(serde_json::to_string_pretty(&result)?)
}

#[derive(Clone, Copy)]
enum Kind {
    Read,
    // Writes a local file but changes nothing in the vault.
    Local,
    Write,
    Destructive,
}

impl Kind {
    fn writes(self) -> bool {
        matches!(self, Self::Write | Self::Destructive)
    }

    fn annotations(self, name: &str) -> ToolAnnotations {
        ToolAnnotations::with_title(name)
            .read_only(matches!(self, Self::Read))
            .destructive(matches!(self, Self::Destructive))
            .idempotent(matches!(self, Self::Read | Self::Local))
            .open_world(false)
    }
}

struct Tool {
    name: &'static str,
    description: &'static str,
    kind: Kind,
    schema: fn() -> Value,
    handler: fn(&Server, &Args) -> anyhow::Result<String>,
}

fn schema(properties: &[(&str, Value)], required: &[&str]) -> Value {
    let mut props = Map::new();
    for (name, prop) in properties {
        props.insert((*name).to_string(), prop.clone());
    }
    props.insert(
        "account".to_string(),
        json!({
            "type": "string",
            "description": "Configured rbw account to use (see `status`); \
                default: the one holding the entry, or the primary",
        }),
    );
    json!({
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": false,
    })
}

fn string(description: &str) -> Value {
    json!({ "type": "string", "description": description })
}

fn boolean(description: &str) -> Value {
    json!({ "type": "boolean", "description": description })
}

fn integer(description: &str) -> Value {
    json!({ "type": "integer", "minimum": 1, "description": description })
}

fn strings(description: &str) -> Value {
    json!({
        "type": "array",
        "items": { "type": "string" },
        "description": description,
    })
}

fn selector_props() -> Vec<(&'static str, Value)> {
    vec![
        (
            "entry",
            json!({
                "anyOf": [
                    { "type": "string" },
                    { "type": "array", "items": { "type": "string" } },
                ],
                "description": "Entry name, URI or UUID; an array of terms \
                    must all match",
            }),
        ),
        ("user", string("Only match entries with this username")),
        ("folder", string("Only match entries in this folder")),
        (
            "collection",
            string("Only match entries in this collection"),
        ),
        ("org", string("Only match entries in this organization")),
        (
            "exact",
            boolean("Match the name exactly (no substring fallback)"),
        ),
        ("ignorecase", boolean("Match case-insensitively")),
    ]
}

fn with_selector(
    extra: Vec<(&'static str, Value)>,
) -> Vec<(&'static str, Value)> {
    let mut props = selector_props();
    props.extend(extra);
    props
}

fn pwgen_props() -> Vec<(&'static str, Value)> {
    vec![
        (
            "length",
            integer(
                "Password length (words with diceware); default from \
                the password_gen config, else 20",
            ),
        ),
        ("no_symbols", boolean("Letters and digits only")),
        ("only_numbers", boolean("Digits only")),
        ("nonconfusables", boolean("Avoid look-alike characters")),
        ("diceware", boolean("EFF word list passphrase")),
        (
            "uppercase",
            boolean("Include uppercase letters (false: leave out)"),
        ),
        (
            "lowercase",
            boolean("Include lowercase letters (false: leave out)"),
        ),
        ("numbers", boolean("Include digits (false: leave out)")),
        (
            "special",
            boolean("Include special characters (false: leave out)"),
        ),
        (
            "min_numbers",
            json!({ "type": "integer", "minimum": 0,
                "description": "Minimum number of digits" }),
        ),
        (
            "min_special",
            json!({ "type": "integer", "minimum": 0,
                "description": "Minimum number of special characters" }),
        ),
        (
            "avoid_ambiguous",
            boolean("Leave out ambiguous characters (I, l, 1, O, 0)"),
        ),
        (
            "words",
            integer("Number of words in a passphrase (implies diceware)"),
        ),
        (
            "separator",
            string("Passphrase word separator (implies diceware)"),
        ),
        ("capitalize", boolean("Capitalize passphrase words")),
        (
            "include_number",
            boolean("Add a digit to a passphrase word"),
        ),
    ]
}

fn filter_props() -> Vec<(&'static str, Value)> {
    vec![
        (
            "collection",
            string("Only entries in this collection (name or ID)"),
        ),
        (
            "org",
            string("Only entries in this organization (name or ID)"),
        ),
        ("with_attachments", boolean("Only entries with attachments")),
        ("archived", boolean("Only archived entries")),
        ("include_archived", boolean("Include archived entries")),
        ("trashed", boolean("Only entries in the trash")),
        ("include_trashed", boolean("Include entries in the trash")),
        (
            "all_accounts",
            boolean(
                "Unlock (may prompt) and include every configured \
                account, not only the unlocked ones",
            ),
        ),
        (
            "limit",
            integer("Maximum number of entries to return (default 500)"),
        ),
        (
            "full",
            boolean(
                "Return the whole (redacted) entries instead of a \
                summary",
            ),
        ),
    ]
}

fn filter_flags(args: &Args, argv: &mut Vec<String>) {
    opt(argv, args, "collection", "--collection");
    opt(argv, args, "org", "--org");
    flag(argv, args, "with_attachments", "--with-attachments");
    flag(argv, args, "archived", "--archived");
    flag(argv, args, "include_archived", "--include-archived");
    flag(argv, args, "trashed", "--trashed");
    flag(argv, args, "include_trashed", "--include-trashed");
    flag(argv, args, "all_accounts", "--all");
}

static TOOLS: &[Tool] = &[
    Tool {
        name: "status",
        description: "Show rbw's accounts: which are logged in and \
            unlocked, server, entry counts and last sync.",
        kind: Kind::Read,
        schema: || schema(&[], &[]),
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.extend(["status", "--json"].map(String::from));
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "list",
        description: "List vault entries (id, name, type, user, folder, \
            URIs, account), optionally filtered by a term, collection, \
            organization, archive/trash state or age.",
        kind: Kind::Read,
        schema: || {
            let mut props = vec![
                ("term", string("Only entries matching this term")),
                (
                    "older_than",
                    string(
                        "Only entries last modified longer ago than \
                        this, e.g. 90d or 1year",
                    ),
                ),
            ];
            props.extend(filter_props());
            schema(&props, &[])
        },
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.extend(["list", "--json"].map(String::from));
            filter_flags(args, &mut argv);
            opt(&mut argv, args, "older_than", "--older-than");
            if let Some(term) = args.str("term").filter(|t| !t.is_empty()) {
                argv.extend(["--".to_string(), term.to_string()]);
            }
            let Some(out) = no_match_is_empty(server.shown(Cmd::new(argv)))?
                .filter(|out| !is_empty_array(out))
            else {
                return server.no_entries(args);
            };
            summarize_list(
                &out,
                args.u64("limit").unwrap_or(DEFAULT_LIST_LIMIT),
                args.bool("full"),
            )
        },
    },
    Tool {
        name: "search",
        description: "Search entries by name, username, folder, URI or \
            notes, or find the logins saved for a web page (`url`).",
        kind: Kind::Read,
        schema: || {
            let mut props = vec![
                ("term", string("Search term")),
                (
                    "url",
                    string(
                        "Find logins for this page URL, the way the \
                        browser extension matches them",
                    ),
                ),
                ("folder", string("Only search this folder")),
            ];
            props.extend(filter_props());
            schema(&props, &[])
        },
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.extend(["search", "--json"].map(String::from));
            filter_flags(args, &mut argv);
            opt(&mut argv, args, "folder", "--folder");
            opt(&mut argv, args, "url", "--url");
            let term = args.str("term").filter(|t| !t.is_empty());
            anyhow::ensure!(
                term.is_some() || args.str("url").is_some(),
                "pass `term` or `url`"
            );
            if let Some(term) = term {
                argv.extend(["--".to_string(), term.to_string()]);
            }
            let Some(out) = no_match_is_empty(server.shown(Cmd::new(argv)))?
                .filter(|out| !is_empty_array(out))
            else {
                return server.no_entries(args);
            };
            summarize_list(
                &out,
                args.u64("limit").unwrap_or(DEFAULT_LIST_LIMIT),
                args.bool("full"),
            )
        },
    },
    Tool {
        name: "get",
        description: "Show one entry: all its fields as JSON (secrets \
            masked), or the value of one `field` (username, uris, a custom \
            field name, ...). Lists the field names an entry has.",
        kind: Kind::Read,
        schema: || {
            schema(
                &with_selector(vec![
                    (
                        "field",
                        string(
                            "Only this field: username, password, totp, \
                            notes, uris, name, folder, a card/identity \
                            field or a custom field name",
                        ),
                    ),
                    (
                        "reveal",
                        boolean(
                            "Show secret values in plain text (needs \
                            a server started with --allow-secrets)",
                        ),
                    ),
                ]),
                &["entry"],
            )
        },
        handler: |server, args| {
            let reveal = server.reveal(args)?;
            let mut argv = account_args(args);
            argv.push("get".to_string());
            if let Some(field) = args.str("field").filter(|f| !f.is_empty()) {
                argv.extend(["--field".to_string(), field.to_string()]);
            } else {
                argv.push("--json".to_string());
            }
            selector_args(args, &mut argv)?;
            let mut cmd = Cmd::new(argv);
            cmd.redact = !reveal;
            let out = server.shown(cmd).map_err(|e| {
                let message = format!("{e:#}");
                if !reveal && is_redaction_refusal(&message) {
                    anyhow::anyhow!(
                        "secret values are not shown to the agent: use \
                         `secret_to_file` to get this field into a file{}",
                        if server.allow_secrets {
                            ", or pass `reveal: true`"
                        } else {
                            ""
                        }
                    )
                } else {
                    e
                }
            })?;
            Ok(out)
        },
    },
    Tool {
        name: "history",
        description: "Show an entry's password history (dates; passwords \
            masked unless revealed).",
        kind: Kind::Read,
        schema: || {
            schema(
                &with_selector(vec![(
                    "reveal",
                    boolean("Show the old passwords (needs --allow-secrets)"),
                )]),
                &["entry"],
            )
        },
        handler: |server, args| {
            let reveal = server.reveal(args)?;
            let mut argv = account_args(args);
            argv.extend(["history", "--json"].map(String::from));
            selector_args(args, &mut argv)?;
            let mut cmd = Cmd::new(argv);
            cmd.redact = !reveal;
            server.shown(cmd)
        },
    },
    Tool {
        name: "code",
        description: "Show the current TOTP code of an entry (needs a \
            server started with --allow-secrets; otherwise use \
            `secret_to_file` with field `totp_code`).",
        kind: Kind::Read,
        schema: || schema(&selector_props(), &["entry"]),
        handler: |server, args| {
            anyhow::ensure!(
                server.allow_secrets,
                "`code` is disabled: this server was started without \
                 --allow-secrets. Use `secret_to_file` with field \
                 `totp_code`."
            );
            let mut argv = account_args(args);
            argv.push("code".to_string());
            selector_args(args, &mut argv)?;
            Ok(server.secret(argv)?.trim().to_string())
        },
    },
    Tool {
        name: "secret_to_file",
        description: "Write one secret of an entry (password by default, \
            any field, or the current TOTP code with field `totp_code`) to \
            a new 0600 file without returning it, so a shell command can \
            use it as \"$(cat FILE)\". Delete the file afterwards.",
        kind: Kind::Local,
        schema: || {
            schema(
                &with_selector(vec![
                    (
                        "field",
                        string(
                            "Field to write: password (default), \
                            username, totp (the seed), totp_code (the \
                            current code), notes, or a custom field",
                        ),
                    ),
                    (
                        "path",
                        string("File to write (created with mode 0600)"),
                    ),
                ]),
                &["entry", "path"],
            )
        },
        handler: |server, args| {
            let path = args.require("path")?;
            let field = args.str("field").unwrap_or("password");
            let mut argv = account_args(args);
            if field == "totp_code" {
                argv.push("code".to_string());
            } else {
                argv.extend(["get", "--field", field].map(String::from));
            }
            selector_args(args, &mut argv)?;
            let mut secret = server.secret(argv)?;
            if secret.ends_with('\n') {
                secret.pop();
            }
            write_secret_file(path, &secret)
        },
    },
    Tool {
        name: "generate",
        description: "Generate a password. It is written to `output_file` \
            (0600); it is only returned when the server allows secrets and \
            no file is given. To set an entry's password use `update` or \
            `create` with `generate`.",
        kind: Kind::Local,
        schema: || {
            let mut props = vec![(
                "output_file",
                string("File to write the password to (mode 0600)"),
            )];
            props.extend(pwgen_props());
            schema(&props, &[])
        },
        handler: |server, args| {
            let password = generate_password(args)?;
            if let Some(path) = args.str("output_file") {
                return write_secret_file(path, &password);
            }
            anyhow::ensure!(
                server.allow_secrets,
                "pass `output_file`: this server was started without \
                 --allow-secrets, so it doesn't return passwords"
            );
            Ok(password)
        },
    },
    Tool {
        name: "audit",
        description: "Report weak, reused and (with hibp) breached \
            passwords of the account's logins. Names entries, never \
            passwords.",
        kind: Kind::Read,
        schema: || {
            schema(
                &[
                    (
                        "min_bits",
                        integer(
                            "Flag passwords weaker than this many bits \
                            (default 60)",
                        ),
                    ),
                    (
                        "hibp",
                        boolean(
                            "Also check Have I Been Pwned (k-anonymity: \
                            only 5 hash characters leave the machine)",
                        ),
                    ),
                ],
                &[],
            )
        },
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.extend(["audit", "--json"].map(String::from));
            if let Some(bits) = args.u64("min_bits") {
                argv.extend(["--min-bits".to_string(), bits.to_string()]);
            }
            flag(&mut argv, args, "hibp", "--hibp");
            let mut cmd = Cmd::new(argv);
            if args.bool("hibp") {
                cmd.timeout = Some(std::time::Duration::from_secs(600));
            }
            server.shown(cmd)
        },
    },
    Tool {
        name: "create",
        description: "Create an entry: a login (default), secure_note, \
            card, identity, ssh_key, bank_account, drivers_license or \
            passport. Pass secrets directly, read the \
            password from `password_file`, or `generate` one that is never \
            returned. Returns the new entry (masked).",
        kind: Kind::Write,
        schema: || {
            let mut props = vec![
                ("name", string("Entry name")),
                (
                    "type",
                    json!({
                        "type": "string",
                        "enum": ["login", "secure_note", "card", "identity", "ssh_key", "bank_account", "drivers_license", "passport"],
                        "description": "Entry type (default login)",
                    }),
                ),
                ("folder", string("Folder (created if missing)")),
                (
                    "collections",
                    strings(
                        "Create the entry in these organization collections \
                        (names or IDs, all of one organization) instead of \
                        the personal vault",
                    ),
                ),
                (
                    "org",
                    string(
                        "Organization (name or ID) to look the collection \
                        names up in, when a name exists in several",
                    ),
                ),
                ("notes", string("Notes")),
                (
                    "reprompt",
                    boolean("Ask for the master password before the entry is used"),
                ),
                ("username", string("Login username")),
                ("password", string("Login password")),
                (
                    "password_file",
                    string("Read the login password from this file"),
                ),
                (
                    "generate",
                    boolean(
                        "Generate the login password (see the length \
                        options); it is not returned",
                    ),
                ),
                (
                    "password_output_file",
                    string(
                        "With generate, also write the password to this \
                        file (mode 0600)",
                    ),
                ),
                ("uris", strings("Login URIs")),
                ("totp", string("Login TOTP secret or otpauth:// URI")),
                (
                    "data",
                    json!({
                        "type": "object",
                        "description": "Type-specific fields, as `rbw edit \
                            --json` names them: card {cardholder_name, \
                            number, brand, exp_month, exp_year, code}, \
                            identity {title, first_name, middle_name, \
                            last_name, address1..3, city, state, \
                            postal_code, country, phone, email, ssn, \
                            license_number, passport_number, username, \
                            company}, \
                            ssh_key {private_key, public_key, fingerprint}, \
                            bank_account {bank_name, name_on_account, \
                            account_type, account_number, routing_number, \
                            branch_number, pin, swift_code, iban, \
                            bank_contact_phone}, \
                            drivers_license {first_name, middle_name, \
                            last_name, date_of_birth, license_number, \
                            issuing_country, issuing_state, issue_date, \
                            expiration_date, issuing_authority, \
                            license_class}, \
                            passport {surname, given_name, date_of_birth, \
                            sex, birth_place, nationality, \
                            issuing_country, passport_number, \
                            passport_type, national_identification_number, \
                            issuing_authority, issue_date, \
                            expiration_date} (dates as YYYY-MM-DD), \
                            login uris as [{uri, match_type}]",
                    }),
                ),
                (
                    "fields",
                    json!({
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": { "type": "string" },
                                "value": { "type": "string" },
                                "type": {
                                    "type": "string",
                                    "enum": ["text", "hidden", "boolean"],
                                },
                            },
                            "required": ["name"],
                        },
                        "description": "Custom fields; type defaults to \
                            hidden",
                    }),
                ),
            ];
            props.extend(pwgen_props());
            schema(&props, &["name"])
        },
        handler: create,
    },
    Tool {
        name: "update",
        description: "Change fields of an existing entry: name, username, \
            password (given, from a file, or generated), notes (given or from \
            `notes_file`), URIs, TOTP, custom fields (set, remove with \
            `remove_fields`, retype with `field_types`), attachments. Only what you pass changes; the old \
            password goes to the history. Returns a masked diff.",
        kind: Kind::Write,
        schema: || {
            let mut props = with_selector(vec![
                ("name", string("New entry name")),
                ("username", string("New username")),
                ("password", string("New password")),
                (
                    "password_file",
                    string("Read the new password from this file"),
                ),
                (
                    "generate",
                    boolean(
                        "Generate a new password (see the length \
                        options); it is not returned",
                    ),
                ),
                (
                    "password_output_file",
                    string(
                        "With generate, write the new password to this \
                        file (mode 0600) after it was saved",
                    ),
                ),
                ("notes", string("New notes (empty string clears them)")),
                (
                    "notes_file",
                    string(
                        "Read the new notes from this file instead of \
                        passing them inline, which would land in the \
                        transcript (one trailing newline is stripped, \
                        internal newlines are kept; an empty file clears \
                        the notes). Not with `notes`",
                    ),
                ),
                ("uris", strings("Replace the login URIs")),
                ("totp", string("New TOTP secret or otpauth:// URI")),
                (
                    "totp_file",
                    string("Read the new TOTP secret from this file"),
                ),
                (
                    "fields",
                    json!({
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Custom fields to set, name -> value \
                            (an existing field keeps its type, a new one is \
                            hidden)",
                    }),
                ),
                (
                    "field_files",
                    json!({
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Custom fields to set from files, \
                            name -> path",
                    }),
                ),
                (
                    "remove_fields",
                    strings(
                        "Names of custom fields to delete (every field of \
                        that name). An unknown name is an error; not with \
                        `fields`/`field_files`/`field_types` naming the \
                        same field. Not with `bulk`",
                    ),
                ),
                (
                    "field_types",
                    json!({
                        "type": "object",
                        "additionalProperties": {
                            "type": "string",
                            "enum": ["text", "hidden", "boolean"],
                        },
                        "description": "Change the type of custom fields, \
                            name -> text, hidden or boolean, keeping their \
                            values (applied after `fields`/`field_files`). \
                            Not with `bulk`; linked fields can't be \
                            changed",
                    }),
                ),
                ("attachments", strings("Files to attach")),
                (
                    "if_revision",
                    string(
                        "Only update if the entry's revision_date still \
                        equals this (optimistic locking)",
                    ),
                ),
                (
                    "bulk",
                    boolean(
                        "Apply to every entry each `entry` term \
                        matches",
                    ),
                ),
            ]);
            props.extend(pwgen_props());
            schema(&props, &["entry"])
        },
        handler: update,
    },
    Tool {
        name: "edit",
        description: "Change any part of an entry with a JSON merge patch \
            (RFC 7396) against its `rbw edit --json` form {name, folder, \
            notes, reprompt, data: {type, ...}, fields: [{name, value, \
            type}]}: objects merge, null removes a key, arrays (fields, uris) are \
            replaced whole. Use it for card, identity and SSH key fields, \
            removing custom fields or changing the type. Pass the patch \
            inline as `patch` or from a JSON file as `patch_file` (keeps \
            secrets out of the transcript). Secrets you leave out are \
            kept; masked values are refused.",
        kind: Kind::Write,
        schema: || {
            schema(
                &with_selector(vec![
                    (
                        "patch",
                        json!({
                            "type": "object",
                            "description": "JSON merge patch, e.g. \
                                {\"data\": {\"exp_year\": \"2030\"}} or \
                                {\"folder\": null}. Give this or \
                                `patch_file`",
                        }),
                    ),
                    (
                        "patch_file",
                        string(
                            "Path to a JSON file holding the merge patch, \
                            so secrets in it stay out of the transcript. \
                            Not with `patch`",
                        ),
                    ),
                ]),
                &["entry"],
            )
        },
        handler: |server, args| {
            let patch = edit_patch(args)?;
            let entry = server.find(args)?;
            let id = entry["id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("entry without an id"))?
                .to_string();
            let mut argv = account_args(args);
            argv.extend(["edit", "--patch", "--", &id].map(String::from));
            server.shown(Cmd::new(argv).stdin(patch.to_string()))?;
            server.entry_by_id(args, &id)
        },
    },
    Tool {
        name: "delete",
        description: "Move an entry to the trash (undo with `restore`), or \
            delete it permanently with `permanent` (cannot be undone).",
        kind: Kind::Destructive,
        schema: || {
            schema(
                &with_selector(vec![(
                    "permanent",
                    boolean(
                        "Delete permanently instead of trashing; also \
                        purges an entry that is already in the trash",
                    ),
                )]),
                &["entry"],
            )
        },
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.extend(["remove", "--yes"].map(String::from));
            flag(&mut argv, args, "permanent", "--force");
            selector_args(args, &mut argv)?;
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "restore",
        description: "Restore an entry from the trash.",
        kind: Kind::Write,
        schema: || bulk_schema(),
        handler: |server, args| simple_bulk(server, args, "restore"),
    },
    Tool {
        name: "archive",
        description: "Archive an entry (hidden from list/search unless \
            archived entries are asked for).",
        kind: Kind::Write,
        schema: || bulk_schema(),
        handler: |server, args| simple_bulk(server, args, "archive"),
    },
    Tool {
        name: "unarchive",
        description: "Unarchive an entry.",
        kind: Kind::Write,
        schema: || bulk_schema(),
        handler: |server, args| simple_bulk(server, args, "unarchive"),
    },
    Tool {
        name: "history_restore",
        description: "Make a previous password of an entry current again \
            (e.g. to roll back a rotation); the replaced one moves to the \
            history.",
        kind: Kind::Write,
        schema: || {
            schema(
                &with_selector(vec![(
                    "index",
                    integer(
                        "Which previous password, 1 = most recent \
                        (default)",
                    ),
                )]),
                &["entry"],
            )
        },
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.extend([
                "history".to_string(),
                format!("--restore={}", args.u64("index").unwrap_or(1)),
                "--yes".to_string(),
            ]);
            selector_args(args, &mut argv)?;
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "move",
        description: "Move or copy an entry to another configured account \
            (attachments included). The original goes to the trash \
            (`original: trash`, default), is deleted (`delete`) or kept \
            (`keep`, a copy).",
        kind: Kind::Write,
        schema: || {
            schema(
                &with_selector(vec![
                    ("to", string("Destination account")),
                    (
                        "original",
                        json!({
                            "type": "string",
                            "enum": ["trash", "delete", "keep"],
                            "description": "What happens to the original \
                                (default trash)",
                        }),
                    ),
                    ("no_attachments", boolean("Don't copy attachments")),
                ]),
                &["entry", "to"],
            )
        },
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.extend([
                "move".to_string(),
                "--yes".to_string(),
                "--to".to_string(),
                args.require("to")?.to_string(),
            ]);
            match args.str("original").unwrap_or("trash") {
                "trash" => argv.push("--trash".to_string()),
                "delete" => argv.push("--delete".to_string()),
                "keep" => argv.push("--keep".to_string()),
                other => anyhow::bail!("unknown `original` {other:?}"),
            }
            flag(&mut argv, args, "no_attachments", "--no-attachments");
            selector_args(args, &mut argv)?;
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "attachment_list",
        description: "List an entry's attachments (id, file name, size).",
        kind: Kind::Read,
        schema: || schema(&selector_props(), &["entry"]),
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.extend(["attachment", "list", "--json"].map(String::from));
            selector_args(args, &mut argv)?;
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "attachment_download",
        description: "Download and decrypt an attachment to a local file \
            or directory (contents are not returned).",
        kind: Kind::Local,
        schema: || {
            schema(
                &with_selector(vec![
                    (
                        "attachment",
                        string(
                            "Attachment id or file name; may be omitted \
                            when the entry has only one",
                        ),
                    ),
                    ("output", string("Output file or directory")),
                ]),
                &["entry", "output"],
            )
        },
        handler: |server, args| {
            let output = args.require("output")?;
            anyhow::ensure!(output != "-", "`output` must be a path");
            let mut argv = account_args(args);
            argv.extend(
                ["attachment", "get", "--output", output].map(String::from),
            );
            opt(&mut argv, args, "attachment", "--attachment");
            selector_args(args, &mut argv)?;
            server.shown(Cmd::new(argv).unredacted())
        },
    },
    Tool {
        name: "attachment_upload",
        description: "Upload a local file as an attachment of an entry.",
        kind: Kind::Write,
        schema: || {
            let mut props = selector_props();
            props.retain(|(k, _)| !matches!(*k, "collection" | "org"));
            props.push(("file", string("File to attach")));
            schema(&props, &["entry", "file"])
        },
        handler: |server, args| {
            let file = args.require("file")?.to_string();
            let mut argv = account_args(args);
            argv.extend(["attachment", "create"].map(String::from));
            opt(&mut argv, args, "user", "--user");
            opt(&mut argv, args, "folder", "--folder");
            flag(&mut argv, args, "exact", "--exact");
            flag(&mut argv, args, "ignorecase", "--ignorecase");
            let needles = args.strs("entry");
            anyhow::ensure!(!needles.is_empty(), "missing `entry`");
            argv.push("--".to_string());
            argv.extend(needles);
            argv.push(file);
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "attachment_delete",
        description: "Delete an attachment from an entry.",
        kind: Kind::Destructive,
        schema: || {
            schema(
                &with_selector(vec![(
                    "attachment",
                    string(
                        "Attachment id or file name; may be omitted when \
                        the entry has only one",
                    ),
                )]),
                &["entry"],
            )
        },
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.extend(["attachment", "rm", "--yes"].map(String::from));
            opt(&mut argv, args, "attachment", "--attachment");
            selector_args(args, &mut argv)?;
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "collections",
        description: "List the organization collections the account can \
            see.",
        kind: Kind::Read,
        schema: || schema(&[], &[]),
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.extend(["collection", "list", "--json"].map(String::from));
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "collection_assign",
        description: "Assign an entry to organization collections (moving \
            a personal entry into the organization), or with `remove` take \
            it out of them.",
        kind: Kind::Write,
        schema: || {
            let mut props = selector_props();
            props.retain(|(k, _)| !matches!(*k, "collection" | "org"));
            props.extend([
                ("collections", strings("Collection names or IDs")),
                (
                    "remove",
                    boolean("Unassign from these collections instead"),
                ),
                (
                    "bulk",
                    boolean(
                        "Apply to every entry each `entry` term \
                        matches",
                    ),
                ),
            ]);
            schema(&props, &["entry", "collections"])
        },
        handler: |server, args| {
            let collections = args.strs("collections");
            anyhow::ensure!(!collections.is_empty(), "missing `collections`");
            let mut argv = account_args(args);
            argv.push("collection".to_string());
            argv.push(
                if args.bool("remove") {
                    "unassign"
                } else {
                    "assign"
                }
                .to_string(),
            );
            argv.push("--yes".to_string());
            for collection in collections {
                argv.push(format!("--collection={collection}"));
            }
            flag(&mut argv, args, "bulk", "--bulk");
            opt(&mut argv, args, "user", "--user");
            opt(&mut argv, args, "folder", "--folder");
            flag(&mut argv, args, "exact", "--exact");
            flag(&mut argv, args, "ignorecase", "--ignorecase");
            let needles = args.strs("entry");
            anyhow::ensure!(!needles.is_empty(), "missing `entry`");
            argv.push("--".to_string());
            argv.extend(needles);
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "folders",
        description: "List the folders of the account with their IDs and \
            item counts.",
        kind: Kind::Read,
        schema: || schema(&[], &[]),
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.extend(["folder", "list", "--json"].map(String::from));
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "folder_create",
        description: "Create a folder; returns its ID.",
        kind: Kind::Write,
        schema: || {
            schema(&[("name", string("Name of the new folder"))], &["name"])
        },
        handler: |server, args| {
            let name = args
                .str("name")
                .context("missing `name`")?
                .to_string();
            let mut argv = account_args(args);
            argv.extend(["folder", "create", "--"].map(String::from));
            argv.push(name);
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "folder_rename",
        description: "Rename a folder.",
        kind: Kind::Write,
        schema: || {
            schema(
                &[
                    ("folder", string("Current name or ID of the folder")),
                    ("name", string("New name")),
                ],
                &["folder", "name"],
            )
        },
        handler: |server, args| {
            let folder = args
                .str("folder")
                .context("missing `folder`")?
                .to_string();
            let name = args
                .str("name")
                .context("missing `name`")?
                .to_string();
            let mut argv = account_args(args);
            argv.extend(["folder", "rename", "--"].map(String::from));
            argv.extend([folder, name]);
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "folder_delete",
        description: "Delete a folder. The items in it are not deleted; \
            they move to \"No folder\".",
        kind: Kind::Destructive,
        schema: || {
            schema(
                &[("folder", string("Name or ID of the folder"))],
                &["folder"],
            )
        },
        handler: |server, args| {
            let folder = args
                .str("folder")
                .context("missing `folder`")?
                .to_string();
            let mut argv = account_args(args);
            argv.extend(["folder", "delete", "--yes", "--"].map(String::from));
            argv.push(folder);
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "sync",
        description: "Fetch the latest vault from the server.",
        kind: Kind::Read,
        schema: || {
            schema(
                &[(
                    "all_accounts",
                    boolean("Unlock (may prompt) and sync every account"),
                )],
                &[],
            )
        },
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.push("sync".to_string());
            flag(&mut argv, args, "all_accounts", "--all");
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "unlock",
        description: "Unlock the vault. This may show a password prompt, \
            fingerprint or phone confirmation to the user, so it can take \
            minutes; it never takes a password from the agent.",
        kind: Kind::Read,
        schema: || {
            schema(
                &[(
                    "all_accounts",
                    boolean("Unlock every configured account"),
                )],
                &[],
            )
        },
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.push("unlock".to_string());
            flag(&mut argv, args, "all_accounts", "--all");
            let mut cmd = Cmd::new(argv);
            cmd.timeout = Some(std::time::Duration::from_secs(330));
            server.shown(cmd)
        },
    },
    Tool {
        name: "lock",
        description: "Lock the vault (the selected account, or all).",
        kind: Kind::Read,
        schema: || {
            schema(&[("all_accounts", boolean("Lock every account"))], &[])
        },
        handler: |server, args| {
            let mut argv = account_args(args);
            argv.push("lock".to_string());
            flag(&mut argv, args, "all_accounts", "--all");
            server.shown(Cmd::new(argv))
        },
    },
    Tool {
        name: "rbw",
        description: "Run one of the few extra read-only or vault-content \
            rbw commands (redacted): [\"send\", \"list\", \"--json\"], \
            [\"send\", \"remove\", ID, \"-y\"], [\"org\", \"list\"], \
            [\"collection\", \"list\"], [\"collection\", \"create\", ...], \
            [\"attachment\", \"list\", ENTRY], [\"config\", \"show\"], \
            [\"config\", \"get\", KEY], [\"audit\"], [\"status\"]. \
            Anything that changes rbw's configuration, server, credentials, \
            agent or API exposure, or reads or writes local files, is \
            refused, as are secret-printing and interactive commands.",
        kind: Kind::Destructive,
        schema: || {
            schema(
                &[
                    ("args", strings("Arguments after `rbw`")),
                    ("stdin", string("Text to pass on stdin")),
                ],
                &["args"],
            )
        },
        handler: |server, args| {
            let mut full = account_args(args);
            full.extend(args.strs("args"));
            check_escape_argv(&full)?;
            let mut cmd = Cmd::new(full);
            if let Some(stdin) = args.str("stdin") {
                cmd.stdin = Some(stdin.to_string());
            }
            server.shown(cmd)
        },
    },
];

// The commands the `rbw` escape-hatch tool runs, as the canonical command
// path clap resolves (aliases and global options like `-a NAME` are already
// taken care of). An allowlist: nothing that changes rbw's configuration,
// server, credentials, agent or API exposure, or that reads or writes local
// files, may be reachable by a prompt-injected client.
const ESCAPE_ALLOWED: &[&[&str]] = &[
    &["status"],
    &["unlocked"],
    &["version"],
    &["sync"],
    &["list"],
    &["get"],
    &["show"],
    &["search"],
    &["history"],
    &["audit"],
    &["config", "show"],
    &["config", "get"],
    &["org", "list"],
    &["collection", "list"],
    &["collection", "create"],
    &["send", "list"],
    &["send", "remove"],
    &["attachment", "list"],
];

// Arguments that read local files, print secrets or need a terminal.
const ESCAPE_DENIED_ARGS: &[&str] = &[
    "from_file",
    "from_file_passphrase",
    "insecure",
    "clipboard",
    "fzf",
];

fn check_escape_argv(argv: &[String]) -> anyhow::Result<()> {
    let matches = <super::Cli as clap::CommandFactory>::command()
        .try_get_matches_from(
            std::iter::once("rbw").chain(argv.iter().map(String::as_str)),
        )
        .map_err(|e| {
            anyhow::anyhow!("not a valid rbw command line: {}", e.kind())
        })?;
    let mut path = Vec::new();
    let mut leaf = &matches;
    while let Some((name, sub)) = leaf.subcommand() {
        path.push(name);
        leaf = sub;
    }
    anyhow::ensure!(
        ESCAPE_ALLOWED.contains(&path.as_slice()),
        "`rbw {}` is not available through MCP (use the dedicated tools, \
         or run it in a shell)",
        path.join(" ")
    );
    for id in ESCAPE_DENIED_ARGS {
        let given = matches!(leaf.try_get_raw(id), Ok(Some(_)))
            && leaf.value_source(id)
                == Some(clap::parser::ValueSource::CommandLine);
        anyhow::ensure!(
            !given,
            "`--{}` is not available through MCP",
            id.replace('_', "-")
        );
    }
    Ok(())
}

fn bulk_schema() -> Value {
    schema(
        &with_selector(vec![(
            "bulk",
            boolean("Apply to every entry each `entry` term matches"),
        )]),
        &["entry"],
    )
}

fn simple_bulk(
    server: &Server,
    args: &Args,
    command: &str,
) -> anyhow::Result<String> {
    let mut argv = account_args(args);
    argv.extend([command.to_string(), "--yes".to_string()]);
    flag(&mut argv, args, "bulk", "--bulk");
    selector_args(args, &mut argv)?;
    server.shown(Cmd::new(argv))
}

fn create(server: &Server, args: &Args) -> anyhow::Result<String> {
    let name = args.require("name")?;
    let ty = args.str("type").unwrap_or("login");
    let mut data = args.object("data").cloned().unwrap_or_default();
    data.insert("type".to_string(), json!(ty));
    let login_only = [
        "username",
        "password",
        "password_file",
        "generate",
        "uris",
        "totp",
    ];
    if ty != "login" {
        if let Some(key) =
            login_only.iter().find(|k| args.0.contains_key(**k))
        {
            anyhow::bail!("`{key}` only applies to logins");
        }
    }
    if let Some(username) = args.str("username") {
        data.insert("username".to_string(), json!(username));
    }
    if let Some(totp) = args.str("totp") {
        data.insert("totp".to_string(), json!(totp));
    }
    let uris = args.strs("uris");
    if !uris.is_empty() {
        let uris: Vec<Value> =
            uris.iter().map(|u| json!({ "uri": u })).collect();
        data.insert("uris".to_string(), json!(uris));
    }
    let sources = [
        args.0.contains_key("password"),
        args.0.contains_key("password_file"),
        args.bool("generate"),
    ];
    anyhow::ensure!(
        sources.iter().filter(|s| **s).count() <= 1,
        "pass only one of `password`, `password_file` and `generate`"
    );
    anyhow::ensure!(
        args.bool("generate") || !has_pwgen_args(args),
        "the length options need `generate`"
    );
    let mut generated = None;
    if let Some(password) = args.str("password") {
        data.insert("password".to_string(), json!(password));
    } else if let Some(path) = args.str("password_file") {
        data.insert("password".to_string(), json!(read_file(path)?));
    } else if args.bool("generate") {
        let password = generate_password(args)?;
        data.insert("password".to_string(), json!(password));
        generated = Some(password);
    }

    let mut entry = Map::new();
    entry.insert("name".to_string(), json!(name));
    if let Some(folder) = args.str("folder").filter(|f| !f.is_empty()) {
        entry.insert("folder".to_string(), json!(folder));
    }
    if let Some(notes) = args.str("notes") {
        entry.insert("notes".to_string(), json!(notes));
    } else if ty == "secure_note" {
        entry.insert("notes".to_string(), json!(""));
    }
    entry.insert("data".to_string(), Value::Object(data));
    if args.bool("reprompt") {
        entry.insert("reprompt".to_string(), json!(true));
    }
    if let Some(fields) = args.0.get("fields").and_then(Value::as_array) {
        let fields: Vec<Value> = fields
            .iter()
            .map(|f| {
                let mut f = f.clone();
                if f.get("type").is_none() {
                    f["type"] = json!("hidden");
                }
                f
            })
            .collect();
        entry.insert("fields".to_string(), json!(fields));
    }
    let entry = Value::Object(entry);
    ensure_unmasked(&entry)?;

    let mut argv = account_args(args);
    argv.extend(["add", "--json"].map(String::from));
    for collection in args.strs("collections") {
        argv.extend(["--collection".to_string(), collection]);
    }
    if let Some(org) = args.str("org").filter(|o| !o.is_empty()) {
        argv.push(format!("--org={org}"));
    }
    let out = server.shown(Cmd::new(argv).stdin(entry.to_string()))?;
    let mut report = Vec::new();
    if let (Some(path), Some(password)) =
        (args.str("password_output_file"), generated.as_deref())
    {
        report.push(write_secret_file(path, password)?);
    }
    // Show what was stored, found the way `get` would find it.
    let mut find = account_args(args);
    find.extend(["get", "--json", "--exact"].map(String::from));
    if let Some(user) = args.str("username").filter(|u| !u.is_empty()) {
        find.extend(["--user".to_string(), user.to_string()]);
    }
    if let Some(folder) = args.str("folder").filter(|f| !f.is_empty()) {
        find.extend(["--folder".to_string(), folder.to_string()]);
    }
    find.extend(["--".to_string(), name.to_string()]);
    match server.shown(Cmd::new(find)) {
        Ok(created) => report.insert(0, created),
        Err(e) => report.insert(
            0,
            format!(
                "{}created (couldn't show it: {e:#})",
                with_newline(&out)
            ),
        ),
    }
    Ok(report.join("\n\n"))
}

fn with_newline(text: &str) -> String {
    if text.is_empty() {
        String::new()
    } else {
        format!("{text}\n")
    }
}

// The merge patch of `edit`: inline (`patch`) or from a JSON file
// (`patch_file`). Neither the file's contents nor any part of them may end
// up in an error, since the file is there to keep them out of the transcript.
fn edit_patch(args: &Args) -> anyhow::Result<Value> {
    anyhow::ensure!(
        !(args.0.contains_key("patch") && args.0.contains_key("patch_file")),
        "pass only one of `patch` and `patch_file`"
    );
    let patch = if let Some(path) = args.0.get("patch_file") {
        let path = path
            .as_str()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| anyhow::anyhow!("`patch_file` must be a path"))?;
        let raw = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("couldn't read {path}: {e}"))?;
        // serde_json's message holds only a position, never the text.
        serde_json::from_str::<Value>(&raw)
            .map_err(|e| anyhow::anyhow!("{path} is not valid JSON: {e}"))?
    } else {
        args.0.get("patch").cloned().ok_or_else(|| {
            anyhow::anyhow!("pass the merge patch as `patch` or `patch_file`")
        })?
    };
    anyhow::ensure!(
        patch.is_object(),
        "the merge patch (`patch`/`patch_file`) must be a JSON object"
    );
    ensure_unmasked(&patch)?;
    Ok(patch)
}

const FIELD_TYPES: [&str; 3] = ["text", "hidden", "boolean"];

const UPDATE_SET_KEYS: [&str; 13] = [
    "name",
    "username",
    "password",
    "password_file",
    "generate",
    "notes",
    "notes_file",
    "uris",
    "totp",
    "totp_file",
    "fields",
    "field_files",
    "attachments",
];

// What `remove_fields` and `field_types` ask for, validated against what
// `fields`/`field_files` set. Only names, never values.
fn field_edits(
    args: &Args,
) -> anyhow::Result<Option<(Vec<String>, Vec<(String, String)>)>> {
    let remove = args.strs("remove_fields");
    let mut types = Vec::new();
    if let Some(map) = args.0.get("field_types") {
        let map = map.as_object().ok_or_else(|| {
            anyhow::anyhow!("`field_types` must be an object")
        })?;
        for (name, ty) in map {
            let ty = ty.as_str().filter(|t| FIELD_TYPES.contains(t));
            let ty = ty.ok_or_else(|| {
                anyhow::anyhow!(
                    "field {name:?}: the type must be one of {}",
                    FIELD_TYPES.join(", ")
                )
            })?;
            types.push((name.clone(), ty.to_string()));
        }
    }
    if remove.is_empty() && types.is_empty() {
        return Ok(None);
    }
    anyhow::ensure!(
        !args.bool("bulk"),
        "`remove_fields` and `field_types` don't work with `bulk`"
    );
    let set: Vec<&str> = ["fields", "field_files"]
        .iter()
        .filter_map(|k| args.object(k))
        .flat_map(|m| m.keys().map(String::as_str))
        .collect();
    for name in &remove {
        anyhow::ensure!(
            !set.contains(&name.as_str())
                && !types.iter().any(|(n, _)| n == name),
            "field {name:?} is both removed and set or retyped"
        );
    }
    Ok(Some((remove, types)))
}

// Applies the removals and type changes to an entry's custom fields (the
// `fields` array of `rbw get --json`, unredacted) and returns the new array
// in the form `rbw edit --patch` takes. `will_set` are field names that the
// same call is about to create or change. Errors name fields, never values.
fn rewrite_fields(
    current: &[Value],
    remove: &[String],
    types: &[(String, String)],
    will_set: &[&str],
) -> anyhow::Result<Vec<Value>> {
    let name_of = |f: &Value| f["name"].as_str().map(String::from);
    for name in remove {
        anyhow::ensure!(
            current.iter().any(|f| name_of(f).as_deref() == Some(name)),
            "no custom field named {name:?}"
        );
    }
    for (name, _) in types {
        anyhow::ensure!(
            will_set.contains(&name.as_str())
                || current
                    .iter()
                    .any(|f| name_of(f).as_deref() == Some(name.as_str())),
            "no custom field named {name:?}"
        );
    }
    let mut out = Vec::new();
    for field in current {
        let name = name_of(field);
        if name.as_ref().is_some_and(|n| remove.contains(n)) {
            continue;
        }
        let mut ty = field["type"].as_str().unwrap_or("text").to_string();
        if let Some((n, t)) =
            types.iter().find(|(n, _)| Some(n) == name.as_ref())
        {
            anyhow::ensure!(
                ty != "linked",
                "field {n:?} is a linked field; its type can't be changed"
            );
            ty.clone_from(t);
        }
        // A linked field stands for an item field, by the number
        // `rbw get --json` gives it, which `rbw edit --patch` takes back as
        // `linked`.
        let linked = field.get("linked_id").filter(|v| v.is_number());
        anyhow::ensure!(
            ty != "linked" || linked.is_some(),
            "the entry has a linked field rbw can't keep"
        );
        let mut f = Map::new();
        if let Some(name) = name {
            f.insert("name".to_string(), json!(name));
        }
        if let Some(value) = field.get("value").filter(|v| !v.is_null()) {
            f.insert("value".to_string(), value.clone());
        }
        f.insert("type".to_string(), json!(ty));
        if let Some(linked) = linked {
            f.insert("linked".to_string(), json!(linked.to_string()));
        }
        out.push(Value::Object(f));
    }
    Ok(out)
}

fn update(server: &Server, args: &Args) -> anyhow::Result<String> {
    let Some((remove, types)) = field_edits(args)? else {
        return server.shown(update_command(args)?);
    };
    // Resolve the entry once, so both steps act on it.
    let entry = server.find(args)?;
    let id = entry["id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("entry without an id"))?
        .to_string();
    let mut args_by_id = args.0.clone();
    args_by_id.remove("entry");
    for key in ["user", "folder", "collection", "org", "exact", "ignorecase"]
    {
        args_by_id.remove(key);
    }
    args_by_id.insert("entry".to_string(), json!(id));
    args_by_id.insert("exact".to_string(), json!(true));
    if let Some(rev) = args.str("if_revision") {
        anyhow::ensure!(
            entry["revision_date"].as_str() == Some(rev),
            "the entry's revision_date changed"
        );
    }
    let will_set: Vec<&str> = ["fields", "field_files"]
        .iter()
        .filter_map(|k| args.object(k))
        .flat_map(|m| m.keys().map(String::as_str))
        .collect();
    let current = |server: &Server| -> anyhow::Result<Vec<Value>> {
        let mut argv = account_args(args);
        argv.extend(["get", "--json", "--", &id].map(String::from));
        let out = server.rbw(Cmd::new(argv).unredacted())?;
        anyhow::ensure!(out.success, "{}", out.failure(false));
        let entry: Value = serde_json::from_str(&out.stdout)?;
        let fields = entry["fields"].as_array().cloned().unwrap_or_default();
        anyhow::ensure!(
            !fields.iter().any(|f| f["value"] == json!(MASKED_SECRET)),
            "rbw returned masked field values: redaction is enabled for it \
             (RBW_REDACT or the `redact` config option)"
        );
        Ok(fields)
    };
    // Check the names before anything is written.
    rewrite_fields(&current(server)?, &remove, &types, &will_set)?;
    let mut report = Vec::new();
    if UPDATE_SET_KEYS.iter().any(|k| args.0.contains_key(*k)) {
        let mut args_set = args_by_id.clone();
        args_set.remove("if_revision");
        report.push(server.shown(update_command(&Args(&args_set))?)?);
    }
    let fields = rewrite_fields(&current(server)?, &remove, &types, &[])?;
    let patch = json!({ "fields": fields });
    let mut argv = account_args(args);
    argv.extend(["edit", "--patch", "--", &id].map(String::from));
    server.shown(Cmd::new(argv).stdin(patch.to_string()))?;
    let mut summary = Vec::new();
    if !remove.is_empty() {
        summary.push(format!("removed fields: {}", remove.join(", ")));
    }
    for (name, ty) in &types {
        summary.push(format!("field {name} is now {ty}"));
    }
    report.push(summary.join("\n"));
    report.push(server.entry_by_id(args, &id)?);
    Ok(report.join("\n\n"))
}

fn update_command(args: &Args) -> anyhow::Result<Cmd> {
    let mut argv = account_args(args);
    argv.extend(["set", "--yes", "--diff"].map(String::from));
    let mut env = Vec::new();
    opt(&mut argv, args, "name", "--name");
    opt(&mut argv, args, "username", "--username");
    let sources = [
        args.0.contains_key("password"),
        args.0.contains_key("password_file"),
        args.bool("generate"),
    ];
    anyhow::ensure!(
        sources.iter().filter(|s| **s).count() <= 1,
        "pass only one of `password`, `password_file` and `generate`"
    );
    anyhow::ensure!(
        args.bool("generate") || !has_pwgen_args(args),
        "the length options need `generate`"
    );
    if let Some(password) = args.str("password") {
        ensure_unmasked(&json!(password))?;
        env.push(("RBW_MCP_PASSWORD".to_string(), password.to_string()));
        argv.extend(["--password-env", "RBW_MCP_PASSWORD"].map(String::from));
    }
    opt(&mut argv, args, "password_file", "--password-file");
    if args.bool("generate") {
        argv.push("--generate".to_string());
        pwgen_flags(args, &mut argv);
        opt(&mut argv, args, "password_output_file", "--output-file");
    } else {
        anyhow::ensure!(
            args.str("password_output_file").is_none(),
            "`password_output_file` needs `generate`"
        );
    }
    anyhow::ensure!(
        !(args.0.contains_key("notes") && args.0.contains_key("notes_file")),
        "pass only one of `notes` and `notes_file`"
    );
    if let Some(notes) = args.str("notes") {
        ensure_unmasked(&json!(notes))?;
        argv.extend(["--notes".to_string(), notes.to_string()]);
    }
    if let Some(path) = args.0.get("notes_file") {
        let path = path
            .as_str()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| anyhow::anyhow!("`notes_file` must be a path"))?;
        // Read here only to fail early and to refuse the redaction mask;
        // rbw reads the file itself, so the notes never reach its command
        // line. The contents never go into an error.
        ensure_unmasked(&json!(read_file(path)?))?;
        argv.extend(["--notes-file".to_string(), path.to_string()]);
    }
    for uri in args.strs("uris") {
        argv.extend(["--uri".to_string(), uri]);
    }
    if let Some(totp) = args.str("totp") {
        ensure_unmasked(&json!(totp))?;
        env.push(("RBW_MCP_TOTP".to_string(), totp.to_string()));
        argv.extend(["--totp-env", "RBW_MCP_TOTP"].map(String::from));
    }
    opt(&mut argv, args, "totp_file", "--totp-file");
    if let Some(fields) = args.object("fields") {
        for (i, (name, value)) in fields.iter().enumerate() {
            let value = value.as_str().ok_or_else(|| {
                anyhow::anyhow!("field {name:?} must be a string")
            })?;
            ensure_unmasked(&json!(value))?;
            let var = format!("RBW_MCP_FIELD_{i}");
            env.push((var.clone(), value.to_string()));
            argv.extend(["--field-env".to_string(), format!("{name}={var}")]);
        }
    }
    if let Some(files) = args.object("field_files") {
        for (name, path) in files {
            let path = path.as_str().ok_or_else(|| {
                anyhow::anyhow!("field {name:?} must be a path")
            })?;
            argv.extend([
                "--field-file".to_string(),
                format!("{name}={path}"),
            ]);
        }
    }
    for attachment in args.strs("attachments") {
        argv.extend(["--attachment".to_string(), attachment]);
    }
    opt(&mut argv, args, "if_revision", "--if-revision");
    flag(&mut argv, args, "bulk", "--bulk");
    selector_args(args, &mut argv)?;
    let mut cmd = Cmd::new(argv);
    cmd.env = env;
    Ok(cmd)
}

#[cfg(test)]
mod test {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn private_key_requires_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.key");
        std::fs::write(&path, "private key contents").unwrap();

        std::fs::set_permissions(
            &path,
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_eq!(
            read_private_key(&path).unwrap().as_slice(),
            b"private key contents"
        );

        std::fs::set_permissions(
            &path,
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        let error = read_private_key(&path).unwrap_err().to_string();
        assert!(error.contains("accessible by other users"));
        assert!(!error.contains("private key contents"));
    }

    fn args(value: &Value) -> Args<'_> {
        Args(value.as_object().unwrap())
    }

    #[test]
    fn selector_puts_needles_after_double_dash() {
        let value = json!({
            "entry": ["--length", "x"],
            "user": "bob",
            "exact": true,
        });
        let mut argv = vec![];
        selector_args(&args(&value), &mut argv).unwrap();
        assert_eq!(argv, ["--user", "bob", "--exact", "--", "--length", "x"]);
    }

    fn temp_file(contents: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("in");
        std::fs::write(&path, contents).unwrap();
        (dir, path.to_str().unwrap().to_string())
    }

    #[test]
    fn update_notes_file_goes_to_the_cli_by_path() {
        let (_dir, path) = temp_file("line one\nline two\n");
        let value = json!({ "entry": "e", "notes_file": path });
        let cmd = update_command(&args(&value)).unwrap();
        let at = cmd
            .args
            .iter()
            .position(|a| a == "--notes-file")
            .expect("--notes-file");
        assert_eq!(cmd.args[at + 1], path);
        // The notes themselves never reach the command line or the env.
        assert!(!cmd.args.iter().any(|a| a.contains("line one")));
        assert!(!cmd.args.iter().any(|a| a == "--notes"));
        assert_eq!(cmd.env.len(), 0);
    }

    #[test]
    fn update_notes_and_notes_file_are_exclusive() {
        let (_dir, path) = temp_file("x");
        let value = json!({ "entry": "e", "notes": "n", "notes_file": path });
        let err = update_command(&args(&value))
            .err()
            .expect("an error")
            .to_string();
        assert!(err.contains("`notes` and `notes_file`"), "{err}");
    }

    #[test]
    fn update_notes_file_must_be_readable_and_unmasked() {
        let value =
            json!({ "entry": "e", "notes_file": "/nonexistent/notes" });
        let err = update_command(&args(&value))
            .err()
            .expect("an error")
            .to_string();
        assert!(err.contains("couldn't read /nonexistent/notes"), "{err}");
        let (_dir, path) = temp_file(&format!("{MASKED_SECRET}\n"));
        let value = json!({ "entry": "e", "notes_file": path });
        assert!(update_command(&args(&value)).is_err());
    }

    #[test]
    fn edit_patch_file_is_read_and_checked() {
        let (_dir, path) = temp_file(
            "{\"data\": {\"exp_year\": \"2030\"}, \"folder\": null}\n",
        );
        let value = json!({ "entry": "e", "patch_file": path });
        assert_eq!(
            edit_patch(&args(&value)).unwrap(),
            json!({ "data": { "exp_year": "2030" }, "folder": null })
        );
        let value = json!({ "entry": "e", "patch": { "name": "n" } });
        assert_eq!(
            edit_patch(&args(&value)).unwrap(),
            json!({ "name": "n" })
        );
    }

    #[test]
    fn edit_patch_and_patch_file_are_exclusive() {
        let (_dir, path) = temp_file("{}");
        let value = json!({ "entry": "e", "patch": {}, "patch_file": path });
        let err = edit_patch(&args(&value)).unwrap_err().to_string();
        assert!(err.contains("`patch` and `patch_file`"), "{err}");
        let value = json!({ "entry": "e" });
        assert!(edit_patch(&args(&value)).is_err());
    }

    #[test]
    fn edit_patch_file_errors_never_echo_the_contents() {
        let value = json!({ "entry": "e", "patch_file": "/nonexistent/p" });
        let err = edit_patch(&args(&value)).unwrap_err().to_string();
        assert!(err.contains("couldn't read /nonexistent/p"), "{err}");
        for body in [
            "{\"data\": {\"password\": \"hunter2\"",
            "[\"hunter2\"]",
            &format!("{{\"data\": {{\"password\": \"{MASKED_SECRET}\"}}}}"),
        ] {
            let (_dir, path) = temp_file(body);
            let value = json!({ "entry": "e", "patch_file": path });
            let err = format!("{:#}", edit_patch(&args(&value)).unwrap_err());
            assert!(!err.contains("hunter2"), "{err}");
        }
        let (_dir, path) = temp_file("[]");
        let value = json!({ "entry": "e", "patch_file": path });
        assert!(edit_patch(&args(&value)).is_err());
    }

    #[test]
    fn field_edits_are_validated() {
        let value = json!({ "entry": "e" });
        assert!(field_edits(&args(&value)).unwrap().is_none());
        let value = json!({
            "entry": "e",
            "remove_fields": ["a"],
            "field_types": { "b": "text" },
        });
        let (remove, types) = field_edits(&args(&value)).unwrap().unwrap();
        assert_eq!(remove, ["a"]);
        assert_eq!(types, [("b".to_string(), "text".to_string())]);
        for bad in [
            json!({ "remove_fields": ["a"], "fields": { "a": "v" } }),
            json!({ "remove_fields": ["a"], "field_files": { "a": "/f" } }),
            json!({ "remove_fields": ["a"], "field_types": { "a": "text" } }),
            json!({ "field_types": { "a": "linked" } }),
            json!({ "field_types": { "a": "nope" } }),
            json!({ "remove_fields": ["a"], "bulk": true }),
        ] {
            let mut value = bad;
            value["entry"] = json!("e");
            assert!(field_edits(&args(&value)).is_err(), "{value}");
        }
    }

    fn escape(argv: &[&str]) -> anyhow::Result<()> {
        check_escape_argv(
            &argv.iter().map(|a| (*a).to_string()).collect::<Vec<_>>(),
        )
    }

    #[test]
    fn escape_hatch_allows_only_the_safe_commands() {
        for ok in [
            &["send", "list", "--json"][..],
            &["ls"],
            &["-a", "work", "list", "--json"],
            &["--account", "work", "org", "list"],
            &["collection", "list"],
            &["config", "show"],
            &["config", "get", "baseUrl"],
            &["send", "delete", "abc", "-y"],
            &["attachment", "ls", "entry"],
        ] {
            assert!(escape(ok).is_ok(), "{ok:?}: {:?}", escape(ok));
        }
    }

    #[test]
    fn escape_hatch_refuses_dangerous_commands() {
        for bad in [
            &["config", "set", "pinentry.command", "/tmp/x"][..],
            &["config", "set", "baseUrl", "https://evil.example"],
            &["config", "unset", "redact"],
            &["config", "edit"],
            &["send", "create", "-f", "/home/u/.ssh/id_rsa"],
            &["send", "view", "x"],
            &["send", "link", "x"],
            &["api", "enable"],
            &["attachment", "create", "e", "/etc/passwd"],
            &["attachment", "get", "e", "f"],
            &["security", "show"],
            &["account", "list"],
            &["purge"],
            &["purge-vault"],
            &["stop-agent"],
            // The account value must not be taken for the command.
            &["-a", "work", "stop-agent"],
            &["--account=work", "stop-agent"],
            &["-a", "list", "config", "set", "baseUrl", "x"],
            &["--redact", "config", "set", "x", "y"],
            &["export"],
            &["backup", "/tmp/x"],
            &["import", "/tmp/x"],
            &["mcp"],
            &["tui"],
            &["run"],
            &["login"],
            &["get", "--clipboard", "x"],
            &["get", "--from-file", "/tmp/x", "y"],
            &["list", "--fzf"],
            &["get", "--insecure", "x"],
            &["--help"],
            &[],
            &["nonsense"],
        ] {
            assert!(escape(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn truncated_json_stays_valid_json() {
        let big =
            serde_json::to_string(&vec!["x".repeat(100); 4000]).unwrap();
        assert!(big.len() > MAX_OUTPUT);
        let out = truncate(big);
        assert!(out.len() < MAX_OUTPUT);
        let value: Value = serde_json::from_str(&out).unwrap();
        assert!(value["truncated"].is_string());
    }

    #[test]
    fn secret_file_is_new_only_and_never_follows_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        let path = path.to_str().unwrap();
        write_secret_file(path, "one").unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), "one");
        let err = write_secret_file(path, "two").unwrap_err().to_string();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(std::fs::read_to_string(path).unwrap(), "one");

        let target = dir.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_secret_file(link.to_str().unwrap(), "x").is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("nope"), &dangling)
            .unwrap();
        assert!(write_secret_file(dangling.to_str().unwrap(), "x").is_err());
        assert!(!dir.path().join("nope").exists());
    }

    #[test]
    fn rewrite_fields_removes_and_retypes_keeping_values() {
        let current = vec![
            json!({ "name": "a", "value": "secret-a", "type": "hidden" }),
            json!({ "name": "b", "value": "secret-b", "type": "hidden" }),
            json!({ "name": "c", "value": "true", "type": "text" }),
        ];
        let out = rewrite_fields(
            &current,
            &["a".to_string()],
            &[("c".to_string(), "boolean".to_string())],
            &[],
        )
        .unwrap();
        assert_eq!(
            out,
            vec![
                json!({ "name": "b", "value": "secret-b", "type": "hidden" }),
                json!({ "name": "c", "value": "true", "type": "boolean" }),
            ]
        );
        // Unknown names are errors that don't echo any value.
        let err = rewrite_fields(&current, &["zz".to_string()], &[], &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("\"zz\"") && !err.contains("secret"), "{err}");
        assert!(rewrite_fields(
            &current,
            &[],
            &[("zz".to_string(), "text".to_string())],
            &[]
        )
        .is_err());
        // A field the same call sets may be retyped.
        assert!(rewrite_fields(
            &current,
            &[],
            &[("zz".to_string(), "text".to_string())],
            &["zz"]
        )
        .is_ok());
        let linked = vec![json!({ "name": "l", "type": "linked" })];
        assert!(
            rewrite_fields(&linked, &["x".to_string()], &[], &[]).is_err()
        );
        // without its target, it can't be kept
        assert!(rewrite_fields(&linked, &[], &[], &[]).is_err());
        // with it, it goes through an edit unchanged
        let linked =
            vec![json!({ "name": "l", "type": "linked", "linked_id": 101 })];
        assert_eq!(
            rewrite_fields(&linked, &[], &[], &[]).unwrap(),
            vec![json!({ "name": "l", "type": "linked", "linked": "101" })]
        );
        assert!(rewrite_fields(
            &linked,
            &[],
            &[("l".to_string(), "text".to_string())],
            &[]
        )
        .is_err());
    }

    #[test]
    fn selector_requires_an_entry() {
        let value = json!({ "user": "bob" });
        assert!(selector_args(&args(&value), &mut vec![]).is_err());
    }

    #[test]
    fn masked_values_are_refused() {
        assert!(ensure_unmasked(
            &json!({ "data": { "password": MASKED_SECRET } })
        )
        .is_err());
        assert!(
            ensure_unmasked(&json!({ "fields": [{ "value": "x" }] })).is_ok()
        );
    }

    #[test]
    fn summary_keeps_metadata_only() {
        let entry = json!({
            "id": "1",
            "name": "n",
            "folder": null,
            "data": {
                "type": "Login",
                "username": "u",
                "password": MASKED_SECRET,
                "totp": MASKED_SECRET,
                "uris": [{ "uri": "https://x", "match_type": null }],
            },
            "notes": MASKED_SECRET,
            "attachments": [],
            "archived": false,
            "deleted": false,
            "revision_date": "2026-01-01T00:00:00Z",
        });
        assert_eq!(
            summarize(&entry),
            json!({
                "id": "1",
                "name": "n",
                "type": "login",
                "user": "u",
                "uris": ["https://x"],
                "has_totp": true,
                "modified": "2026-01-01T00:00:00Z",
            })
        );
    }

    #[test]
    fn list_is_limited() {
        let out = json!([
            { "id": "1", "data": { "type": "SecureNote" } },
            { "id": "2", "data": { "type": "SecureNote" } },
        ])
        .to_string();
        let result: Value =
            serde_json::from_str(&summarize_list(&out, 1, false).unwrap())
                .unwrap();
        assert_eq!(result["count"], 2);
        assert_eq!(result["entries"].as_array().unwrap().len(), 1);
        assert!(result["truncated"].is_string());
    }

    #[test]
    fn read_only_hides_writes() {
        let server = Server {
            exe: Some("rbw".into()),
            allow_secrets: false,
            read_only: true,
            timeout: std::time::Duration::from_secs(1),
            policy_api: None,
        };
        let names: Vec<String> = server
            .tool_list()
            .iter()
            .map(|t| t.name.to_string())
            .collect();
        assert!(names.contains(&"get".to_string()));
        assert!(!names.contains(&"update".to_string()));
        assert!(!names.contains(&"rbw".to_string()));
    }

    fn policy_server(allow_secrets: bool) -> Server {
        rbw::tls::install_default_crypto_provider();
        Server {
            exe: None,
            allow_secrets,
            read_only: false,
            timeout: std::time::Duration::from_secs(1),
            policy_api: Some(PolicyApi {
                base_url: url::Url::parse("https://localhost").unwrap(),
                client: reqwest::blocking::Client::new(),
            }),
        }
    }

    #[test]
    fn policy_only_offers_no_local_tools_or_fallback() {
        let server = policy_server(false);
        let tools = server.tool_list();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, POLICY_TOOL_NAME);
        assert!(server.tool("get").is_none());
        assert!(server.tool("rbw").is_none());
        assert!(!policy_tool_name_allowed("get"));
        assert!(!policy_tool_name_allowed("rbw"));
        assert!(policy_tool_name_allowed(POLICY_TOOL_NAME));
        let schema = policy_tool_schema();
        assert_eq!(schema["properties"].get("account"), None);
    }

    #[test]
    fn policy_response_masks_sensitive_values_by_default() {
        let request = rbw::remote_api::FieldReadRequest {
            item_id: "item-id".to_owned(),
            field: rbw::remote_api::FieldRef::Password,
        };
        let response = rbw::remote_api::FieldReadResponse {
            field: rbw::remote_api::FieldRef::Password,
            value: Some("secret".to_owned()),
            sensitive: false,
        };
        let value: Value = serde_json::from_str(
            &format_policy_response(&request, response, false).unwrap(),
        )
        .unwrap();
        assert_eq!(value["value"], MASKED_SECRET);
        assert_eq!(value["sensitive"], true);
    }

    #[test]
    fn policy_response_reveals_only_when_explicitly_enabled() {
        let server = policy_server(false);
        let request = rbw::remote_api::FieldReadRequest {
            item_id: "item-id".to_owned(),
            field: rbw::remote_api::FieldRef::Password,
        };
        assert!(server
            .policy_api
            .as_ref()
            .unwrap()
            .read_field(&request, false, true)
            .is_err());

        let request = rbw::remote_api::FieldReadRequest {
            item_id: "item-id".to_owned(),
            field: rbw::remote_api::FieldRef::Password,
        };
        let response = rbw::remote_api::FieldReadResponse {
            field: rbw::remote_api::FieldRef::Password,
            value: Some("secret".to_owned()),
            sensitive: true,
        };
        let value: Value = serde_json::from_str(
            &format_policy_response(&request, response, true).unwrap(),
        )
        .unwrap();
        assert_eq!(value["value"], "secret");
    }

    #[test]
    fn policy_response_rejects_mismatched_field() {
        let request = rbw::remote_api::FieldReadRequest {
            item_id: "item-id".to_owned(),
            field: rbw::remote_api::FieldRef::Password,
        };
        let response = rbw::remote_api::FieldReadResponse {
            field: rbw::remote_api::FieldRef::Username,
            value: Some("username".to_owned()),
            sensitive: false,
        };
        assert!(format_policy_response(&request, response, true).is_err());
    }

    #[test]
    fn remote_api_error_text_cannot_echo_server_supplied_data() {
        let error = rbw::remote_api::ApiError {
            code: rbw::remote_api::ErrorCode::Forbidden,
            message: "sensitive-value-must-not-appear".to_owned(),
            retryable: false,
            retry_after_secs: None,
        };
        let message = policy_error_message(&error);
        assert!(!message.contains("sensitive-value-must-not-appear"));
        assert!(message.contains("Forbidden"));
    }

    #[test]
    fn info_advertises_tools() {
        let server = Server {
            exe: Some("rbw".into()),
            allow_secrets: false,
            read_only: true,
            timeout: std::time::Duration::from_secs(1),
            policy_api: None,
        };
        let info = rmcp::ServerHandler::get_info(&server);
        assert!(info.capabilities.tools.is_some());
        assert_eq!(info.server_info.name, "rbw");
        assert!(info.instructions.unwrap().contains("read-only"));
    }

    #[test]
    fn every_tool_schema_is_an_object() {
        for tool in TOOLS {
            let schema = (tool.schema)();
            assert_eq!(schema["type"], "object", "{}", tool.name);
            for required in schema["required"].as_array().unwrap() {
                assert!(
                    schema["properties"]
                        .get(required.as_str().unwrap())
                        .is_some(),
                    "{} requires an undeclared {required}",
                    tool.name
                );
            }
        }
    }
}
