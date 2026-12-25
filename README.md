# oms-secrets

Standalone opt-in secret protection, reversible HMAC-keyed obfuscation, credential scanners,
`.oms/secrets.yml` declarative rules/allowlists, and OS-keychain-encrypted `@s:<name>` user secret
store for [OMS](https://github.com/Oh-My-Soup/oms-next).

## RFC-0001 / RFC-0002 Security Model

`oms-secrets` enforces strict defense-in-depth boundaries so raw credentials **never** leak to LLM
providers, transcripts, logs, shell subprocesses, or unauthorized network sinks (`R19`, `CS-34`,
`CS-54`, `CS-56`):

- **`#![forbid(unsafe_code)]`**: 100% pure-Rust implementation with zero `unsafe` blocks (`CS-15`,
  `CS-64`).
- **Ephemeral Per-Session HMAC-SHA256 `SecretObfuscator` (`[P1-26]`)**:
  - Generates a fresh 256-bit OS CSPRNG key per session (`SessionHmacKey`) and maps every detected
    or registered secret to a deterministic, opaque `OMS_SECRET_<KIND>_<16hex>` placeholder stored
    in a zeroizing bi-directional table.
  - Scrubs outbound file reads, JSON values, and `oms_contracts::ToolOutput` blocks before they
    reach the model.
  - Because placeholders are deterministic within a session and unguessable across sessions, models
    can inspect and edit files containing credentials without ever observing raw secret bytes.
- **Capability-Gated `deobfuscate_tool_arguments(json_value, target_cap)`**:
  - Restores placeholders **losslessly byte-for-byte** ONLY when BOTH the destination sink and
    `oms_contracts::CapabilitySpec` explicitly authorize restoration:
    - `DeobfuscationSink::FileWriteEdit` + `CapabilitySpec::FsWrite` (for lossless file edits), or
    - `DeobfuscationSink::BrokeredSecretTool { destination_origin }` + origin-matched
      `CapabilitySpec::SecretUse`.
  - Fails closed (`SecretsError::DeobfuscationDenied`) for `ShellExec` (`ProcessSpawn`),
    `NetworkEgress` (`NetworkConnect`), `LogOrTranscript` (`SessionRead`/`SessionAppend`/
    `ArtifactRead`), and `ReadOnlyTool` (`FsRead`/`Delegate`), as well as mixed-capability tool
    invocations carrying `ProcessSpawn`, `NetworkConnect`, `SessionAppend`, or `Delegate`, and
    non-canonical `SecretUse` origins.
  - Optional top-level argument field allowlists (`allowed_argument_fields`) require a JSON object
    payload, pre-check all disallowed fields before restoring any allowed field, and block
    placeholder exfiltration into non-body fields such as file paths.
  - Returns a zeroizing, `Debug`-redacted `DeobfuscatedArguments` handle.
- **High-Precision Credential Scanners & `.oms/secrets.yml`**:
  - Linear-time Rust `regex` detectors for AWS access/secret keys, GitHub PATs (`ghp_`/`github_pat_`),
    GitLab PATs, OpenAI and Anthropic keys, Google API keys, Stripe keys & webhook secrets, Slack
    tokens, npm tokens, Hugging Face tokens, SendGrid keys, JWTs, Bearer tokens, PEM private keys,
    embedded connection-URL passwords, secret-named environment variables, and high-entropy values
    (excluding UUIDs, hex digests, URLs, paths, emails, and readable identifiers).
  - Pure-Rust bounded YAML loader for `.oms/secrets.yml` via `oms_platform_fs_safe::ConfinedRoot`
    (rejecting symlinks and path escapes) supporting both structured mapping (`mode`, `rules`,
    `allowlist`) and legacy rule-array formats, plus `ProjectConfigTrust::UntrustedFailClosed`
    hostile-repo merge protection.
- **OS-Keychain Encrypted `UserSecretStore` & `@s:<name>`**:
  - Encrypts every user-named secret in SQLite (`WAL` + `secure_delete` + `0600`/owner-only ACLs)
    using `oms_platform_user::vault::MasterKeyStore` + HKDF-SHA256 + AES-256-GCM with fresh
    per-row 256-bit salts and row-bound AAD (`name`, `row_uuid`).
  - Direct registration into `oms_security_runtime::ScopedHttpCredentialBroker` returning only
    opaque `oms_contracts::SecretHandleId` handles.
  - `@s:<name>` reference parser & resolver plus `oms secrets set|list|delete|rename|scan|status`
    and `/secrets` command handlers that never accept secret values as CLI arguments.
- **Redacted `Debug`/`Display` & Zeroization**:
  - `SecretValue`, `ZeroizingBytes`, `SessionHmacKey`, `DeobfuscatedArguments`,
    `SecretObfuscator`, and `UserSecretStore` redact all sensitive fields to `"<redacted>"` and
    zeroize memory on `Drop`.

## Development

Requires Rust `1.100.1`. Clone `oms-contracts`, `oms-engine`, and `oms-platform` alongside this
repository.

```bash
cargo test --all-features
```

## License

[MIT](LICENSE)
