//! `enclaveme-passkey`: signing as a person, and approving, with a
//! security key over USB.
//!
//! ```text
//! enclaveme-passkey register --rp ID --out FILE
//! enclaveme-passkey sign --signer FILE --context TEXT --message FILE --out FILE
//! enclaveme-passkey verify --signer FILE --context TEXT --message FILE
//!     --signature FILE (--roots PEM | --unattested)
//! enclaveme-passkey approve --signer FILE --group group.toml --key NAME ...
//! enclaveme-passkey agent-key --out FILE
//! enclaveme-passkey mandate --signer FILE --agent FILE.pub --name TEXT --until SECONDS --out FILE
//! enclaveme-passkey agent-sign --agent FILE --mandate FILE --context TEXT --message FILE
//!     --model TEXT --prompt FILE --out FILE
//! enclaveme-passkey agent-verify --signer FILE --mandate FILE --context TEXT --message FILE
//!     --signature FILE (--roots PEM | --unattested)
//! ```
//!
//! Run with no arguments for the full usage.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enclaveme::mpc::{self, Approval, Operation, PasskeyApprover, Terms, approval};
use enclaveme_core::{Algorithm, Attestation, KemAlgorithm, Level, SigAlgorithm};
use enclaveme_fido::agent::{
    self, Agent, AgentKey, AgentSignature, Claim, Mandate, Terms as AgentTerms,
};
use enclaveme_fido::person::{PersonSignature, Policy, Signer};
use enclaveme_fido::{Error, SecurityKey, Waiting};
use sha2::{Digest, Sha512};

const USAGE: &str = "\
enclaveme-passkey: sign as a person, and approve, with a security key

Commands:
  devices
      Lists the security keys plugged in.

  register --rp ID --out FILE [--name NAME] [--algorithm ml-dsa-87|ml-dsa-65]
      Makes you a signer on the security key, for the relying party ID (any
      name you choose). Writes FILE, which holds the credential, its
      attestation and your ML-DSA public key, for you and for whoever checks
      your signatures; it is not secret. Also writes FILE.pub, the bare
      ML-DSA public key, for groups' lists of approvers. Asks for the PIN
      and three touches.

  public-key --signer FILE --out FILE
      Writes the bare ML-DSA public key again.

  sign --signer FILE --context TEXT --message FILE --out FILE
      Signs FILE's contents as a person: an ML-DSA signature, and the
      security key's own signature saying it verified you with the PIN.
      TEXT says what kind of thing it is, such as git-commit. One PIN, one
      touch.

  verify --signer FILE --context TEXT --message FILE --signature FILE
         (--roots PEM | --unattested) [--model AAGUID]
      Checks a signature: both signatures, that the user was verified, and
      that the signer's security key chains to one of the roots in PEM (the
      maker's attestation roots). --unattested skips that, and then the
      user-verified flag is only the key's own word. Needs no security key.

  approve --signer FILE --group group.toml --key NAME --id HEX --out FILE
          (--message FILE | --subject HEX)
          [--operation sign|decapsulate|seal|unseal|deal-again]
          [--key-algorithm ml-dsa-87|...] [--until SECONDS] [--uses N]
      Signs your approval of one use of a group's key NAME and writes it to
      FILE for whoever collects the approvals. --message is hashed with
      SHA-512; --subject is the digest, or the receiving group's id for
      deal-again. --id (16 bytes), --until (Unix seconds) and --uses are the
      terms, which every approver of this use must give alike. One PIN and
      one touch.

Signing as an agent: an AI agent signs with its own key, under a person's
mandate, and says which model and prompt it ran with.

  agent-key --out FILE [--algorithm ml-dsa-87|ml-dsa-65]
      Makes an agent's key. FILE is secret: the agent's alone. FILE.pub is
      its public key, for the person who mandates it.

  mandate --signer FILE --agent FILE.pub --name TEXT --until SECONDS --out FILE
          [--from SECONDS]
          [--models A,B] [--prompts FILE,FILE] [--contexts A,B]
          [--attestation FILE]
      Signs, as a person, a mandate for the agent whose public key is in
      FILE.pub: its name, when it holds (Unix seconds; from now by
      default), and which models, prompts (files, by SHA-512) and contexts
      it may sign with; any, where not given. --attestation is the
      enclave's attestation of the agent's key, where the agent made it in
      an enclave, carried in the mandate. One PIN, one touch.

  agent-sign --agent FILE --mandate FILE --context TEXT --message FILE
             --model TEXT --prompt FILE --out FILE
      Signs FILE's contents as the agent, claiming the model and the prompt
      (by SHA-512 of the prompt file). Needs no security key.

  agent-verify --signer FILE --mandate FILE --context TEXT --message FILE
               --signature FILE (--roots PEM | --unattested) [--model AAGUID]
      Checks an agent's signature: the person who signed the mandate (as
      verify does), the mandate, and the agent's signature and claims.
      --enclave-measurement HEX also requires the agent's key to be held in
      an enclave running that code, shown by the mandate's attestation, at
      --enclave-level hardware (SEV-SNP, TDX; the default) or operator
      (also Nitro).

The commands that use a security key take --device PATH to choose one.
";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("enclaveme-passkey: {message}");
            ExitCode::FAILURE
        }
    }
}

type Outcome<T> = Result<T, String>;

fn run(arguments: &[String]) -> Outcome<()> {
    let Some((command, rest)) = arguments.split_first() else {
        eprint!("{USAGE}");
        return Ok(());
    };
    let options = Options::parse(rest)?;
    match command.as_str() {
        "devices" => devices(),
        "register" => register(&options),
        "public-key" => public_key(&options),
        "sign" => sign(&options),
        "verify" => verify(&options),
        "approve" => approve(&options),
        "agent-key" => agent_key(&options),
        "mandate" => mandate(&options),
        "agent-sign" => agent_sign(&options),
        "agent-verify" => agent_verify(&options),
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(())
        }
        other => Err(format!(
            "no command {other}; run with no arguments for help"
        )),
    }
}

/// `--name value` pairs.
#[derive(Debug, Default)]
struct Options(BTreeMap<String, String>);

impl Options {
    fn parse(arguments: &[String]) -> Outcome<Self> {
        let mut options = BTreeMap::new();
        let mut rest = arguments.iter();
        while let Some(name) = rest.next() {
            let name = name
                .strip_prefix("--")
                .ok_or_else(|| format!("expected an option, found {name}"))?;
            let value = rest
                .next()
                .ok_or_else(|| format!("--{name} needs a value"))?;
            if options.insert(name.to_owned(), value.clone()).is_some() {
                return Err(format!("--{name} given twice"));
            }
        }
        Ok(Self(options))
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    fn need(&self, name: &str) -> Outcome<&str> {
        self.get(name).ok_or_else(|| format!("--{name} is needed"))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Outcome<Vec<u8>> {
    let bad = || format!("not hexadecimal: {text}");
    if !text.len().is_multiple_of(2) {
        return Err(bad());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| {
            text.get(i..i + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(bad)
        })
        .collect()
}

fn unhex_exact<const N: usize>(text: &str, what: &str) -> Outcome<[u8; N]> {
    unhex(text)?
        .try_into()
        .map_err(|_| format!("{what} must be {N} bytes, {} hexadecimal digits", 2 * N))
}

const SIGNATURES: [SigAlgorithm; 2] = [SigAlgorithm::MlDsa87, SigAlgorithm::MlDsa65];
const KEMS: [KemAlgorithm; 5] = [
    KemAlgorithm::MlKem1024,
    KemAlgorithm::MlKem768,
    KemAlgorithm::HybridP384MlKem1024,
    KemAlgorithm::HybridP256MlKem768,
    KemAlgorithm::HybridX25519MlKem768,
];

/// An algorithm's name as typed: lower case, no spaces.
fn typed(name: &str) -> String {
    name.to_lowercase().replace(' ', "")
}

fn sig_name(algorithm: SigAlgorithm) -> String {
    typed(algorithm.name())
}

fn sig_algorithm(name: &str) -> Outcome<SigAlgorithm> {
    SIGNATURES
        .into_iter()
        .find(|algorithm| sig_name(*algorithm) == typed(name))
        .ok_or_else(|| format!("approver keys are ml-dsa-87 or ml-dsa-65, not {name}"))
}

fn key_algorithm(name: &str) -> Outcome<Algorithm> {
    let all = SIGNATURES
        .into_iter()
        .map(Algorithm::Sig)
        .chain(KEMS.into_iter().map(Algorithm::Kem));
    let mut names = Vec::new();
    for algorithm in all {
        let typed_name = typed(algorithm.name());
        if typed_name == typed(name) {
            return Ok(algorithm);
        }
        names.push(typed_name);
    }
    Err(format!("no algorithm {name}; one of {}", names.join(", ")))
}

fn operation(name: &str) -> Outcome<Operation> {
    Ok(match name {
        "sign" => Operation::Sign,
        "decapsulate" => Operation::Decapsulate,
        "seal" => Operation::Seal,
        "unseal" => Operation::Unseal,
        "deal-again" => Operation::DealAgain,
        _ => return Err(format!("no operation {name}")),
    })
}

fn security_key(options: &Options) -> Outcome<SecurityKey> {
    let mut key = match options.get("device") {
        Some(path) => SecurityKey::open(Path::new(path)),
        None => SecurityKey::only(),
    }
    .map_err(|error| error.to_string())?;
    key.on_waiting(|waiting| {
        if waiting == Waiting::Touch {
            eprintln!("Touch your security key.");
        }
    });
    Ok(key)
}

fn ask_pin() -> Outcome<zeroize::Zeroizing<String>> {
    rpassword::prompt_password("Security key PIN: ")
        .map(zeroize::Zeroizing::new)
        .map_err(|error| format!("could not read the PIN: {error}"))
}

/// The approver key on the security key.
fn derive(key: &mut SecurityKey, signer: &Signer, pin: &str) -> Outcome<PasskeyApprover> {
    let salt =
        approval::passkey_hmac_secret_salt(signer.name().as_bytes()).map_err(|e| e.to_string())?;
    let output = key
        .hmac_secret(signer.rp_id(), signer.credential_id(), &salt, pin)
        .map_err(|error| error.to_string())?;
    let approver = PasskeyApprover::from_prf(signer.algorithm(), &output[..])
        .map_err(|error| error.to_string())?;
    if approver.approver().public_key() != signer.public_key() {
        return Err("this security key gives another key than the signer file's".to_owned());
    }
    Ok(approver)
}

fn write(path: &Path, bytes: &[u8]) -> Outcome<()> {
    fs::write(path, bytes).map_err(|error| format!("could not write {}: {error}", path.display()))
}

fn read(path: &Path) -> Outcome<Vec<u8>> {
    fs::read(path).map_err(|error| format!("could not read {}: {error}", path.display()))
}

fn devices() -> Outcome<()> {
    let found = SecurityKey::list().map_err(|error| error.to_string())?;
    if found.is_empty() {
        println!("No security keys found.");
    }
    for path in found {
        println!("{}", path.display());
    }
    Ok(())
}

fn register(options: &Options) -> Outcome<()> {
    let rp = options.need("rp")?;
    let out = PathBuf::from(options.need("out")?);
    let algorithm = sig_algorithm(options.get("algorithm").unwrap_or("ml-dsa-87"))?;
    let name = options.get("name").unwrap_or("approvals");
    approval::passkey_prf_input(name.as_bytes()).map_err(|error| error.to_string())?;
    let public = with_extension(&out, "pub");
    for path in [&out, &public] {
        if path.exists() {
            return Err(format!("{} exists already", path.display()));
        }
    }
    let mut key = security_key(options)?;
    if !key.has_hmac_secret() {
        return Err("this security key does not support hmac-secret".to_owned());
    }
    let pin = ask_pin()?;
    eprintln!("Three touches: the credential, your key, and the key's vouching for it.");
    let signer =
        Signer::register(&mut key, rp, name, algorithm, &pin).map_err(|error| error.to_string())?;
    write(&out, &signer.to_bytes())?;
    write(&public, signer.public_key())?;
    println!("Signer:       {}", out.display());
    println!("Approver key: {}", public.display());
    println!("Signer id:    {}", hex(&signer.id()));
    Ok(())
}

fn with_extension(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(extension);
    PathBuf::from(name)
}

fn public_key(options: &Options) -> Outcome<()> {
    let signer = load(options)?;
    let out = Path::new(options.need("out")?);
    write(out, signer.public_key())?;
    println!("Approver key: {}", out.display());
    Ok(())
}

fn load(options: &Options) -> Outcome<Signer> {
    let path = Path::new(options.need("signer")?);
    Signer::from_bytes(&read(path)?).map_err(|error| format!("{}: {error}", path.display()))
}

fn sign(options: &Options) -> Outcome<()> {
    let signer = load(options)?;
    let context = options.need("context")?;
    let message = read(Path::new(options.need("message")?))?;
    let out = PathBuf::from(options.need("out")?);
    eprintln!(
        "Signing as {}: {context}, SHA-512 {}",
        hex(&signer.id()[..8]),
        hex(&Sha512::digest(&message)[..16])
    );
    let mut key = security_key(options)?;
    let pin = ask_pin()?;
    let signature = signer
        .sign(&mut key, context.as_bytes(), &message, &pin)
        .map_err(|error| error.to_string())?;
    write(&out, &signature.to_bytes())?;
    println!("Signature: {}", out.display());
    Ok(())
}

fn verify(options: &Options) -> Outcome<()> {
    let signer = load(options)?;
    let context = options.need("context")?;
    let message = read(Path::new(options.need("message")?))?;
    let signature = PersonSignature::from_bytes(&read(Path::new(options.need("signature")?))?)
        .map_err(|error| error.to_string())?;
    let trusted = trust(options, &signer)?;
    let verified = trusted
        .verify(context.as_bytes(), &message, &signature)
        .map_err(|error| format!("bad signature: {error}"))?;
    println!("Good signature by a person, verified by the security key.");
    println!("  signer:  {}", hex(&signer.id()));
    match trusted.model() {
        Some(model) => println!(
            "  model:   {} (vouched for by the roots given)",
            hex(&model)
        ),
        None => println!("  model:   not attested; the user-verified flag is the key's own word"),
    }
    println!("  counter: {}", verified.counter);
    Ok(())
}

/// The signer, checked against `--roots` or `--unattested yes`.
fn trust(options: &Options, signer: &Signer) -> Outcome<enclaveme_fido::person::Trusted> {
    let mut policy = match (options.get("roots"), options.get("unattested")) {
        (Some(roots), None) => {
            Policy::trusting_pem(&read(Path::new(roots))?).map_err(|error| error.to_string())?
        }
        (None, Some("yes")) => Policy::unattested(),
        (None, Some(_)) => return Err("--unattested takes yes".to_owned()),
        (Some(_), Some(_)) => return Err("give --roots or --unattested, not both".to_owned()),
        (None, None) => return Err("--roots PEM is needed, or --unattested yes".to_owned()),
    };
    if let Some(model) = options.get("model") {
        policy = policy.only_models([unhex_exact::<16>(&model.replace('-', ""), "--model")?]);
    }
    signer
        .check(&policy, SystemTime::now())
        .map_err(|error| format!("the signer is not trusted: {error}"))
}

fn ml_dsa_public_key_len(algorithm: SigAlgorithm) -> usize {
    match algorithm {
        SigAlgorithm::MlDsa65 => 1952,
        _ => 2592,
    }
}

/// A comma-separated list; empty where not given.
fn list<'a>(options: &'a Options, name: &str) -> Vec<&'a str> {
    options
        .get(name)
        .map(|value| value.split(',').filter(|item| !item.is_empty()).collect())
        .unwrap_or_default()
}

fn unix(text: &str, what: &str) -> Outcome<SystemTime> {
    text.parse::<u64>()
        .map(|seconds| UNIX_EPOCH + Duration::from_secs(seconds))
        .map_err(|_| format!("{what} is Unix seconds, not {text}"))
}

/// The terms `mandate` is asked to sign, worked out before the key is
/// touched.
fn mandate_terms(options: &Options, now: SystemTime) -> Outcome<AgentTerms> {
    let public_key = read(Path::new(options.need("agent")?))?;
    let algorithm = SIGNATURES
        .into_iter()
        .find(|algorithm| ml_dsa_public_key_len(*algorithm) == public_key.len())
        .ok_or("the agent's public key is neither ML-DSA-87 nor ML-DSA-65")?;
    let from = match options.get("from") {
        Some(from) => unix(from, "--from")?,
        None => now,
    };
    let until = unix(options.need("until")?, "--until")?;
    let mut prompts = Vec::new();
    for path in list(options, "prompts") {
        prompts.push(agent::prompt_digest(&read(Path::new(path))?));
    }
    AgentTerms::for_public_key(algorithm, &public_key, options.need("name")?, from, until)
        .and_then(|terms| terms.models(list(options, "models")))
        .and_then(|terms| terms.contexts(list(options, "contexts").into_iter().map(str::as_bytes)))
        .map(|terms| terms.prompts(prompts))
        .and_then(|terms| match options.get("attestation") {
            None => Ok(terms),
            Some(path) => {
                let bytes = read(Path::new(path)).map_err(|_| Error::Rejected("unreadable"))?;
                let attestation = Attestation::from_bytes(&bytes)
                    .map_err(|_| Error::Rejected("the attestation file is not an attestation"))?;
                terms.attested(attestation)
            }
        })
        .map_err(|error| error.to_string())
}

fn agent_key(options: &Options) -> Outcome<()> {
    let algorithm = sig_algorithm(options.get("algorithm").unwrap_or("ml-dsa-87"))?;
    let out = PathBuf::from(options.need("out")?);
    let public = with_extension(&out, "pub");
    for path in [&out, &public] {
        if path.exists() {
            return Err(format!("{} exists already", path.display()));
        }
    }
    let key = AgentKey::generate(algorithm).map_err(|error| error.to_string())?;
    write_secret(&out, key.seed())?;
    write(&public, key.public_key())?;
    println!("Agent key (secret): {}", out.display());
    println!("Public key:         {}", public.display());
    Ok(())
}

#[cfg(unix)]
fn write_secret(path: &Path, bytes: &[u8]) -> Outcome<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|error| format!("could not write {}: {error}", path.display()))
}

#[cfg(not(unix))]
fn write_secret(path: &Path, bytes: &[u8]) -> Outcome<()> {
    write(path, bytes)
}

fn mandate(options: &Options) -> Outcome<()> {
    let signer = load(options)?;
    let out = PathBuf::from(options.need("out")?);
    let terms = mandate_terms(options, SystemTime::now())?;
    let seconds = |time: SystemTime| {
        time.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    };
    let any = |items: Vec<String>| {
        if items.is_empty() {
            "any".to_owned()
        } else {
            items.join(", ")
        }
    };
    eprintln!("Mandating the agent {}", terms.name());
    eprintln!(
        "  enclave:  {}",
        if terms.attestation().is_some() {
            "attestation of the key carried"
        } else {
            "none"
        }
    );
    eprintln!(
        "  key:      SHA-512 {}",
        hex(&Sha512::digest(terms.public_key())[..16])
    );
    eprintln!("  from:     Unix time {}", seconds(terms.not_before()));
    eprintln!("  until:    Unix time {}", seconds(terms.not_after()));
    eprintln!("  models:   {}", any(terms.allowed_models().to_vec()));
    eprintln!(
        "  prompts:  {}",
        any(terms
            .allowed_prompts()
            .iter()
            .map(|p| hex(&p[..16]))
            .collect())
    );
    eprintln!(
        "  contexts: {}",
        any(terms
            .allowed_contexts()
            .iter()
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect())
    );
    let mut key = security_key(options)?;
    let pin = ask_pin()?;
    let mandate =
        Mandate::issue(&signer, &mut key, &terms, &pin).map_err(|error| error.to_string())?;
    write(&out, &mandate.to_bytes())?;
    println!("Mandate:    {}", out.display());
    println!("Mandate id: {}", hex(&mandate.id()));
    Ok(())
}

fn load_mandate(options: &Options) -> Outcome<Mandate> {
    let path = Path::new(options.need("mandate")?);
    Mandate::from_bytes(&read(path)?).map_err(|error| format!("{}: {error}", path.display()))
}

fn agent_sign(options: &Options) -> Outcome<()> {
    let mandate = load_mandate(options)?;
    let seed: [u8; 32] = read(Path::new(options.need("agent")?))?
        .try_into()
        .map_err(|_| "the agent key file is not 32 bytes".to_owned())?;
    let key = AgentKey::from_seed(mandate.terms().algorithm(), &seed)
        .map_err(|error| error.to_string())?;
    let agent = Agent::new(key, mandate).map_err(|error| error.to_string())?;
    let context = options.need("context")?;
    let message = read(Path::new(options.need("message")?))?;
    let prompt = agent::prompt_digest(&read(Path::new(options.need("prompt")?))?);
    let claim = Claim::new(options.need("model")?, prompt).map_err(|error| error.to_string())?;
    let out = PathBuf::from(options.need("out")?);
    let signature = agent
        .sign(context.as_bytes(), &message, &claim, SystemTime::now())
        .map_err(|error| error.to_string())?;
    write(&out, &signature.to_bytes())?;
    println!("Signature: {}", out.display());
    Ok(())
}

fn agent_verify(options: &Options) -> Outcome<()> {
    let signer = load(options)?;
    let mandate = load_mandate(options)?;
    let context = options.need("context")?;
    let message = read(Path::new(options.need("message")?))?;
    let signature = AgentSignature::from_bytes(&read(Path::new(options.need("signature")?))?)
        .map_err(|error| error.to_string())?;
    let trusted = trust(options, &signer)?;
    let mut checked = mandate
        .check(&trusted)
        .map_err(|error| format!("the mandate is not the person's: {error}"))?;
    if let Some(measurement) = options.get("enclave-measurement") {
        let level = match options.get("enclave-level").unwrap_or("hardware") {
            "hardware" => Level::Hardware,
            "operator" => Level::Operator,
            other => {
                return Err(format!(
                    "--enclave-level is hardware or operator, not {other}"
                ));
            }
        };
        let policy = enclaveme_verify::Policy::at_least(level).measurement(&unhex(measurement)?);
        checked = checked
            .require_enclave(&policy)
            .map_err(|error| format!("the agent's key is not in the enclave asked for: {error}"))?;
    }
    let verified = checked
        .verify(context.as_bytes(), &message, &signature)
        .map_err(|error| format!("bad signature: {error}"))?;
    println!("Good signature by an agent, under a person's mandate.");
    println!("  agent:   {}", verified.agent);
    println!("  model:   {} (the agent's claim)", verified.model);
    println!(
        "  prompt:  SHA-512 {} (the agent's claim)",
        hex(&verified.prompt)
    );
    println!(
        "  time:    Unix time {} (the agent's claim)",
        verified
            .time
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    );
    println!("  person:  {}", hex(&verified.sponsor));
    match &verified.enclave {
        Some(measurement) => println!(
            "  enclave: the key is held by the code measured {} (the hardware's word)",
            hex(measurement)
        ),
        None => println!("  enclave: not checked; model and prompt are the key holder's word"),
    }
    Ok(())
}

/// What `approve` is asked to sign, worked out before the key is touched.
struct Asked {
    operation: Operation,
    subject: [u8; 64],
    terms: Terms,
}

fn asked(options: &Options) -> Outcome<Asked> {
    let operation = operation(options.get("operation").unwrap_or("sign"))?;
    let subject = match (operation, options.get("message"), options.get("subject")) {
        (Operation::Seal, None, None) => [0; 64],
        (Operation::Seal, ..) => {
            return Err("seal has no subject; give neither --message nor --subject".to_owned());
        }
        (Operation::DealAgain, Some(_), _) => {
            return Err("deal-again takes --subject, the receiving group's id".to_owned());
        }
        (_, Some(path), None) => Sha512::digest(read(Path::new(path))?).into(),
        (_, None, Some(subject)) => unhex_exact::<64>(subject, "--subject")?,
        (_, Some(_), Some(_)) => return Err("give --message or --subject, not both".to_owned()),
        (_, None, None) => return Err("--message or --subject is needed".to_owned()),
    };
    let id = unhex_exact::<16>(options.need("id")?, "--id")?;
    let mut terms = Terms::with_id(id);
    if let Some(until) = options.get("until") {
        let seconds: u64 = until
            .parse()
            .map_err(|_| format!("--until is Unix seconds, not {until}"))?;
        terms = terms
            .until(UNIX_EPOCH + Duration::from_secs(seconds))
            .map_err(|error| error.to_string())?;
    }
    if let Some(uses) = options.get("uses") {
        let uses: u32 = uses
            .parse()
            .map_err(|_| format!("--uses is a count, not {uses}"))?;
        terms = terms.uses(uses).map_err(|error| error.to_string())?;
    }
    Ok(Asked {
        operation,
        subject,
        terms,
    })
}

fn approve(options: &Options) -> Outcome<()> {
    let signer = load(options)?;
    let group = options.need("group")?;
    let name = options.need("key")?;
    let algorithm = key_algorithm(options.get("key-algorithm").unwrap_or("ml-dsa-87"))?;
    let out = PathBuf::from(options.need("out")?);
    let asked = asked(options)?;
    let statement = mpc::statement(
        group,
        name,
        algorithm,
        asked.operation,
        &asked.subject,
        &asked.terms,
    )
    .map_err(|error| error.to_string())?;

    eprintln!(
        "Approving {:?} with the key {name} ({}) of {group}",
        asked.operation,
        algorithm.name()
    );
    eprintln!("  subject: {}", hex(&asked.subject));
    match asked.terms.expires() {
        Some(time) => {
            let left = time.duration_since(SystemTime::now()).unwrap_or_default();
            eprintln!(
                "  until:   Unix time {} (in {} minutes)",
                time.duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                left.as_secs() / 60
            );
        }
        None => eprintln!("  until:   no expiry"),
    }
    match asked.terms.limit() {
        Some(uses) => eprintln!("  uses:    {uses}"),
        None => eprintln!("  uses:    no limit"),
    }

    let mut key = security_key(options)?;
    let pin = ask_pin()?;
    let approver = derive(&mut key, &signer, &pin)?;
    let signature = approver
        .sign(&statement)
        .map_err(|error| error.to_string())?;
    let approval =
        Approval::new(approver.approver(), &signature).map_err(|error| error.to_string())?;
    drop(approver);
    write(&out, &approval.to_bytes())?;
    println!("Approval: {}", out.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(arguments: &[&str]) -> Options {
        Options::parse(&arguments.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn algorithms_are_named_as_the_library_names_them() {
        assert_eq!(sig_algorithm("ML-DSA-87").unwrap(), SigAlgorithm::MlDsa87);
        assert!(sig_algorithm("ml-kem-768").is_err());
        assert_eq!(
            key_algorithm("p-384+ml-kem-1024").unwrap(),
            Algorithm::Kem(KemAlgorithm::HybridP384MlKem1024)
        );
        assert!(key_algorithm("rsa").unwrap_err().contains("ml-dsa-65"));
    }

    #[test]
    fn a_mandate_is_worked_out_before_the_key_is_touched() {
        let dir = std::env::temp_dir().join(format!("enclaveme-mandate-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let key = AgentKey::generate(SigAlgorithm::MlDsa65).unwrap();
        let public = dir.join("agent.pub");
        let prompt = dir.join("prompt.txt");
        fs::write(&public, key.public_key()).unwrap();
        fs::write(&prompt, b"Sign release commits.").unwrap();
        let (public, prompt) = (public.to_str().unwrap(), prompt.to_str().unwrap());
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);

        let terms = mandate_terms(
            &options(&[
                "--agent",
                public,
                "--name",
                "bot",
                "--until",
                "1800003600",
                "--models",
                "claude-opus-5-5,claude-sonnet-5-5",
                "--prompts",
                prompt,
                "--contexts",
                "git-commit",
            ]),
            now,
        )
        .unwrap();
        assert_eq!(terms.algorithm(), SigAlgorithm::MlDsa65);
        assert_eq!(terms.not_before(), now);
        assert_eq!(terms.allowed_models().len(), 2);
        assert_eq!(
            terms.allowed_prompts(),
            [agent::prompt_digest(b"Sign release commits.")]
        );
        assert_eq!(terms.allowed_contexts(), [b"git-commit".to_vec()]);

        let open = mandate_terms(
            &options(&["--agent", public, "--name", "bot", "--until", "1800003600"]),
            now,
        )
        .unwrap();
        assert!(open.allowed_models().is_empty() && open.allowed_contexts().is_empty());
        assert!(open.attestation().is_none());

        let attestation = dir.join("agent.attestation");
        let of_key = Attestation::of_signing_key(SigAlgorithm::MlDsa65, key.public_key(), b"n");
        fs::write(&attestation, of_key.to_bytes()).unwrap();
        let attestation = attestation.to_str().unwrap();
        let attested = mandate_terms(
            &options(&[
                "--agent",
                public,
                "--name",
                "bot",
                "--until",
                "1800003600",
                "--attestation",
                attestation,
            ]),
            now,
        )
        .unwrap();
        assert_eq!(attested.attestation(), Some(&of_key));
        for bad in [
            vec!["--agent", public, "--name", "bot"], // no end
            vec!["--agent", public, "--name", "bot", "--until", "1700000000"], // ends before now
            vec!["--agent", prompt, "--name", "bot", "--until", "1800003600"], // not a key
            vec!["--agent", public, "--until", "1800003600"], // no name
        ] {
            assert!(mandate_terms(&options(&bad), now).is_err(), "{bad:?}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn options_are_pairs() {
        assert!(Options::parse(&["--rp".to_owned()]).is_err());
        assert!(Options::parse(&["rp".to_owned(), "x".to_owned()]).is_err());
        assert!(Options::parse(&["--a", "1", "--a", "2"].map(String::from)).is_err());
        assert_eq!(options(&["--rp", "x"]).get("rp"), Some("x"));
    }

    #[test]
    fn what_is_asked_is_checked_before_the_key_is_touched() {
        let id = "00112233445566778899aabbccddeeff";
        let subject = "ab".repeat(64);
        let asked = asked(&options(&[
            "--id",
            id,
            "--subject",
            &subject,
            "--until",
            "1800000000",
            "--uses",
            "1",
        ]))
        .unwrap();
        assert_eq!(asked.operation, Operation::Sign);
        assert_eq!(asked.subject, [0xab; 64]);
        assert_eq!(asked.terms.limit(), Some(1));
        assert_eq!(asked.terms.id(), &unhex_exact::<16>(id, "").unwrap());

        let seal = super::asked(&options(&["--id", id, "--operation", "seal"])).unwrap();
        assert_eq!(seal.subject, [0; 64]);
        for bad in [
            vec!["--subject", &subject],                 // no id
            vec!["--id", "0011", "--subject", &subject], // short id
            vec!["--id", id],                            // no subject
            vec!["--id", id, "--subject", "abcd"],       // short subject
            vec!["--id", id, "--operation", "seal", "--subject", &subject],
            vec!["--id", id, "--operation", "deal-again", "--message", "m"],
            vec!["--id", id, "--subject", &subject, "--uses", "0"],
            vec!["--id", id, "--subject", &subject, "--until", "soon"],
            vec!["--id", id, "--subject", &subject, "--operation", "burn"],
        ] {
            assert!(super::asked(&options(&bad)).is_err(), "{bad:?}");
        }
    }
}
