//! `enclaveme-passkey`: signing as a person with a security key over USB.
//!
//! ```text
//! enclaveme-passkey register --rp ID --out FILE
//! enclaveme-passkey sign --signer FILE --context TEXT --message FILE --out FILE
//! enclaveme-passkey verify --signer FILE --context TEXT --message FILE
//!     --signature FILE (--roots PEM | --unattested)
//! ```
//!
//! Run with no arguments for the full usage.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use enclaveme_core::{SigAlgorithm, passkey};
use enclaveme_fido::person::{PersonSignature, Policy, Signer};
use enclaveme_fido::{SecurityKey, Waiting};
use sha2::{Digest, Sha512};

const USAGE: &str = "\
enclaveme-passkey: sign as a person with a security key

Commands:
  devices
      Lists the security keys plugged in.

  register --rp ID --out FILE [--name NAME] [--algorithm ml-dsa-87|ml-dsa-65]
      Makes you a signer on the security key, for the relying party ID (any
      name you choose). Writes FILE, which holds the credential, its
      attestation and your ML-DSA public key, for you and for whoever checks
      your signatures; it is not secret. Also writes FILE.pub, the bare
      ML-DSA public key. Asks for the PIN and three touches.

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
        .ok_or_else(|| format!("signing keys are ml-dsa-87 or ml-dsa-65, not {name}"))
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
    passkey::prf_input(name.as_bytes()).map_err(|error| error.to_string())?;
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
    println!("Public key:   {}", public.display());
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
    println!("Public key: {}", out.display());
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
    let trusted = signer
        .check(&policy, SystemTime::now())
        .map_err(|error| format!("the signer is not trusted: {error}"))?;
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
    }

    #[test]
    fn options_are_pairs() {
        assert!(Options::parse(&["--rp".to_owned()]).is_err());
        assert!(Options::parse(&["rp".to_owned(), "x".to_owned()]).is_err());
        assert!(Options::parse(&["--a", "1", "--a", "2"].map(String::from)).is_err());
        assert_eq!(options(&["--rp", "x"]).get("rp"), Some("x"));
    }
}
