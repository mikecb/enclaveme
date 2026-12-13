//! Command-line options: `--name value`, `--switch`, and plain values.

use std::path::PathBuf;

pub struct Args {
    rest: Vec<String>,
}

impl Args {
    pub fn new(rest: Vec<String>) -> Self {
        Args { rest }
    }

    /// The value of `--name`, removed from the arguments.
    pub fn value(&mut self, name: &str) -> Result<Option<String>, String> {
        let flag = format!("--{name}");
        let Some(at) = self.rest.iter().position(|a| *a == flag) else {
            return Ok(None);
        };
        if at + 1 >= self.rest.len() {
            return Err(format!("{flag} needs a value"));
        }
        let value = self.rest.remove(at + 1);
        self.rest.remove(at);
        Ok(Some(value))
    }

    /// Every value of `--name`, which may be given more than once.
    pub fn values(&mut self, name: &str) -> Result<Vec<String>, String> {
        let mut all = Vec::new();
        while let Some(value) = self.value(name)? {
            all.push(value);
        }
        Ok(all)
    }

    pub fn required(&mut self, name: &str) -> Result<String, String> {
        self.value(name)?
            .ok_or_else(|| format!("--{name} is required"))
    }

    pub fn path(&mut self, name: &str, default: &str) -> Result<PathBuf, String> {
        Ok(PathBuf::from(
            self.value(name)?.unwrap_or_else(|| default.to_owned()),
        ))
    }

    /// Whether `--name` was given, removed from the arguments.
    pub fn switch(&mut self, name: &str) -> bool {
        let flag = format!("--{name}");
        let before = self.rest.len();
        self.rest.retain(|a| *a != flag);
        self.rest.len() != before
    }

    /// What is left, which must not be options.
    pub fn finish(self) -> Result<Vec<String>, String> {
        if let Some(unknown) = self.rest.iter().find(|a| a.starts_with("--")) {
            return Err(format!("unknown option {unknown}"));
        }
        Ok(self.rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Args {
        Args::new(list.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn options_are_taken_out() {
        let mut a = args(&["--cert", "a", "x", "--tamper", "--cert", "b", "--out", "d"]);
        assert_eq!(a.values("cert").unwrap(), ["a", "b"]);
        assert!(a.switch("tamper"));
        assert!(!a.switch("tamper"));
        assert_eq!(a.path("out", "o").unwrap(), PathBuf::from("d"));
        assert_eq!(a.path("state", "s").unwrap(), PathBuf::from("s"));
        assert_eq!(a.finish().unwrap(), ["x"]);
    }

    #[test]
    fn mistakes_are_reported() {
        assert!(args(&["--out"]).value("out").is_err());
        assert!(args(&["--what"]).finish().is_err());
        assert!(args(&[]).required("nonce").is_err());
    }
}
