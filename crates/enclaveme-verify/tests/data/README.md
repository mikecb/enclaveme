# Test data

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

- `snp/attestation.bin`, `snp/vcek.der`: a genuine SEV-SNP attestation report
  from an AMD Milan machine and the AMD-issued certificate of the chip key that
  signed it. From the test data of
  [google/go-sev-guest](https://github.com/google/go-sev-guest)
  (`verify/testdata/attestation.bin` and `vcek.testcer`), Apache-2.0. The VM
  was launched with debugging enabled.
- `synthetic/`: a stand-in for AMD's certificate chain, made with OpenSSL for
  these tests, so that they can sign reports of their own. The root's and the
  intermediate's private keys were discarded. The signer's private key is the
  SHA-384 digest of a label in the test source. Nothing outside the tests
  trusts this root.
