# Test data

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

- `snp/attestation.bin`, `snp/vcek.der`: a genuine SEV-SNP attestation report
  from an AMD Milan machine and the AMD-issued certificate of the chip key that
  signed it. From the test data of
  [google/go-sev-guest](https://github.com/google/go-sev-guest)
  (`verify/testdata/attestation.bin` and `vcek.testcer`), Apache-2.0. The VM
  was launched with debugging enabled.
- `tdx/quote.bin`: a genuine TDX quote from an Intel Sapphire Rapids machine,
  with Intel's certificates for the platform's key inside it. From the test data
  of [google/go-tdx-guest](https://github.com/google/go-tdx-guest)
  (`testing/testdata/tdx_prod_quote_SPR_E4.dat`), Apache-2.0.
- `nitro/attestation.bin`: a genuine attestation document from a Nitro enclave
  on AWS, made on 18 September 2023, with AWS's certificates inside it. From
  the test data of
  [evervault/attestation-doc-validation](https://github.com/evervault/attestation-doc-validation)
  (`test-data/valid-attestation-doc-base64`, decoded from base64), Apache-2.0.
  The enclave was started in debug mode.
- `synthetic/`: stand-ins for AMD's certificate chain and, in `synthetic/tdx/`
  and `synthetic/nitro/`, for Intel's and AWS's, made for these tests so that
  they can sign evidence of their own. The roots' and the intermediates' private keys were discarded. Each
  signer's private key is the digest of a label in the test source. Nothing
  outside the tests trusts these roots.
