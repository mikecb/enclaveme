# enclaveme-mpc specification

**EXPERIMENT. Nothing here has been audited or reviewed.** Section 1.10 says
exactly what has and has not been checked.

Each protocol in `enclaveme-mpc` is written down here before it is
implemented. So far there are thirteen:

1. Splitting a secret into shares that can be checked.
2. A party releasing its share to an enclave that proves what it is.
3. An encrypted, authenticated channel between two programs: a fixed
   profile of TLS 1.3.
4. Release (2) carried over a channel (3).
5. Groups of parties, getting each party its share, and their acceptances.
6. A key held by a group: made, used and removed by a combiner.
7. An identity key vouched for by the evidence of the enclave that holds
   it, by either end of a channel.
8. Dealing a key again: refresh, and reshare to another group.
9. Saying what a share is wanted for, so that a party can approve each
   use and hold to its role.
10. Backups: a second set of shares, held by parties that are needed only
    when it is made and when it is used.
11. State that cannot be put back: the parties remember which version of
    an enclave's state is the latest.
12. Rebuilding the combiner's records from what the parties hold, after
    they were lost or put back.
13. Signed approvals: a ready-made check (9.4) that gives a share only
    for a use that enough named people signed, until a time and for a
    number of uses they set.

## 1. Verifiable secret sharing, version 1

### 1.1 What it does

A **dealer** splits a 32-byte secret into *n* **shares**, one per party, and
publishes a **dealing**: a public record that every share can be checked
against.

- Any *t* shares give the secret back. Fewer than *t* say nothing about it.
- A party can check its own share against the dealing, alone, without
  talking to anyone and without learning anything about the other shares.
- Every share that passes the check lies on one polynomial that the dealing
  fixes. So any *t* shares that pass give the *same* secret, whoever picks
  them, and a share that was changed, or that belongs to another dealing,
  fails and is attributed to its party.

It uses a hash function and arithmetic in a prime field, and nothing else.
Nothing about the secret is published in a form that rests on elliptic
curves or factoring, which is why Feldman's and Pedersen's schemes are not
used (DESIGN.md, decision 53).

### 1.2 Notation

- *q* is the prime
  `ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973`
  (hexadecimal, 384 bits). **F** is the integers modulo *q*. This happens to
  be the order of the NIST P-384 group, chosen only because a constant-time
  implementation of the field is already a dependency. No curve point is
  ever computed, and nothing relies on discrete logarithms.
- A field element is written as 48 bytes, big-endian, and must be below *q*.
  A reader rejects anything else.
- H is SHA-512. ‖ joins byte strings. Labels in quotes are ASCII, with no
  terminator.
- *t* is the threshold and *n* the number of parties, with
  2 ≤ *t* ≤ *n* ≤ 255. Parties are numbered 1 to *n*; party *i*'s share is
  the polynomial's value at *x* = *i*.
- `context` is 0 to 255 bytes chosen by the application to say what the
  secret is for (a group and a key name, say). It is public.
- `header` = `01` ‖ *t* ‖ *n* ‖ len(`context`) ‖ `context`, where the first
  byte is the version of this scheme and each of the next three is one byte.
- "A random field element" is 48 bytes from the system's random source,
  read as a big-endian integer and reduced modulo *q*. (*q* is so close to
  2^384 that the result is within 2^-190 of uniform.)

### 1.3 Dealing

Given a 32-byte `secret`, *t*, *n* and `context`:

1. Let a_0 be `secret` read as a big-endian integer, and a_1 … a_(t−1)
   random field elements. *f*(x) = a_0 + a_1·x + … + a_(t−1)·x^(t−1).
2. Let b_0 … b_(t−1) be random field elements.
   *r*(x) = b_0 + b_1·x + … + b_(t−1)·x^(t−1). This is the **mask**.
3. For each party *i* from 1 to *n*: let s_i = *f*(i), m_i = *r*(i), and
   let salt_i be 32 random bytes. The party's **commitment** is

   c_i = H("enclaveme/v1/sharing/commit" ‖ `header` ‖ *i* ‖ s_i ‖ m_i ‖ salt_i)

   with *i* as one byte.
4. The **challenge** is

   d = the first 48 bytes of
   H("enclaveme/v1/sharing/challenge" ‖ `header` ‖ c_1 ‖ … ‖ c_n),
   read as a big-endian integer and reduced modulo *q*.
5. The **response** is the polynomial *z* = *r* + d·*f*, that is
   z_k = b_k + d·a_k for k from 0 to *t* − 1.

The dealing is `header`, the commitments and the response. Party *i*'s share
is (*i*, s_i, salt_i). The dealer gives each party its share over a private
channel, gives everyone the dealing, and then forgets *f*, *r*, the shares
and the salts.

### 1.4 Checking a share

Given a dealing and a share (*i*, s, salt):

1. Fail unless 1 ≤ *i* ≤ *n*.
2. Compute d from the dealing as in step 4 above.
3. Compute m = *z*(i) − d·s.
4. Pass if and only if
   H("enclaveme/v1/sharing/commit" ‖ `header` ‖ *i* ‖ s ‖ m ‖ salt) = c_i.

### 1.5 Combining

Given a dealing and shares from at least *t* different parties:

1. Check every share as in 1.4. Stop at the first that fails and name its
   party.
2. Take *t* of them, with party numbers x_1 … x_t, and interpolate at zero:
   a_0 = Σ_i s_i · Π_(j≠i) x_j / (x_j − x_i).
3. Fail if a_0 ≥ 2^256. Otherwise the secret is a_0 as 32 big-endian bytes.

Which *t* are taken does not matter (1.8). Step 3 can fail only if the
dealer shared a value that is not a 32-byte secret; every quorum then gets
the same failure.

### 1.6 Encodings

A dealing, 4 + len(`context`) + 64·*n* + 48·*t* bytes:

| Field | Bytes |
|---|---|
| version, `01` | 1 |
| *t* | 1 |
| *n* | 1 |
| length of `context` | 1 |
| `context` | 0 to 255 |
| c_1 … c_n | 64 each |
| z_0 … z_(t−1) | 48 each |

A share, 82 bytes. It is secret.

| Field | Bytes |
|---|---|
| version, `01` | 1 |
| *i* | 1 |
| s_i | 48 |
| salt_i | 32 |

A reader rejects a wrong version, *t* or *n* out of range, a field element
that is not below *q*, and any input that is shorter or longer than its
fields say. The response always has exactly *t* coefficients, so its degree
cannot be too high; this is part of what makes the check sound.

The **dealing id** is H("enclaveme/v1/sharing/id" ‖ the encoded dealing).
It names one dealing in messages and records.

### 1.7 Rules for using it

- **Everyone accepts, or the dealing is redone.** A dealing comes into use
  only when all *n* parties have checked their shares against the same
  dealing id and said so. If any party's check fails or a party is silent,
  the dealer deals again from the start, with fresh randomness. There is no
  complaint round and no argument about who was at fault. Without this
  rule a dealer could give one party a useless share, or show different
  parties different dealings; the secret would still be fixed, but fewer
  parties than expected could take part in recovering it.
- **The combiner checks every share it is given** (1.5), so a wrong share
  never reaches the interpolation and its party is named.
- **Salts are secret and never reused.** A party's commitment hides its
  share only because nobody else knows the salt. For a secret that can be
  guessed, the salts are all that stops a guess being tested against the
  commitments.
- **The dealer sees the secret.** The dealer is either the secret's owner or
  an attested enclave. This scheme checks the dealer's consistency, not its
  discretion.
- **A new dealing of the same secret must use a new polynomial and a new
  mask.** Two dealings with the same mask and different challenges would
  give the secret away.

### 1.8 Why it holds

This is the argument the design rests on. It treats H as a random function.

**A dealing fixes one polynomial.** A commitment is a hash, so the dealer
knows at most one (s_i, m_i, salt_i) behind each c_i, and knows it before
the challenge d exists, because d is a hash of all the commitments. Take
every party whose committed values would pass the check, and call that set
S. Let *s*(x) and *m*(x) be the polynomials of degree below |S| through the
committed s_i and m_i. Passing the check means m_i + d·s_i = *z*(i) for
every *i* in S, so *m* + d·*s* and *z* agree at |S| points and both have
degree below |S|; they are the same polynomial. But *z* has degree below
*t*, since it is sent as *t* coefficients. If *s* had a non-zero coefficient
s_k at some power k ≥ *t*, the same coefficient of *m* + d·*s* would have to
be zero: m_k + d·s_k = 0. Both m_k and s_k were fixed before d was known, so
this holds for exactly one value of d out of about 2^384. A dealer who can
try 2^128 sets of commitments still succeeds with probability about 2^-256.
So, except with that probability, the shares that pass all lie on one
polynomial of degree below *t*, and any *t* of them interpolate to the same
a_0.

A share that was altered after dealing fails, because finding different
values with the same hash is finding a collision.

**Fewer than *t* shares say nothing.** Someone holding *t* − 1 shares and
the dealing knows *f* and *r* at *t* − 1 points each. Each polynomial has
*t* coefficients, so each still has one unknown: for *f* it is the secret,
and for *r* it is, say, b_0, which is uniformly random and independent of
everything else. The response *z* = *r* + d·*f* adds one new fact,
z_0 = b_0 + d·a_0, and b_0 hides a_0 in it completely. So the shares and the
response together are distributed the same way whatever the secret is; this
part does not depend on any computational assumption. What is left is the
other parties' commitments. Each is a hash of values that include a 32-byte
salt nobody else has, so it can be tested against a guess only by also
guessing the salt.

**Against a quantum computer.** Every step above uses only the hash
function: that collisions and preimages cannot be found, and that its
output cannot be predicted. SHA-512 keeps a wide margin on all three (the
best known quantum collision search on a 512-bit hash takes about 2^170
operations, and finding a 32-byte salt takes about 2^128). The field
arithmetic involves no hardness assumption at all. What is *not* given here
is a formal proof in the quantum random-oracle model; 1.10 says what the
paper offers on that.

### 1.9 What it does not give

- **No guarantee that the dealing can be completed.** A party can refuse to
  accept a good dealing, and the rule in 1.7 then stops it coming into use.
  The remedy is to deal again without that party.
- **No proof at dealing time that the secret is a valid 32-byte value**, or
  that it is the secret the dealer claims (the seed of a particular public
  key, say). The first is caught when combining (1.5, step 3). The second is
  for the application: a key seed can be checked against its public key
  after combining.
- **No protection for the secret while the dealer or the combiner holds
  it.** That is what the attested enclave around each of them is for.
- **No refresh or reshare of its own.** Both are done by dealing the
  secret again (section 8).

### 1.10 Where it comes from, and what has been checked

The construction is published work. It is the scheme **Π_LA** of Karim
Baghery, *Π: A Unified Framework for Computational Verifiable Secret
Sharing* (IACR ePrint 2023/1669, version of 26 February 2025), in the form
that adds a random value to each commitment: Figure 2 of the paper with the
changes of Figure 5. The paper presents it as a stronger version of the
simple scheme of Gennaro, Rabin and Rabin (*Simplified VSS and fast-track
multiparty computations*, PODC 1998) and as an improvement on Atapoor,
Baghery, Cozzo and Pedersen, *VSS from Distributed ZK Proofs and
Applications* (Asiacrypt 2023, ePrint 2023/992).

This section has been **compared with the paper line by line**. The core is
the same:

| | Paper (Figures 2 and 5) | Here |
|---|---|---|
| Polynomials | *f* with *f*(0) the secret, and a random *r* of the same degree | the same (1.3, steps 1 and 2) |
| Commitments | c_i = H(f_i, r_i, γ_i) | the same, with a label, `header` and *i* hashed in front |
| Challenge | d = H(c_1, …, c_n) | the same, with a label and `header` hashed in front |
| Response | *z* = *r* + d·*f*, published with the commitments | the same |
| Share check | *z* has the right degree, and c_i = H(f_i, *z*(i) − d·f_i, γ_i) | the same; the degree is fixed by the encoding (1.6) |
| Reconstruction | each share is checked the same way, then enough of them are interpolated | the same (1.5) |

The paper counts differently: its *t* is the polynomial's degree, so *t* + 1
shares are needed. Here *t* is the number of shares needed and the degree is
*t* − 1.

The differences:

1. **No complaint round, and no honest-majority requirement.** The paper
   works with *n* ≥ 2*t* + 1 in its numbering (more than half the parties
   honest) and lets a party that rejects its share complain in public; the
   dealer then publishes that share, and is disqualified if too many
   complain. That gives a guarantee this section does not: that the honest
   parties can always finish. Here any 2 ≤ *t* ≤ *n* is allowed and a
   dealing that anyone rejects is thrown away (1.7). What is kept is that
   the dealing fixes one secret; what is given up is the promise that a
   dealing completes, as 1.9 says. The paper's theorem is stated for its
   setting, so for ours the argument is the one in 1.8, which does not
   count honest parties.
2. **More is hashed.** The label, the version, *t*, *n*, the context and
   the party's number go into the hashes. These are additions; they tie a
   commitment to one dealing and one party and take nothing away.
3. **Shares go to a combiner, not to everyone.** The paper has parties
   publish their shares to reconstruct. Here they are released to one
   attested enclave (section 2), which runs the paper's check.
4. **A range check on the result** (1.5, step 3), because a secret here is
   32 bytes and not any field element.
5. **Parameters.** The paper allows a ring or a field and says a field of
   cryptographic size needs one round, with an error below 2^-λ; its
   measurements use a 256-bit field and SHA-256. Here the field has 384
   bits and the hash is SHA-512.

What the papers prove, and what they leave:

- The Π paper's Theorem 3.1 shows, in the random-oracle model with a hiding
  and binding commitment, that reconstruction gives one secret and that
  fewer than the threshold learn nothing. The argument in 1.8 reaches the
  same two conclusions by a slightly different route and is ours.
- For a quantum attacker, the Π paper requires the commitment hash to be
  quantum-secure and the challenge hash to be a quantum random oracle, and
  says its proof "can be adapted" along the lines of the 2023 paper's. It
  does not write that proof out.
- The 2023 paper does prove security in the quantum random-oracle model
  (its Theorem 1 and Lemmas 2 and 3), and that proof has been read. It is
  for that paper's own scheme, which commits to each share and to each mask
  value **separately**; Π_LA, and so this section, commits to both in
  **one** hash. The proof needs the commitment to be *collapsing* (a
  property a random oracle has, and which SHA-512 is assumed to have) and
  hiding against a quantum attacker, with a random value of λ bits and an
  output of 2λ bits; the 32-byte salt and 64-byte commitment here are that
  shape for λ = 256.
- That proof takes its method from Beullens, Disson, Pedersen and
  Vercauteren, *CSI-RAShi: Distributed Key Generation for CSIDH* (PQCrypto
  2021, ePrint 2020/1323), appendix A, which has also been read. The
  method is to show three things about the underlying three-move protocol
  and then apply a general theorem about deriving challenges by hashing
  (Don, Fehr, Majenz and Schaffner, CRYPTO 2019): the challenge space is
  large; two accepting answers to different challenges give either the
  polynomial or a collision; and, because the commitment is collapsing and
  enough evaluations fix a polynomial, an accepting answer is in effect
  unique. Hiding is argued separately, from a result of Unruh (Asiacrypt
  2017). Those general results are used as cited and have not been read.
- Its soundness statement is for any set of more than (its) *t* parties
  whose checks pass, whatever *n* is. Honest majority enters only so that
  such a set of honest parties is sure to exist. That is the same split as
  in difference 1: uniqueness does not need an honest majority, completing
  does.

So the gap that remains is narrow and specific: **nobody has written out
the quantum random-oracle proof for the one-commitment form used here**; the
Π paper asserts it follows from the two-commitment proof. Our reading is
that it does: each of the three properties above holds for the
one-commitment form by the same argument (the second is the Π paper's own
uniqueness argument, and the third uses only that the commitment is
collapsing and that *t* evaluations fix the response). That is an
assessment, not a proof. It, the additions listed above, and the argument
in 1.8 are in scope for the external review.

`reference/sharing_v1.py` is a second implementation of this section,
written from this text and independent of the Rust code. The test vector in
1.12 comes from it, and the Rust tests must reproduce it byte for byte. The
paper points to its author's own prototype and to a Rust implementation by
Dock Network; this code has not been compared with either, and with
different hashing and encodings would not produce the same bytes.

### 1.11 Versions and moving to another scheme

The first byte of every dealing and every share is the scheme's version. A
reader refuses a version it does not know. A change to anything in this
section, or a different scheme altogether, gets a new version number and a
new section here.

Moving a secret from one version to another is a **reshare**: a quorum
releases its shares to an attested enclave, which combines them and deals
again under the new version, and the parties replace their old shares once
everyone has accepted the new dealing (1.7). The same step changes *t*, *n*
or the set of parties. Section 8 specifies it for this version; there is no
second version to move to yet.

### 1.12 Test vector

All random values come from one byte stream, so that two implementations
can be compared: block *k* (from 0) of the stream is
H("enclaveme/v1/sharing/test" ‖ *k* as 8 big-endian bytes), and values are
taken from it in this order: a_1 … a_(t−1), then b_0 … b_(t−1), then
salt_1 … salt_n (48 bytes for each field element, reduced modulo *q*; 32 for
each salt). **This stream is for tests only.**

Inputs: *t* = 2, *n* = 3, `context` = "test vector" (ASCII),
`secret` = `000102…1f` (the bytes 0 to 31).

Dealing:

```
0102030b7465737420766563746f7248404a35dbdcd24019777948c1bb2d8133
56d58edf18b08f719796cbf549017020c400a387ded8f82d7ddf648f6634d463
45d038e1b04ba8542991976c6b06047bf6efde0b2c13c17dccd4b13c3eb6fa5a
436a949b5e46811a39ba421c2a0a597abaae114d312e79569755ba54db8a59fb
5c21331d524cdab7311163e7fd3148d86a5a48b3568b8222ee945085713eb229
da4d96fbaad81d75ee92d732ee77e27ff0904e194fe23c36c5e62706c16229b1
2edf2d7cd4f628f2135a2b52c99d4416e9d690ea53aa05d81ae2831c993a29f1
fb391377343053cc286da59b6bf4872423e031f9f3470245f964165a125991d5
2048f8842eec0324b8f45513bd06d93811a08c48709992c3bb0905845e802815
56713e2b238983f4221bed95e467fd
```

Share 1:

```
0101c275be162a4876af7a234c2933451220ea10d37fcf24c5ed76423ac5e6fc
3051a1f858a84cd3dd3e76733b1226b0cb02a8bdd0d94834fc98d53850e0a1f2
e50040e11da0431782f2df05f343065e0b5e
```

Share 2:

```
010284eb7c2c5490ed5ef4469852668a2441d420a4fc9a4485d41d181dfecdb4
24b4dbc5918b3ce1fceae7e1429e647f4e72b37d4d35d750910ae81cf29f5680
b89bb694df941b7b802ed98ef84c7337992b
```

Share 3:

```
010347613a427ed9640e6e69e47b99cf3662be307679656445bac3ee0137b46c
19181592ca6e2cf01c97594f4a2aa24dd1e2a7adb4b141d92524a395cd518102
646ea3ed2ab0392e0f64a640b558e3279b02
```

Dealing id:

```
0a1202198ef1de334330e54de714ac902ae9ce28e5b2ba35ff295df8abd24ef7
beae4d7e3a73f387193080d9bd0861559ef0b028536558822389c332140e5c8a
```

## 2. Releasing a share to an attested enclave, version 1

### 2.1 What it does

A **party** holds one share of a dealing (section 1). An **enclave** wants
the secret. The party gives up its share only if the enclave shows, with
evidence from its hardware, that it is the kind of place and is running the
code that the party's policy accepts, and only if the application's own
check approves the request. The share travels encrypted to a key that the
same evidence vouches for, so only that enclave can read it.

When the enclave has shares from *t* parties it combines them (1.5).

The messages need no secure channel. They can cross any transport, and
whoever carries them can read the request but cannot change it, cannot
read the share, and cannot use what it saw to ask again.

### 2.2 Notation

- H, ‖ and labels are as in 1.2. Lengths written as "2 bytes" are
  big-endian.
- An **attestation** is `enclaveme-core`'s `Attestation`, in its own
  encoding. An attestation **of a KEM key** is the one `enclaveme` makes
  for a public key the enclave holds the private half of: its label is
  `enclaveme/v1/kem-key`, its input the key's algorithm, its output the
  public key, and it carries a nonce that the caller chooses. In a TEE it
  carries the hardware's evidence over all four.
- A **sealed blob** is `enclaveme-core`'s envelope: AES-256-GCM under a key
  derived from a 32-byte key and a fresh salt with HKDF-SHA-512.
- The KEMs are those of `enclaveme-core`, named by their 2-byte ids. All
  are post-quantum or hybrid.

### 2.3 The exchange

**1. Challenge.** The enclave asks the party for a challenge. The party
answers with 32 random bytes and remembers them.

**2. Request.** The enclave decides on a `payload`: 0 to 65535 bytes that
say, in the application's own terms, what is being asked and on what
authority. It computes the **binding**

binding = H("enclaveme/v1/release/request" ‖ challenge ‖ dealing id ‖ `payload`)

and makes an attestation of a KEM key of its own with the binding as the
nonce. The request is:

| Field | Bytes |
|---|---|
| version, `01` | 1 |
| challenge | 32 |
| dealing id (1.6) | 64 |
| KEM algorithm id | 2 |
| length of the public key | 2 |
| public key | as given |
| length of `payload` | 2 |
| `payload` | as given |
| attestation | the rest |

**3. The party decides.** It refuses unless every one of these holds, in
this order:

1. The request is well formed and of this version.
2. The challenge is one this party gave out, has not been named in a
   request before, and is not too old. From here on it counts as used,
   whatever happens next.
3. The dealing id is the id of the dealing the party holds a share of.
4. The attestation passes verification (`enclaveme-verify`) against the
   party's policy, with the policy's nonce set to the binding that the
   party computes for itself from the request's fields. The policy says how
   well protected the enclave must be and which code measurements are
   accepted.
5. The verified attestation is of exactly the KEM key in the request.
6. The application's check, if the party has one, approves. It is given
   what the evidence showed and the `payload`.

**4. Response.** The party encapsulates to the public key, giving a KEM
ciphertext and a 32-byte shared secret, and seals its encoded share (1.6)
into a sealed blob under the shared secret, with the binding as associated
data. The response is:

| Field | Bytes |
|---|---|
| version, `01` | 1 |
| length of the KEM ciphertext | 2 |
| KEM ciphertext | as given |
| sealed blob | the rest |

**5. The enclave opens it.** It decapsulates, opens the blob with the
binding it computed in step 2, reads the share, and checks it against the
dealing (1.4). A share that fails is discarded.

### 2.4 Rules for using it

- **The enclave must have the right dealing from somewhere it trusts**:
  built into its measured image, or given by whoever it already trusts. A
  party's share is accepted because it passes the check against that
  dealing, not because of who sent it. An enclave that is handed a false
  dealing can be handed false shares to match, and would then hold a secret
  its attacker chose.
- **The party's policy must name the code it accepts** and a level above
  none. A policy that accepts any measurement, or no evidence, releases the
  share to anyone.
- **A challenge is good for one request.** The party keeps a bounded number
  of challenges for a bounded time, and forgets the oldest first.
- **The `payload` is not secret.** It is authenticated, not encrypted. An
  application with a secret to put in it encrypts that itself.

### 2.5 Why it holds

**Only the attested enclave can read the share.** The share is sealed under
a secret encapsulated to a public key. The party verified evidence, signed
by the hardware, that an enclave of an accepted measurement holds that key
(step 3, checks 4 and 5). Reading the share needs the private key, which is
in that enclave's memory.

**What the party approved is what was asked.** The binding covers the
challenge, the dealing and the payload, and the binding is the nonce inside
the hardware's evidence. Someone carrying the request who changes the
payload, the dealing id or the key changes what the evidence must say, and
cannot make the hardware say it. So the application's check sees the
payload the enclave's own code chose.

**A request cannot be replayed.** The challenge is the party's, is fresh,
and is accepted once. An old request names a challenge that is gone. The
evidence was made after the party chose the challenge, so it describes an
enclave that existed then.

**A response cannot be moved to another request.** The blob's associated
data is the binding, so it opens only for the request it answers.

**A wrong share is caught.** The enclave checks every share against the
dealing, so a party, or someone in between, that sends anything but the
party's real share is found out, and the result of combining does not
depend on which parties answered (1.8).

### 2.6 What it does not give

- **It is only as strong as attestation.** Today the hardware makers sign
  evidence with classical signatures. An attacker with a quantum computer
  who can forge a maker's signature can pose as an enclave *while the
  attack runs*. Recording messages now and breaking them later gains
  nothing, because the share is encrypted with a post-quantum KEM.
- **It does not hide who asks for what.** Requests and their payloads are
  readable in transit.
- **It does not authenticate the party to the enclave**, because it does
  not need to (2.4). An enclave that wants to know *which* parties
  answered, for a record say, uses a channel (section 4).
- **It does not deliver shares to parties in the first place**, collect
  their acceptances (1.7), or carry messages. Those are sections 3 to 5.
- **It evaluates no policy beyond the evidence.** Everything about who may
  ask for what is the application's check.

## 3. Channel, version 1

### 3.1 What it does

A **channel** carries messages between two programs over any connection
that delivers bytes in order, such as TCP. Nobody else can read the
messages, change them, replay them, reorder them or drop any without
being noticed, and that stays true against an attacker who records the
traffic now and has a quantum computer later.

The program that opens the connection is the **initiator**; the other is
the **responder**. The responder always proves who it is. The initiator
proves who it is if it has an identity, and otherwise stays anonymous.

A channel is TLS 1.3 (RFC 8446) with every choice fixed in advance and
the parties' identity keys used directly, without certificates. This
section says which choices; it defines no cryptography of its own.

### 3.2 Notation

- Lengths written as "4 bytes" are big-endian.
- An **identity key** is an ML-DSA-87 key pair (FIPS 204). Its public key
  is 2592 bytes and a signature is 4627 bytes.
- On the wire an identity public key is a SubjectPublicKeyInfo: the 22
  bytes `30820a32300b060960864801650304031303820a2100`, which name the
  algorithm id-ml-dsa-87, followed by the 2592 bytes of the key.

### 3.3 The TLS profile

The responder is the TLS server and the initiator is the TLS client. Both
sides offer and accept exactly this, and nothing else:

| | |
|---|---|
| Version | TLS 1.3 only |
| Key exchange | `X25519MLKEM768` (RFC 10024): X25519 and ML-KEM-768 together |
| Cipher suite | `TLS_AES_256_GCM_SHA384` |
| Signatures | `mldsa87`, code point `0906` (draft-ietf-tls-mldsa), made with an empty context string |
| Certificates | none: raw public keys (RFC 7250) in both directions, each an identity key as in 3.2 |
| Application protocol (ALPN) | `enclaveme/1` |
| Server name | not sent |
| Resumption, session tickets, early data | not used |

**The initiator must already know the responder's identity public key.**
It accepts the server's key only if it is byte for byte the key it
expects, and then requires the TLS signature to verify under it. Nothing
else about the key is examined: there are no names, dates or issuers.

**The responder asks for the initiator's key but does not require one.**
An initiator with an identity presents its key and signs, as a TLS
client. The responder accepts any well-formed identity key whose
signature verifies, and learns from it which key the initiator holds;
whether that key is welcome is for the responder's application to decide.
An initiator without an identity presents nothing.

The channel is open when the TLS handshake has completed on both sides.

### 3.4 Messages

Inside the TLS connection, each message in either direction is sent as:

| Field | Bytes |
|---|---|
| length of the message | 4 |
| message | as given |

- A message is at most 2<sup>20</sup> bytes. A longer length is an error.
- A side that has finished sends TLS's closing alert (`close_notify`). A
  channel that ends with that alert, between two messages, has ended. A
  connection that ends in any other way or place is an error.
- After any error the channel is not used again.

### 3.5 Rules for using it

- **The initiator must have the responder's identity key from somewhere it
  trusts**: a group (section 5), or its own measured image.
- **The responder decides what an initiator may do** from the identity key
  it proved, or from the fact that it proved none.
- **An identity key signs nothing but TLS handshakes of this profile and
  the messages of section 5.** Each starts with a fixed text of its own,
  so one cannot be passed off as another. A key that also signed other
  things could be led into signing something that reads as one of these.
- **Time limits are the caller's.** The channel waits as long as the
  connection underneath lets it.

### 3.6 Why it holds

Because TLS 1.3 holds. Its handshake and record protection have been
analysed and reviewed far more than anything written for this crate could
be, and the profile above removes choices rather than adding mechanisms.
What the profile contributes:

**The initiator talks to the holder of the key it expects, or to nobody.**
The server's key must equal the expected key exactly, and TLS requires
the server to sign the handshake with it.

**The responder knows which key the initiator holds**, when it presented
one: TLS requires the client to sign the handshake with it. An anonymous
initiator is one consistent stranger for the life of the channel.

**Recorded traffic stays secret from a quantum computer.** The only key
exchange allowed is a hybrid: reading the traffic needs both X25519 and
ML-KEM-768 to be broken. Its keys are fresh for each channel, so stealing
an identity key later opens no past traffic.

**Nobody can pose as a party, even with a quantum computer**, short of
breaking ML-DSA-87: it is the only signature either side accepts.

**No downgrade.** Each list above has one entry, so there is nothing
weaker to be talked down to.

**The end of a channel is authenticated.** TLS's closing alert cannot be
forged, so messages cannot be cut off the end without it showing.

### 3.7 What it does not give

- **The key exchange is one step below the rest of the project.**
  ML-KEM-768 with X25519 is security category 3; elsewhere the default is
  category 5 (ML-KEM-1024 with P-384). RFC 10024 defines the category 5
  group, but the TLS library used does not offer it yet. A share on its
  way to an attested enclave is not affected: it is also encrypted to the
  enclave's own key (section 2). A share on its way from the dealer to a
  party (section 5) has the channel's protection only.
- **Authentication is post-quantum but not hybrid.** It rests on ML-DSA-87
  alone. Secrecy is hybrid.
- **ML-DSA in TLS 1.3 is not yet an RFC.** The signature scheme is
  specified in an IETF draft that has been submitted for publication.
- **An identity key says who, not what.** It does not show what code the
  other side runs or where. Section 7 adds that.
- **It hides content only.** Message lengths, timing, and the fact that two
  machines are talking are visible.
- **It does not protect an identity key.** Where the key lives is the
  owner's choice; the implementation asks only for something that signs.

### 3.8 Implementation

`enclaveme_mpc::channel` uses rustls with the aws-lc-rs provider for the
handshake, the key exchange and the record layer. Signatures are made by
whatever holds the identity key and are verified by the provider. The
crate's own code is the configuration above, the check that a key is the
expected one, and the message lengths of 3.4.

### 3.9 The channel's binding

Each end of a channel can compute its **binding**: 32 bytes that both ends
of this channel get and no other channel has. It is the `tls-exporter`
channel binding of RFC 9266: the TLS exporter with the label
`EXPORTER-Channel-Binding`, an empty context and a length of 32.

Something signed over the binding was made for this channel, after it was
opened, by someone at one of its ends.

## 4. Release over a channel, version 1

### 4.1 What it does

It carries the messages of section 2 over a channel (section 3). The
enclave is the initiator and the party is the responder.

Section 2 is safe over any transport. The channel adds two things:

- The enclave knows *which party* it is talking to, because the party
  proved its identity key.
- The request and its payload cannot be read on the way.

The party's decision is unchanged: it is exactly 2.3, step 3. The channel
tells the party nothing it relies on, so the enclave normally opens the
channel without an identity.

### 4.2 Messages

The enclave sends a request and the party sends one response to it, each
as one channel message. A channel can carry any number of requests, one
after another.

A request is `kind` ‖ body:

| `kind` | Meaning | Body |
|---|---|---|
| `01` | Give me a challenge (2.3, step 1) | empty |
| `02` | Release your share (2.3, step 2) | the request of 2.3 |

A response is `status` ‖ body:

| `status` | Meaning | Body |
|---|---|---|
| `00` | Done | the challenge (32 bytes), or the response of 2.3 |
| `01` | The request could not be read, its `kind` is not known, or its KEM key cannot be used | empty |
| `02` | The challenge was not this party's, was used, or was too old | empty |
| `03` | The party holds no share of that dealing | empty |
| `04` | The evidence did not satisfy the party's policy, or does not vouch for the key in the request | empty |
| `05` | The application's check did not approve | empty |
| `06` | The party itself failed, for example its random source | empty |

Statuses `01` to `05` follow the checks of 2.3, step 3, in order, and name
the first that failed; `04` covers checks 4 and 5.

The application's check (2.3, step 3, check 6) is also given what the
party knows of the sender (6.2). On a channel by itself that is the
identity key the enclave proved, if it proved one.

### 4.3 Rules for using it

- **The enclave must have the party's identity key from somewhere it
  trusts**, the same place it has the dealing from (2.4).
- **A status other than `00` is final for that request.** To try again the
  enclave asks for a new challenge.
- **Limits on how often anyone may ask are the party's application's.**
  Anyone who can reach the party can open a channel and ask for
  challenges.

### 4.4 What it changes

- **The enclave can record which parties answered.** Each response came
  over a channel that only the holder of that party's identity key could
  have opened.
- **The payload is hidden from the network**, though still not from the
  party.
- **A refusal says which check failed.** That helps an honest enclave and
  tells a dishonest one nothing it could not find by trying.
- **Nothing else changes.** The party still releases on evidence alone.
  It does not learn who operates the enclave. An application that cares
  puts a signed statement in the payload and checks it.

## 5. Groups and delivering shares, version 1

### 5.1 What it does

A **group** is the list of parties that hold the shares of a dealing: how
many are needed, and each party's identity key (3.2).

The dealer gives each party its share over a channel. The party checks the
share against the dealing and answers with a signed **acceptance**. When
the dealer holds an acceptance from every party, the dealing is in use
(1.7). Anyone holding the group, the dealing and the acceptances can check
that for themselves.

### 5.2 A group

A group is encoded as:

| Field | Bytes |
|---|---|
| version, `01` | 1 |
| *t*, the number of shares needed | 1 |
| *n*, the number of parties | 1 |
| the parties' identity public keys, in order | 2592 each |

with 2 ≤ *t* ≤ *n* ≤ 255, and no key appearing twice. **Party *i*** is the
holder of the *i*-th key, counting from 1; it holds share *i*.

The **group id** is H("enclaveme/v1/group/id" ‖ the encoded group).

A group says nothing about where the parties are found. Addresses are
configuration, and may change without changing the group.

### 5.3 Delivering a share

The dealer has dealt (1.3) with the group's *t* and *n*. For each party
*i* in turn:

**1.** The dealer opens a channel to party *i*, as the initiator, expecting
the group's *i*-th key, and proving its own identity key.

**2.** The dealer sends one message:

| Field | Bytes |
|---|---|
| version, `01` | 1 |
| group id | 64 |
| share *i* (1.6) | 82 |
| dealing (1.6) | the rest |

**3.** The party refuses unless every one of these holds, in this order:

1. The message is well formed and of this version.
2. The initiator of the channel proved the identity key the party expects
   of its dealer.
3. The group id is the id of the party's own copy of the group.
4. The dealing's *t* and *n* are the group's.
5. The share's party number is the party's own number in the group, and
   the share checks against the dealing (1.4).

**4.** The party answers with one message, `status` ‖ body:

| `status` | Meaning | Body |
|---|---|---|
| `00` | Accepted | the party's signature (4627 bytes) |
| `01` | The message could not be read | empty |
| `02` | The sender is not this party's dealer | empty |
| `03` | The group or the dealing's *t* and *n* are not this party's | empty |
| `04` | The share is not this party's or does not check | empty |

The signature is by the party's identity key over

"enclaveme/v1/sharing/accept" ‖ group id ‖ dealing id (1.6) ‖ *i* (1 byte)

**5.** The dealer verifies the signature with the group's *i*-th key. The
**acceptance** it keeps is:

| Field | Bytes |
|---|---|
| version, `01` | 1 |
| *i* | 1 |
| signature | 4627 |

### 5.4 An accepted dealing

A dealing is **accepted by a group** when its *t* and *n* are the group's
and there is, for every party 1 to *n*, an acceptance whose signature
verifies with that party's key over that group's id and that dealing's id.

Acceptances are not secret. The dealer keeps them with the dealing.

### 5.5 Rules for using it

- **Every party must hold the same group**, from somewhere it trusts, and
  must know its dealer's identity key the same way.
- **No acceptance, no dealing.** If any party refuses or does not answer,
  the dealer throws the dealing away and deals again with fresh
  randomness (1.7). A party left holding a share of a dealing that was
  never completed may discard it.
- **The party keeps its share itself**, sealed by its own machine's
  enclave where it has one. This protocol ends when the share arrives.
- **The dealer forgets the shares** once they are delivered, and the
  secret too unless it is the secret's owner.

### 5.6 Why it holds

**Only party *i* receives share *i*.** The dealer sends it over a channel
that it opened expecting the group's *i*-th key, so only the holder of
that key can read it (3.6).

**A party takes shares only from its dealer.** The channel's initiator
proved the dealer's identity key. Nobody else can hand a party a share,
whether to replace its real one or to fill its storage.

**An acceptance means what it says and nothing else.** It is a signature
that only party *i* can make, over the group, the dealing and its own
number. It cannot be moved to another dealing, another group or another
party. The party made it only after its share checked against that
dealing.

**With every acceptance in hand, any *t* parties can recover the secret.**
Every party holds a share that passes the check against the same dealing,
and shares that pass lie on one polynomial (1.8).

### 5.7 What it does not give

- **It says nothing about the secret.** Acceptances show that the parties
  hold consistent shares of *a* secret, fixed by the dealing. Only the
  dealer knows whether it is the right one.
- **It does not show the dealer was an enclave.** The dealer is known by
  its identity key only (3.7).
- **It does not keep shares safe afterwards.** A party that accepts and
  then loses its share, or gives it away, is not detected here.
- **It does not replace or remove parties.** A new group needs a new
  dealing. Section 8 moves a secret to one by way of the combiner; moving
  it without bringing it back together is not specified.
- **Roles are not part of a group.** A party's role is its own setting
  (section 9), and two parties may differ on a third's role without
  disagreeing on the group.

### 5.8 Test vector

For the group with *t* = 2, *n* = 3 and, as its three keys, 2592 bytes of
`01`, of `02` and of `03` (not valid keys; nothing here needs them to be).
`reference/party_v1.py` is a second, independent implementation that
prints it.

Group id:

```
1a81f20862aef44a5d93be2404eaeb8d3e3ed49f463bcc3a96dc17649a610a6d
ebf00ffed4f034f42bdc705bf43892d2c4b44fbc587a30b81db2628a655f2364
```

## 6. Keys held by a group, version 1

### 6.1 What it does

A group (section 5) holds a 32-byte secret for a **combiner**. The secret
is the seed of an ML-DSA or ML-KEM key, or a key for sealing data. Between
uses it exists only as shares, one with each party.

- To **make** a key, the combiner picks the secret, deals it to the group
  and forgets it.
- To **use** it, the combiner asks *t* parties for their shares, puts the
  secret back together, does one operation with it and forgets it again.
- To **remove** it, the combiner tells the parties to forget their shares.

This is the *SharedAtRest* protection mode (DESIGN.md, 6.3). The secret is
in one place, the combiner, while it is made and while it is used. Section
6.8 says what follows from that.

The parties know the combiner by its identity key (3.2), by the evidence
of the enclave it runs in (section 7), or both. Whichever it is, a share
is released only on evidence, as in section 2.

### 6.2 What a party holds and answers

A party holds:

- the group, its own identity key, and its number *i* in the group;
- a **policy** for the combiner's evidence (2.3), and optionally
  application checks: one on the sender, one on each release;
- its **role**, and the groups its keys may move to (9.4);
- optionally, the **combiner's identity key**;
- optionally, the **compute enclave** it runs in, whose evidence it shows
  for its own identity key when asked (7.4);
- any number of shares, at most one for each dealing, each kept with its
  dealing;
- the latest version it was told of each of its combiner's states
  (section 11).

The party is the responder of channels (section 3). On a channel it
answers requests one after another, each one message, with one message.

**What a party knows of a sender.** For each channel a party keeps:

- the identity key the initiator proved in opening it;
- the network address the connection came from, if whatever accepted the
  connection told the party;
- what the initiator's evidence showed, once it has vouched (section 7):
  its levels, the measurement of its code, and what else the hardware
  says about the place, such as which machine it is on
  (`enclaveme-verify`).

The key and the evidence are proved. The address is not (6.6).

**The sender rule.** A party answers only its combiner. It knows the
combiner in one or both of these ways, and a sender must pass every one
that applies:

- **By key.** If the party holds the combiner's identity key, the
  initiator of the channel must have proved that key.
- **By evidence.** If the party's policy cannot be met without evidence,
  because it asks for a level above none or names code, the initiator
  must have vouched for its identity key on this channel (section 7),
  with evidence that meets the policy.

At least one must apply. A party with no combiner key must have a policy
that asks for a level above none on both axes and names the code it
accepts; otherwise anyone could be its combiner.

A party may also have an **application check on the sender**. It is given
what the party knows of the sender, and it is asked about every request
other than `05` from a sender that passes the rules above. A sender it
turns down has not passed. The check can only narrow who the combiner is:
it is not one of the two ways, and a party cannot rely on it alone.

To a request from a sender that does not pass, the answer is the single
byte `07` and the party does nothing else. The one exception is the
request by which a sender vouches (`05`), which is answered as section 7
says, provided the sender passes the key check if that applies.

Otherwise a request is `kind` ‖ body:

| `kind` | Meaning | Body | Answer |
|---|---|---|---|
| `01` | Give me a challenge | empty | as 4.2 |
| `02` | Release your share | the request of 2.3 | as 4.2 |
| `03` | Take this share | the message of 5.3, step 2 | as 5.3, step 4 |
| `04` | Forget your share | a dealing id (64 bytes) | below |
| `05` | Here is the evidence for my identity key | the attestation of 7.2 | as 7.3 |
| `06` | Record this version of a state | as 11.8 | as 11.8 |
| `07` | Which version of a state do you hold | as 11.8 | as 11.8 |
| `08` | Which keys do you hold shares of | as 12.9 | as 12.9 |
| `09` | Which dealings of this key do you hold | as 12.9 | as 12.9 |
| `0a` | Show me the evidence for your identity key | empty | as 7.4 |

Any other `kind` is answered with `01`.

**What the combiner may require of a party.** The combiner always knows
a party by its identity key, from the group. It may require evidence as
well: a policy for the parties' evidence, one for each group it reaches.
Then on every channel to a party of that group, after vouching for its
own key if it does, and before any other request, it sends `0a` and
checks the answer as 7.4 says. A party whose answer does not pass is
treated as one that cannot be reached: it is sent nothing more and
counts for nothing.

**Release (`02`).** The party decides as in 2.3, step 3, with one
difference: "the dealing" is whichever of its dealings has the id in the
request. If it holds none with that id the answer is `03`. The payload
must be a purpose that the party's role allows (9.4). The application
check on a release, if there is one, is given the verified evidence, the
purpose, that dealing, and what the party knows of the sender.

**Take (`03`).** The party decides as in 5.3, step 3, with the combiner as
its dealer. Before it answers `00` it stores the share and the dealing. If
it already holds a share of that dealing it keeps the one it has and
answers `00` as before: a share that checks against a dealing is the same
share. If it cannot store the share or sign, it answers `06`.

**Forget (`04`).** The party removes its share of the dealing with that
id, if it holds one, and answers:

| `status` | Meaning |
|---|---|
| `00` | The party now holds no share of that dealing |
| `01` | The request could not be read |
| `06` | The party itself failed, for example its storage |

### 6.3 Making a key

**1.** The combiner chooses a **context** of at most 255 bytes that says
which key this is, and 32 random bytes, the secret. First it asks every
party which dealings with that context it holds (12.5): if *t* parties
hold one, the key exists and its record was lost, and the combiner makes
no other.

**2.** It deals the secret (1.3) with the group's *t* and *n* and that
context.

**3.** It gives each party its share: a channel to party *i*, expecting the
group's *i*-th key and proving its own identity key; a `05` request first,
if the combiner runs in an enclave; and a `03` request.

**4.** When every party has accepted (5.4) the key exists. The combiner
works out whatever is public about it, such as the public key, and then
erases the secret and the shares. What it keeps is the key's record (8.2):
the group and the dealing, neither of them secret. The acceptances need
not be kept.

**5.** If any party refuses or cannot be reached, there is no key. The
combiner erases the secret and the shares, and sends a `04` request for
that dealing to every party it can reach.

### 6.4 Using a key

**1.** The combiner takes the record it kept, and checks that the group is
the one the record names, that the dealing's *t* and *n* are the group's,
and that its context is that of the key it means to use.

**2.** It asks parties for their shares, in any order, until it has *t*:
a channel to party *i* as in 6.3, a `01` request, then a `02` request made
as section 2 says. The payload is the purpose of the operation it is
about to do (section 9). A party that refuses or cannot be reached is
passed over.

**3.** With *t* shares it combines them (1.5), does the one operation, and
erases the secret and the shares. With fewer, the use fails.

### 6.5 Removing a key

The combiner sends a `04` request for the key's dealing to every party.
The key is **removed** once *n* − *t* + 1 parties have answered `00`: fewer
than *t* shares are left. Only then does the combiner drop its record.
Until then it keeps the record and may try again.

A key that has a backup (section 10) is not removed until the backup has
been (10.5).

### 6.6 Rules for using it

- **Every party must hold the group from somewhere it trusts**, and the
  combiner's identity key too if it has one.
- **The policy is where a group says what the combiner must be.** It
  should name the code and a level above none (2.4). A group that wants a
  combiner with no TEE says so by giving a policy that asks for no level,
  and must then give the combiner's identity key. That key is all that
  keeps the shares in, and the secret is no better protected in use than
  the machine the combiner runs on.
- **Key, evidence, or both.** By evidence alone, the combiner is any
  machine that runs the named code in a good enough place, whoever
  operates it: the code must decide for itself whom it serves. By key as
  well, it is one machine, and a combiner whose keys do not outlast a
  restart has to be made known to the parties again each time.
- **The policy or a check on the sender can name the machine.** Where the
  hardware says which machine a place is on, as SEV-SNP does with its chip
  id, a party can hold the combiner to that one machine with no key to
  hand round, and a restart changes nothing.
- **An address narrows; it proves nothing.** The address a party sees is
  the last hop's: a proxy's or a gateway's where there is one, and
  whatever the network in between makes it. Use it to turn away what
  should never have arrived, alongside the key or the evidence and never
  in their place.
- **The context must tell keys apart.** It names at least the key and its
  algorithm, so that what the combiner kept for one key cannot be passed
  off as another's.
- **One secret, one dealing in use** (1.7). Each key has a dealing of its
  own. A secret is dealt again only to replace that dealing, as section 8
  says.
- **A party keeps each share sealed by its own machine's enclave**, where
  it has one, and never writes it down unprotected.
- **A combiner that requires the parties' evidence asks before
  anything else** on each channel, a share above all (6.2). The policy
  names the code and a level above none; one policy for a group names
  what every party must be, not which party is on which machine.
- **The combiner erases** the secret and the shares after every step that
  used them.

### 6.7 Why it holds

**Between uses, nobody has the secret.** The parties hold one share each,
and fewer than *t* shares say nothing about it (1.8). The combiner holds
the dealing, which is public.

**Only the combiner can collect shares.** A party answers nobody else (the
sender rule). It then releases only on evidence that meets its policy, to
a key that evidence vouches for (2.5). Where a party knows its combiner by
key and by evidence, someone who steals the identity key still has to show
the evidence, and someone running the right code elsewhere still lacks
the identity key.

**The combiner gets the right secret.** Each share it accepts checks
against the dealing it kept, and *t* such shares give back the secret that
dealing fixes (1.8). A party cannot make it use another.

**Changing what the combiner kept does not get an attacker a key.**
Swapping the dealings of two keys fails the context check (6.4, step 1).
Putting in a dealing of the attacker's own gets no shares: parties hold
shares only of dealings their combiner gave them.

**Shares cannot be planted or wiped by others.** Taking and forgetting
shares are behind the sender rule too.

**A removed key is gone.** Once *n* − *t* + 1 honest parties have
forgotten their shares, the ones that remain say nothing about the secret.

### 6.8 What it does not give

- **The secret is in one place while it is made and while it is used.**
  The combiner sees it. If the combiner is an attested enclave, that place
  is as good as the enclave. If it is not, it is an ordinary process.
- **A party takes the combiner's word for what a use is.** Each request
  says what the share is wanted for (section 9), and that is as true as
  the combiner's code is honest.
- **By evidence alone, it does not say whose combiner it is.** Anyone who
  can run the named code in a good enough place is the combiner, unless
  the party's check on the sender narrows it (6.6).
- **Nothing repairs or renews shares by itself.** A share that is lost
  stays lost until the key is dealt again (section 8), and with
  *n* − *t* + 1 lost the key is lost unless it has a backup (section 10).
  Shares of one dealing stolen at different times add up.
- **Forgetting is a request.** An honest party follows it. *t* dishonest
  parties could keep a removed key, as they could take any other.
- **The combiner's record is not protected against being put back.** An
  attacker who can write the combiner's storage can delete a dealing, or
  restore one whose key was removed only in part. Neither gets them a
  secret, and section 12 makes the records again from what the parties
  hold.
- **It is not fast.** Every use opens a channel to each of *t* parties and
  needs them reachable.

### 6.9 Encodings

This section adds one message of its own, the `04` request; one status,
`07`; and `06` as a possible answer to a `03` request. The `05` and `0a`
requests are section 7's, status `08` is section 9's, and the `06` and
`07` requests and status `09` are section 11's.
What the combiner and the parties store is their own business and is not
part of the protocol. This implementation's combiner keeps the record of
10.9, which holds nothing secret.

## 7. Identity keys vouched for by evidence, version 1

### 7.1 What it does

An identity key (3.2) says who is at the other end of a channel. It does
not say what code they run or where. Here either end of a channel adds
that: it shows the hardware's evidence that its identity key is held
inside an enclave, made for this very channel.

When the initiator vouches (7.3), the responder can know it by what it
is, with no need to have been told its key in advance. That is what an
enclave needs whose keys last only as long as it runs. When the
responder vouches (7.4), on the initiator's request, the initiator
learns what the responder runs as well as who it is: the responder is
always known by its key (3.3).

### 7.2 The statement

An attestation **of a signing key** is `enclaveme-core`'s `Attestation`
(2.2) with:

| Field | Value |
|---|---|
| label | `enclaveme/v1/signing-key` |
| input | the key's algorithm id, 2 bytes; `01 01` for ML-DSA-87 |
| output | the public key |
| nonce | chosen by the caller |

To **vouch** for its identity key on a channel, the initiator makes an
attestation of that key with the channel's binding (3.9) as the nonce. In
a TEE it carries the hardware's evidence over all four fields.

### 7.3 The exchange

**1.** The initiator, having proved its identity key in opening the
channel, sends the attestation as one request. How the request is marked
is the business of the protocol that uses this one; 6.2 gives it the kind
`05`.

**2.** The responder refuses unless every one of these holds, in this
order:

1. The attestation can be read.
2. It passes verification (`enclaveme-verify`) against the responder's
   policy, with the policy's nonce set to the binding the responder
   computes for itself from its end of the channel.
3. It is of an ML-DSA-87 signing key, and that key is the identity key the
   initiator proved in opening this channel.

**3.** The responder answers with one byte:

| `status` | Meaning |
|---|---|
| `00` | The initiator's identity key is vouched for on this channel |
| `01` | The attestation could not be read |
| `04` | The evidence does not meet the policy, or is not for this key and channel |

Being vouched for lasts as long as the channel and applies to nothing
else. For that long the responder keeps what the evidence showed, for
whatever it decides later on the same channel.

### 7.4 The other way: the responder vouches

**1.** The initiator asks with one request. 6.2 gives it the kind `0a`,
with an empty body. A responder answers it only for an initiator it
would answer anything else for: evidence can say which machine the
responder is on, and hardware makes it slowly.

**2.** The responder makes an attestation of its own identity key with
the channel's binding (3.9) as the nonce, carrying the hardware's
evidence if it runs in a TEE, and answers:

| `status` | Body | Meaning |
|---|---|---|
| `00` | the attestation (2.2) | The statement for the responder's identity key on this channel |
| `01` | none | The request could not be read |
| `06` | none | The responder itself failed, for example its hardware gave no evidence |
| `07` | none | The responder does not answer this initiator (6.2) |

A responder that does not run in a TEE answers `00` with no evidence in
the attestation. A responder that does not know the request answers
`01`.

**3.** The initiator refuses the responder unless every one of these
holds, in this order:

1. The answer is `00` and the attestation can be read.
2. It passes verification (`enclaveme-verify`) against the initiator's
   policy for the responder, with the policy's nonce set to the binding
   the initiator computes for itself from its end of the channel.
3. It is of an ML-DSA-87 signing key, and that key is the identity key
   the responder proved in opening this channel: the one the initiator
   expected (3.3).

As in 7.3, it lasts as long as the channel and applies to nothing else.

### 7.5 Rules for using it

- **The code that vouches must keep the key inside.** The enclave makes
  its identity key itself, holds it in its protected memory, and never
  lets it out. The statement is only as true as the measured code makes
  it. In `enclaveme` that is the case for keys of an enclave found by
  `detect()` in a confidential VM. A member's key must also outlast a
  restart; of those, only an SEV-SNP VM's keys do, being derived from
  the hardware's key for the VM.
- **The policy must be worth passing.** It names a level above none and
  the code. An attestation with no evidence passes a policy that asks for
  nothing, and proves nothing.
- **Vouch once on each channel**, before the requests that need it. An
  initiator that requires the responder's evidence asks for it before
  it sends anything that the evidence is to protect.

### 7.6 Why it holds

The hardware signs the measurement of the code together with a digest of
the statement: the label, the key and the nonce. Evidence that verifies
against the policy therefore shows that code the policy accepts, in a
place the policy accepts, made this statement about this key (2.5).

**It was made for this channel.** The nonce is the channel's binding,
which no other channel has (3.9). Evidence copied from another channel,
or kept from an earlier one, carries another nonce and is refused.

**The other end is that code.** The initiator proved in the TLS handshake
that it holds the private half of the identity key, and the code the
evidence names keeps that half inside the enclave (7.5). So whatever
arrives on this channel comes from that code, running in that place, now.

Someone who took an identity key out of an enclave by some other means
could open channels with it, but could not vouch: fresh evidence for the
stolen key and a new channel's binding can only be made by the hardware,
for code that asks, and the accepted code asks only for its own key.

**The same holds the other way.** Both ends get the same binding, and
the responder proved its key in the TLS handshake as the initiator did.
A statement cannot be turned round: each is about the key of the end
that made it, and the end that checks it requires the other end's key.
Evidence a responder showed on one channel is refused on any other, so
a responder that is not the accepted code cannot pass on what one that
is showed.

### 7.7 What it does not give

- **It does not say whose enclave it is.** Any machine that runs the
  accepted code in an accepted place passes. A protocol that cares which
  one uses the identity key as well, looks at what else the evidence says
  about the place (6.2), or has the code decide whom it serves.
- **Each end asks on its own.** The initiator vouches when it chooses;
  the responder when asked. Neither is done unless the protocol that uses
  this one does it.
- **It inherits the verifier's limits**: no revocation checks, a firmware
  version and later measurements that it reports but does not judge, and
  a measurement that for a VM may cover only its firmware
  (`enclaveme-verify`).
- **It costs one piece of evidence for each channel.** Hardware makes
  evidence slowly, and some hosts limit how often.
- **It has not been run on real hardware.** The tests exercise the
  messages with a process that has no evidence to give.

## 8. Dealing a key again: refresh and reshare, version 1

### 8.1 What it does

A key held by a group (section 6) can be **dealt again**. The combiner puts
the secret together as it does for any use, deals it afresh with new
randomness, and, once every party has accepted the new dealing, has the old
shares forgotten. The key does not change: it is the same secret, with the
same public key and the same context.

- A **refresh** deals to the same group. Afterwards every party holds a new
  share and the old ones are gone. Shares of the old dealing and shares of
  the new one do not add up, so someone who had stolen fewer than *t*
  shares has to start again.
- A **reshare** deals to a different group: other parties, another *t* or
  *n*, or all of these. It is how a party is added, removed or replaced,
  and how a key will move to a later version of the sharing scheme (1.11).

Both are the same steps, and they send no new kind of request: only those
of 6.2. A party is asked for its share, given a new one and told to forget
the old one.

The secret is in one place while this happens, the combiner, exactly as it
is each time the key is used (6.8). Moving shares to a new group without
anyone ever holding the secret is a different protocol. It belongs with
keys that are never put together at all (DESIGN.md, 6.3, *Threshold*), and
is not this section.

### 8.2 What the combiner keeps for a key

- the id (5.2) of the group that holds the key;
- the dealing in use;
- the ids of its **retired** dealings: dealings of the same secret that
  are not in use, and of which some party may still hold a share.

A key that has just been made (6.3) has no retired dealings. Section 10
adds the key's backups to this.

### 8.3 Dealing again

The **holding group** is the one the key's record names. The **receiving
group** is the one the key is dealt to: the same group for a refresh,
another for a reshare. The combiner must be able to reach the parties of
both.

**1.** The combiner collects *t* shares from the holding group and combines
them, as in 6.4, with the holding group's *t* and *n*.

**2.** It deals the secret (1.3) with the receiving group's *t* and *n* and
the same context. This is a new dealing, D′, with a new polynomial, a new
mask and new salts (1.7).

**3.** It adds the id of D′ to the retired dealings and **writes the
record**, before any share of D′ leaves.

**4.** It gives each party of the receiving group its share of D′, as in
6.3, step 3.

**5.** If every party accepted (5.4), the combiner writes the record again,
in one step: the group is the receiving group, the dealing in use is D′,
and the retired dealings are what they were without D′ and with the
dealing that was in use until now. A reader of the record sees the old one
or the new one, never a mixture. From here on D′ is the key's dealing.

**6.** If any party refused or could not be reached, the record stays as
step 3 left it. The key is as it was.

**7.** Either way the combiner erases the secret and the shares, and then
clears up (8.4).

### 8.4 Clearing up

For each retired dealing, the combiner sends a `04` request (6.2) to every
party of the groups it is working with: the holding group and the
receiving group. When every one of them has answered `00`, the dealing is
struck off the record. What is left stays on the record and is tried again
the next time the key is dealt again.

Dealing again has **succeeded** if it reached step 5, whatever was left to
clear up. It is **complete** when the dealing that was replaced has been
struck off.

When a key is removed (6.5), the combiner also sends a `04` request for
each of its retired dealings to every party.

### 8.5 Rules for using it

- **Everyone accepts, or nothing changes** (1.7). A refresh needs every
  party of the group, as making a key does. A party that is gone for good
  is replaced by a reshare to a group without it, which needs *t* of the
  old parties and all of the new.
- **Written down before it leaves.** The id of a new dealing is on the
  record before any of its shares is sent (step 3), so a combiner that
  stops half-way knows afterwards what there is to clear up.
- **Retired only once replaced.** A dealing is asked to be forgotten only
  after the record names another (step 5 before step 7). At every moment
  the record names a dealing that all of its group accepted and that
  nobody has been told to forget.
- **One at a time.** One combiner deals a key again at a time. Two at once
  can each leave shares behind that the other's record does not list. A
  use of the key that runs during a refresh can find the shares it asked
  for already gone, and fail. It can be tried again.
- **The dealing in use is never retired.** A record that lists it among
  the retired dealings is read as if it did not.
- **Parties that stay need the new group first.** A party takes a share
  only for its own copy of the group (5.3). Before a reshare, every party
  of the receiving group is given that group, from somewhere it trusts
  (5.5). The shares it already holds are not affected: a party holds a
  share by its dealing, not by its group, and goes on releasing it.
- **The combiner takes the receiving group from somewhere it trusts**,
  as the parties do. Whoever chooses the group chooses who holds the key
  next, as far as *t* parties go along: each gives its share for a move
  only to a group it knows (9.4).
- **Wipe a machine that leaves.** A party that is no longer in the group
  is asked to forget (8.4) and is not relied on to answer. What it keeps
  is one share of a dealing the others have forgotten.
- **The record must be the latest.** A copy of the combiner's records
  from before a refresh names a dealing whose shares are gone, and does
  not work. Section 12 brings it up to date from the parties.
- **How often** is for the group to decide: often enough that nobody is
  expected to reach *t* parties' shares between one refresh and the next.

### 8.6 Why it holds

**The key is the same.** The new dealing is of the secret combined from
shares that checked against the old one (1.5, 6.7).

**The key is never without a full set of shares.** Before step 5 the
record names the old dealing, and no party has been asked to forget a
share of it. From step 5 it names the new one, which every party of the
receiving group has accepted and stored (6.2). A combiner that stops at
any point, and starts again from its record, finds a dealing it can use.

**Shares of different dealings do not add up.** Each dealing has a
polynomial and a mask of its own, chosen independently of every other. By
1.8, what someone holding fewer than *t* shares of one dealing sees is
distributed the same way whatever the secret is. That holds for each
dealing separately and they share nothing but the secret, so it holds for
fewer than *t* shares of each of any number of dealings together. To learn
the secret takes *t* shares of one dealing.

**So a refresh starts the count again.** Someone who has taken *k* < *t*
shares of the old dealing needs *t* − *k* more of the same dealing. Once
the parties have forgotten theirs, there are none to take.

**So a party that is removed is out.** Fewer than *t* parties that leave
hold fewer than *t* shares of the old dealing between them, and no share
of the new one.

**Nothing is left behind unlisted.** Every dealing of the secret whose
shares left the combiner is on the record, in use or retired, from before
the first share was sent (step 3). One is struck off only when every party
asked has said it holds no share of it.

### 8.7 What it does not give

- **Nothing against an attacker who stays.** A refresh helps against
  shares taken at different times by someone who lost their way in in
  between. Someone still inside a party's machine gets its new share as
  it got the old one.
- **Nothing against the combiner**, which sees the secret here as in
  every use (6.8), and nothing against *t* shares of one dealing taken
  before it was replaced.
- **Forgetting is a request** (6.8). An honest party follows it. Whether
  its storage really gives up what was deleted is the machine's business.
- **A party's say in a move is the group's id.** It gives its share for
  a key to be dealt again only to a group it knows (9.4). It is not told
  why.
- **The record is not protected against being put back** (6.8), and here
  an old record is worse than none: see the rule above. Section 12 makes
  it right again from the parties.
- **A party that left may be missed.** If a reshare stops after step 5
  and the combiner next works with the new group alone, the parties that
  left are not asked again.
- **Nothing shows others that a refresh happened**, or when. The
  acceptances (5.4) would, and are not kept.
- **No schedule.** A key is dealt again when the application asks.
- **The parties' identity keys do not change.** Replacing one is a
  reshare to a group with the new key.

### 8.8 Encodings

This section adds no messages. What the combiner stores is its own
business (6.9); this implementation's record for a key is in 10.9.

## 9. What a share is asked for: purposes and roles, version 1

### 9.1 What it does

Every time the combiner asks a party for a share of a group's key (6.4,
8.3), it says what the share is wanted for. That is the **purpose**: which
operation, on what, and whatever the application adds to justify it. The
purpose is the payload of the request (2.3), so it is bound into the
combiner's evidence, and what a party approved is what the combiner's code
asked for.

A party does three things with it:

- It refuses a purpose that its **role** does not allow. A party with the
  *recovery* role gives its share only for the key to be dealt again, never
  for the key to be used.
- It lets a key be dealt again only to a group it knows: its own, or one
  it has been told the key may move to.
- It shows the purpose to the application's check (2.3, step 3, check 6),
  which can then approve each use, and not only each key.

### 9.2 A purpose

| Field | Bytes |
|---|---|
| version, `01` | 1 |
| `operation` | 1 |
| `subject` | 64 |
| `note` | the rest, 0 to 65469 |

| `operation` | Meaning | `subject` |
|---|---|---|
| `01` | Sign a message with the key | H(message) |
| `02` | Decapsulate a ciphertext with the key | H(ciphertext) |
| `03` | Seal data | 64 zero bytes |
| `04` | Unseal a blob | H(blob) |
| `05` | Deal the key again (section 8) | the id (5.2) of the receiving group |

H is SHA-512 of the bytes exactly as the caller gave them, with no label,
so that anyone who has the message can work out the subject.

The `note` is the application's: a ticket, a warrant, signatures of people
who approved, the message itself. This protocol carries it and gives it no
meaning.

### 9.3 What the combiner sends

- **To use a key** (6.4, step 2): the purpose of the one operation it is
  about to do, with that operation's subject.
- **To deal a key again** (8.3, step 1): operation `05`, with the id of the
  receiving group. For a refresh that is the group that holds the key.

The payload of every `02` request (6.2) is a purpose. The note is whatever
the application gave the combiner for this operation, or empty.

### 9.4 What a party does

A party has a **role**:

| Role | Gives its share for |
|---|---|
| *full* | any operation |
| *recovery* | operation `05` only |

and a list, usually empty, of the ids of groups its keys **may move to**.
Both are the party's own settings, like its policy (6.2). They are not
part of the group (5.2).

On a `02` request, after the evidence has passed (2.3, step 3, checks 4
and 5) and before the application's check, the party refuses unless every
one of these holds, in this order:

1. The payload is a purpose of this version, with an operation in the
   table of 9.2 and a note of an allowed length. If not, the answer is
   `01`.
2. The party's role allows the operation. If not, the answer is `08`.
3. If the operation is `05`: the subject is the id of the party's own
   group, or of a group on its list. If not, the answer is `08`.

The application's check is then given the operation, the subject and the
note, with everything it was given before.

The combiner, if it knows the parties' roles, does not ask a party for
what its role rules out.

### 9.5 Rules for using it

- **The purpose is the truth only if the combiner's code tells it.** The
  policy must name code (2.4) that states what it is about to do, does
  that one thing, and forgets the secret (6.6).
- **Enough full parties.** A recovery party does not count towards the
  *t* a use needs. With *r* recovery parties, a key can be used only
  while *t* of the other *n* − *r* can be reached, and *t* ≤ *n* − *r* must
  hold or it can never be used.
- **A party that stays is started with the new group** before a reshare
  (8.5); that is how it knows the key may move there. **A party that
  leaves** and whose share is needed for the move is told the new group
  as one its keys may move to.
- **The note is not secret from the parties**, and a party's check sees
  it as the combiner sent it. Anything in it that must be believed has to
  prove itself: a signature the check verifies, say.
- **To let parties see what is signed**, the application puts the message
  in the note, and the check compares its digest with the subject.
- **The check should refuse what it does not understand.** A later
  version may add operations; a party of this version answers them `01`.

### 9.6 Why it holds

**What a party approved is what was asked.** The purpose is the payload,
the payload is under the binding, and the binding is the nonce in the
combiner's evidence (2.5). Nobody between the combiner's code and the
party can change the operation, the subject or the note.

**A use needs *t* parties to agree to that use.** Each party the combiner
asks sees the same kind of request for the same subject, and each decides
for itself. Honest combiner code that is refused by too many has no
secret to work with.

**A key moves only where *t* of its parties allow.** Honest combiner code
that is told to deal a key to some group says so to every party it asks.
A party gives its share only if that group is its own or on its list. So
whoever controls what the combiner is told, its files or its operator,
cannot move a key by that alone: *t* parties must have been told of the
group too.

**A recovery share stays out of ordinary use.** Its party refuses every
request that is not for dealing the key again, and honest combiner code
uses what it collects for the stated purpose only.

### 9.7 What it does not give

- **A purpose is the combiner's word.** Once the combiner holds *t*
  shares it holds the secret, whatever it said it wanted them for (6.8).
  The evidence says which code gave its word. With no evidence, at a
  policy that asks for no level, it is the word of whoever holds the
  combiner's identity key.
- **A role is not a property of a share.** Any *t* shares give the
  secret. A recovery party that is dishonest can give its share to
  anyone, for anything.
- **One approval opens the whole key for a moment.** A party that
  approves one signature has given the combiner its share of the whole
  signing key, and one that approves one unsealing its share of the
  secret that seals everything. Keys that are never put together
  (DESIGN.md, 6.3, *Threshold*) are what would change that.
- **The subject is a digest.** A party cannot see what is signed or
  decrypted unless the application shows it (9.5). Sealing shows nothing.
- **Each party decides alone.** It does not learn who else was asked or
  what they answered, and nothing counts uses, limits their rate or
  delays them. Those need state that cannot be rolled back (DESIGN.md,
  7.4).
- **Taking and forgetting shares carry no purpose** (6.2). A party cannot
  refuse to be given a share, or to forget one, on the application's
  say-so.
- **It does not tell a refresh from a reshare** except by the group's id,
  and does not say why a key is being dealt again.

### 9.8 Encodings

This section adds the purpose (9.2) as the payload of a `02` request to a
party of a group, and one status:

| `status` | Meaning |
|---|---|
| `08` | The party does not give its share for this purpose |

A party that is not a group's (sections 2 and 4) takes any payload, as
before.

## 10. Backups, version 1

### 10.1 What it does

A key held by a group (section 6) can be given a **backup**: a second
dealing of the same secret, held by a second group, the **backup group**.
Its parties are needed twice: when the backup is made, and when it is
used. In between they can be switched off and kept apart.

- **Making a backup** deals the key to the backup group and leaves it
  where it is. It is section 8's dealing again without the last step:
  nothing is retired.
- **Restoring** is a reshare (section 8) that takes the secret from the
  backup group's shares. It is for when fewer than *t* of the holding
  group's parties are left.

A backup is of the same kind as what it backs up. Each party of the
backup group checks its share against the dealing and accepts it (5.4),
so a backup is known to be whole when it is made, not found out to be
broken when it is needed. Its shares do not add up with the holding
group's (8.6), and they are released as any share is: to the combiner,
against its evidence, for a purpose (section 9).

It adds no messages and nothing to a party. A party of a backup group is
a party (6.2), usually with the recovery role (9.4).

A backup key that shares are encrypted to, with nobody needed when the
backup is made, is a different design. To let anyone but the key's holder
check such a backup needs verifiable encryption, and there is none yet
that would survive a quantum computer (DESIGN.md, 7.6).

### 10.2 What the combiner keeps for a key

What 8.2 lists, and the key's **backups**: for each, the id of the group
that holds it and its dealing. A group holds at most one backup of a key,
and the group that holds the key holds no backup of it.

### 10.3 Making a backup

The combiner must be able to reach the parties of the holding group and
of the backup group.

**1.** The combiner collects *t* shares from the holding group and
combines them (6.4). The purpose it gives is "deal again" with the backup
group's id as the subject (9.2), so each party asked must know the backup
group (9.4).

**2.** It deals the secret with the backup group's *t* and *n* and the
same context: a new dealing, B.

**3.** It asks every party of the backup group which dealings with the
key's context it holds (`09`, 12.3). It adds the id of B, and of every
dealing it is told of that the record does not name as in use or as a
backup, to the retired dealings, and writes the record, before any share
of B leaves (8.3, step 3). A dealing found this way is a backup that no
record named, as after 12.4 made a record from nothing; it is forgotten
in step 7.

**4.** It gives each party of the backup group its share of B (6.3, step
3).

**5.** If every party accepted, the combiner writes the record again, in
one step: B is the backup group's backup and is no longer retired, and
the backup that group held before, if any, is retired.

**6.** If any party refused or could not be reached, the record stays as
step 3 left it. The key and its earlier backups are as they were.

**7.** Either way the combiner erases the secret and the shares, and
clears up (8.4).

### 10.4 Restoring from a backup

The combiner deals the key again (8.3) with the backup group in the place
of the holding group. It does this when it is working with a group that
holds a backup of the key, and cannot reach the group that holds the key.

**1.** It collects *t* shares of the backup's dealing from the backup
group, as "deal again" to the receiving group, and combines them.

**2 to 7.** As 8.3, steps 2 to 7. At step 5 the receiving group becomes
the group that holds the key, and the dealing that was in use is retired.

The key's backups are not changed by this. The backup that was used is
still a backup.

The parties of the group that held the key are not asked to forget
anything: the combiner is not working with them (8.4).

The receiving group may not be one that holds a backup of the key.

The record this starts from may be an old copy. A backup's dealing does
not change when the key is refreshed or moved, so any copy of the record
taken since the backup was made will do.

### 10.5 Removing a backup, and removing a key

To remove a backup, the combiner sends a `04` request for its dealing to
every party of the backup group. Once *n* − *t* + 1 of them have answered
`00`, with the backup group's *t* and *n*, the backup is struck off the
record. If some did not answer, its dealing is added to the retired
dealings, to be cleared up later (8.4).

A key that has a backup is not removed (6.5). Its backups are removed
first.

### 10.6 Rules for using it

- **A backup is the key.** Any *t* of its parties, with a combiner they
  accept, have the secret. Choose them, their *t* and what they require
  of a combiner as carefully as the holding group's.
- **Keep the backup's parties apart from the holding group's**, and off
  the network when they are not needed. A machine that is in both groups
  holds two shares that do not add up, and is one machine to lose.
- **Give them the recovery role** (9.4), so that their shares are for
  dealing the key again and nothing else.
- **Each side must know the other's group.** The holding group's parties
  give their shares for a backup only to a backup group they know, and
  the backup group's parties give theirs for a restore only to a
  receiving group they know (9.4).
- **A backup does not follow the key's refreshes, and does not need to.**
  It stays good however often the key is refreshed or moved. It is also
  not made new by them: shares of a backup taken at different times add
  up until the backup is made again.
- **Make the backup again to refresh it.** The backup group gets a new
  dealing and forgets the old one. This needs the holding group, as the
  first time.
- **Keep a copy of the combiner's records with the backup**, taken after
  the backup was made. While *t* of the holding group's parties are left,
  section 12 makes the records again from them, and finds the backups
  when the backup groups are asked too (12.4, step 7). When the holding
  group is lost too, a backup without a record is shares that nobody
  knows the use of. Keys made after the copy are not in it.
- **A key made after a backup has none** until the backup is made again.
  A restore leaves such a key as it is, brings back the others, and says
  that something was left.
- **One at a time**, as in 8.5.

### 10.7 Why it holds

**The backup is of the same secret.** Its dealing is of the secret
combined from shares that checked against the dealing in use (1.5), and
every party of the backup group checked its share against the backup's
dealing before accepting (5.3).

**It gives nothing to fewer than *t* of its parties, whatever else they
hold.** The backup's dealing has a polynomial and a mask of its own, so by
8.6 fewer than *t* shares of it, with fewer than *t* shares of each of the
key's other dealings, say nothing about the secret.

**It stays good.** A refresh or a reshare replaces the dealing in use and
retires that one. It asks nobody to forget a backup: a backup's dealing is
never among the retired dealings, and a record that lists it there is read
as if it did not (8.5).

**Restoring gives the same key.** The secret combined from the backup's
shares is the one that was dealt (1.5), and from there on restoring is
dealing again (8.6).

**Nothing is left behind unlisted.** A backup's dealing is on the record
from before its first share was sent, as retired until it is accepted and
as a backup afterwards (8.6).

### 10.8 What it does not give

- **More parties who can take the key.** A backup is a second way to the
  secret. It is as safe as *t* of its parties and what they require of a
  combiner.
- **Nothing for the combiner's records.** They are not secret, and they
  are not backed up by this. Section 12 makes them again from the holding
  group's parties, and the backups with them from the backup groups'; to
  restore from the backup after the holding group is lost, the
  application keeps a copy.
- **The group that held the key is not told to forget.** If its parties
  are not gone but only out of reach, *t* of them still hold the key
  afterwards. Wipe any that turn up (8.5).
- **An old copy of the records restores an old state.** Restoring from
  one brings the keys back as that copy knew them. Shares of dealings
  made since are not on it, so nobody is asked to forget them, and keys
  made since are not restored.
- **A backup is not refreshed with the key** (10.6).
- **A party cannot tell a backup from a move.** Both are "deal again" to
  a group it knows (9.7).
- **A backup can be made without the backup group's parties asking for
  it.** They take shares from their combiner as any party does (6.2).
- **Nobody but its parties can check a backup**, and they check when it
  is made. Whether a party that was switched off still has its share is
  found out when it is switched on.
- **Removing a key needs the backup's parties.** A key is not gone while
  *t* of them hold their shares, so they have to be reached and told to
  forget.

### 10.9 Encodings

This section adds no messages. This implementation's record for a key
is:

| Field | Bytes |
|---|---|
| version, `02` | 1 |
| id of the group that holds the key | 64 |
| length of the dealing in use, big-endian | 2 |
| the dealing in use (1.6) | that many |
| number of backups | 1 |
| for each backup: id of the group that holds it | 64 |
| for each backup: length of its dealing, big-endian | 2 |
| for each backup: its dealing | that many |
| ids of the retired dealings | 64 each |

## 11. State that cannot be put back, version 1

### 11.1 What it does

An enclave keeps state on storage it does not control: how many attempts
have been used, how much of a budget has been spent, the earliest time at
which something may happen. Sealing the state shows that the enclave
wrote it. It does not show that it is the *latest* thing the enclave
wrote. Whoever runs the machine can put back a copy from last week, and
the attempts are unused again.

Here the parties of a group (section 6) remember, for each state of their
combiner, which **version** is the latest: a number that only goes up, and
a digest. The combiner tells them of every change before it acts on it,
and when it starts it asks them whether the state it found is the latest.
If it is not, the combiner does not run on it.

The parties never see a state. They do not keep it either: this notices
that a state was put back, and does not bring one back.

### 11.2 What a party keeps

For each **state id**, 64 bytes, a party keeps a version: a **number** from
1 to 2⁶⁴ − 1 and a **digest** of 64 bytes. A state it has never been told
of has number 0.

A party takes a version only from its combiner (6.2), and only if

- its number is higher than the number the party holds for that state; or
- its number and its digest are the ones the party holds already.

So the number a party holds for a state never goes down, and the digest it
holds for a number never changes.

### 11.3 Recording a change

**1.** The combiner makes the new state and gives it a number higher than
the last, normally one higher. It **stores** the state before it tells
anyone.

**2.** It sends a `06` request with the state's id, the number and the
digest to every party of the group.

**3.** The change is **recorded** once more than half of the parties have
answered `00`: ⌊*n* / 2⌋ + 1 of them. Only then does the combiner act on
the new state: give out the answer, count the attempt as made.

**4.** If fewer did, the change is stored and not recorded. The combiner
does not act on it. It may send the same version again, or make a newer
one.

**5.** If any party answered `09`, that party holds a newer version or
another one with this number. The state is not the latest (11.4, step 3),
however many parties took it, and the combiner stops using it.

### 11.4 Starting

Before a combiner uses a state it has read from storage:

**1.** It checks that what it read is its own writing (11.5), and works
out its number and its digest. Something it did not write is not a state:
the combiner stops, and tells no party of it. If it found no state, the
number is 0.

**2.** It sends a `07` request with the state's id to every party. It
needs an answer from more than half of them. With fewer it cannot use the
state.

**3.** If any answer has a higher number than the stored state's, or the
same number and another digest, the stored state is **not the latest**.
The combiner refuses to use it, and no answer it gets later changes that.

**4.** Otherwise, if it found a state, it records that version (11.3,
steps 2 and 3) before it acts on it. This finishes a change that was cut
short between being stored and being recorded.

### 11.5 Rules for using it

- **Stored first, acted on last.** A state is stored before any party is
  told of it, and acted on only once it is recorded. In between, a
  combiner that stops finds the new state when it starts again and
  records it then.
- **The stored state must be the combiner's own writing.** It is sealed
  so that nobody else could have made it, with its id and its number
  under the seal. Otherwise whoever holds the storage writes a state with
  a number no party has heard of, and it passes 11.4.
- **The digest is of what is stored, not of the state.** A digest of a
  counter can be guessed. A digest of a sealed blob cannot, and it also
  ties the version to that one blob.
- **Ask every party, count more than half.** A change that every party
  holds is harder to put back than one that just over half hold (11.6).
- **One writer for a state at a time.** Two combiners that change the
  same state will each find the other's version and stop.
- **A state id is a digest of a name the application chose**, and the
  parties keep versions for their own group only. Two applications that
  share a group share its names.
- **A state that is lost stays lost.** The parties do not hold it. A
  combiner that finds no state where the parties know of one refuses
  (11.4, step 3), now and later. The application decides what a fresh
  start means and takes a new name for it.
- **The versions do not move with the keys.** After a reshare (section 8)
  the new group knows of no states. Record each state with the new group
  while the combiner that holds it is still running.

### 11.6 Why it holds

**A recorded version is found.** It was accepted by more than half of the
parties. At a start, more than half answer. Two sets of more than half
have a party in common, and that party's number for the state is at least
the recorded one, because a party's number never goes down (11.2).

**So an older state is refused.** If the stored state has a lower number
than a recorded one, that party's answer has a higher number (11.4, step
3).

**So is another state with the same number.** Suppose a state is put
back, and the combiner then writes a different state with the number the
recorded one has. A party that holds the recorded version answers with
that number and another digest. Without tampering this does not arise: a
combiner that follows 11.3 has stored every version it ever sent.

**A combiner that stops is not locked out.** Whatever it told a party was
stored first, so what it finds when it starts is at least as new as what
any party holds, and passes 11.4.

**What passes is the combiner's own latest writing**, as far as sealing
goes: nobody else can make a state that unseals, and none that the
combiner made after it has been recorded.

### 11.7 What it does not give

- **Nothing if enough parties are put back too.** A party's own record
  of versions is a file on its machine. To put a state back, the attacker
  needs more than half of the parties to answer without one that holds
  the latest version. If every party accepted that version, that means
  putting back more than half of the parties as well. If only just over
  half accepted it, one party (two, when *n* is even) is enough.
- **It notices; it does not repair.** A state that fails 11.4 stays
  refused. Whoever controls the combiner's storage can always stop it,
  by this or by deleting the state.
- **The parties do not keep the state**, and nothing here backs it up.
- **A change costs a request to every party**, and a start another. It is
  not for something that changes with every message.
- **The parties see when a state changes and how often**, and its id. Not
  its name, unless they can guess it, and never its contents.
- **One party can stop a state.** A party that answers with a number it
  was never told makes the stored state look old, and the combiner
  refuses it for good. A party is trusted not to, as it is trusted to
  keep its share; but where *n* − *t* parties may fail without a key
  being lost, here one is enough.
- **Whoever passes for the combiner can record versions.** A second copy
  of the combiner's code, known by evidence alone (6.8), can stop the
  first one's state by recording a higher number for it.
- **A party's answer is not signed.** The channel says who answered.
  There is nothing to show anyone else that a version was recorded.
- **A party never forgets a state.** It keeps a version for every state
  id it was told of, and nothing here removes one.
- **It is not a clock.** A state can hold a time, and a combiner in a
  place with no trustworthy clock still has to get the time from
  somewhere.
- **The combiner's own records of its keys (8.2) are not kept this way.**
  They are made again from the parties instead (section 12).

### 11.8 Encodings

A state id is SHA-512 of the 18 bytes `enclaveme/v1/state` followed by
the state's name.

| `kind` | Body | Answer |
|---|---|---|
| `06` | state id (64) ‖ number, big-endian (8) ‖ digest (64) | `status` |
| `07` | state id (64) | `00` ‖ number, big-endian (8) ‖ digest (64), or `status` |

A party that holds no version of the state answers `07` with number 0 and
64 zero bytes. A `06` request with number 0 could not be read.

| `status` | Meaning |
|---|---|
| `00` | The party holds this version |
| `01` | The request could not be read |
| `06` | The party itself failed, for example its storage |
| `09` | The party holds a higher number for the state, or another digest for this number |

## 12. Rebuilding the combiner's records, version 1

### 12.1 What it does

What the combiner keeps for a key (8.2, 10.2) is public, and it is all
that says which dealing of the key is in use. If it is lost, the parties
still hold their shares, and nobody knows what they are shares of. If an
older copy is put back, it names dealings the parties have since
forgotten, misses keys made since, and keeps keys removed since.

Here the parties say which keys they hold shares of and which dealings of
each, and the combiner makes its records again from that: a record that
is missing is made, one that is out of date is replaced, and one whose
key is gone is removed. The parties are the authority on which dealings
exist; the combiner's storage is a copy of what they told it.

The parties of a backup group (section 10) can be asked the same
questions. Where *t* of them hold a dealing of a key, the key has a
backup there, and if the record does not name it the backup is made
again.

The parties are asked only what they hold already. Each dealing is public
(1.6), so they reveal nothing secret: only which keys exist, by their
contexts. The questions are behind the sender rule like any other
request (6.2).

### 12.2 What the combiner keeps for a key

As 10.2. Nothing is added: the record says which dealing is in use, so
that a use asks for the right shares, and the parties check it.

### 12.3 Asking the parties

Two requests, both answered by a party from what it holds (6.2), without
unsealing any share:

- **Which keys (`08`).** The party answers with the contexts of the
  dealings it holds shares of, each once, in ascending byte order. The
  answer is a page: the request names the context to carry on after, and
  a party stops a page before it passes 65,536 bytes. An empty page is
  the end.
- **Which dealings (`09`).** The party answers with every dealing it
  holds a share of whose context is the one asked about.

A party answers what it holds, whichever group a share was dealt for: it
holds shares by their dealing (8.5). The combiner sorts that out (12.4).

### 12.4 Rebuilding a record

The combiner works with one group, the one that holds the key, and with
any groups it is told hold backups of the keys. For each context it was
told of by `08`, and each record it has:

**1.** It sends a `09` request with the context to every party, and needs
answers from *t* of them. A dealing is **usable** by a group if it has
the group's *t* and *n*, and at least *t* of the group's parties said
they hold it. It sends the same request to every party of each backup
group, and needs answers from that group's *t*. Nothing has changed if
too few answer.

**2.** If it has a record, the record names this group, the record's
dealing is usable, and every other usable dealing is among the record's
retired dealings, the holding group's part of the record is **current**.
It goes on at step 7.

**3.** If no dealing is usable:

- if the record names another group, that group may hold the key, and
  nothing changes here;
- if the record names a backup, or a backup group holds a dealing it
  can use, the key is to be restored from that (10.4), and nothing
  changes here;
- if every party answered, the key is **gone**: fewer than *t* shares of
  any dealing of it are left (6.5). The combiner sends a `04` request for
  every dealing found, and for those the record named, to every party,
  and the same for what each backup group's parties hold, and removes
  the record;
- otherwise the parties that did not answer may hold it, and nothing
  changes.

**4.** Otherwise the combiner takes the usable dealings, the one held by
the most parties first and, of those held as widely, the one the record
names, and collects *t* shares of the first it can (6.4, step 2). The
purpose is "deal again" to its own group (9.2), so recovery parties
(9.4) can give theirs.

**5.** If there was a record, the public key of the secret it put
together must be the record's. If not, it stops, and the record is left
as it was.

**6.** It deals the secret again, as in 8.3, steps 2 to 7: a new dealing
D′ with the group's *t* and *n* and the same context. Before any share of
D′ leaves it **writes the record**: the dealing in use is the one the
secret came from; the retired dealings are every other dealing found,
the dealing and the retired dealings of the old record, and D′; the
backups are the old record's, if any. Once every party has taken D′, D′ is
in use and the dealing the secret came from is retired. Then it clears
up (8.4).

If a party does not take D′, the record names the dealing the secret came
from, which *t* parties hold. The key can be used, and the next refresh
replaces it.

**7.** For each backup group, from what its parties said in step 1:

- if the record names a backup this group holds and its dealing is
  usable by the group, the backup is **current**. Any other dealing its
  parties hold that the record does not list is retired and cleared up;
- if no dealing is usable by the group and some of its parties did not
  answer, they may hold it, and the backup on the record, if any, is
  kept;
- if no dealing is usable and every party answered, the key has no
  backup here. A backup the record names here is struck off, and its
  dealing and anything else the parties hold are retired and cleared up;
- otherwise the parties hold a backup the record does not name, and it
  is **made again** as in 10.3, steps 1 to 7, from the dealing the
  record now names: the secret is collected from the holding group as
  "deal again" to the backup group (9.2), its public key checked as in
  step 5, and dealt to the backup group as a new dealing B. Every dealing
  the parties said they hold is retired with B before any share of B
  leaves. If they all take B it is the group's backup, and whatever
  backup the record named there before is retired.

The record is current if the holding group's part was and no backup
changed. A backup that could not be made again leaves the record as the
steps before left it, and the key is reported as failed, to be tried
again.

### 12.5 Making a key that already exists

Before it makes a key (6.3), the combiner asks every party which dealings
with the key's context it holds (`09`). If any dealing it is told of is
usable (12.4, step 1), the key exists, and the combiner makes none: two
secrets under one context could not be told apart, and a record rebuilt
for that context could be of either. It answers that the key exists. The
parties that hold dealings of the context that are not usable, the
leftovers of a removed key, are told to forget them.

A party that does not answer is not asked to take a share either: making
a key needs every party (6.3).

### 12.6 Rules for using it

- **Rebuild before making anything.** After the records were lost or put
  back, rebuild them before keys are made or data is sealed. 12.5 stops
  a second secret being made under a context the parties hold, but a
  combiner that is not asked to rebuild does not know which keys it has.
- **It is safe to run at every start.** Records that are current cost one
  `09` request to each party, and nothing changes.
- **One combiner at a time**, as in 8.5.
- **The group that holds the keys.** The combiner rebuilds with the
  group it uses the keys with. A record that names another group is
  taken for one from before a reshare to this group, and is out of date.
  A record that names this group as holding a backup of the key is not
  rebuilt: the backup's shares would become the key's, and the record
  would forget the group that holds it.
- **Backups.** Rebuild with the backup groups after a loss. A record made
  from nothing names no backup, and only asking the backup's parties
  (step 7) finds it; a rebuild without them leaves their shares unnamed
  until the backup is made again (10.3, step 3). The backup's parties
  must be running, all of them for a backup to be made again, and the
  holding group's parties must know their group (9.4), as when the
  backup was first made. Asking them costs a `09` request to each at
  every rebuild, so rebuild with the holding group alone at a start, and
  with the backup groups after a loss.
- **States are not rebuilt** (section 11). The parties remember a state's
  version and never its value. A state that was lost stays lost, and an
  older copy is still refused after the records are rebuilt.

### 12.7 Why it holds

**What is rebuilt is the key.** Each dealing a party holds was given to it
by its combiner (6.2), checked against its share (5.3), and is of the
secret the combiner dealt under that context. All the dealings of one
context with *t* holders are of the same secret: a key's dealings are of
its one secret (section 8), and a key that was removed left fewer than
*t* holders of every dealing (6.5), which is not usable. Making a key
whose context *t* parties hold is refused (12.5), so no second secret is
made under it.

**A record that is current is found current.** Its dealing is in use by
every party of its group, so every party that answers lists it; other
dealings of the key with *t* holders are dealings the combiner retired
and has not finished clearing up, and are on the record (8.6).

**An old record is found out.** After a refresh or a reshare to this
group, every party holds a dealing the old record does not list: the
dealing now in use. Any party that answers lists it, and it is usable,
so step 2 does not pass.

**A removed key is not brought back.** It was removed once
*n* − *t* + 1 parties had forgotten its shares (6.5), so no dealing of it
has *t* holders. A key is declared gone only when every party has
answered, so a key whose holders were out of reach is not mistaken for
one.

**Nothing is left behind unlisted.** Every dealing the parties told of
is on the record, in use or retired, before the first share of D′
leaves, as in 8.6.

**The public key is kept to.** Where a record existed, the secret must
have its public key (step 5). What was used under that key, signatures
and ciphertexts and sealed data, is still the key's.

**A backup that is found is the key's.** It is not taken on its
parties' word: no public key can be checked against a dealing, so a
dealing *t* of them report could be of any secret. It is made again
from the holding group's shares, whose secret has the record's public
key (step 5), and what the parties held is forgotten, as when a backup
is made again (10.3). What its parties report decides only whether the
key gets a backup there, and *t* of them could already restore the key
or refuse to.

**A backup that was forgotten is not brought back.** It was forgotten
once *n* − *t* + 1 of its parties had forgotten its shares (10.5), so
none is usable, and a key made after the backup has none there either.
Neither is given one.

**Rolled-back state stays refused.** Rebuilding touches only the records
of keys. It brings back the key that seals, so a state that was kept
unseals; whether it is the latest is section 11's, and is decided by the
parties' versions as before.

### 12.8 What it does not give

- **The parties' word for which keys exist.** *t* parties together can
  answer with a dealing of their own making under a key's context, and,
  where the combiner has no record to check the public key against, have
  it taken for the key. They could already use the key; this lets them
  swap it where nothing remembers its public key. One party alone cannot:
  a dealing it alone holds is not usable.
- **Nothing when the group is gone.** Fewer than *t* parties that answer
  rebuild nothing. A backup then needs a copy of the records (10.6).
- **Backups the combiner is not told of.** A backup is found only in the
  groups the combiner is given, and only where *t* of their parties
  answer and hold it.
- **The backup's parties' word for whether there is one.** *t* of them
  can hide a backup, and the key is given none there; they could already
  forget their shares. They can also have a backup made where there was
  none; it is of the key, which they could already restore.
- **States are not brought back** (12.6).
- **It notices more than it protects.** Whoever controls the combiner's
  storage can still delete it, and stop the keys being used until they
  are rebuilt.
- **A key is put together to rebuild it.** The secret is whole at the
  combiner, as at each use (6.8).
- **The parties learn which keys exist**, by their contexts, as they
  already do when they take a share.

### 12.9 Encodings

| `kind` | Body | Answer |
|---|---|---|
| `08` | `00`, to start; or `01` ‖ a context (0 to 255 bytes), to carry on after it | `00` ‖ for each context: its length (1) ‖ the context, or `status` |
| `09` | a context (0 to 255 bytes) | `00` ‖ for each dealing: its length, big-endian (2) ‖ the dealing (1.6), or `status` |

The contexts of an `08` answer are in ascending byte order, each after
the one in the request, and fill at most 65,536 bytes; an answer with
none is the end. A body that is not of these forms could not be read.

| `status` | Meaning |
|---|---|
| `01` | The request could not be read |
| `06` | The party itself failed, for example its storage |

## 13. Signed approvals, version 2

### 13.1 What it does

A party's check (9.4) can ask anything of the note. This section is one
check, ready-made: the party gives its share only if *k* people, from a
list the party was given, have each signed a statement of this one use of
this key, and only while the **terms** they signed allow: until a time,
and for a number of uses. The combiner's application collects the
signatures and sends them, with the terms, as the note. Nothing changes
in the messages of sections 6 and 9.

Version 1 had no terms: an approval was good for its subject for ever.
A version 1 note is no longer read, and approves nothing.

### 13.2 The statement

What an approver signs, for the group with id G (5.2), the key's context
C (the dealing's, 1.6), and the purpose's operation and subject (9.2):

| Field | Bytes |
|---|---|
| `"enclaveme/v1/approval"` | 21 |
| version, `02` | 1 |
| G | 64 |
| `operation` | 1 |
| `subject` | 64 |
| terms (13.3) | 28 |
| C | the rest, 0 to 255 |

G is the group whose parties are asked: the group that holds the key, or
for a restore (10.4) the backup's group. For a key of a virtual enclave,
C is `"key/"` ‖ the algorithm's id, big-endian (2) ‖ the key's name, and
for the secret that seals it is `"seal"`.

An approver signs it with ML-DSA-87 or ML-DSA-65 (FIPS 204), with an
empty context string, as any EnclaveMe signing key does.

### 13.3 The terms and the note

The **terms** are the same for every approval of one use:

| Field | Bytes |
|---|---|
| `until`: seconds since 1970-01-01 UTC, big-endian; 0 for never | 8 |
| `uses`: how many times each party gives its share, big-endian; 0 for no limit | 4 |
| approval id, chosen at random by whoever asks the approvers | 16 |

An approval stops counting once a party's clock reads `until` or later.
The approval id tells apart approvals of the same use on the same
`until` and `uses`, so that each has its own count (13.4, step 4).

The note:

| Field | Bytes |
|---|---|
| version, `02` | 1 |
| terms | 28 |
| `count` | 1 |
| `count` approvals, each: | |
| — approver id | 32 |
| — algorithm: `01` ML-DSA-87, `02` ML-DSA-65 | 1 |
| — signature | 4627 for ML-DSA-87, 3309 for ML-DSA-65 |
| the application's own | the rest |

An approver's id is the first 32 bytes of SHA-512(`"enclaveme/v1/approver"`
‖ algorithm ‖ public key). With a note of at most 65,469 bytes (9.2), a
note holds at most fourteen ML-DSA-87 approvals, or nineteen ML-DSA-65,
after the 30 bytes of version, terms and count. Anything after the approvals is the
application's, and this check does not read it.

### 13.4 What a party does

A party is given a list of approvers, each an algorithm and a public key,
a number *k* between 1 and the number of approvers, and operations that
need no approval, usually none or `05`. Keys that appear twice count once.
A list for which *k* approvals cannot fit in one note is refused when it
is given. It may also be given a **longest lasting** *L*, a **most uses**
*U*, or both, and keeps a store for counts.

On a `02` request that has passed 9.4, steps 1 to 3, the check approves
when the operation is one that needs no approval. Otherwise, with *now*
the party's clock in seconds since 1970, it approves only when:

1. The note begins with terms and approvals of this version (13.3);
2. The terms are good now and are terms the party takes: `until` is 0 or
   later than *now*; if the party has *L*, `until` is not 0 and is at
   most *now* + *L*; if it has *U*, `uses` is not 0 and is at most *U*;
3. *k* distinct approvers on the party's list each have an approval in
   the note whose algorithm is that approver's and whose signature
   verifies under the approver's key over the statement (13.2) for the
   party's own group, the dealing's context, the purpose's operation and
   subject, and the note's terms; and
4. If `uses` is not 0, the party has counted fewer than `uses` uses of
   this approval. It then **counts this use, and stores the count before
   it answers**. An approval is named for counting by SHA-512 of
   `"enclaveme/v1/approval-count"` ‖ the statement. A party with no store
   for counts does not approve an approval with a limit.

An approval from someone not on the list, a second approval from the same
approver, or one that does not verify, is passed over. A note that does
not read is no approvals. Otherwise the answer is `05`, as for any check
that refuses (4.2).

A use counted is not given back: if the share is not sent after all, or
the combiner does not get enough shares, the count stays. A party may
remove the count of an approval whose `until` has passed, since it
approves nothing more; a count with `until` 0 is kept.

### 13.5 Rules for using it

- **The list comes from somewhere the party trusts**, as its policy does.
  Whoever can change one party's list can approve anything that party
  gives a share for; *t* such parties, any use of the key.
- **Approvers keep their keys as the key they approve deserves**, ideally
  in an enclave of their own. *k* of them, with a combiner whose code the
  parties accept, can use the key at will.
- **Exempt dealing again where nobody can sign each time.** With `05`
  exempt, refresh, reshare and backup go ahead as before (9.4 still
  decides where a key may go). Without it, each needs approvals for the
  receiving group's id.
- **Sealing needs a standing approval.** Its subject is all zeros, so an
  approval to seal with a key is an approval to seal anything with it,
  until it expires or is used up.
- **Same list, same *k*, same *L* and *U*, on every party** of a group,
  or the key is as easy to use as its *t* most lenient parties make it.
- **Set *L* where approvals must not stand.** Without it, an approval
  with `until` 0 is good for ever, as every approval was in version 1.
  Sealing, whose subject is all zeros, is the case to think of first.
- **Ask every approver to sign the same terms.** The application picks
  `until`, `uses` and a fresh random id once, and shows them to each
  approver with the use.
- **A limit is per party.** The combiner needs *t* shares a use, and each
  of *n* parties gives at most `uses`, so the key is used at most
  ⌊*n* × `uses` / *t*⌋ times for one approval. With *t* greater than
  *n* / 2, an approval for one use is used once; for more than one use,
  or a smaller *t*, it may be used more often than it says.
- **The counts are kept in the store a party's shares are in**, and are
  as safe from being put back as that store is.

### 13.6 Why it holds

**An approval is for one use of one key in one group.** The statement
binds the group's id, the operation, the subject and the key's context,
under a label of its own, so it cannot be taken for a signature of
another kind or moved to another message, operation, key or group. The
party computes the statement itself from what it holds and was asked;
nothing in the note says what was signed.

**The approvals are what the combiner's code sent.** The note is in the
purpose, the purpose is the payload, and the payload is bound into the
combiner's evidence (9.6).

***k* means *k* people.** Approvals are counted by approver id, and each
id stands for one key on the party's list; the signature must verify
under that key. A key listed twice is one approver.

**The terms are the approvers'.** They are in the statement, so a
combiner that changes `until`, `uses` or the id in the note has
approvals of a statement nobody signed. A new id is a new approval,
which only the approvers can make.

**An expired approval needs *t* clocks set back.** Each party reads its
own clock. To use an approval after `until`, whoever runs the machines
has to set back the clock of every party that gives a share, *t* of them
a use.

**A limited approval is used up.** Each party counts, under one lock, and
stores the count before the share leaves. A party asked again after
`uses` uses refuses, whether or not it restarted in between. When
*t* > *n* / 2 and `uses` is 1, any two sets of *t* parties have a party
in common, and that party refuses the second time.

### 13.7 What it does not give

- **The clock is the host's.** An expiry holds against a combiner that
  replays a note, not against whoever runs *t* parties' machines and sets
  their clocks back. A party with a better time source can use it.
- **The counts are not state that cannot be put back (section 11).** A
  party's counts are in its own store. Whoever puts back the stores of
  *t* parties can use a limited approval again; whoever sets back the
  clocks too can do so after it expired, and once it expired its counts
  may already be gone.
- **A limit is exact only when *t* > *n* / 2 and `uses` is 1** (13.5).
- **The count is spent by asking.** A party counts a use when it
  approves, before its share reaches the combiner. A combiner that fails
  to collect *t* shares has still used up the parties it asked.
- **No approval without an expiry is ever forgotten** by a party that
  counted it.
- **It says nothing of the combiner.** *t* shares are the key, approved
  or not (9.7). The approvals decide what honest combiner code does with
  it.
- **The approvers see what they are shown.** They sign a digest; seeing
  the message is up to the application that asks them.
- **No revocation.** A key taken off a party's list stops counting there
  at once; approvals it made are still good on parties that have not
  been told.
- **Fourteen or nineteen approvals per use at most**, by the note's
  length. The list may be longer; only *k* of them must fit.

### 13.8 Encodings

This section adds no message and no status. The statement, the terms and
the note are those of 13.2 and 13.3.

### 13.9 Approver keys from a passkey

An approver's key may be derived from a passkey's pseudo-random function
(WebAuthn's `prf` extension; CTAP2's `hmac-secret`). This changes nothing
that a party does: the result is an ML-DSA key like any other, and a
party cannot tell. It fixes the derivation so that every implementation,
in a browser or talking to a security key, gets the same key from the
same passkey.

1. The PRF input, WebAuthn's `eval.first`, for a name N of 0 to 64 bytes
   (any fixed name; it tells apart several keys from one passkey):

   | Field | Bytes |
   |---|---|
   | `"enclaveme/v1/approver-passkey"` | 29 |
   | `00` | 1 |
   | N | 0 to 64 |

2. Talking to an authenticator with CTAP2 directly, the `hmac-secret`
   salt is SHA-256(`"WebAuthn PRF"` ‖ `00` ‖ input), which is what a
   browser sends for that input, so both get the same 32-byte output.
3. The PRF is always evaluated with user verification. An authenticator
   keeps one secret per credential for evaluations with it and one for
   those without, so the two give different outputs.
4. The seed is 32 bytes of HKDF-SHA-512 (RFC 5869) with the salt
   `"enclaveme/v1/approver-passkey-key"`, the PRF's 32-byte output as
   input key material, and as info one byte: the algorithm's code in the
   note (13.3), `01` for ML-DSA-87 and `02` for ML-DSA-65.
5. The key pair is the one EnclaveMe's software keys make from that
   seed, as for any other signing key of that algorithm.

The derivation is `enclaveme_core::passkey`, so that uses of the same key
outside a group, such as `enclaveme-fido`'s signatures by a person, make the
same key.

What it does not give:

- **The key is in memory while it signs.** The authenticator holds the
  secret it comes from; the ML-DSA key is made in the approver's process
  for each approval and wiped after. Someone controlling that process at
  that moment has the key.
- **A synced passkey is as safe as its sync.** Passkeys kept by a
  password manager or a platform's keychain may give the same PRF output
  on every device signed in to the account. Nothing in an approval says
  which kind made it; an approver who needs it to be one security key
  uses one.
- **Losing the passkey loses the key.** A replacement is a new approver,
  put on the parties' lists in place of the old.
