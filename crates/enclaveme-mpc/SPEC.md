# enclaveme-mpc specification

**EXPERIMENT. Nothing here has been audited or reviewed.** Section 1.10 says
exactly what has and has not been checked.

Each protocol in `enclaveme-mpc` is written down here before it is
implemented. So far there is one.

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
is a formal proof in the quantum random-oracle model.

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
- **No refresh or reshare yet.** Both are planned on top of this (1.11).

### 1.10 Where it comes from, and what has been checked

The construction is not new. Committing to each share together with a share
of a random mask, deriving a challenge from the commitments, and publishing
the masked polynomial goes back to Gennaro, Rabin and Rabin (*Simplified VSS
and fast-track multiparty computations*, PODC 1998). The hash-based form
with a single field-sized challenge is, as far as we can tell, the scheme
called Π_LA in Karim Baghery's *Π: A Unified Framework for Computational
Verifiable Secret Sharing* (IACR ePrint 2023/1669), which builds on Atapoor,
Baghery, Cozzo and Pedersen, *VSS from Distributed ZK Proofs and
Applications* (Asiacrypt 2023).

**Status of that claim:** this section was written from the papers'
abstracts and from memory of the construction. The full text of ePrint
2023/1669 could not be fetched while writing it, so the scheme above has
**not been compared line by line with the paper**, and the argument in 1.8
is our own, not the paper's proof. The header, the labels, the field and the
encodings are ours. Comparing this section with the paper is an open item
(DESIGN.md, section 15), and it is in scope for the external review.

`reference/sharing_v1.py` is a second implementation of this section,
written from this text and independent of the Rust code. The test vector in
1.12 comes from it, and the Rust tests must reproduce it byte for byte.

### 1.11 Versions and moving to another scheme

The first byte of every dealing and every share is the scheme's version. A
reader refuses a version it does not know. A change to anything in this
section, or a different scheme altogether, gets a new version number and a
new section here.

Moving a secret from one version to another is a **reshare**: a quorum
releases its shares to an attested enclave, which combines them and deals
again under the new version, and the parties replace their old shares once
everyone has accepted the new dealing (1.7). The same step changes *t*, *n*
or the set of parties. It is planned with the rest of the virtual enclave
(DESIGN.md, 7.4).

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
