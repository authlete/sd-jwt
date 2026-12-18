CHANGES
=======

1.12 (2026-12-19)
-----------------

- `SDConstants` class
  - Added `vct#integrity` and `aka_vcts` to the default set of retained
    claims (that are not made selectively disclosable).

1.11 (2026-11-01)
-----------------

- `DigestDisclosureMap` class
  - bugfix: The unreferenced-disclosure check should use the hash algorithm
    of `_sd_alg`. Reported in Issue #17 and fixed in PR #18.

1.10 (2026-10-13)
-----------------

- `Disclosure` class
  - bugfix: The `equals(Object)` method should return `false` when passed
    `null` rather than throwing a `NullPointerException`. This issue was
    reported and fixed in PR #10.

- `SDObjectBuilder` class
  - Added `putSDClaims(Collection<Disclosure>)` method. PR #16

- `SDObjectDecoder` class
  - bugfix: When a disclosure's claim name is `_sd` or `...`, and its
    digest is listed in an `_sd` array, decoding with that disclosure
    should report an error (RFC 9901, Section 7.1(3)(c)(ii)(2)). PR #12
  - bugfix: Claim names extracted from disclosures should not conflict
    (RFC 9901, Section 7.1(3)(c)(ii)(3)). PR #13
  - bugfix: Multiple references to the same disclosure digest should be
    prohibited (RFC 9901, Section 7.1(4)). PR #14
  - bugfix: SD-JWTs with unreferenced disclosures should be rejected
    (RFC 9901, Section 7.1(5)). Reported in Issue #11 and fixed in PR #15.

1.9 (2026-05-02)
----------------

- `SDObjectDecoder` class
  - bugfix: Results of decoded array elements should also be processed
    recursively. This issue was reported by Issue #8 and fixed by PR #9.

- `SDObjectEncoder` class
  - Added `noDecoy()` method.
  - Added `encode(Map<String, Object>, boolean)` method.
  - Added `encode(List<?>, boolean)` method.

1.8 (2026-03-23)
----------------

- `SDUtility` class
  - Tuned Gson instance creation to address Issue #6.

1.7 (2025-10-31)
----------------

- `SDObjectDecoder` class
  - bugfix: Decoded values should also be processed recursively.
    This bug previously prevented nested `_sd` arrays and `...` values
    from being handled properly. (PR #5)

1.6 (2025-10-15)
----------------

- Changed the release version from Java 11 to Java 8.

1.5 (2024-12-18)
----------------

- `SDJWT` class
  - Added `getHashAlgorithm()` method.
  - Added `getSDHash()` method.

1.4 (2023-11-23)
----------------

- `SDConstants` class
  - Replaced `"type"` in the `RETAINED_CLAIMS` set with `"vct"` to align with
    the breaking change by the draft 01 of the SD-JWT VC specification.

1.3 (2023-06-22)
----------------

- New types
  - `SDObjectDecoder` class
  - `SDObjectEncoder` class

1.2 (2023-06-19)
----------------

Update to follow the following normative changes of the SD-JWT specification.

1. A tilde (`~`) is appended to "Combined Format for Issuance", resulting in
   that there is no formal difference between (a) Combined Format for Issuance
   and (b) Combined Format for Presentation without a binding JWT.
2. The format of the base JSON of Disclosure for an array element has changed
   from `[salt, [name, index], value]` to `[salt, value]`.
3. Disclosures for array elements are not put in the `_sd` array. Instead,
   each array element is replaced with `{"...": "<digest>"}`.
4. Terminology changes. The terms "Combined Format for Issuance" and "Combined
   Format for Presentation" are obsoleted, and the entire combined format is
   called "SD-JWT".

- `Disclosure` class
  - Added `Disclosure(Object)` constructor.
  - Added `toArrayElement()` method.
  - Added `toArrayElement(String)` method.
  - Removed `Disclosure(String, int, Object)` constructor.
  - Removed `Disclosure(String, String, int, Object)` constructor.
  - Removed `getClaimIndex()` method.

- `SDObjectBuilder` class
  - Removed `putSDClaim(String, int, Object)` method.
  - Removed `putSDClaim(String, String, int, Object)` method.

- New types
  - `SDJWT` class

- Removed types
  - `SDCombinedFormat` class
  - `SDIssuance` class
  - `SDPresentation` class

1.1 (2023-05-10)
----------------

Support Disclosures for array elements.

- `Disclosure` class
  - Added `Disclosure(String, int, Object)` constructor.
  - Added `Disclosure(String, String, int, Object)` constructor.
  - Added `getClaimIndex()` method.

- `SDObjectBuilder` class
  - Added `putSDClaim(String, int, Object)` method.
  - Added `putSDClaim(String, String, int, Object)` method.

1.0 (2023-02-28)
----------------

The initial implementation.

- New types
  - `Disclosure` class
  - `SDCombinedFormat` class
  - `SDIssuance` class
  - `SDObjectBuilder` class
  - `SDPresentation` class
