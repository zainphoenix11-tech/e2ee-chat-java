/**
 * Shamir's Secret Sharing over the prime finite field GF(2^521 - 1) using BigInt.
 *
 * Plain-language guide for students:
 * 1. Finite field GF(p):
 *    We do all arithmetic modulo the prime p = 2^521 - 1 (the 13th Mersenne prime).
 *    Why a prime field? Every nonzero number modulo a prime has a unique
 *    multiplicative inverse, so division works cleanly without fractions or
 *    floating-point rounding errors, and working mod p ensures shares do not leak
 *    the bit length of the secret.
 *
 * 2. Why p = 2^521 - 1 fits up to 64-byte secrets:
 *    A 64-byte secret is 512 bits. We prepend a single 1-byte length prefix
 *    (values 1..64) so leading zero bytes in the secret are preserved exactly.
 *    That takes at most 1 + 64 = 65 bytes = 520 bits, which is always strictly
 *    less than p = 2^521 - 1.
 *
 * 3. Splitting with a random polynomial:
 *    Suppose we want N shares where any K shares can recover the secret, but
 *    K - 1 shares reveal nothing. We pick a random polynomial of degree K - 1:
 *      f(x) = a_0 + a_1*x + a_2*x^2 + ... + a_{K-1}*x^{K-1}  (mod p)
 *    Here a_0 = f(0) is our encoded secret, and a_1 .. a_{K-1} are uniformly
 *    random numbers below p chosen via crypto.getRandomValues + rejection sampling.
 *    Each share i (for i = 1..N) is just the point (i, f(i)), formatted as
 *    "index:hexvalue". Because K - 1 points leave one degree of freedom, any
 *    secret value f(0) is equally consistent with K - 1 shares!
 *
 * 4. Reconstructing with Lagrange interpolation at x = 0:
 *    Given any m >= K distinct points (x_0, y_0), ..., (x_{m-1}, y_{m-1}), there
 *    is a unique polynomial of degree < m passing through them. To evaluate f(0)
 *    directly without solving a matrix, we compute the Lagrange basis value at 0
 *    for each point j:
 *      L_j(0) = product_{r != j} (0 - x_r) / (x_j - x_r)  (mod p)
 *    Dividing mod p means multiplying by the modular inverse, computed with the
 *    Extended Euclidean Algorithm. Summing y_j * L_j(0) mod p recovers f(0) = a_0.
 */

export const SHAMIR_PRIME = (1n << 521n) - 1n;
export const SHAMIR_MIN_THRESHOLD = 2;
export const SHAMIR_MAX_SHARES = 6;
export const SHAMIR_MAX_SECRET_BYTES = 64;

const SHARE_REGEX = /^([1-6]):([0-9a-fA-F]+)$/;

/** Normalizes any BigInt into the canonical range [0, SHAMIR_PRIME - 1]. */
function modPrime(value: bigint): bigint {
  const r = value % SHAMIR_PRIME;
  return r >= 0n ? r : r + SHAMIR_PRIME;
}

/**
 * Computes the multiplicative inverse of `a` modulo `SHAMIR_PRIME` using the
 * iterative Extended Euclidean Algorithm: finds x such that (a * x) mod p = 1.
 */
function modInverse(a: bigint): bigint {
  let t = 0n;
  let newT = 1n;
  let r = SHAMIR_PRIME;
  let newR = modPrime(a);

  if (newR === 0n) {
    throw new Error("Cannot invert zero in GF(p).");
  }

  while (newR !== 0n) {
    const quotient = r / newR;
    const nextT = t - quotient * newT;
    t = newT;
    newT = nextT;

    const nextR = r - quotient * newR;
    r = newR;
    newR = nextR;
  }

  if (r !== 1n) {
    throw new Error("Value is not invertible modulo prime.");
  }

  return t < 0n ? t + SHAMIR_PRIME : t;
}

/**
 * Generates a uniformly random BigInt in [0, SHAMIR_PRIME - 1] using
 * `crypto.getRandomValues` and rejection sampling.
 *
 * Why rejection sampling:
 * 521 bits fits in 66 bytes (528 bits) if we mask the top byte to 1 bit (`& 0x01`).
 * That produces values uniformly in [0, 2^521 - 1] = [0, p]. Rejecting the
 * single value `candidate === p` (probability 2^-521) guarantees an exact uniform
 * distribution below p with zero modulo bias.
 */
function randomFieldElement(): bigint {
  const buf = new Uint8Array(66);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    buf[0] &= 0x01; // Keep only the lowest bit of the top byte -> 521 bits total.
    let candidate = 0n;
    for (let i = 0; i < buf.length; i += 1) {
      candidate = (candidate << 8n) | BigInt(buf[i]);
    }
    if (candidate < SHAMIR_PRIME) {
      return candidate;
    }
  }
}

/**
 * Encodes 1..64 secret bytes into a field element by prepending a 1-byte length
 * prefix so leading zero bytes are preserved unambiguously.
 */
function encodeSecretBytesToField(secretBytes: Uint8Array): bigint {
  if (!(secretBytes instanceof Uint8Array)) {
    throw new Error("Secret must be a Uint8Array.");
  }
  if (secretBytes.byteLength === 0) {
    throw new Error("Secret must not be empty.");
  }
  if (secretBytes.byteLength > SHAMIR_MAX_SECRET_BYTES) {
    throw new Error(
      `Secret must be at most ${SHAMIR_MAX_SECRET_BYTES} bytes.`,
    );
  }

  let acc = BigInt(secretBytes.byteLength);
  for (let i = 0; i < secretBytes.byteLength; i += 1) {
    acc = (acc << 8n) | BigInt(secretBytes[i]);
  }
  return acc;
}

/**
 * Decodes a field element back into its original byte array.
 * If interpolation came from too few or tampered shares, the recovered integer
 * will be a random 521-bit field element; in that case we return its raw bytes
 * rather than throwing so callers/AES-GCM can cleanly detect mismatch.
 */
function decodeFieldToSecretBytes(value: bigint): Uint8Array<ArrayBuffer> {
  const hexRaw = value.toString(16);
  const hexPadded = hexRaw.length % 2 === 0 ? hexRaw : `0${hexRaw}`;
  const rawBytes = new Uint8Array(hexPadded.length / 2);
  for (let i = 0; i < rawBytes.length; i += 1) {
    rawBytes[i] = Number.parseInt(hexPadded.slice(i * 2, i * 2 + 2), 16);
  }

  if (rawBytes.length >= 2) {
    const declaredLen = rawBytes[0];
    if (
      declaredLen >= 1 &&
      declaredLen <= SHAMIR_MAX_SECRET_BYTES &&
      rawBytes.length === declaredLen + 1
    ) {
      return rawBytes.slice(1);
    }
  }

  return rawBytes;
}

/** Evaluates polynomial `coeffs[0] + coeffs[1]*x + ...` at `x` mod `SHAMIR_PRIME`. */
function evaluatePolynomial(coeffs: readonly bigint[], x: bigint): bigint {
  let acc = 0n;
  for (let i = coeffs.length - 1; i >= 0; i -= 1) {
    acc = modPrime(acc * x + coeffs[i]);
  }
  return acc;
}

/**
 * Splits `secretBytes` (1..64 bytes) into `n` Shamir shares with threshold `k`.
 *
 * Constraints: `2 <= k <= n <= 6`.
 * Returns `n` share strings formatted as `"index:hexvalue"` with index 1..n.
 */
export function split(
  secretBytes: Uint8Array,
  n: number,
  k: number,
): string[] {
  if (!Number.isInteger(n) || !Number.isInteger(k)) {
    throw new Error("n and k must be integers.");
  }
  if (
    k < SHAMIR_MIN_THRESHOLD ||
    n < k ||
    n > SHAMIR_MAX_SHARES
  ) {
    throw new Error(
      `Parameters must satisfy ${SHAMIR_MIN_THRESHOLD} <= k <= n <= ${SHAMIR_MAX_SHARES}.`,
    );
  }

  const secretScalar = encodeSecretBytesToField(secretBytes);

  // Build polynomial coefficients [a_0, a_1, ..., a_{k-1}]:
  // a_0 is the secret; a_1 .. a_{k-1} are uniformly random elements in GF(p).
  const coeffs: bigint[] = [secretScalar];
  for (let i = 1; i < k; i += 1) {
    coeffs.push(randomFieldElement());
  }

  const shares: string[] = [];
  for (let index = 1; index <= n; index += 1) {
    const y = evaluatePolynomial(coeffs, BigInt(index));
    shares.push(`${index}:${y.toString(16)}`);
  }

  // Best-effort clear polynomial coefficients from JS array.
  coeffs.fill(0n);

  return shares;
}

/**
 * Reconstructs the secret from `shares` (strings formatted as `"index:hexvalue"`)
 * using Lagrange interpolation at `x = 0` over GF(2^521 - 1).
 *
 * Requires at least 2 distinct valid shares (and at least `k` to recover the
 * true secret; passing `k - 1` shares produces an unrelated field element).
 */
export function combine(shares: readonly string[]): Uint8Array<ArrayBuffer> {
  if (!Array.isArray(shares) || shares.length < SHAMIR_MIN_THRESHOLD) {
    throw new Error(
      `At least ${SHAMIR_MIN_THRESHOLD} shares are required to combine.`,
    );
  }
  if (shares.length > SHAMIR_MAX_SHARES) {
    throw new Error(
      `At most ${SHAMIR_MAX_SHARES} shares are supported.`,
    );
  }

  const points: Array<{ x: bigint; y: bigint }> = [];
  const seenIndices = new Set<number>();

  for (const rawShare of shares) {
    if (typeof rawShare !== "string") {
      throw new Error("Each share must be a string.");
    }
    const trimmed = rawShare.trim();
    const match = SHARE_REGEX.exec(trimmed);
    if (!match) {
      throw new Error("Invalid share format. Expected index:hexvalue.");
    }

    const index = Number.parseInt(match[1], 10);
    if (seenIndices.has(index)) {
      throw new Error(`Duplicate share index: ${index}.`);
    }
    seenIndices.add(index);

    const y = BigInt(`0x${match[2]}`);
    if (y < 0n || y >= SHAMIR_PRIME) {
      throw new Error(`Share ${index} value is outside GF(p).`);
    }

    points.push({ x: BigInt(index), y });
  }

  // Lagrange interpolation at x = 0:
  //   f(0) = sum_{j} y_j * prod_{r != j} (-x_r) / (x_j - x_r)  (mod p)
  let secretScalar = 0n;
  for (let j = 0; j < points.length; j += 1) {
    const xj = points[j].x;
    const yj = points[j].y;

    let numerator = 1n;
    let denominator = 1n;
    for (let r = 0; r < points.length; r += 1) {
      if (r === j) {
        continue;
      }
      const xr = points[r].x;
      numerator = modPrime(numerator * modPrime(-xr));
      denominator = modPrime(denominator * modPrime(xj - xr));
    }

    const basisAtZero = modPrime(numerator * modInverse(denominator));
    secretScalar = modPrime(secretScalar + modPrime(yj * basisAtZero));
  }

  return decodeFieldToSecretBytes(secretScalar);
}
