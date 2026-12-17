import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import {
  generatePassword,
  secureRandomIndex,
  MAX_PASSWORD_LENGTH,
} from "@/lib/password-generator";
import { GET } from "@/app/api/generate-password/route";

const ALL = { uppercase: true, lowercase: true, numbers: true, symbols: true };
const SYMBOLS = "!@#$%^&*()_+-=[]{}|;:,.<>?";

afterEach(() => {
  vi.restoreAllMocks();
});

/** Make crypto.getRandomValues return the given 32-bit values in order. */
function feedRandom(values: number[]) {
  const queue = [...values];
  return vi
    .spyOn(globalThis.crypto, "getRandomValues")
    .mockImplementation(<T extends ArrayBufferView | null>(array: T): T => {
      const view = array as unknown as Uint32Array;
      for (let i = 0; i < view.length; i++) {
        const next = queue.shift();
        if (next === undefined) throw new Error("random queue empty");
        view[i] = next;
      }
      return array;
    });
}

describe("secureRandomIndex", () => {
  it("rejects values from the biased tail instead of wrapping them", () => {
    // 2^32 % 26 = 22, so 0xFFFFFFFF lies in the last, incomplete block.
    // Plain modulo would map it to 21 and favour low indexes.
    const spy = feedRandom([0xffffffff, 5]);
    expect(secureRandomIndex(26)).toBe(5);
    expect(spy).toHaveBeenCalledTimes(2);
  });

  it("accepts the largest unbiased value", () => {
    const limit = Math.floor(2 ** 32 / 26) * 26; // first rejected value
    feedRandom([limit - 1]);
    expect(secureRandomIndex(26)).toBe((limit - 1) % 26);
  });

  it.each([0, -1, 1.5, Number.NaN, 2 ** 32 + 1])(
    "refuses an invalid range %s",
    (n) => {
      expect(() => secureRandomIndex(n)).toThrow(RangeError);
    }
  );

  it("stays within range and covers every index", () => {
    const seen = new Set<number>();
    for (let i = 0; i < 2000; i++) {
      const value = secureRandomIndex(7);
      expect(value).toBeGreaterThanOrEqual(0);
      expect(value).toBeLessThan(7);
      seen.add(value);
    }
    expect(seen.size).toBe(7);
  });
});

describe("generatePassword", () => {
  it("does not map a biased random value to a character", () => {
    // Plain modulo maps 0xFFFFFFFF to "v" (index 21); rejection sampling
    // discards it and uses the next value, 5 -> "f".
    feedRandom([0xffffffff, 5]);
    expect(
      generatePassword({
        length: 1,
        uppercase: false,
        lowercase: true,
        numbers: false,
        symbols: false,
      })
    ).toBe("f");
  });

  it.each([4, 5, 16, 64, MAX_PASSWORD_LENGTH])(
    "returns exactly %i characters",
    (length) => {
      expect(generatePassword({ length, ...ALL })).toHaveLength(length);
    }
  );

  it("refuses a length shorter than the number of required types", () => {
    expect(() => generatePassword({ length: 3, ...ALL })).toThrow(RangeError);
    expect(() =>
      generatePassword({
        length: 1,
        uppercase: true,
        lowercase: true,
        numbers: false,
        symbols: false,
      })
    ).toThrow(RangeError);
  });

  it.each([MAX_PASSWORD_LENGTH + 1, 0, -5, 12.5, Number.NaN, Infinity])(
    "refuses an invalid length %s",
    (length) => {
      expect(() => generatePassword({ length, ...ALL })).toThrow(RangeError);
    }
  );

  it("refuses when no character type is selected", () => {
    expect(() =>
      generatePassword({
        length: 16,
        uppercase: false,
        lowercase: false,
        numbers: false,
        symbols: false,
      })
    ).toThrow();
  });

  it("includes every selected type, even at the minimum length", () => {
    for (let i = 0; i < 200; i++) {
      const password = generatePassword({ length: 4, ...ALL });
      expect(password).toMatch(/[A-Z]/);
      expect(password).toMatch(/[a-z]/);
      expect(password).toMatch(/[0-9]/);
      expect([...password].some((c) => SYMBOLS.includes(c))).toBe(true);
    }
  });

  it("uses only characters from the selected types", () => {
    for (let i = 0; i < 200; i++) {
      const password = generatePassword({
        length: 32,
        uppercase: false,
        lowercase: true,
        numbers: true,
        symbols: false,
      });
      expect(password).toMatch(/^[a-z0-9]{32}$/);
    }
  });
});

describe("GET /api/generate-password", () => {
  async function call(query: string) {
    const res = await GET(
      new NextRequest(`http://localhost/api/generate-password${query}`)
    );
    return { status: res.status, json: await res.json() };
  }

  it("generates with defaults", async () => {
    const res = await call("");
    expect(res.status).toBe(200);
    expect(res.json.data.password).toHaveLength(16);
  });

  it("honours a valid length and type selection", async () => {
    const res = await call("?length=20&symbols=false&numbers=false");
    expect(res.status).toBe(200);
    expect(res.json.data.password).toMatch(/^[A-Za-z]{20}$/);
  });

  it.each([
    "?length=abc",
    "?length=16abc",
    "?length=12.5",
    "?length=",
    "?length=7",
    "?length=129",
    "?length=1e2",
    "?uppercase=no",
    "?symbols=FALSE",
    "?uppercase=false&lowercase=false&numbers=false&symbols=false",
  ])("rejects %s with 400", async (query) => {
    const res = await call(query);
    expect(res.status).toBe(400);
    expect(res.json.success).toBe(false);
  });
});
