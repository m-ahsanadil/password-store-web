import { NextRequest, NextResponse } from "next/server";
import {
  generatePassword,
  DEFAULT_OPTIONS,
  MAX_PASSWORD_LENGTH,
} from "@/lib/password-generator";

const MIN_API_LENGTH = 8;

/** Absent -> default; otherwise only the exact strings "true"/"false". */
function parseFlag(value: string | null, fallback: boolean): boolean | null {
  if (value === null) return fallback;
  if (value === "true") return true;
  if (value === "false") return false;
  return null;
}

/** Absent -> default; otherwise only plain decimal digits (no "16abc"). */
function parseLength(value: string | null): number | null {
  if (value === null) return DEFAULT_OPTIONS.length;
  if (!/^\d{1,3}$/.test(value)) return null;
  return Number(value);
}

// GET /api/generate-password — generate a secure random password
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);

    const length = parseLength(searchParams.get("length"));
    const uppercase = parseFlag(searchParams.get("uppercase"), DEFAULT_OPTIONS.uppercase);
    const lowercase = parseFlag(searchParams.get("lowercase"), DEFAULT_OPTIONS.lowercase);
    const numbers = parseFlag(searchParams.get("numbers"), DEFAULT_OPTIONS.numbers);
    const symbols = parseFlag(searchParams.get("symbols"), DEFAULT_OPTIONS.symbols);

    if (
      uppercase === null ||
      lowercase === null ||
      numbers === null ||
      symbols === null
    ) {
      return NextResponse.json(
        {
          success: false,
          error: "Character type options must be \"true\" or \"false\"",
        },
        { status: 400 }
      );
    }

    if (
      length === null ||
      length < MIN_API_LENGTH ||
      length > MAX_PASSWORD_LENGTH
    ) {
      return NextResponse.json(
        { success: false, error: "Password length must be between 8 and 128" },
        { status: 400 }
      );
    }

    if (!uppercase && !lowercase && !numbers && !symbols) {
      return NextResponse.json(
        { success: false, error: "Select at least one character type" },
        { status: 400 }
      );
    }

    const password = generatePassword({
      length,
      uppercase,
      lowercase,
      numbers,
      symbols,
    });

    return NextResponse.json({ success: true, data: { password } });
  } catch (error) {
    console.error("Generate password error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}
