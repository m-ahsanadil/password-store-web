import { NextRequest, NextResponse } from "next/server";
import { generatePassword, DEFAULT_OPTIONS } from "@/lib/password-generator";

// GET /api/generate-password — generate a secure random password
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);

    const length = parseInt(searchParams.get("length") || "16", 10);
    const uppercase = searchParams.get("uppercase") !== "false";
    const lowercase = searchParams.get("lowercase") !== "false";
    const numbers = searchParams.get("numbers") !== "false";
    const symbols = searchParams.get("symbols") !== "false";

    if (length < 8 || length > 128) {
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
