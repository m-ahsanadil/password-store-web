import { NextResponse } from "next/server";

export type JsonObject = Record<string, unknown>;

type ReadJsonResult =
  | { ok: true; body: JsonObject }
  | { ok: false; response: NextResponse };

/**
 * Parse a request body that must be a JSON object.
 * Invalid JSON, an empty body, or any non-object value (null, array,
 * number, string) yields one stable 400 response instead of a 500.
 */
export async function readJsonObject(request: Request): Promise<ReadJsonResult> {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return { ok: false, response: invalidJsonResponse() };
  }
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, response: invalidJsonResponse() };
  }
  return { ok: true, body: body as JsonObject };
}

function invalidJsonResponse() {
  return NextResponse.json(
    { success: false, error: "Invalid JSON body" },
    { status: 400 }
  );
}
