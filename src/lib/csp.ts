/**
 * Content-Security-Policy for HTML responses, built per request.
 *
 * Scripts: only those carrying this request's nonce (Next.js adds it to its
 * own scripts when it sees the policy on the request), plus what they load
 * ('strict-dynamic'). No 'unsafe-inline' for scripts, so injected markup
 * cannot run code.
 *
 * Styles: 'unsafe-inline' is allowed because React and Radix UI render
 * style attributes into the HTML. Injected CSS cannot run code; the risk
 * that remains (visual spoofing, CSS-based data probing) is far smaller
 * than for scripts and is accepted.
 */
export function buildContentSecurityPolicy(
  nonce: string,
  isDevelopment: boolean
): string {
  const directives = [
    "default-src 'self'",
    // Dev mode (React refresh) needs eval; production never gets it.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${isDevelopment ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' blob: data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    ...(isDevelopment ? [] : ["upgrade-insecure-requests"]),
  ];
  return directives.join("; ");
}

/** 128-bit random nonce, base64. */
export function createNonce(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return btoa(String.fromCharCode(...bytes));
}
