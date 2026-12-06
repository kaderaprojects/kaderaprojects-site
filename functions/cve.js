// Server-side redirect for the "Look up a CVE" form on the front page.
// Runs on Cloudflare Pages Functions. The browser runs no script.
// Only a well-formed CVE ID is passed on; anything else gets a plain 400.
const CVE_ID = /^CVE-\d{4}-\d{4,7}$/;

export function onRequestGet({ request }) {
  const id = (new URL(request.url).searchParams.get("id") || "").trim().toUpperCase();
  if (CVE_ID.test(id)) {
    return new Response(null, {
      status: 302,
      headers: {
        "Location": "https://cvesentinel.com/report/" + id,
        "Cache-Control": "no-store",
        "Referrer-Policy": "strict-origin-when-cross-origin",
      },
    });
  }
  return new Response("That is not a CVE ID. Use the form CVE-2026-12345.\n", {
    status: 400,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
