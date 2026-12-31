/** Shared runtime builder for fake key-like test values. Never write live-key-shaped literals. */
export const FAKE_TOKEN = "_FAKE_FOR_TESTS_";

function base64urlJson(value) {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
}

export function fakeSkLive(suffix) {
  return "sk_" + "live_" + FAKE_TOKEN + suffix;
}

export function fakeSkTest(suffix) {
  return "sk_" + "test_" + FAKE_TOKEN + suffix;
}

export function fakeRkLive(suffix) {
  return "rk_" + "live_" + FAKE_TOKEN + suffix;
}

export function fakeRkTest(suffix) {
  return "rk_" + "test_" + FAKE_TOKEN + suffix;
}

export function fakePkLive(suffix) {
  return "pk_" + "live_" + FAKE_TOKEN + suffix;
}

export function fakePkTest(suffix) {
  return "pk_" + "test_" + FAKE_TOKEN + suffix;
}

export function fakeWhsec(suffix) {
  return "wh" + "sec_" + FAKE_TOKEN + suffix;
}

export function fakeSbp(suffix) {
  return "sb" + "p_" + FAKE_TOKEN + suffix;
}

export function fakeJwt(role, suffix = "sig") {
  const header = base64urlJson({ alg: "HS256", typ: "JWT" });
  const payload = base64urlJson({ role, marker: FAKE_TOKEN });
  return `${header}.${payload}.${FAKE_TOKEN}${suffix}`;
}
