import {
  generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse,
} from "@simplewebauthn/server";

const TIMEOUT = 120_000;
const MAX_KEYS = 10;

async function issue(db, origin, options, sessionId = null) {
  const id = crypto.randomUUID();
  await db.prepare(
    "INSERT INTO passkey_challenges (id, origin, session_id, challenge, user_handle, expires_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).bind(id, origin, sessionId, options.challenge, options.user?.id ?? null, Date.now() + TIMEOUT).run();
  return { id, options };
}

// Consume before verification, including on failure. A NULL session denotes sign-in only.
function consume(db, origin, id, sessionId = null) {
  return db.prepare(
    "DELETE FROM passkey_challenges WHERE id = ? AND origin = ? AND session_id IS ? AND expires_at > ? RETURNING challenge, user_handle"
  ).bind(id, origin, sessionId, Date.now()).first();
}

export function passkeyRoutes({ json, parseJson, requireWebSession, confirmPassword, checkTurnstile, signIn }) {
  const denied = () => json({ error: "Passkey verification failed" }, 401);

  function route(path, handler, publicLogin = false) {
    return ["POST", "/api/passkeys/" + path, async (request, env) => {
      const { origin, hostname, protocol } = new URL(request.url);
      if ((protocol !== "https:" && hostname !== "localhost") || request.headers.get("Origin") !== origin) {
        return json({ error: "A secure, same-origin request is required" }, 403);
      }
      const auth = publicLogin ? null : await requireWebSession(request, env);
      if (auth && !auth.ok) return auth.response;
      const body = await parseJson(request, 65536);
      if (!body || typeof body !== "object" || Array.isArray(body)) return denied();
      return handler({ request, env, db: env.DB, body, auth, origin, rpID: hostname });
    }];
  }

  async function list({ db, auth, rpID }) {
    const { results } = await db.prepare(
      "SELECT id, created_at AS createdAt, last_used_at AS lastUsedAt FROM passkeys WHERE user_id = ? AND rp_id = ? ORDER BY id DESC"
    ).bind(auth.user.id, rpID).all();
    return json({ keys: results });
  }

  async function remove({ request, env, db, auth, rpID, body }) {
    const error = await confirmPassword(request, env, auth.user, body.confirmPassword);
    if (error) return error;
    if (!Number.isSafeInteger(body.id)) return denied();
    await db.prepare("DELETE FROM passkeys WHERE user_id = ? AND rp_id = ? AND id = ?")
      .bind(auth.user.id, rpID, body.id).run();
    return json({ ok: true });
  }

  async function registerOptions({ request, env, db, auth, rpID, origin, body }) {
    const error = await confirmPassword(request, env, auth.user, body.confirmPassword);
    if (error) return error;
    const { results } = await db.prepare(
      "SELECT credential_id AS id FROM passkeys WHERE user_id = ? AND rp_id = ?"
    ).bind(auth.user.id, rpID).all();
    if (results.length >= MAX_KEYS) return json({ error: "Passkey limit reached" }, 409);
    const options = await generateRegistrationOptions({
      rpName: "2FAuth", rpID, userName: auth.user.username,
      userID: await crypto.subtle.digest("SHA-256", new TextEncoder().encode(
        "2fauth:webauthn:" + rpID + ":" + auth.user.id + ":" + env.SESSION_PEPPER
      )).then((buffer) => new Uint8Array(buffer)),
      preferredAuthenticatorType: "localDevice",
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      excludeCredentials: results, timeout: TIMEOUT, attestationType: "none",
    });
    return json(await issue(db, origin, options, auth.sessionId));
  }

  async function registerVerify({ db, auth, origin, rpID, body }) {
    const ticket = await consume(db, origin, String(body.id), auth.sessionId);
    if (!ticket) return denied();
    const result = await verifyRegistrationResponse({
      response: body.credential, expectedOrigin: origin, expectedRPID: rpID,
      expectedChallenge: ticket.challenge, requireUserVerification: true,
    }).catch(() => null);
    if (!result?.verified) return denied();
    const { credential } = result.registrationInfo;
    const inserted = await db.prepare(
      `INSERT INTO passkeys (user_id, rp_id, user_handle, credential_id, public_key, counter, created_at)
       SELECT user_id, ?, ?, ?, ?, ?, ? FROM sessions WHERE id = ? AND user_id = ?
       AND (SELECT COUNT(*) FROM passkeys WHERE user_id = ? AND rp_id = ?) < ?
       ON CONFLICT(credential_id) DO NOTHING`
    ).bind(rpID, ticket.user_handle, credential.id, credential.publicKey, credential.counter,
      new Date().toISOString(), auth.sessionId, auth.user.id, auth.user.id, rpID, MAX_KEYS).run();
    return inserted.meta.changes === 1 ? json({ ok: true }) : denied();
  }

  async function loginOptions({ request, env, db, origin, rpID, body }) {
    const error = await checkTurnstile(request, env, body);
    if (error) return error;
    const options = await generateAuthenticationOptions({
      rpID, timeout: TIMEOUT, userVerification: "required",
    });
    return json(await issue(db, origin, options));
  }

  async function loginVerify({ request, env, db, origin, rpID, body }) {
    const ticket = await consume(db, origin, String(body.id));
    if (!ticket || typeof body.credential?.id !== "string") return denied();
    const key = await db.prepare(
      `SELECT p.*, u.username, u.role FROM passkeys p JOIN users u ON p.user_id = u.id
       WHERE p.rp_id = ? AND p.credential_id = ?`
    ).bind(rpID, body.credential.id).first();
    if (!key || key.user_handle !== body.credential.response?.userHandle) return denied();
    const result = await verifyAuthenticationResponse({
      response: body.credential, expectedOrigin: origin, expectedRPID: rpID,
      expectedChallenge: ticket.challenge, requireUserVerification: true,
      credential: { id: key.credential_id, publicKey: new Uint8Array(key.public_key), counter: key.counter },
    }).catch(() => null);
    if (!result?.verified) return denied();
    const update = await db.prepare(
      "UPDATE passkeys SET counter = ?, last_used_at = ? WHERE id = ? AND counter = ?"
    ).bind(result.authenticationInfo.newCounter, new Date().toISOString(), key.id, key.counter).run();
    if (update.meta.changes !== 1) return denied();
    return signIn(request, env, { id: key.user_id, username: key.username, role: key.role });
  }

  return [
    route("list", list), route("remove", remove),
    route("register/options", registerOptions), route("register/verify", registerVerify),
    route("login/options", loginOptions, true), route("login/verify", loginVerify, true),
  ];
}
