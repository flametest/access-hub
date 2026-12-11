import type {
  InvitationPreview,
  Me,
  MfaChallenge,
  PendingInvitation,
  SessionItem,
  SignInMethod,
  SocialCompleteResult,
  SocialIdentity,
  TokenPair,
  TwoFaEnroll,
  TwoFaStatus,
  Workspace,
} from "@/lib/types";

/**
 * Defensive normalizers: the backend DTOs are still settling (design.md §8),
 * so raw responses are coerced into the canonical shapes in lib/types.ts.
 */

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

/** First non-empty string among candidates. */
function str(...values: unknown[]): string {
  for (const v of values) {
    if (typeof v === "string" && v.trim()) return v;
    if (typeof v === "number") return String(v);
  }
  return "";
}

function optStr(...values: unknown[]): string | undefined {
  const s = str(...values);
  return s || undefined;
}

export { asRecord, optStr, str, strList, pickList };

/** Accepts string[] or a comma-separated summary string; falls back to .name. */
function strList(...values: unknown[]): string[] {
  for (const v of values) {
    if (Array.isArray(v)) {
      const out = v
        .map((item) =>
          typeof item === "string"
            ? item
            : str(asRecord(item).name) || String(item),
        )
        .filter(Boolean);
      if (out.length > 0) return out;
    }
    if (typeof v === "string" && v.trim()) {
      return v
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
    }
  }
  return [];
}

function pickList(raw: unknown, keys: string[]): unknown[] {
  if (Array.isArray(raw)) return raw;
  const r = asRecord(raw);
  for (const key of keys) {
    const v = r[key];
    if (Array.isArray(v)) return v;
  }
  return [];
}

export function toMe(raw: unknown): Me {
  const r = asRecord(raw);
  const twoFa = r.two_fa_enabled ?? r.twoFaEnabled ?? r.two_fa ?? r.totp_enabled;
  return {
    id: str(r.id, r.user_id, r.userId, r.sub),
    username: str(r.username, r.user_name),
    email: str(r.email),
    email_verified: Boolean(r.email_verified ?? r.emailVerified),
    nickname:
      str(r.nickname, r.display_name, r.name) ||
      str(r.username, r.email) ||
      "there",
    avatar_url: optStr(r.avatar_url, r.avatar) ?? null,
    status: str(r.status, "unknown"),
    must_change_password: Boolean(r.must_change_password),
    two_fa_enabled: Boolean(twoFa),
  };
}

export function toTokenPair(raw: unknown): TokenPair | null {
  const r = asRecord(raw);
  const access = r.access_token ?? r.accessToken ?? r.token;
  if (typeof access !== "string" || !access) return null;
  const refresh = r.refresh_token ?? r.refreshToken;
  return {
    access_token: access,
    refresh_token: typeof refresh === "string" ? refresh : undefined,
    token_type: typeof r.token_type === "string" ? r.token_type : undefined,
  };
}

/**
 * Login responses double as 2FA challenges: a truthy `mfa_required` flag plus
 * a short-lived challenge token means the caller must continue at
 * POST /auth/login/2fa. Tolerates camelCase and a nested `mfa` object.
 */
export function toMfaChallenge(raw: unknown): MfaChallenge | null {
  const r = asRecord(raw);
  const nested = asRecord(r.mfa);
  const required = r.mfa_required ?? r.mfaRequired ?? nested.required;
  const token = str(
    r.mfa_token,
    r.mfaToken,
    nested.token,
    nested.mfa_token,
  );
  if (!required || !token) return null;
  return { mfa_required: true, mfa_token: token };
}

export function toTwoFaStatus(raw: unknown): TwoFaStatus {
  const r = asRecord(raw);
  const enabled = Boolean(
    r.enabled ?? r.two_fa_enabled ?? r.twoFaEnabled ?? r.active,
  );
  const confirmedRaw = r.confirmed ?? r.verified ?? r.confirmed_at;
  return {
    enabled,
    confirmed: confirmedRaw === undefined ? enabled : Boolean(confirmedRaw),
  };
}

export function toTwoFaEnroll(raw: unknown): TwoFaEnroll {
  const r = asRecord(raw);
  return {
    secret: str(r.secret, r.totp_secret, r.key),
    otpauth_uri: str(r.otpauth_uri, r.otpauth_url, r.otpauthUri, r.uri, r.url),
  };
}

export function toBackupCodes(raw: unknown): string[] {
  const r = asRecord(raw);
  return strList(r.backup_codes, r.backupCodes, r.codes, r.recovery_codes);
}

export function toWorkspace(raw: unknown): Workspace {
  const r = asRecord(raw);
  const app = asRecord(r.app);
  const org = asRecord(r.org);
  const oauthClientID = str(
    r.oauth_client_id,
    r.oauthClientId,
  );
  return {
    account_id: str(r.account_id, r.accountId, r.id),
    app_key: str(r.app_key, r.appKey, app.key),
    app_name: str(r.app_name, r.appName, app.name, r.workspace_name) || "Workspace",
    email: str(r.email, r.workspace_email, r.workspaceEmail, r.account_email),
    username: optStr(r.username, r.workspace_username),
    display_name: optStr(r.display_name, r.displayName, r.displayname),
    org_name: optStr(r.org_name, org.name),
    roles: strList(r.roles, r.role_names, r.roleNames, r.role_summary, r.role),
    status: str(r.status, "unknown").toLowerCase(),
    sso_ready: r.sso_ready === true && oauthClientID !== "" && str(r.redirect_uri, r.redirectUri) !== "",
    oauth_client_id: oauthClientID || undefined,
    redirect_uri: optStr(r.redirect_uri, r.redirectUri),
  };
}

export function toWorkspaces(raw: unknown): Workspace[] {
  return pickList(raw, ["workspaces", "items", "accounts", "data"]).map(
    toWorkspace,
  );
}

const METHOD_LABELS: Record<string, string> = {
  password: "Password",
  email: "Email code",
  google: "Google",
  microsoft: "Microsoft",
  facebook: "Facebook",
  apple: "Apple",
  totp: "Authenticator app",
  twofa: "Two-factor authentication",
};

export function toSignInMethods(raw: unknown): SignInMethod[] {
  return pickList(raw, ["methods", "items", "signin_methods", "data"]).map(
    (item): SignInMethod => {
      if (typeof item === "string") {
        const method = item.toLowerCase();
        return {
          method,
          label: METHOD_LABELS[method] ?? titleize(method),
          enabled: true,
        };
      }
      const m = asRecord(item);
      const method = str(m.method, m.type, m.key, "password").toLowerCase();
      return {
        method,
        label: str(m.label, m.name) || METHOD_LABELS[method] || titleize(method),
        detail: optStr(m.detail, m.description, m.email, m.masked, m.masked_hint),
        enabled: m.enabled === undefined ? true : Boolean(m.enabled),
      };
    },
  );
}

export function toInvitationPreview(raw: unknown): InvitationPreview {
  const r = asRecord(raw);
  const app = asRecord(r.app);
  return {
    app_name: str(r.app_name, r.appName, app.name, r.workspace_name) || "Workspace",
    app_key: optStr(r.app_key, r.appKey, app.key),
    email: str(r.email, r.invitee_email, r.invited_email),
    roles: strList(r.roles, r.role_names, r.roleNames),
    invited_by: optStr(r.invited_by, r.invited_by_email, r.inviter),
    expires_at: optStr(r.expires_at, r.expired_at, r.expires),
    auto_provision: Boolean(r.auto_provision ?? r.autoProvision ?? false),
  };
}

/** GET /me/social-identities rows. */
export function toSocialIdentity(raw: unknown): SocialIdentity {
  const r = asRecord(raw);
  const provider = str(r.provider, r.type, r.kind).toLowerCase();
  return {
    id: str(r.id, r.identity_id, r.identityId),
    provider: provider || "unknown",
    email: str(r.email, r.provider_email, r.mail),
    email_verified: Boolean(
      r.email_verified ?? r.emailVerified ?? r.verified ?? false,
    ),
    display_name: optStr(r.display_name, r.displayName, r.name, r.nickname),
    created_at: optStr(r.created_at, r.createdAt, r.linked_at, r.linkedAt),
  };
}

export function toSocialIdentities(raw: unknown): SocialIdentity[] {
  return pickList(raw, ["identities", "social_identities", "items", "data"])
    .map(toSocialIdentity)
    .filter((identity) => identity.id);
}

/** One GET /me/sessions row: a login session with its device fingerprint. */
export function toSession(raw: unknown): SessionItem {
  const r = asRecord(raw);
  return {
    id: str(r.id, r.session_id, r.sessionId),
    scope: str(r.scope) || "identity",
    app_key: str(r.app_key, r.appKey, r.app),
    device: str(r.device, r.user_agent, r.userAgent),
    ip: str(r.ip, r.remote_ip, r.remoteIp),
    last_used_at: optStr(r.last_used_at, r.lastUsedAt),
    rotation_count: Number(r.rotation_count ?? r.rotationCount ?? 0) || 0,
    created_at: str(r.created_at, r.createdAt),
    expires_at: str(r.expires_at, r.expiresAt),
    active: Boolean(r.active ?? false),
    current: Boolean(r.current ?? r.is_current ?? false),
  };
}

/** GET /me/sessions — the full session history, newest first. */
export function toSessions(raw: unknown): SessionItem[] {
  return pickList(raw, ["sessions", "items", "data"])
    .map(toSession)
    .filter((session) => session.id);
}

/** Email-matched invitations surfaced after a social sign-in. */
export function toPendingInvitations(raw: unknown): PendingInvitation[] {
  return pickList(raw, [
    "pending_invitations",
    "pendingInvitations",
    "invitations",
  ])
    .map((item): PendingInvitation => {
      if (typeof item === "string") {
        return { app_key: undefined, app_name: item };
      }
      const r = asRecord(item);
      const app = asRecord(r.app);
      return {
        app_key: optStr(r.app_key, r.appKey, app.key),
        app_name:
          str(r.app_name, r.appName, app.name, r.workspace_name, app.key) ||
          "Workspace",
      };
    })
    .filter((inv) => inv.app_name);
}

/**
 * POST /auth/social/complete: same duality as POST /auth/login — either the
 * 2FA challenge or a token pair, plus optional email-matched invitations.
 */
export function toSocialComplete(raw: unknown): SocialCompleteResult {
  const r = asRecord(raw);
  return {
    challenge: toMfaChallenge(raw),
    pair: toTokenPair(raw),
    pending_invitations: toPendingInvitations(r),
  };
}

function titleize(value: string): string {
  return value
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .trim();
}
