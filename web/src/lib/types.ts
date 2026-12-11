/**
 * DTOs for the access-hub API (docs/design.md §8) plus the two invitation
 * endpoints. The backend is still landing, so responses are normalized
 * defensively in lib/normalize.ts — these types are the canonical shapes.
 */

/** Token pair from login/register/refresh and workspace token minting. */
export interface TokenPair {
  access_token: string;
  refresh_token?: string;
  token_type?: string;
}

export interface RegisterReq {
  username: string;
  email: string;
  password: string;
  nickname: string;
}

export interface LoginReq {
  identifier: string; // email or username
  password: string;
}

export interface SendEmailCodeReq {
  email: string;
  purpose: "reset" | "register" | "login";
}

/** POST /auth/email/verify — consumes a "register" code for the signed-in identity. */
export interface VerifyEmailReq {
  email: string;
  code: string;
}

export interface ResetPasswordReq {
  email: string;
  code: string;
  new_password: string;
}

/**
 * PATCH /me handles profile and password changes (design.md §8):
 * password changes require current_password and revoke other sessions.
 */
export interface UpdateMeReq {
  password: string;
  current_password?: string;
  nickname?: string;
}

export interface AcceptInvitationReq {
  code: string;
  /** Required when the invite auto-provisions a new Company ID (anonymous). */
  new_password?: string;
}

/**
 * POST /auth/login and POST /auth/email/login answer with this instead of a
 * token pair when the identity has TOTP 2FA enabled (design.md §12 M4).
 */
export interface MfaChallenge {
  mfa_required: true;
  /** Short-lived (5 min) JWT authorizing exactly one /auth/login/2fa call. */
  mfa_token: string;
}

/** POST /auth/login/2fa — `code` accepts a TOTP value or a backup code. */
export interface Login2FaReq {
  mfa_token: string;
  code: string;
}

/** GET /me/2fa/status. */
export interface TwoFaStatus {
  enabled: boolean;
  /** False while enrollment is in progress (secret issued but unconfirmed). */
  confirmed: boolean;
}

/** POST /me/2fa/enroll — issues (or re-issues) the TOTP secret. */
export interface TwoFaEnroll {
  secret: string;
  otpauth_uri: string;
}

/** POST /me/2fa/disable. */
export interface TwoFaDisableReq {
  password: string;
}

/** Primary identity (users table) — GET /me. */
export interface Me {
  id: string;
  username: string;
  email: string;
  /** The address has been proven (email code / provider claim). */
  email_verified: boolean;
  nickname: string;
  avatar_url?: string | null;
  status: string;
  must_change_password: boolean;
  /** TOTP two-factor authentication is enabled (and confirmed). */
  two_fa_enabled: boolean;
}

/** Workspace account row — GET /me/workspaces and GET /me/workspaces/{id}. */
export interface Workspace {
  account_id: string;
  app_key: string;
  app_name: string;
  /** Workspace (per-app) email — not the primary identity email. */
  email: string;
  username?: string;
  display_name?: string;
  org_name?: string;
  roles: string[];
  /** active | pending_activation | disabled */
  status: string;
  /**
   * Portal-initiated SSO jump ("Open" → the app's OIDC code flow). Present
   * when the app has an active confidential authorization-code client;
   * without it Open falls back to the workspace detail page.
   */
  sso_ready?: boolean;
  oauth_client_id?: string;
  redirect_uri?: string;
}

/** GET /me/signin-methods. */
export interface SignInMethod {
  method: string;
  label: string;
  detail?: string;
  enabled: boolean;
}

/**
 * One login session / device — GET /me/sessions (also DELETE /me/sessions{,/:id}).
 * The endpoint returns the full history; `active` distinguishes live sessions
 * from revoked or expired ones.
 */
export interface SessionItem {
  id: string;
  /** identity (portal) | account (workspace) */
  scope: string;
  /** Workspace app key for account-scope sessions. */
  app_key: string;
  /** Raw User-Agent string captured at sign-in. */
  device: string;
  ip: string;
  last_used_at?: string | null;
  rotation_count: number;
  created_at: string;
  expires_at: string;
  /** Neither revoked nor expired. */
  active: boolean;
  /** The session the request was authenticated with. */
  current: boolean;
}

/** POST /invitations/redeem response. */
export interface InvitationPreview {
  app_name: string;
  app_key?: string;
  email: string;
  roles: string[];
  invited_by?: string;
  expires_at?: string;
  auto_provision: boolean;
}

/**
 * Social credential linked to the primary identity —
 * GET /me/social-identities (design.md §12 M5).
 */
export interface SocialIdentity {
  id: string;
  /** google | microsoft | facebook | apple */
  provider: string;
  email: string;
  email_verified: boolean;
  display_name?: string;
  created_at?: string;
}

/**
 * Workspace invite matched by the verified provider email after a social
 * sign-in (shown as a "pending invitations" strip on /social/complete).
 */
export interface PendingInvitation {
  app_key?: string;
  app_name: string;
}

/**
 * POST /auth/social/complete answer: either a token pair (plus optional
 * email-matched pending invitations) or the same 2FA challenge as password
 * login (continue at POST /auth/login/2fa).
 */
export interface SocialCompleteResult {
  pair: TokenPair | null;
  challenge: MfaChallenge | null;
  pending_invitations: PendingInvitation[];
}
