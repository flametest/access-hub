package service

import (
	"context"
	"time"

	"github.com/flametest/access-hub/internal/domain"
	"github.com/flametest/access-hub/internal/infra/model"
	"github.com/flametest/vita/verrors"
)

// identityUnclaimed reports whether an identity carries no user-controlled
// credential yet. Such a shell is created by trusted provisioning code (an
// admin assigning a workspace account): it grants nothing until the mailbox
// owner proves control through an email code, which flips email_verified.
func identityUnclaimed(ctx context.Context, repos identityClaimRepos, user *model.User) bool {
	if user == nil {
		return false
	}
	if user.PasswordHash != nil && *user.PasswordHash != "" {
		return false
	}
	n, err := repos.IdentityRepo().CountByUser(ctx, user.Id)
	if err != nil {
		// Fail closed: an unreadable binding set must not look unclaimed.
		return false
	}
	return n == 0
}

// identityBindableByEmail reports whether an account may be bound to this
// identity purely on the strength of its email address.
//
// An unverified identity that already has a password or social binding was
// created by whoever typed the address first. Binding a tenant account to it
// would hand that person access to the tenant's app (the pre-registration /
// email-squatting takeover). Only a verified address — or a still-unclaimed
// provisioning shell with no credential at all — is safe to address by email.
func identityBindableByEmail(ctx context.Context, repos identityClaimRepos, user *model.User) bool {
	if user == nil || user.Status != domain.UserStatusActive {
		return false
	}
	return user.EmailVerified || identityUnclaimed(ctx, repos, user)
}

// claimOptions controls what claimUnverifiedIdentity tears down.
type claimOptions struct {
	// keepIdentitySessionID keeps one identity-scope session alive. It is the
	// caller's own session when that caller just proved mailbox control
	// (e.g. an authenticated email verification).
	keepIdentitySessionID string
	// preserveTOTP keeps a confirmed TOTP enrollment. Social login uses it so
	// an existing second factor still gates the new session; email-code flows
	// delete it because the mailbox proof is the recovery authority (a
	// squatter must not be able to strand the owner behind their TOTP).
	preserveTOTP bool
}

// claimUnverifiedIdentity marks the address verified after mailbox control
// was proven (email code, password reset, or a provider's explicit
// verified-email claim). Credentials established before that proof belonged
// to whoever registered the address first, so they are discarded: password,
// social bindings, live sessions and — unless preserved — TOTP.
//
// This is what makes pre-registration harmless: the real mailbox owner always
// wins, and the squatter loses every credential they installed.
func claimUnverifiedIdentity(ctx context.Context, repos identityClaimRepos, user *model.User, opts claimOptions) error {
	if user == nil || user.EmailVerified {
		return nil
	}
	// Revoke refresh sessions first: identity-scope sessions plus every
	// workspace account bound to the identity (account sessions carry the
	// identity id in user_id too).
	now := time.Now()
	if opts.keepIdentitySessionID != "" {
		if err := repos.SessionRepo().RevokeAllForUserByScopeExcept(
			ctx, user.Id, domain.SessionScopeIdentity, opts.keepIdentitySessionID, now); err != nil {
			return err
		}
		accounts, err := repos.AccountRepo().ListByIdentity(ctx, user.Id)
		if err != nil {
			return err
		}
		for _, account := range accounts {
			if err := repos.SessionRepo().RevokeAllForAccount(ctx, account.Id, now); err != nil {
				return err
			}
		}
	} else {
		if err := repos.SessionRepo().RevokeAllForUser(ctx, user.Id, now); err != nil {
			return err
		}
	}
	if err := repos.OAuthRefreshTokenRepo().RevokeAllForUser(ctx, user.Id, now); err != nil {
		return err
	}
	// Social bindings added before verification are unproven: remove them so
	// a linked attacker-controlled provider cannot outlive the claim.
	bindings, err := repos.IdentityRepo().ListByUser(ctx, user.Id)
	if err != nil {
		return err
	}
	for _, binding := range bindings {
		if err := repos.IdentityRepo().Delete(ctx, binding.Id); err != nil {
			return err
		}
	}
	if !opts.preserveTOTP {
		if row, err := repos.TOTPSecretRepo().FindByUserID(ctx, user.Id); err == nil {
			if err := repos.TOTPSecretRepo().Delete(ctx, row.Id); err != nil {
				return err
			}
		}
	}
	// Commit the claim last: the verified flag plus the discarded password are
	// the state transition.
	return repos.UserRepo().UpdateFields(ctx, user.Id, map[string]any{
		"email_verified": true,
		"password_hash":  nil,
	})
}

// refuseUnverifiedBinding builds the actionable error used by every
// email-keyed binding path when an unverified identity already holds
// credentials. The mailbox owner can verify (password reset / email login)
// and the operation can then be retried.
func refuseUnverifiedBinding() error {
	return verrors.ConflictError("email is registered but not verified; the owner must verify the address before it can be linked")
}
