package api_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"github.com/flametest/access-hub/internal/domain"
	"github.com/flametest/access-hub/internal/infra/model"
	"github.com/flametest/vita/vgorm"
	"github.com/google/uuid"
)

// Regression coverage for the email-squatting takeover: an unverified
// registration installs a password for an address it does not own, and every
// email-keyed binding/merge path must refuse it until the mailbox is proven.

var sixDigitCode = regexp.MustCompile(`\b(\d{6})\b`)

// randomPassword builds a policy-compliant throwaway credential so tests never
// embed credential literals in source.
func randomPassword(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("generate password: %v", err)
	}
	return "Aa1!" + base64.RawURLEncoding.EncodeToString(buf)
}

// emailedCode returns the most recent N-digit code sent to email whose body
// contains marker.
func emailedCode(t *testing.T, env *oauthEnv, email, marker string) string {
	t.Helper()
	marker = strings.ToLower(marker)
	for i := len(env.tc.Mail.Messages) - 1; i >= 0; i-- {
		message := env.tc.Mail.Messages[i]
		if !strings.EqualFold(message.To, email) ||
			!strings.Contains(strings.ToLower(message.Body), marker) {
			continue
		}
		if code := sixDigitCode.FindString(message.Body); code != "" {
			return code
		}
	}
	t.Fatalf("no %q code emailed to %s (messages: %+v)", marker, email, env.tc.Mail.Messages)
	return ""
}

// registerRaw registers through the public endpoint and leaves the identity
// unverified — the attacker's starting position.
func registerRaw(t *testing.T, env *oauthEnv, username, email, password string) string {
	t.Helper()
	status, body := env.doJSON("POST", "/api/v1/auth/register", "", map[string]any{
		"username": username, "email": email, "password": password,
	})
	if status != 201 {
		t.Fatalf("register %s: %d %v", username, status, body)
	}
	return env.str(env.asMap(body), "access_token")
}

// resetCodeRateLimit clears the shared 60s per-email code cooldown so a test
// can request a second purpose code immediately after registration.
func resetCodeRateLimit(env *oauthEnv, email string) {
	_ = env.tc.KV().Del(context.Background(), "rl:sendcode:"+email)
}

func TestUnverifiedRegistrationCannotBeProvisioned(t *testing.T) {
	env := newOAuthEnv(t)
	roleID := env.createAppWithRole("squat")
	const email = "victim@test.dev"
	squatterPass := randomPassword(t)
	ownerPass := randomPassword(t)
	accountPass := randomPassword(t)

	_ = registerRaw(t, env, "squatter", email, squatterPass)

	status, body := env.doJSON("POST", "/api/v1/admin/apps/squat/accounts", env.rootToken, map[string]any{
		"email": email, "role_ids": []string{roleID}, "password": accountPass,
	})
	if status != 409 {
		t.Fatalf("provisioning an unverified identity must 409, got %d %v", status, body)
	}

	// The mailbox owner recovers with a reset code: it proves control, claims
	// the identity and evicts the squatter's password.
	resetCodeRateLimit(env, email)
	status, body = env.doJSON("POST", "/api/v1/auth/email/code", "", map[string]any{
		"email": email, "purpose": "reset",
	})
	if status != 202 {
		t.Fatalf("send reset code: %d %v", status, body)
	}
	code := emailedCode(t, env, email, "verification code is")
	status, body = env.doJSON("POST", "/api/v1/auth/password/reset", "", map[string]any{
		"email": email, "code": code, "new_password": ownerPass,
	})
	if status != 200 {
		t.Fatalf("password reset: %d %v", status, body)
	}

	status, body = env.doJSON("POST", "/api/v1/auth/login", "", map[string]any{
		"identifier": email, "password": squatterPass,
	})
	if status != 401 {
		t.Fatalf("squatter's pre-claim password must be dead, got %d %v", status, body)
	}

	status, body = env.doJSON("POST", "/api/v1/auth/login", "", map[string]any{
		"identifier": email, "password": ownerPass,
	})
	if status != 200 {
		t.Fatalf("owner login after claim: %d %v", status, body)
	}
	ownerToken := env.str(env.asMap(body), "access_token")

	status, body = env.doJSON("POST", "/api/v1/admin/apps/squat/accounts", env.rootToken, map[string]any{
		"email": email, "role_ids": []string{roleID}, "password": accountPass,
	})
	if status != 201 {
		t.Fatalf("provisioning after verification: %d %v", status, body)
	}
	accountID := env.str(env.asMap(body), "account_id")
	status, body = env.doJSON("POST", "/api/v1/me/workspaces/"+accountID+"/token", ownerToken, nil)
	if status != 200 {
		t.Fatalf("owner workspace token: %d %v", status, body)
	}
}

func TestSocialMergeClaimsUnverifiedSquatter(t *testing.T) {
	env := newOAuthEnv(t)
	env.tc.CfgVal.Auth.AllowAutoRegister = false
	const email = "victim-social@test.dev"
	squatterPass := randomPassword(t)

	_ = registerRaw(t, env, "squatter2", email, squatterPass)

	fp := newFakeSocial("fake", email, true)
	env.tc.SocialVal["fake"] = fp
	loc := env.socialStart("fake", "login", "")
	loc = env.socialCallback("fake", "good", fp.lastState)
	loginCode := locationParam(loc, "login_code")
	if loginCode == "" {
		t.Fatalf("social callback must carry login_code: %s", loc)
	}
	status, body := env.doJSON("POST", "/api/v1/auth/social/complete", "", map[string]any{
		"login_code": loginCode,
	})
	if status != 200 {
		t.Fatalf("social complete: %d %v", status, body)
	}
	token := env.str(env.asMap(body), "access_token")

	status, body = env.doJSON("GET", "/api/v1/me", token, nil)
	if status != 200 || env.asMap(body)["email_verified"] != true {
		t.Fatalf("provider-proven merge must verify the identity: %d %v", status, body)
	}
	status, body = env.doJSON("POST", "/api/v1/auth/login", "", map[string]any{
		"identifier": email, "password": squatterPass,
	})
	if status != 401 {
		t.Fatalf("squatter's password must not survive the merge, got %d %v", status, body)
	}
	status, body = env.doJSON("GET", "/api/v1/me/social-identities", token, nil)
	if status != 200 || len(env.asList(body)) != 1 {
		t.Fatalf("exactly the new provider binding must remain: %d %v", status, body)
	}
}

func TestAdminInitialPasswordStaysOnAccount(t *testing.T) {
	env := newOAuthEnv(t)
	roleID := env.createAppWithRole("bindp")
	const email = "newhire@test.dev"
	accountPass := randomPassword(t)
	ownerPass := randomPassword(t)

	status, body := env.doJSON("POST", "/api/v1/admin/apps/bindp/accounts", env.rootToken, map[string]any{
		"email": email, "role_ids": []string{roleID}, "password": accountPass,
	})
	if status != 201 {
		t.Fatalf("provision account: %d %v", status, body)
	}

	user, err := env.tc.UserRepo().FindByEmail(context.Background(), email)
	if err != nil {
		t.Fatalf("find identity: %v", err)
	}
	if user.EmailVerified || user.PasswordHash != nil {
		t.Fatalf("admin password must not initialize the identity: verified=%v hash=%v",
			user.EmailVerified, user.PasswordHash)
	}

	// The admin-chosen value is a workspace credential, not a portal one.
	status, body = env.doJSON("POST", "/api/v1/auth/login", "", map[string]any{
		"identifier": email, "password": accountPass,
	})
	if status != 401 {
		t.Fatalf("admin password must not sign into the portal, got %d %v", status, body)
	}
	status, body = env.doJSON("POST", "/api/v1/auth/account-login", "", map[string]any{
		"app": "bindp", "identifier": email, "password": accountPass,
	})
	if status != 200 {
		t.Fatalf("workspace direct login: %d %v", status, body)
	}

	// The set-password email is the owner's route to the portal identity.
	code := emailedCode(t, env, email, "password setup code")
	status, body = env.doJSON("POST", "/api/v1/auth/password/set", "", map[string]any{
		"email": email, "code": code, "new_password": ownerPass,
	})
	if status != 200 {
		t.Fatalf("password set: %d %v", status, body)
	}
	status, body = env.doJSON("POST", "/api/v1/auth/login", "", map[string]any{
		"identifier": email, "password": ownerPass,
	})
	if status != 200 {
		t.Fatalf("owner portal login after set-password: %d %v", status, body)
	}
}

// TestWorkspaceTokenRefusesUnverifiedIdentity covers legacy/manual rows that
// bind an account to an unverified identity: the portal exchange still
// refuses to mint tenant access.
func TestWorkspaceTokenRefusesUnverifiedIdentity(t *testing.T) {
	env := newOAuthEnv(t)
	_ = env.createAppWithRole("legacy")
	const email = "legacy@test.dev"
	token := registerRaw(t, env, "legacyuser", email, randomPassword(t))

	user, err := env.tc.UserRepo().FindByEmail(context.Background(), email)
	if err != nil {
		t.Fatalf("find identity: %v", err)
	}
	app, err := env.tc.AppRepo().FindByKey(context.Background(), "legacy")
	if err != nil {
		t.Fatalf("find app: %v", err)
	}
	account := &model.Account{
		BasePostgres: vgorm.BasePostgres{Id: uuid.NewString()},
		IdentityID:   user.Id,
		AppID:        app.Id,
		Email:        email,
		Status:       domain.AccountStatusActive,
		Source:       domain.AccountSourceProvisioned,
	}
	if err := env.tc.AccountRepo().Create(context.Background(), account); err != nil {
		t.Fatalf("seed legacy account: %v", err)
	}

	status, body := env.doJSON("POST", "/api/v1/me/workspaces/"+account.Id+"/token", token, nil)
	if status != 403 {
		t.Fatalf("unverified identity must not mint workspace tokens, got %d %v", status, body)
	}
}

func TestTransferRefusesUnverifiedIdentity(t *testing.T) {
	env := newOAuthEnv(t)
	roleID := env.createAppWithRole("xfer")
	_ = env.registerIdentity("sourceowner", "source@test.dev", randomPassword(t))
	accountPass := randomPassword(t)
	status, body := env.doJSON("POST", "/api/v1/admin/apps/xfer/accounts", env.rootToken, map[string]any{
		"email": "source@test.dev", "role_ids": []string{roleID}, "password": accountPass,
	})
	if status != 201 {
		t.Fatalf("provision source account: %d %v", status, body)
	}
	accountID := env.str(env.asMap(body), "account_id")
	_ = registerRaw(t, env, "transfertarget", "target@test.dev", randomPassword(t))

	status, body = env.doJSON("POST", "/api/v1/admin/apps/xfer/accounts/"+accountID+"/transfer",
		env.rootToken, map[string]any{"identity_email": "target@test.dev"})
	if status != 409 {
		t.Fatalf("transfer to an unverified identity must 409, got %d %v", status, body)
	}
}
