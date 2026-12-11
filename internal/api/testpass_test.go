package api_test

import (
	"sync"

	"github.com/flametest/access-hub/internal/testutil"
)

var fixtureSecrets sync.Map

// testPassword returns a stable, runtime-generated fixture password per
// label. Tests never embed credential literals, and repeated sign-ins within
// a test keep using the same generated value.
func testPassword(label string) string {
	if v, ok := fixtureSecrets.Load(label); ok {
		return v.(string)
	}
	secret := testutil.RandomSecret()
	fixtureSecrets.Store(label, secret)
	return secret
}
