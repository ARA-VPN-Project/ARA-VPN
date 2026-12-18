package update

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const (
	rootLifetime      = 365 * 24 * time.Hour
	releaseLifetime   = 180 * 24 * time.Hour
	timestampLifetime = 24 * time.Hour
	renewalInterval   = 6 * time.Hour
	// Separate counter ranges for each release, including on 32-bit armhf.
	timestampStride      = 10000
	maxReleaseGeneration = (1<<31-1)/timestampStride - 1
)

// ErrReleaseExpired lets a publisher retire a superseded channel after
// the offline authorization ends. It is always fatal for the stable ZIP.
var ErrReleaseExpired = errors.New("offline approval expired")

// BuildReleaseTUF seals the packages offline. The publisher only needs the
// three offline documents, the packages and its own timestamp key.
func BuildReleaseTUF(dir string, keys TUFKeys, generation int, targets ...Target) error {
	if generation < 1 || generation > maxReleaseGeneration {
		return errors.New("release generation outside portable range")
	}
	ids := make(map[string]bool)
	for _, key := range []*metadata.Key{keys.RootKey, keys.SNKey, keys.TGKey, keys.TSKey} {
		id, err := key.ID()
		if err != nil || ids[id] {
			return errors.New("release requires four distinct role keys")
		}
		ids[id] = true
	}
	return buildTUFRepo(dir, keys, generation, int64(generation)*timestampStride, time.Now().UTC().Truncate(time.Second),
		rootLifetime, releaseLifetime, timestampLifetime, targets...)
}

// RenewTimestamp works in a private staging directory. Authenticate every
// offline role before signing. An old timestamp is neither input nor a trust
// anchor. The publisher must run VerifyTUF on all packages before promotion.
func RenewTimestamp(dir string, anchor []string, key ed25519.PrivateKey, now time.Time) (time.Time, error) {
	fail := func(reason string) (time.Time, error) { return time.Time{}, fmt.Errorf("renew: %s", reason) }
	root, rootBytes, err := loadRootMeta(filepath.Join(dir, RoleFileRoot))
	if err != nil {
		return time.Time{}, err
	}
	trusted, err := anchorRoot(anchor)
	if err != nil || trusted.VerifyDelegate("root", root) != nil || root.VerifyDelegate("root", root) != nil {
		return fail("untrusted root")
	}
	generation := root.Signed.Version
	if generation < 1 || generation > maxReleaseGeneration {
		return fail("invalid release generation")
	}
	if !now.Before(root.Signed.Expires.Add(releaseLifetime - rootLifetime)) {
		return time.Time{}, ErrReleaseExpired
	}
	snap, _, err := verifyRoleBound(metadata.Snapshot(), "snapshot", dir, RoleFileSnapshot, nil, root, RepoState{}, now)
	if err != nil {
		return time.Time{}, err
	}
	if snap.Signed.Version != generation {
		return fail("snapshot generation mismatch")
	}
	for _, name := range []string{RoleFileRoot, RoleFileTargets} {
		m := snap.Signed.Meta[name]
		if m == nil || m.Version != generation || m.Length <= 0 || len(m.Hashes["sha256"]) != 32 {
			return fail("invalid snapshot binding for " + name)
		}
	}
	if err := bindChildToParent("root", RoleFileRoot, rootBytes, snap.Signed.Meta[RoleFileRoot]); err != nil {
		return time.Time{}, err
	}
	targets, _, err := verifyRoleBound(metadata.Targets(), "targets", dir, RoleFileTargets, snap.Signed.Meta[RoleFileTargets], root, RepoState{}, now)
	if err != nil {
		return time.Time{}, err
	}
	until := snap.Signed.Expires.UTC()
	if targets.Signed.Version != generation || !targets.Signed.Expires.Equal(until) || root.Signed.Expires.Before(until) || !now.Before(until) {
		return fail("inconsistent or expired offline metadata")
	}
	if !root.Signed.Expires.Equal(until.Add(rootLifetime - releaseLifetime)) {
		return fail("legacy metadata: prepare a new offline release generation first")
	}
	start := until.Add(-releaseLifetime)
	if now.Before(start) {
		return fail("publisher clock precedes the release")
	}
	// A repeated run within a slot yields identical signed bytes. No local
	// counter can be lost when moving the publisher or restoring a backup.
	slot := now.Sub(start) / renewalInterval
	expires := start.Add(slot*renewalInterval + timestampLifetime)
	if expires.After(until) {
		expires = until
	}
	sn, err := os.ReadFile(filepath.Join(dir, RoleFileSnapshot))
	if err != nil {
		return time.Time{}, err
	}
	if len(key) != ed25519.PrivateKeySize {
		return fail("invalid timestamp key")
	}
	pub, err := metadata.KeyFromPublicKey(key.Public().(ed25519.PublicKey))
	if err != nil {
		return time.Time{}, err
	}
	id, err := pub.ID()
	role := root.Signed.Roles["timestamp"]
	if err != nil || role == nil || len(role.KeyIDs) != 1 || role.KeyIDs[0] != id || role.Threshold != 1 {
		return fail("wrong timestamp key")
	}
	if err := signTimestamp(dir, key, sn, generation, generation*timestampStride+int64(slot), expires); err != nil {
		return time.Time{}, err
	}
	ts, _, err := verifyRoleBound(metadata.Timestamp(), "timestamp", dir, RoleFileTimestamp, nil, root, RepoState{}, now)
	if err != nil {
		return time.Time{}, err
	}
	if err := bindChildToParent("snapshot", RoleFileSnapshot, sn, ts.Signed.Meta[RoleFileSnapshot]); err != nil {
		return time.Time{}, err
	}
	return until, nil
}
