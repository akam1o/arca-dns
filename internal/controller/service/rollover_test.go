package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-dns/pkg/backend"
	"github.com/akam1o/arca-dns/pkg/dnssec"
	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

type rolloverFixture struct {
	store  *backend.MemoryBackend
	km     *dnssec.KeyManager
	svc    *SigningService
	keyDir string
	zone   string
}

func newRolloverFixture(t *testing.T) *rolloverFixture {
	t.Helper()
	store := backend.NewMemoryBackend()
	keyDir := t.TempDir()
	master, err := dnssec.GenerateMasterKey()
	require.NoError(t, err)
	km, err := dnssec.NewKeyManager(dnssec.KeyManagerOptions{KeyDirectory: keyDir, MasterKey: master, Algorithm: 13})
	require.NoError(t, err)
	svc := NewSigningService(store, km, t.TempDir(), nil, zap.NewNop())
	svc.SetMaxArtifactsPerZone(10)
	f := &rolloverFixture{store: store, km: km, svc: svc, keyDir: keyDir, zone: "roll.test."}
	zone := &model.Zone{
		Name: f.zone,
		SOA:  model.DefaultSOA("ns1."+f.zone, "admin."+f.zone),
		Records: []model.Record{
			{Name: "@", Type: model.RecordTypeNS, TTL: 300, Value: "ns1." + f.zone},
			{Name: "ns1", Type: model.RecordTypeA, TTL: 300, Value: "192.0.2.53"},
			{Name: "www", Type: model.RecordTypeA, TTL: 300, Value: "192.0.2.80"},
		},
	}
	require.NoError(t, store.CreateZone(context.Background(), zone))
	require.NoError(t, svc.SignAndStoreZone(context.Background(), zone))
	return f
}

func (f *rolloverFixture) signedZone(t *testing.T) *SignedZoneArtifact {
	t.Helper()
	artifact, err := f.svc.GetSignedZone(context.Background(), f.zone)
	require.NoError(t, err)
	return artifact
}

func parseZoneKeys(t *testing.T, signed string) map[uint16]bool {
	t.Helper()
	keys := map[uint16]bool{}
	zp := dns.NewZoneParser(strings.NewReader(signed), "roll.test.", "")
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		if k, ok := rr.(*dns.DNSKEY); ok {
			keys[k.KeyTag()] = true
		}
	}
	require.NoError(t, zp.Err())
	return keys
}

func (f *rolloverFixture) process(t *testing.T) {
	t.Helper()
	require.NoError(t, f.svc.ProcessRollovers(context.Background()))
}

func TestScheduledZSKRolloverAndCleanup(t *testing.T) {
	f := newRolloverFixture(t)
	f.svc.SetRolloverPolicy(true, dnssecRolloverPolicy(40*time.Millisecond, 40*time.Millisecond, 30*time.Millisecond, time.Hour))
	oldZSK, err := f.km.LoadZSK(f.zone)
	require.NoError(t, err)
	oldKeyPath := filepath.Join(f.keyDir, "roll.test", "Kroll.test.+013+"+formatKeyTag(oldZSK.ID.KeyTag)+".key")
	require.FileExists(t, oldKeyPath)
	initial := f.signedZone(t)
	initialKeys := parseZoneKeys(t, initial.SignedZone)
	require.Len(t, initialKeys, 2)

	f.process(t) // initialize schedule baseline
	time.Sleep(40 * time.Millisecond)
	f.process(t) // start pre_publish
	rec, err := f.km.RolloverStatusContext(context.Background(), f.zone)
	require.NoError(t, err)
	require.NotNil(t, rec.Active)
	require.Equal(t, dnssec.KeyRoleZSK, rec.Active.Role)
	require.Equal(t, dnssec.RolloverPhasePrePublish, rec.Active.Phase)
	require.False(t, rec.NeedsResign)
	newTag := rec.Active.NewTag
	preKeys := parseZoneKeys(t, f.signedZone(t).SignedZone)
	require.True(t, preKeys[oldZSK.ID.KeyTag])
	require.True(t, preKeys[newTag])
	require.Len(t, preKeys, 3) // 1 KSK + 2 ZSK

	time.Sleep(50 * time.Millisecond)
	f.process(t) // activate new ZSK
	rec, err = f.km.RolloverStatusContext(context.Background(), f.zone)
	require.NoError(t, err)
	require.Equal(t, dnssec.RolloverPhaseActivate, rec.Active.Phase)
	require.False(t, rec.NeedsResign)
	activeZSK, err := f.km.LoadZSK(f.zone)
	require.NoError(t, err)
	require.Equal(t, newTag, activeZSK.ID.KeyTag)
	activateKeys := parseZoneKeys(t, f.signedZone(t).SignedZone)
	require.True(t, activateKeys[oldZSK.ID.KeyTag])
	require.True(t, activateKeys[newTag])

	time.Sleep(50 * time.Millisecond)
	f.process(t) // complete and clean old key
	rec, err = f.km.RolloverStatusContext(context.Background(), f.zone)
	require.NoError(t, err)
	require.Nil(t, rec.Active)
	require.False(t, rec.NeedsResign)
	require.False(t, rec.LastCompleted[string(dnssec.KeyRoleZSK)].IsZero())
	finalKeys := parseZoneKeys(t, f.signedZone(t).SignedZone)
	require.False(t, finalKeys[oldZSK.ID.KeyTag])
	require.True(t, finalKeys[newTag])
	require.Len(t, finalKeys, 2)
	_, err = os.Stat(oldKeyPath)
	require.True(t, os.IsNotExist(err))
}

func TestScheduledKSKRolloverWaitsForDSAndCompletes(t *testing.T) {
	f := newRolloverFixture(t)
	f.svc.SetRolloverPolicy(true, dnssec.RolloverPolicy{
		PublishWait: 30 * time.Millisecond,
		RetireWait:  30 * time.Millisecond,
		ZSKInterval: time.Hour,
		KSKInterval: 20 * time.Millisecond,
	})
	oldKSK, err := f.km.LoadKSK(f.zone)
	require.NoError(t, err)
	f.process(t)
	time.Sleep(30 * time.Millisecond)
	f.process(t)
	rec, err := f.km.RolloverStatusContext(context.Background(), f.zone)
	require.NoError(t, err)
	require.NotNil(t, rec.Active)
	require.Equal(t, dnssec.KeyRoleKSK, rec.Active.Role)
	require.Equal(t, dnssec.RolloverPhasePrePublish, rec.Active.Phase)
	newTag := rec.Active.NewTag
	keys := parseZoneKeys(t, f.signedZone(t).SignedZone)
	require.True(t, keys[oldKSK.ID.KeyTag])
	require.True(t, keys[newTag])
	require.Len(t, keys, 3)

	time.Sleep(40 * time.Millisecond)
	f.process(t)
	rec, err = f.km.RolloverStatusContext(context.Background(), f.zone)
	require.NoError(t, err)
	require.Equal(t, dnssec.RolloverPhaseAwaitDS, rec.Active.Phase)
	// No automatic progression while awaiting DS confirmation.
	f.process(t)
	rec, err = f.km.RolloverStatusContext(context.Background(), f.zone)
	require.NoError(t, err)
	require.Equal(t, dnssec.RolloverPhaseAwaitDS, rec.Active.Phase)

	require.NoError(t, f.km.ConfirmRolloverDSContext(context.Background(), f.zone, time.Now().UTC()))
	f.process(t)
	rec, err = f.km.RolloverStatusContext(context.Background(), f.zone)
	require.NoError(t, err)
	require.Equal(t, dnssec.RolloverPhaseDoubleSign, rec.Active.Phase)
	time.Sleep(40 * time.Millisecond)
	f.process(t)
	rec, err = f.km.RolloverStatusContext(context.Background(), f.zone)
	require.NoError(t, err)
	require.Nil(t, rec.Active)
	activeKSK, err := f.km.LoadKSK(f.zone)
	require.NoError(t, err)
	require.Equal(t, newTag, activeKSK.ID.KeyTag)
	keys = parseZoneKeys(t, f.signedZone(t).SignedZone)
	require.False(t, keys[oldKSK.ID.KeyTag])
	require.True(t, keys[newTag])
	require.Len(t, keys, 2)
}

func TestRolloverRecoveryAfterInterruptedTransitions(t *testing.T) {
	f := newRolloverFixture(t)
	f.svc.SetRolloverPolicy(true, dnssec.RolloverPolicy{
		PublishWait: time.Hour,
		RetireWait:  time.Hour,
		ZSKInterval: time.Hour,
		KSKInterval: time.Hour,
	})
	f.process(t) // baseline
	ctx := context.Background()
	state, err := f.km.StartRolloverContext(ctx, f.zone, dnssec.KeyRoleZSK, time.Now().UTC())
	require.NoError(t, err)
	// Simulate a crash after persisting the state but before re-signing.
	rec, err := f.km.RolloverStatusContext(ctx, f.zone)
	require.NoError(t, err)
	require.True(t, rec.NeedsResign)
	before := f.signedZone(t).Serial
	f.process(t)
	rec, err = f.km.RolloverStatusContext(ctx, f.zone)
	require.NoError(t, err)
	require.False(t, rec.NeedsResign)
	artifact := f.signedZone(t)
	require.Greater(t, artifact.Serial, before)
	keys := parseZoneKeys(t, artifact.SignedZone)
	require.True(t, keys[state.NewTag])

	// Simulate a crash after activating the new ZSK but before re-signing.
	require.NoError(t, f.km.SetRolloverPhaseContext(ctx, f.zone, dnssec.KeyRoleZSK,
		dnssec.RolloverPhasePrePublish, dnssec.RolloverPhaseActivate, time.Now().UTC(), state.NewTag, true))
	rec, err = f.km.RolloverStatusContext(ctx, f.zone)
	require.NoError(t, err)
	require.True(t, rec.NeedsResign)
	before = f.signedZone(t).Serial
	f.process(t)
	rec, err = f.km.RolloverStatusContext(ctx, f.zone)
	require.NoError(t, err)
	require.False(t, rec.NeedsResign)
	require.Equal(t, dnssec.RolloverPhaseActivate, rec.Active.Phase)
	require.Greater(t, f.signedZone(t).Serial, before)

	// Simulate a crash after completing the rollover but before the final re-sign.
	require.NoError(t, f.km.CompleteRolloverContext(ctx, f.zone, dnssec.KeyRoleZSK, time.Now().UTC()))
	rec, err = f.km.RolloverStatusContext(ctx, f.zone)
	require.NoError(t, err)
	require.Nil(t, rec.Active)
	require.True(t, rec.NeedsResign)
	before = f.signedZone(t).Serial
	f.process(t)
	rec, err = f.km.RolloverStatusContext(ctx, f.zone)
	require.NoError(t, err)
	require.False(t, rec.NeedsResign)
	require.Greater(t, f.signedZone(t).Serial, before)
	activeZSK, err := f.km.LoadZSK(f.zone)
	require.NoError(t, err)
	require.Equal(t, state.NewTag, activeZSK.ID.KeyTag)
	keys = parseZoneKeys(t, f.signedZone(t).SignedZone)
	require.True(t, keys[state.NewTag])
	require.Len(t, keys, 2)
}

func dnssecRolloverPolicy(publish, retire, zsk, ksk time.Duration) dnssec.RolloverPolicy {
	return dnssec.RolloverPolicy{PublishWait: publish, RetireWait: retire, ZSKInterval: zsk, KSKInterval: ksk}
}

func formatKeyTag(tag uint16) string {
	const digits = "0123456789"
	return string([]byte{digits[tag/10000%10], digits[tag/1000%10], digits[tag/100%10], digits[tag/10%10], digits[tag%10]})
}
