package dnssec

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/akam1o/arca-dns/pkg/parser"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func testSignedZone(t *testing.T) (string, *KeyManager, string, string) {
	t.Helper()
	keyDir := t.TempDir()
	master, err := GenerateMasterKey()
	require.NoError(t, err)
	km, err := NewKeyManager(KeyManagerOptions{KeyDirectory: keyDir, MasterKey: master, Algorithm: 13})
	require.NoError(t, err)
	zoneName := "verify.test."
	zone := &model.Zone{
		Name:    zoneName,
		Version: "v01TEST",
		SOA:     model.DefaultSOA("ns1."+zoneName, "admin."+zoneName),
		Records: []model.Record{
			{Name: "@", Type: model.RecordTypeNS, TTL: 300, Value: "ns1." + zoneName},
			{Name: "ns1", Type: model.RecordTypeA, TTL: 300, Value: "192.0.2.53"},
			{Name: "www", Type: model.RecordTypeA, TTL: 300, Value: "192.0.2.80"},
		},
	}
	keys, err := km.SigningKeySetContext(context.Background(), zoneName)
	require.NoError(t, err)
	signer := NewZoneSigner(km, DefaultSignerOptions())
	signedZone, signedRRs, err := signer.SignZoneWithKeySet(zone, keys)
	require.NoError(t, err)
	file, err := parser.GenerateBINDZoneFileFromRRs(zoneName, signedZone.Version, signedRRs)
	require.NoError(t, err)
	oldKSK, err := km.LoadKSK(zoneName)
	require.NoError(t, err)
	return file, km, zoneName, oldKSK.DNSKEY.ToDS(dns.SHA256).String()
}

func TestVerifySignedZone(t *testing.T) {
	file, _, zoneName, dsText := testSignedZone(t)
	ds, err := dns.NewRR(dsText)
	require.NoError(t, err)
	dsRecord := ds.(*dns.DS)
	require.NoError(t, VerifySignedZone(zoneName, file, []*dns.DS{dsRecord}))
	require.Error(t, VerifySignedZone(zoneName, file, nil))
	extracted, err := ExtractDSRecords(zoneName, file, zoneName)
	require.Error(t, err) // signed zone has no DS records
	require.Nil(t, extracted)
	extracted, err = ExtractDSRecords("parent.test.", dsText+"\n", zoneName)
	require.NoError(t, err)
	require.Len(t, extracted, 1)
	require.Equal(t, dsRecord.Digest, extracted[0].Digest)

	bad := *dsRecord
	bad.Digest = strings.Repeat("0", len(bad.Digest))
	require.Error(t, VerifySignedZone(zoneName, file, []*dns.DS{&bad}))

	tampered := strings.Replace(file, "192.0.2.80", "192.0.2.81", 1)
	require.Error(t, VerifySignedZone(zoneName, tampered, []*dns.DS{dsRecord}))
}

func TestVerifySignedZoneDuringKSKRollover(t *testing.T) {
	file, km, zoneName, dsText := testSignedZone(t)
	ds, err := dns.NewRR(dsText)
	require.NoError(t, err)
	oldDS := ds.(*dns.DS)
	require.NoError(t, VerifySignedZone(zoneName, file, []*dns.DS{oldDS}))

	state, err := km.StartRolloverContext(context.Background(), zoneName, KeyRoleKSK, time.Now().UTC())
	require.NoError(t, err)
	newKey, err := km.LoadKeyByTagContext(context.Background(), zoneName, KeyRoleKSK, state.NewTag)
	require.NoError(t, err)
	newDS := newKey.DNSKEY.ToDS(dns.SHA256)

	keys, err := km.SigningKeySetContext(context.Background(), zoneName)
	require.NoError(t, err)
	require.Len(t, keys.KSKs, 2)
	zone := &model.Zone{
		Name:    zoneName,
		Version: "v01TEST",
		SOA:     model.DefaultSOA("ns1."+zoneName, "admin."+zoneName),
		Records: []model.Record{
			{Name: "@", Type: model.RecordTypeNS, TTL: 300, Value: "ns1." + zoneName},
			{Name: "ns1", Type: model.RecordTypeA, TTL: 300, Value: "192.0.2.53"},
			{Name: "www", Type: model.RecordTypeA, TTL: 300, Value: "192.0.2.80"},
		},
	}
	signer := NewZoneSigner(km, DefaultSignerOptions())
	signedZone, signedRRs, err := signer.SignZoneWithKeySet(zone, keys)
	require.NoError(t, err)
	dualFile, err := parser.GenerateBINDZoneFileFromRRs(zoneName, signedZone.Version, signedRRs)
	require.NoError(t, err)
	require.NoError(t, VerifySignedZone(zoneName, dualFile, []*dns.DS{oldDS}))
	require.NoError(t, VerifySignedZone(zoneName, dualFile, []*dns.DS{newDS}))

	require.NoError(t, km.CompleteRolloverContext(context.Background(), zoneName, KeyRoleKSK, time.Now().UTC()))
	keys, err = km.SigningKeySetContext(context.Background(), zoneName)
	require.NoError(t, err)
	require.Len(t, keys.KSKs, 1)
	signedZone, signedRRs, err = signer.SignZoneWithKeySet(zone, keys)
	require.NoError(t, err)
	finalFile, err := parser.GenerateBINDZoneFileFromRRs(zoneName, signedZone.Version, signedRRs)
	require.NoError(t, err)
	require.Error(t, VerifySignedZone(zoneName, finalFile, []*dns.DS{oldDS}))
	require.NoError(t, VerifySignedZone(zoneName, finalFile, []*dns.DS{newDS}))
}
