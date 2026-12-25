package dnssec

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// VerifySignedZone verifies a signed zone file from the supplied parent DS
// records down through the DNSKEY RRset and every signed RRset.
func VerifySignedZone(zoneName, signedZone string, dsRecords []*dns.DS) error {
	zone, err := NormalizeZoneFQDN(zoneName)
	if err != nil {
		return err
	}
	if len(dsRecords) == 0 {
		return fmt.Errorf("DS record is required to verify %s", zone)
	}
	rrs, err := parseSignedZone(signedZone, zone)
	if err != nil {
		return err
	}
	rrsets, rrsigs, err := collectVerifyRRsets(rrs)
	if err != nil {
		return err
	}
	dnskeyRRset, ok := rrsets[rrsetKey{name: zone, rrtype: dns.TypeDNSKEY}]
	if !ok || len(dnskeyRRset) == 0 {
		return fmt.Errorf("DNSKEY RRset missing for %s", zone)
	}
	keys := make(map[uint16]*dns.DNSKEY, len(dnskeyRRset))
	for _, rr := range dnskeyRRset {
		key, ok := rr.(*dns.DNSKEY)
		if !ok {
			return fmt.Errorf("invalid DNSKEY record in %s", zone)
		}
		keys[key.KeyTag()] = key
	}
	anchoredKeys := map[uint16]bool{}
	for _, ds := range dsRecords {
		if ds == nil {
			continue
		}
		if dns.Fqdn(strings.ToLower(ds.Hdr.Name)) != zone {
			return fmt.Errorf("DS owner %s does not match zone %s", ds.Hdr.Name, zone)
		}
		for tag, key := range keys {
			if key.Algorithm != ds.Algorithm || key.KeyTag() != ds.KeyTag {
				continue
			}
			computed := key.ToDS(ds.DigestType)
			if computed != nil && strings.EqualFold(computed.Digest, ds.Digest) {
				anchoredKeys[tag] = true
			}
		}
	}
	if len(anchoredKeys) == 0 {
		return fmt.Errorf("no DNSKEY in %s matches a supplied DS record", zone)
	}

	validByRRset := map[rrsetKey]int{}
	anchorUsed := false
	for _, sig := range rrsigs {
		if dns.Fqdn(strings.ToLower(sig.SignerName)) != zone {
			return fmt.Errorf("RRSIG signer %s does not match zone %s", sig.SignerName, zone)
		}
		key := keys[sig.KeyTag]
		if key == nil {
			return fmt.Errorf("RRSIG for %s/%s references unknown key tag %d", sig.Hdr.Name, dns.TypeToString[sig.TypeCovered], sig.KeyTag)
		}
		owner := dns.Fqdn(strings.ToLower(sig.Hdr.Name))
		covered := rrsets[rrsetKey{name: owner, rrtype: sig.TypeCovered}]
		if len(covered) == 0 {
			return fmt.Errorf("RRSIG for %s/%s has no covered RRset", owner, dns.TypeToString[sig.TypeCovered])
		}
		if err := sig.Verify(key, covered); err != nil {
			return fmt.Errorf("invalid RRSIG for %s/%s by key %d: %w", owner, dns.TypeToString[sig.TypeCovered], sig.KeyTag, err)
		}
		validByRRset[rrsetKey{name: owner, rrtype: sig.TypeCovered}]++
		if sig.TypeCovered == dns.TypeDNSKEY && anchoredKeys[sig.KeyTag] {
			anchorUsed = true
		}
	}
	if !anchorUsed {
		return fmt.Errorf("DNSKEY RRset for %s has no valid signature from a DS-anchored KSK", zone)
	}
	for key := range rrsets {
		if validByRRset[key] == 0 {
			return fmt.Errorf("RRset %s/%s has no valid RRSIG", key.name, dns.TypeToString[key.rrtype])
		}
	}
	return nil
}

// ExtractDSRecords extracts DS records for childZone from a signed parent zone.
func ExtractDSRecords(parentZoneName, signedParent, childZoneName string) ([]*dns.DS, error) {
	parent, err := NormalizeZoneFQDN(parentZoneName)
	if err != nil {
		return nil, err
	}
	child, err := NormalizeZoneFQDN(childZoneName)
	if err != nil {
		return nil, err
	}
	rrs, err := parseSignedZone(signedParent, parent)
	if err != nil {
		return nil, err
	}
	var records []*dns.DS
	for _, rr := range rrs {
		ds, ok := rr.(*dns.DS)
		if !ok {
			continue
		}
		if dns.Fqdn(strings.ToLower(ds.Hdr.Name)) == child {
			records = append(records, ds)
		}
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("no DS record for %s in %s", child, parent)
	}
	return records, nil
}

func parseSignedZone(signedZone, origin string) ([]dns.RR, error) {
	zp := dns.NewZoneParser(strings.NewReader(signedZone), origin, "")
	var rrs []dns.RR
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		rrs = append(rrs, rr)
	}
	if err := zp.Err(); err != nil {
		return nil, fmt.Errorf("parse signed zone %s: %w", origin, err)
	}
	if len(rrs) == 0 {
		return nil, fmt.Errorf("signed zone %s is empty", origin)
	}
	return rrs, nil
}

type rrsetKey struct {
	name   string
	rrtype uint16
}

func collectVerifyRRsets(rrs []dns.RR) (map[rrsetKey][]dns.RR, []*dns.RRSIG, error) {
	rrsets := map[rrsetKey][]dns.RR{}
	var rrsigs []*dns.RRSIG
	for _, rr := range rrs {
		owner := dns.Fqdn(strings.ToLower(rr.Header().Name))
		rr.Header().Name = owner
		if sig, ok := rr.(*dns.RRSIG); ok {
			rrsigs = append(rrsigs, sig)
			continue
		}
		key := rrsetKey{name: owner, rrtype: rr.Header().Rrtype}
		rrsets[key] = append(rrsets[key], rr)
	}
	for key, rrset := range rrsets {
		if !dns.IsRRset(rrset) {
			return nil, nil, fmt.Errorf("inconsistent RRset %s/%s", key.name, dns.TypeToString[key.rrtype])
		}
	}
	if len(rrsigs) == 0 {
		return nil, nil, fmt.Errorf("signed zone has no RRSIG records")
	}
	return rrsets, rrsigs, nil
}
