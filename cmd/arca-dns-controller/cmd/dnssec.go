package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/akam1o/arca-dns/pkg/config"
	"github.com/akam1o/arca-dns/pkg/dnssec"
	"github.com/miekg/dns"
	"github.com/spf13/cobra"
)

// NewDNSSECCmd creates the dnssec command with subcommands.
func NewDNSSECCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dnssec",
		Short: "DNSSEC key management commands",
		Long:  "Commands for managing DNSSEC keys, exporting DS records, and key operations",
	}

	cmd.AddCommand(newExportDSCmd())
	cmd.AddCommand(newGenerateKeysCmd())
	cmd.AddCommand(newRemoveOldKeysCmd())
	cmd.AddCommand(newRolloverCmd())
	cmd.AddCommand(newVerifyZoneCmd())

	return cmd
}

func newExportDSCmd() *cobra.Command {
	var (
		configFile   string
		zoneFlag     string
		digestType   uint8
		outputFormat string
		keyTag       uint16
	)

	cmd := &cobra.Command{
		Use:   "export-ds [ZONE]",
		Short: "Export DS record for a zone's KSK",
		Long: `Export the DS (Delegation Signer) record for a zone's Key Signing Key (KSK).
The DS record should be submitted to the parent zone for DNSSEC chain of trust.

The zone name can be specified with or without a trailing dot.`,
		Args: cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			zoneName := zoneFlag
			if zoneName == "" && len(args) == 1 {
				zoneName = args[0]
			}
			if zoneName == "" {
				return fmt.Errorf("zone is required (pass ZONE arg or --zone)")
			}
			return runExportDS(configFile, zoneName, digestType, outputFormat, keyTag)
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Path to configuration file")
	cmd.Flags().StringVar(&zoneFlag, "zone", "", "Zone name (alternative to positional argument)")
	cmd.Flags().Uint8VarP(&digestType, "digest", "d", 2, "Digest type (2=SHA-256, 4=SHA-384)")
	cmd.Flags().StringVarP(&outputFormat, "format", "f", "bind", "Output format (bind, json)")
	cmd.Flags().Uint16Var(&keyTag, "key-tag", 0, "Export DS for a specific published KSK tag (for KSK rollover)")

	return cmd
}

func runExportDS(configFile string, zoneName string, digestType uint8, outputFormat string, keyTag uint16) error {
	cfg, err := config.LoadControllerConfig(configFile)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if !cfg.DNSSEC.Enabled {
		return fmt.Errorf("DNSSEC is not enabled in configuration")
	}
	keyDirectory := cfg.DNSSECKeyDirectory()

	masterKey, src, err := dnssec.LoadMasterKey(dnssec.MasterKeyOptions{
		KeyDirectory:      keyDirectory,
		AllowAutoGenerate: false, // Production mode: don't auto-generate
	})
	if err != nil {
		return fmt.Errorf("load master key: %w", err)
	}
	if src == dnssec.MasterKeySourceEnv {
		fmt.Fprintf(os.Stderr, "Using master key from environment variable\n")
	} else if src == dnssec.MasterKeySourceFile {
		fmt.Fprintf(os.Stderr, "Using master key from file\n")
	}

	km, err := dnssec.NewKeyManager(dnssec.KeyManagerOptions{
		KeyDirectory: keyDirectory,
		MasterKey:    masterKey,
		Algorithm:    cfg.DNSSEC.Algorithm,
		KSKBits:      cfg.DNSSEC.KSKKeySize,
		ZSKBits:      cfg.DNSSEC.ZSKKeySize,
	})
	if err != nil {
		return fmt.Errorf("create key manager: %w", err)
	}

	var ds *dns.DS
	if keyTag != 0 {
		key, err := km.LoadKeyByTagContext(context.Background(), zoneName, dnssec.KeyRoleKSK, keyTag)
		if err != nil {
			return fmt.Errorf("load KSK %d: %w", keyTag, err)
		}
		ds = key.DNSKEY.ToDS(digestType)
		if ds == nil {
			return fmt.Errorf("failed to export DS record (digest type %d)", digestType)
		}
	} else {
		ds, err = km.ExportDS(zoneName, digestType)
		if err != nil {
			return fmt.Errorf("export DS record: %w", err)
		}
	}

	if err := outputDS(os.Stdout, ds, outputFormat); err != nil {
		return fmt.Errorf("output DS record: %w", err)
	}

	fmt.Fprintf(os.Stderr, "\nDS record exported successfully\n")
	fmt.Fprintf(os.Stderr, "Zone: %s\n", ds.Hdr.Name)
	fmt.Fprintf(os.Stderr, "Key Tag: %d\n", ds.KeyTag)
	fmt.Fprintf(os.Stderr, "Algorithm: %d (%s)\n", ds.Algorithm, dnssec.AlgorithmName(ds.Algorithm))
	fmt.Fprintf(os.Stderr, "Digest Type: %d\n", ds.DigestType)

	return nil
}

func newGenerateKeysCmd() *cobra.Command {
	var (
		configFile  string
		zoneFlag    string
		rotate      bool
		activateNow bool
	)

	cmd := &cobra.Command{
		Use:   "generate-keys [ZONE]",
		Short: "Generate KSK/ZSK for a zone",
		Long: `Generate DNSSEC keys for a zone. If keys already exist, it is a no-op unless --rotate is set.

Rotating keys makes the new KSK/ZSK active immediately. Pass --activate-now
with --rotate only after DS rollover coordination and write controls are ready.`,
		Args: cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			zoneName := zoneFlag
			if zoneName == "" && len(args) == 1 {
				zoneName = args[0]
			}
			if zoneName == "" {
				return fmt.Errorf("zone is required (pass ZONE arg or --zone)")
			}
			return runGenerateKeys(configFile, zoneName, rotate, activateNow)
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Path to configuration file")
	cmd.Flags().StringVar(&zoneFlag, "zone", "", "Zone name (alternative to positional argument)")
	cmd.Flags().BoolVar(&rotate, "rotate", false, "Generate new keys instead of reusing existing keys")
	cmd.Flags().BoolVar(&activateNow, "activate-now", false, "Confirm that rotated keys should become active immediately")

	return cmd
}

func runGenerateKeys(configFile string, zoneName string, rotate bool, activateNow bool) error {
	if err := validateGenerateKeysFlags(rotate, activateNow); err != nil {
		return err
	}

	cfg, err := config.LoadControllerConfig(configFile)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if !cfg.DNSSEC.Enabled {
		return fmt.Errorf("DNSSEC is not enabled in configuration")
	}
	keyDirectory := cfg.DNSSECKeyDirectory()

	masterKey, _, err := dnssec.LoadMasterKey(dnssec.MasterKeyOptions{
		KeyDirectory:      keyDirectory,
		AllowAutoGenerate: cfg.DNSSEC.MasterKeyAutoGenerate,
	})
	if err != nil {
		return fmt.Errorf("load master key: %w", err)
	}

	km, err := dnssec.NewKeyManager(dnssec.KeyManagerOptions{
		KeyDirectory: keyDirectory,
		MasterKey:    masterKey,
		Algorithm:    cfg.DNSSEC.Algorithm,
		KSKBits:      cfg.DNSSEC.KSKKeySize,
		ZSKBits:      cfg.DNSSEC.ZSKKeySize,
	})
	if err != nil {
		return fmt.Errorf("create key manager: %w", err)
	}

	ksk, zsk, err := km.GenerateZoneKeys(zoneName, rotate)
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Keys ready\n")
	fmt.Fprintf(os.Stderr, "Zone: %s\n", ksk.ID.Zone)
	fmt.Fprintf(os.Stderr, "Algorithm: %d (%s)\n", ksk.ID.Algorithm, dnssec.AlgorithmName(ksk.ID.Algorithm))
	fmt.Fprintf(os.Stderr, "KSK KeyTag: %d\n", ksk.ID.KeyTag)
	fmt.Fprintf(os.Stderr, "ZSK KeyTag: %d\n", zsk.ID.KeyTag)

	return nil
}

func validateGenerateKeysFlags(rotate bool, activateNow bool) error {
	if rotate && !activateNow {
		return fmt.Errorf("refusing DNSSEC key rotation: --rotate activates a new KSK/ZSK immediately; pass --activate-now only after DS rollover coordination and scheduler/write controls are in place")
	}
	if activateNow && !rotate {
		return fmt.Errorf("--activate-now requires --rotate")
	}
	return nil
}

func newRemoveOldKeysCmd() *cobra.Command {
	var (
		configFile string
		zoneFlag   string
	)

	cmd := &cobra.Command{
		Use:   "remove-old-keys [ZONE]",
		Short: "Remove inactive DNSSEC key files for a zone",
		Long:  "Remove DNSSEC key files that are no longer active according to active.json (post-rollover cleanup).",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			zoneName := zoneFlag
			if zoneName == "" && len(args) == 1 {
				zoneName = args[0]
			}
			if zoneName == "" {
				return fmt.Errorf("zone is required (pass ZONE arg or --zone)")
			}
			return runRemoveOldKeys(configFile, zoneName)
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Path to configuration file")
	cmd.Flags().StringVar(&zoneFlag, "zone", "", "Zone name (alternative to positional argument)")

	return cmd
}

func runRemoveOldKeys(configFile string, zoneName string) error {
	cfg, err := config.LoadControllerConfig(configFile)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if !cfg.DNSSEC.Enabled {
		return fmt.Errorf("DNSSEC is not enabled in configuration")
	}
	keyDirectory := cfg.DNSSECKeyDirectory()

	masterKey, _, err := dnssec.LoadMasterKey(dnssec.MasterKeyOptions{
		KeyDirectory:      keyDirectory,
		AllowAutoGenerate: false,
	})
	if err != nil {
		return fmt.Errorf("load master key: %w", err)
	}

	km, err := dnssec.NewKeyManager(dnssec.KeyManagerOptions{
		KeyDirectory: keyDirectory,
		MasterKey:    masterKey,
		Algorithm:    cfg.DNSSEC.Algorithm,
		KSKBits:      cfg.DNSSEC.KSKKeySize,
		ZSKBits:      cfg.DNSSEC.ZSKKeySize,
	})
	if err != nil {
		return fmt.Errorf("create key manager: %w", err)
	}

	removed, err := km.RemoveOldKeys(zoneName)
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Removed %d inactive key file(s)\n", removed)
	return nil
}

func loadDNSSECKeyManager(configFile string) (*config.ControllerConfig, *dnssec.KeyManager, error) {
	cfg, err := config.LoadControllerConfig(configFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load config: %w", err)
	}
	if !cfg.DNSSEC.Enabled {
		return nil, nil, fmt.Errorf("DNSSEC is not enabled in configuration")
	}
	keyDirectory := cfg.DNSSECKeyDirectory()
	masterKey, _, err := dnssec.LoadMasterKey(dnssec.MasterKeyOptions{
		KeyDirectory:      keyDirectory,
		AllowAutoGenerate: false,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("load master key: %w", err)
	}
	km, err := dnssec.NewKeyManager(dnssec.KeyManagerOptions{
		KeyDirectory: keyDirectory,
		MasterKey:    masterKey,
		Algorithm:    cfg.DNSSEC.Algorithm,
		KSKBits:      cfg.DNSSEC.KSKKeySize,
		ZSKBits:      cfg.DNSSEC.ZSKKeySize,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("create key manager: %w", err)
	}
	return cfg, km, nil
}

type rolloverStatusView struct {
	Zone             string                `json:"zone"`
	Active           *dnssec.RolloverState `json:"active,omitempty"`
	LastCompleted    map[string]time.Time  `json:"last_completed,omitempty"`
	NeedsResign      bool                  `json:"needs_resign"`
	ActiveKSKTag     uint16                `json:"active_ksk_tag"`
	ActiveZSKTag     uint16                `json:"active_zsk_tag"`
	PublishedKSKTags []uint16              `json:"published_ksk_tags"`
	PublishedZSKTags []uint16              `json:"published_zsk_tags"`
}

func rolloverStatus(km *dnssec.KeyManager, zoneName string) (rolloverStatusView, error) {
	ctx := context.Background()
	rec, err := km.RolloverStatusContext(ctx, zoneName)
	if err != nil {
		return rolloverStatusView{}, err
	}
	keys, err := km.SigningKeySetContext(ctx, zoneName)
	if err != nil {
		return rolloverStatusView{}, err
	}
	view := rolloverStatusView{
		Zone:          zoneName,
		Active:        rec.Active,
		LastCompleted: rec.LastCompleted,
		NeedsResign:   rec.NeedsResign,
		ActiveKSKTag:  keys.ActiveKSKTag,
		ActiveZSKTag:  keys.ActiveZSKTag,
	}
	for _, key := range keys.KSKs {
		view.PublishedKSKTags = append(view.PublishedKSKTags, key.ID.KeyTag)
	}
	for _, key := range keys.ZSKs {
		view.PublishedZSKTags = append(view.PublishedZSKTags, key.ID.KeyTag)
	}
	return view, nil
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func newRolloverCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rollover",
		Short: "Inspect and control DNSSEC key rollover",
	}
	zoneFlag := func(cmd *cobra.Command, target *string) {
		cmd.Flags().StringVarP(target, "config", "c", "", "Path to configuration file")
	}
	var configFile, zone string
	statusCmd := &cobra.Command{
		Use:   "status [ZONE]",
		Short: "Show rollover phase, published keys and completion timestamps",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(_ *cobra.Command, args []string) error {
			zoneName := zone
			if zoneName == "" && len(args) == 1 {
				zoneName = args[0]
			}
			if zoneName == "" {
				return fmt.Errorf("zone is required")
			}
			_, km, err := loadDNSSECKeyManager(configFile)
			if err != nil {
				return err
			}
			view, err := rolloverStatus(km, zoneName)
			if err != nil {
				return err
			}
			return writeJSON(view)
		},
	}
	zoneFlag(statusCmd, &configFile)
	statusCmd.Flags().StringVar(&zone, "zone", "", "Zone name")

	var startConfig, startZone, role string
	startCmd := &cobra.Command{
		Use:   "start [ZONE]",
		Short: "Start a rollover manually (the scheduler signs and advances it)",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(_ *cobra.Command, args []string) error {
			zoneName := startZone
			if zoneName == "" && len(args) == 1 {
				zoneName = args[0]
			}
			if zoneName == "" {
				return fmt.Errorf("zone is required")
			}
			var keyRole dnssec.KeyRole
			switch strings.ToLower(role) {
			case "zsk":
				keyRole = dnssec.KeyRoleZSK
			case "ksk":
				keyRole = dnssec.KeyRoleKSK
			default:
				return fmt.Errorf("--role must be zsk or ksk")
			}
			_, km, err := loadDNSSECKeyManager(startConfig)
			if err != nil {
				return err
			}
			state, err := km.StartRolloverContext(context.Background(), zoneName, keyRole, time.Now().UTC())
			if err != nil {
				return err
			}
			return writeJSON(state)
		},
	}
	zoneFlag(startCmd, &startConfig)
	startCmd.Flags().StringVar(&startZone, "zone", "", "Zone name")
	startCmd.Flags().StringVar(&role, "role", "zsk", "Key role to roll (zsk or ksk)")

	var confirmConfig, confirmZone string
	confirmCmd := &cobra.Command{
		Use:   "confirm-ds [ZONE]",
		Short: "Confirm the new KSK DS is published at the parent and advance to double-sign",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(_ *cobra.Command, args []string) error {
			zoneName := confirmZone
			if zoneName == "" && len(args) == 1 {
				zoneName = args[0]
			}
			if zoneName == "" {
				return fmt.Errorf("zone is required")
			}
			_, km, err := loadDNSSECKeyManager(confirmConfig)
			if err != nil {
				return err
			}
			if err := km.ConfirmRolloverDSContext(context.Background(), zoneName, time.Now().UTC()); err != nil {
				return err
			}
			view, err := rolloverStatus(km, zoneName)
			if err != nil {
				return err
			}
			return writeJSON(view)
		},
	}
	zoneFlag(confirmCmd, &confirmConfig)
	confirmCmd.Flags().StringVar(&confirmZone, "zone", "", "Zone name")

	var completeConfig, completeZone string
	completeCmd := &cobra.Command{
		Use:   "complete [ZONE]",
		Short: "Activate the new key and clear the rollover state",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(_ *cobra.Command, args []string) error {
			zoneName := completeZone
			if zoneName == "" && len(args) == 1 {
				zoneName = args[0]
			}
			if zoneName == "" {
				return fmt.Errorf("zone is required")
			}
			_, km, err := loadDNSSECKeyManager(completeConfig)
			if err != nil {
				return err
			}
			rec, err := km.RolloverStatusContext(context.Background(), zoneName)
			if err != nil {
				return err
			}
			if rec.Active == nil {
				return dnssec.ErrNoRollover
			}
			if err := km.CompleteRolloverContext(context.Background(), zoneName, rec.Active.Role, time.Now().UTC()); err != nil {
				return err
			}
			view, err := rolloverStatusSafe(km, zoneName)
			if err != nil {
				return err
			}
			return writeJSON(view)
		},
	}
	zoneFlag(completeCmd, &completeConfig)
	completeCmd.Flags().StringVar(&completeZone, "zone", "", "Zone name")

	cmd.AddCommand(statusCmd, startCmd, confirmCmd, completeCmd)
	return cmd
}

func rolloverStatusSafe(km *dnssec.KeyManager, zoneName string) (rolloverStatusView, error) {
	return rolloverStatus(km, zoneName)
}

func newVerifyZoneCmd() *cobra.Command {
	var zoneName, signedFile, dsFile string
	var dsFlags []string
	cmd := &cobra.Command{
		Use:   "verify-zone",
		Short: "Verify a signed zone from parent DS records through all RRSIGs",
		RunE: func(_ *cobra.Command, args []string) error {
			if zoneName == "" || signedFile == "" {
				return fmt.Errorf("--zone and --signed-file are required")
			}
			signed, err := os.ReadFile(signedFile)
			if err != nil {
				return fmt.Errorf("read signed zone: %w", err)
			}
			var dsLines []string
			dsLines = append(dsLines, dsFlags...)
			if dsFile != "" {
				data, err := os.ReadFile(dsFile)
				if err != nil {
					return fmt.Errorf("read DS file: %w", err)
				}
				dsLines = append(dsLines, strings.Split(string(data), "\n")...)
			}
			var dsRecords []*dns.DS
			for _, line := range dsLines {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, ";") {
					continue
				}
				rr, err := dns.NewRR(line)
				if err != nil {
					return fmt.Errorf("parse DS record: %w", err)
				}
				ds, ok := rr.(*dns.DS)
				if !ok {
					return fmt.Errorf("expected DS record, got %T", rr)
				}
				dsRecords = append(dsRecords, ds)
			}
			if err := dnssec.VerifySignedZone(zoneName, string(signed), dsRecords); err != nil {
				return err
			}
			fmt.Printf("DNSSEC chain valid for %s\n", zoneName)
			return nil
		},
	}
	cmd.Flags().StringVar(&zoneName, "zone", "", "Zone name")
	cmd.Flags().StringVar(&signedFile, "signed-file", "", "Signed zone file")
	cmd.Flags().StringVar(&dsFile, "ds-file", "", "File containing parent DS record(s)")
	cmd.Flags().StringArrayVar(&dsFlags, "ds", nil, "Parent DS record (repeatable)")
	return cmd
}

// outputDS outputs the DS record in the specified format.
func outputDS(w io.Writer, ds *dns.DS, format string) error {
	switch format {
	case "bind":
		fmt.Fprintf(w, "%s\n", ds.String())
		return nil
	case "json":
		fmt.Fprintf(w, "{\n")
		fmt.Fprintf(w, "  \"name\": \"%s\",\n", ds.Hdr.Name)
		fmt.Fprintf(w, "  \"ttl\": %d,\n", ds.Hdr.Ttl)
		fmt.Fprintf(w, "  \"class\": \"IN\",\n")
		fmt.Fprintf(w, "  \"type\": \"DS\",\n")
		fmt.Fprintf(w, "  \"key_tag\": %d,\n", ds.KeyTag)
		fmt.Fprintf(w, "  \"algorithm\": %d,\n", ds.Algorithm)
		fmt.Fprintf(w, "  \"digest_type\": %d,\n", ds.DigestType)
		fmt.Fprintf(w, "  \"digest\": \"%s\"\n", ds.Digest)
		fmt.Fprintf(w, "}\n")
		return nil
	default:
		return fmt.Errorf("unsupported output format: %s (supported: bind, json)", format)
	}
}
