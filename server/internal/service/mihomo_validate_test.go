package service_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"singplane/server/internal/service"
)

func TestMihomoValidateDisabledAndMissingBinary(t *testing.T) {
	t.Setenv("SINGPLANE_MIHOMO_BIN", "off")
	res, err := service.ValidateMihomoYAML(context.Background(), "mode: rule\n")
	if err != nil {
		t.Fatalf("expected nil error when disabled, got %v", err)
	}
	if res.Enabled || !res.OK {
		t.Fatalf("unexpected disabled result: %+v", res)
	}

	t.Setenv("SINGPLANE_MIHOMO_BIN", "/nonexistent/path/to/mihomo-bin")
	res, err = service.ValidateMihomoYAML(context.Background(), "mode: rule\n")
	if !errors.Is(err, service.ErrMihomoValidation) {
		t.Fatalf("expected ErrMihomoValidation for missing explicit bin, got %v", err)
	}
	if !res.Enabled || res.OK {
		t.Fatalf("unexpected missing-binary result: %+v", res)
	}
}

func TestMihomoValidateRealKernelMRSAndSub(t *testing.T) {
	bin := os.Getenv("SINGPLANE_MIHOMO_BIN")
	if bin == "" {
		bin = os.Getenv("MIHOMO_BIN")
	}
	if bin == "" {
		t.Skip("SINGPLANE_MIHOMO_BIN not set")
	}

	d := fixture(t)
	// Replace fixture's placeholder "public" with a valid 43-char X25519 base64url public key so mihomo -t validates the inline VLESS node.
	if _, err := d.Exec(`UPDATE endpoints SET reality_public_key='AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE'`); err != nil {
		t.Fatal(err)
	}

	// 1. Valid MRS global config passes publication & preview validation.
	validCfg := service.DefaultGlobalMRSConfig()
	tx, err := d.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ValidateMRSPublication(t.Context(), tx, service.MRSPreviewRequest{GlobalConfig: &validCfg}); err != nil {
		tx.Rollback()
		t.Fatalf("expected valid default MRS config to pass mihomo -t, got: %v", err)
	}
	tx.Rollback()

	prev, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &validCfg})
	if err != nil {
		t.Fatalf("RenderMRSPreview failed: %v", err)
	}
	if prev.Validation == nil || !prev.Validation.Enabled || !prev.Validation.OK {
		t.Fatalf("expected preview mihomo validation OK, got %+v", prev.Validation)
	}
	if prev.Validation.Version == "" {
		t.Fatalf("expected mihomo version to be reported, got %+v", prev.Validation)
	}

	// 2. Typo in rule keyword (DOMAIN-SUFIX) is rejected by ValidateMRSPublication and flagged in Preview.
	badRuleCfg := service.DefaultGlobalMRSConfig()
	badRuleCfg.Rules = append([]service.MRSRuleItem{{Rule: "DOMAIN-SUFIX,typo.example.com,DIRECT", Enabled: true}}, badRuleCfg.Rules...)
	tx, err = d.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	err = service.ValidateMRSPublication(t.Context(), tx, service.MRSPreviewRequest{GlobalConfig: &badRuleCfg})
	tx.Rollback()
	if !errors.Is(err, service.ErrMihomoValidation) || !strings.Contains(err.Error(), "DOMAIN-SUFIX") {
		t.Fatalf("expected ErrMihomoValidation mentioning DOMAIN-SUFIX, got %v", err)
	}

	badPrev, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &badRuleCfg})
	if err != nil {
		t.Fatalf("RenderMRSPreview should still return preview with validation error, got %v", err)
	}
	if badPrev.Validation == nil || !badPrev.Validation.Enabled || badPrev.Validation.OK || !strings.Contains(badPrev.Validation.Error, "DOMAIN-SUFIX") {
		t.Fatalf("expected preview validation failure for DOMAIN-SUFIX, got %+v", badPrev.Validation)
	}

	// 3. Unknown proxy group target in a rule is rejected by ValidateSubPublication too.
	badSubCfg := service.DefaultGlobalSubConfig()
	badSubCfg.Rules = append([]service.MRSRuleItem{{Rule: "DOMAIN,foo.example.com,NonExistentGroup", Enabled: true}}, badSubCfg.Rules...)
	tx, err = d.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	err = service.ValidateSubPublication(t.Context(), tx, service.MRSPreviewRequest{GlobalConfig: &badSubCfg})
	tx.Rollback()
	if !errors.Is(err, service.ErrMihomoValidation) || !strings.Contains(err.Error(), "NonExistentGroup") {
		t.Fatalf("expected ErrMihomoValidation mentioning NonExistentGroup, got %v", err)
	}

	// 4. Bad DNS URL with secret query parameter is rejected AND secret query param is redacted in error.
	badDNSCfg := service.DefaultGlobalMRSConfig()
	badDNSCfg.DNS.Nameserver = []string{"badscheme://dns.example.com/query?token=SUPER_SECRET_123"}
	tx, err = d.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	err = service.ValidateMRSPublication(t.Context(), tx, service.MRSPreviewRequest{GlobalConfig: &badDNSCfg})
	tx.Rollback()
	if !errors.Is(err, service.ErrMihomoValidation) {
		t.Fatalf("expected ErrMihomoValidation for bad DNS scheme, got %v", err)
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_123") {
		t.Fatalf("validation error leaked secret query param: %v", err)
	}
}
