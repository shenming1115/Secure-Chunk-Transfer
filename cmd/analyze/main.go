package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"log"
	"os"

	"github.com/capstone/secure-transfer/internal/configutil"
	"github.com/capstone/secure-transfer/internal/metrics"
)

func main() {
	eventPath := flag.String("events", "", "coordinator JSONL event log")
	outPath := flag.String("out", "", "optional JSON output path; stdout when omitted")
	groundTruthPath := flag.String("ground-truth", "", "optional JSON object mapping agent IDs to ground-truth labels")
	requireEventChain := flag.Bool("require-event-chain", false, "fail unless the JSONL event hash chain is present and valid")
	auditSecret := flag.String("audit-secret", "", "HMAC key for validating event audit MACs")
	auditSecretFile := flag.String("audit-secret-file", "", "file containing the HMAC key for validating event audit MACs")
	requireAuditMAC := flag.Bool("require-audit-mac", false, "fail unless every event has a valid audit MAC")
	flag.Parse()
	if *eventPath == "" {
		log.Fatal("-events is required")
	}
	f, err := os.Open(*eventPath)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	var groundTruth metrics.GroundTruth
	if *groundTruthPath != "" {
		data, readErr := os.ReadFile(*groundTruthPath)
		if readErr != nil {
			log.Fatal(readErr)
		}
		data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
		if err := json.Unmarshal(data, &groundTruth); err != nil {
			log.Fatal(err)
		}
	}
	var auditKey []byte
	if *auditSecret != "" || *auditSecretFile != "" || *requireAuditMAC {
		auditKey, err = configutil.LoadSecret(*auditSecret, *auditSecretFile, "TRANSFER_SECRET")
		if err != nil {
			log.Fatal(err)
		}
	}
	var analysis metrics.EventAnalysis
	if len(auditKey) > 0 {
		analysis, err = metrics.AnalyzeJSONLWithAuditKey(f, groundTruth, auditKey)
	} else {
		analysis, err = metrics.AnalyzeJSONLWithGroundTruth(f, groundTruth)
	}
	if err != nil {
		log.Fatal(err)
	}
	if *requireEventChain && (!analysis.EventChainValidated || !analysis.EventChainValid) {
		log.Fatalf("event chain validation failed: validated=%t valid=%t errors=%d", analysis.EventChainValidated, analysis.EventChainValid, analysis.EventChainErrors)
	}
	if *requireAuditMAC && (!analysis.AuditMACValidated || !analysis.AuditMACValid) {
		log.Fatalf("event audit MAC validation failed: validated=%t valid=%t errors=%d", analysis.AuditMACValidated, analysis.AuditMACValid, analysis.AuditMACErrors)
	}
	var out = os.Stdout
	if *outPath != "" {
		out, err = os.OpenFile(*outPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			log.Fatal(err)
		}
		defer out.Close()
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(analysis); err != nil {
		log.Fatal(err)
	}
}
