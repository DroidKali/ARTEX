package verification

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func openVerificationTestStore(t *testing.T) (*Store, *db.DB, int64, int64, Actor) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SECRET_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32)))
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	vault, err := NewVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTaskWithOptions("verification-store-pg", "round trip", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := pg.AddFinding(task.ID, 0, "cwe-121", "verification fixture", "high",
		"stack write fixture", "synthetic evidence", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	user, err := pg.CreateUser(db.NewUser{
		Username: fmt.Sprintf("verification-store-%d", time.Now().UnixNano()),
	})
	if err != nil {
		t.Fatal(err)
	}
	actor := Actor{Kind: ActorKindOperator, Name: user.Username, UserID: &user.ID}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, user.ID)
		_ = pg.Close()
	})
	return NewStore(pg, vault), pg, task.ID, findingID, actor
}

func writeVerificationPackage(t *testing.T, taskID, findingID int64) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "static.txt"), []byte("parser copies packet bytes without a bounds check\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lab.txt"), []byte("host lab marker executed by the firmware service\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "orphan.txt"), []byte("unlinked evidence in the same finding\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pkg := ImportPackage{
		FormatVersion: PackageFormatVersion,
		TaskID:        taskID,
		FindingID:     findingID,
		Claims: []ImportClaim{
			{Key: "defect", Kind: ClaimDefectExists, Statement: "a packet can write past the stack buffer"},
			{Key: "rce-static", Kind: ClaimDemonstratedImpact, Statement: "the stack write yields remote code execution"},
			{Key: "command-lab", Kind: ClaimDemonstratedImpact, Statement: "the lab firmware executed a harmless marker command"},
		},
		Evidence: []ImportEvidence{
			{
				Key: "static", Kind: EvidenceStatic, ProofBasis: BasisStaticAnalysis,
				Description: "decompiled packet parser", File: "static.txt",
				MediaType: "text/plain", Sensitivity: SensitivityNormal,
			},
			{
				Key: "lab", Kind: EvidenceLabExecution, ProofBasis: BasisLabExecution,
				Description: "controlled QEMU execution log", File: "lab.txt",
				MediaType: "text/plain", Sensitivity: SensitivityNormal,
			},
			{
				Key: "orphan", Kind: EvidenceStatic, ProofBasis: BasisStaticAnalysis,
				Description: "unlinked evidence retained by the finding", File: "orphan.txt",
				MediaType: "text/plain", Sensitivity: SensitivityNormal,
			},
		},
		Links: []ImportLink{
			{Claim: "defect", Evidence: "static", Role: RoleSupports},
			{Claim: "rce-static", Evidence: "static", Role: RoleSupports},
			{Claim: "command-lab", Evidence: "lab", Role: RoleSupports},
		},
	}
	raw, err := json.Marshal(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func claimByStatement(t *testing.T, view *FindingVerification, statement string) ClaimView {
	t.Helper()
	for _, claim := range view.Claims {
		if claim.Statement == statement {
			return claim
		}
	}
	t.Fatalf("claim %q not found in %#v", statement, view.Claims)
	return ClaimView{}
}

func TestVerificationWorkerLeaseSerializesProcessesPG(t *testing.T) {
	store, pg, _, _, _ := openVerificationTestStore(t)
	second := NewStore(pg, store.vault)
	ctx := context.Background()

	firstLease, err := store.AcquireWorkerLease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if firstLease == nil {
		t.Fatal("first worker did not acquire the lease")
	}
	secondLease, err := second.AcquireWorkerLease(ctx)
	if err != nil {
		firstLease.Release()
		t.Fatal(err)
	}
	if secondLease != nil {
		secondLease.Release()
		firstLease.Release()
		t.Fatal("second worker acquired the lease while the first still held it")
	}
	firstLease.Release()

	secondLease, err = second.AcquireWorkerLease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if secondLease == nil {
		t.Fatal("second worker did not acquire the released lease")
	}
	if err := secondLease.Valid(ctx); err != nil {
		secondLease.Release()
		t.Fatal(err)
	}
	secondLease.Release()
}

func TestVerificationStoreRoundTripPG(t *testing.T) {
	store, pg, taskID, findingID, actor := openVerificationTestStore(t)
	ctx := context.Background()

	imported, err := store.ImportPackage(ctx, writeVerificationPackage(t, taskID, findingID), actor)
	if err != nil {
		t.Fatal(err)
	}
	if len(imported.ClaimIDs) != 3 || len(imported.EvidenceIDs) != 3 {
		t.Fatalf("import result = %+v", imported)
	}
	reportViews, err := store.FindingsForTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if reportViews[findingID] == nil || len(reportViews[findingID].Claims) != 3 {
		t.Fatalf("task verification map = %#v", reportViews)
	}
	if len(reportViews[findingID].Evidence) != 3 {
		t.Fatalf("task verification evidence = %#v, want the unlinked artifact too", reportViews[findingID].Evidence)
	}
	worker := Actor{Kind: "worker", Name: "discovery-worker"}
	if _, err := store.StartRun(ctx, findingID, worker); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("worker StartRun error = %v, want ErrInvalidInput", err)
	}
	if _, err := store.ReviseClaim(ctx, findingID, ReviseClaimInput{
		ClaimID: imported.ClaimIDs[0], Statement: "worker edit", Actor: worker,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("worker claim revision error = %v, want ErrInvalidInput", err)
	}

	run, err := store.StartRun(ctx, findingID, actor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.StartRun(ctx, findingID, actor); !errors.Is(err, ErrRunActive) {
		t.Fatalf("second active run error = %v, want ErrRunActive", err)
	}
	claimed, err := store.ClaimNextRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if claimed == nil || claimed.Run.ID != run.ID {
		t.Fatalf("claimed run = %#v, want %s", claimed, run.ID)
	}

	viewBefore, err := store.FindingVerification(ctx, findingID)
	if err != nil {
		t.Fatal(err)
	}
	defect := claimByStatement(t, viewBefore, "a packet can write past the stack buffer")
	rce := claimByStatement(t, viewBefore, "the stack write yields remote code execution")
	labCommand := claimByStatement(t, viewBefore, "the lab firmware executed a harmless marker command")

	assessments := applyModelReply(claimed.Snapshot, []ModelAssessment{
		{
			ClaimID: defect.ID, Verdict: VerdictConfirmed, ProofBasis: BasisStaticAnalysis,
			Rationale: "the source lacks a bounds check",
		},
		{
			ClaimID: rce.ID, Verdict: VerdictConfirmed, ProofBasis: BasisIndependentReproduction,
			Rationale: "the model attempted to upgrade static evidence",
		},
		{
			ClaimID: labCommand.ID, Verdict: VerdictConfirmed, ProofBasis: BasisIndependentReproduction,
			Rationale: "the recorded lab run exercised the command path",
		},
	})
	if err := store.CompleteRun(ctx, run.ID, "fixture-model", assessments); err != nil {
		t.Fatal(err)
	}

	view, err := store.FindingVerification(ctx, findingID)
	if err != nil {
		t.Fatal(err)
	}
	defect = claimByStatement(t, view, defect.Statement)
	if defect.MachineVerdict == nil || defect.MachineVerdict.Verdict != VerdictConfirmed ||
		defect.MachineVerdict.ProofBasis != BasisStaticAnalysis {
		t.Fatalf("defect verdict = %#v", defect.MachineVerdict)
	}
	rce = claimByStatement(t, view, rce.Statement)
	if rce.MachineVerdict == nil || rce.MachineVerdict.Verdict != VerdictBlocked ||
		rce.MachineVerdict.ProofBasis != BasisNone {
		t.Fatalf("RCE was not held behind the evidence gate: %#v", rce.MachineVerdict)
	}
	labCommand = claimByStatement(t, view, labCommand.Statement)
	if labCommand.MachineVerdict == nil || labCommand.MachineVerdict.Verdict != VerdictConfirmed ||
		labCommand.MachineVerdict.ProofBasis != BasisLabExecution {
		t.Fatalf("lab verdict = %#v", labCommand.MachineVerdict)
	}

	otherFinding, err := pg.AddFinding(taskID, 0, "cwe-121", "other fixture", "high",
		"other finding", "fixture", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddDecision(ctx, otherFinding, DecisionInput{
		ClaimID: rce.ID, RunID: run.ID, Decision: VerdictConfirmed, ProofBasis: BasisNone,
		Rationale: "operator disagrees", Actor: actor,
	}); !errors.Is(err, ErrNoMachineVerdict) {
		t.Fatalf("cross-finding override error = %v, want ErrNoMachineVerdict", err)
	}
	if _, err := store.AddDecision(ctx, findingID, DecisionInput{
		ClaimID: rce.ID, RunID: run.ID, Decision: VerdictConfirmed, ProofBasis: BasisNone,
		Rationale: " ", Actor: actor,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty-rationale override error = %v, want ErrInvalidInput", err)
	}
	decision, err := store.AddDecision(ctx, findingID, DecisionInput{
		ClaimID: rce.ID, RunID: run.ID, Decision: VerdictConfirmed, ProofBasis: BasisNone,
		Rationale: "the operator independently reviewed the blocked claim", Actor: actor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Rationale == "" || decision.RunID != run.ID || decision.ProofBasis != BasisNone {
		t.Fatalf("decision = %#v", decision)
	}
	view, err = store.FindingVerification(ctx, findingID)
	if err != nil {
		t.Fatal(err)
	}
	rce = claimByStatement(t, view, rce.Statement)
	if rce.MachineVerdict == nil || rce.MachineVerdict.Verdict != VerdictBlocked ||
		rce.HumanDecision == nil || rce.HumanDecision.Decision != VerdictConfirmed {
		t.Fatalf("override did not preserve both conclusions: %#v", rce)
	}
	if _, err := store.AddDecision(ctx, findingID, DecisionInput{
		ClaimID: rce.ID, RunID: run.ID, Decision: VerdictConfirmed, ProofBasis: BasisNone,
		Rationale: "worker attempted an override", Actor: worker,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("worker decision error = %v, want ErrInvalidInput", err)
	}

	secondRun, err := store.StartRun(ctx, findingID, actor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddDecision(ctx, findingID, DecisionInput{
		ClaimID: rce.ID, RunID: run.ID, Decision: VerdictConfirmed, ProofBasis: BasisNone,
		Rationale: "attempt to override an older run while a newer run is queued", Actor: actor,
	}); !errors.Is(err, ErrNoMachineVerdict) {
		t.Fatalf("override while a newer run is queued = %v, want ErrNoMachineVerdict", err)
	}
	secondClaimed, err := store.ClaimNextRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if secondClaimed == nil || secondClaimed.Run.ID != secondRun.ID {
		t.Fatalf("second claimed run = %#v, want %s", secondClaimed, secondRun.ID)
	}
	secondAssessments := applyModelReply(secondClaimed.Snapshot, []ModelAssessment{
		{
			ClaimID: defect.ID, Verdict: VerdictConfirmed, ProofBasis: BasisStaticAnalysis,
			Rationale: "second run independently rechecked the static defect",
		},
		{
			ClaimID: rce.ID, Verdict: VerdictBlocked, ProofBasis: BasisNone,
			Rationale: "the impact still lacks laboratory evidence",
		},
		{
			ClaimID: labCommand.ID, Verdict: VerdictConfirmed, ProofBasis: BasisLabExecution,
			Rationale: "the second run rechecked the laboratory record",
		},
	})
	if err := store.CompleteRun(ctx, secondRun.ID, "fixture-model", secondAssessments); err != nil {
		t.Fatal(err)
	}
	view, err = store.FindingVerification(ctx, findingID)
	if err != nil {
		t.Fatal(err)
	}
	rce = claimByStatement(t, view, rce.Statement)
	if rce.MachineVerdict == nil || rce.MachineVerdict.RunID != secondRun.ID || rce.HumanDecision != nil {
		t.Fatalf("a newer machine verdict kept the old run's override: %#v", rce)
	}
	if _, err := store.AddDecision(ctx, findingID, DecisionInput{
		ClaimID: rce.ID, RunID: run.ID, Decision: VerdictConfirmed, ProofBasis: BasisNone,
		Rationale: "attempt to override an older run", Actor: actor,
	}); !errors.Is(err, ErrNoMachineVerdict) {
		t.Fatalf("override of a superseded run = %v, want ErrNoMachineVerdict", err)
	}
	if _, err := store.AddDecision(ctx, findingID, DecisionInput{
		ClaimID: rce.ID, RunID: secondRun.ID, Decision: VerdictConfirmed, ProofBasis: BasisNone,
		Rationale: "operator reviewed the latest machine verdict", Actor: actor,
	}); err != nil {
		t.Fatal(err)
	}
	view, err = store.FindingVerification(ctx, findingID)
	if err != nil {
		t.Fatal(err)
	}
	rce = claimByStatement(t, view, rce.Statement)
	if rce.HumanDecision == nil || rce.HumanDecision.RunID != secondRun.ID {
		t.Fatalf("latest override was not attached to the latest run: %#v", rce.HumanDecision)
	}

	revised, err := store.ReviseClaim(ctx, findingID, ReviseClaimInput{
		ClaimID: defect.ID, Statement: "a packet can overwrite the parser return address",
		Conditions: defect.Conditions, Actor: actor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if revised.Version != 2 || revised.LineageID != defect.LineageID {
		t.Fatalf("revised claim = %#v", revised)
	}
	if _, err := store.ReviseClaim(ctx, findingID, ReviseClaimInput{
		ClaimID: defect.ID, Statement: "stale edit", Actor: actor,
	}); !errors.Is(err, ErrClaimNotCurrent) {
		t.Fatalf("revision of superseded claim = %v, want ErrClaimNotCurrent", err)
	}
	view, err = store.FindingVerification(ctx, findingID)
	if err != nil {
		t.Fatal(err)
	}
	revisedView := claimByStatement(t, view, revised.Statement)
	if revisedView.MachineVerdict != nil || revisedView.HumanDecision != nil {
		t.Fatalf("revised claim inherited an old verdict: %#v", revisedView)
	}
	var historicalVerdicts int
	if err := pg.QueryRow(`SELECT count(*) FROM verification_verdicts WHERE claim_id=$1`, defect.ID).Scan(&historicalVerdicts); err != nil {
		t.Fatal(err)
	}
	if historicalVerdicts != 2 {
		t.Fatalf("historical machine verdict count = %d, want 2", historicalVerdicts)
	}

	// Two operators revising the same current claim may race, but exactly one
	// revision may become current and the other must receive a domain conflict.
	start := make(chan struct{})
	results := make(chan struct {
		err error
	}, 2)
	var wg sync.WaitGroup
	for _, statement := range []string{"concurrent revision one", "concurrent revision two"} {
		wg.Add(1)
		go func(statement string) {
			defer wg.Done()
			<-start
			_, err := store.ReviseClaim(ctx, findingID, ReviseClaimInput{
				ClaimID: labCommand.ID, Statement: statement, Actor: actor,
			})
			results <- struct{ err error }{err: err}
		}(statement)
	}
	close(start)
	wg.Wait()
	close(results)
	var succeeded, stale int
	for result := range results {
		switch {
		case result.err == nil:
			succeeded++
		case errors.Is(result.err, ErrClaimNotCurrent):
			stale++
		default:
			t.Fatalf("concurrent revision error = %v", result.err)
		}
	}
	if succeeded != 1 || stale != 1 {
		t.Fatalf("concurrent revisions: succeeded=%d stale=%d", succeeded, stale)
	}

	oldKey := bytes.Repeat([]byte{0x42}, 32)
	newKey := bytes.Repeat([]byte{0x21}, 32)
	if _, _, err := pg.RotateSecretKey(ctx, oldKey, newKey, false); err != nil {
		t.Fatalf("rotate master key: %v", err)
	}
	t.Cleanup(func() {
		if _, _, err := pg.RotateSecretKey(context.Background(), newKey, oldKey, false); err != nil {
			t.Errorf("restore verification test master key: %v", err)
		}
	})
	snapshot, err := store.snapshot(ctx, store.db, findingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Evidence) == 0 {
		t.Fatal("rotation fixture has no evidence")
	}
	plain, err := store.OpenEvidenceForSnapshot(snapshot.Evidence[0])
	if err != nil {
		t.Fatalf("open evidence after master-key rotation: %v", err)
	}
	if len(plain) == 0 {
		t.Fatal("rotated evidence opened empty")
	}

	if err := store.vault.Remove(snapshot.Evidence[0].ID); err != nil {
		t.Fatal(err)
	}
	corruptRun, err := store.StartRun(ctx, findingID, actor)
	if err != nil {
		t.Fatal(err)
	}
	modelSourceCalls := 0
	service := newService(store, func(context.Context, int64) (Model, error) {
		modelSourceCalls++
		return nil, errors.New("model must not be requested for missing evidence")
	})
	processed, err := service.ProcessOne(ctx)
	if !processed || err == nil {
		t.Fatalf("ProcessOne with missing evidence = processed %v, error %v", processed, err)
	}
	if modelSourceCalls != 0 {
		t.Fatalf("model source was requested %d time(s) before evidence integrity was checked", modelSourceCalls)
	}
	view, err = store.FindingVerification(ctx, findingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Runs) == 0 || view.Runs[0].ID != corruptRun.ID || view.Runs[0].Status != RunFailed {
		t.Fatalf("missing-evidence run = %#v, want failed run %s", view.Runs, corruptRun.ID)
	}
	if !strings.Contains(view.Runs[0].Error, "could not open evidence") {
		t.Fatalf("missing-evidence run error = %q", view.Runs[0].Error)
	}
}

func TestVerificationSnapshotIncludesCryptoCheckDependenciesPG(t *testing.T) {
	store, _, taskID, findingID, actor := openVerificationTestStore(t)
	privateKey, certificate, _ := testKeyAndCertificate(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), privateKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := ImportPackage{
		FormatVersion: PackageFormatVersion, TaskID: taskID, FindingID: findingID,
		Claims: []ImportClaim{{
			Key: "key-control", Kind: ClaimDefectExists,
			Statement: "the private key matches the certificate",
		}},
		Evidence: []ImportEvidence{
			{
				Key: "key", Kind: EvidenceCryptoMaterial, ProofBasis: BasisCryptographicCheck,
				Description: "private key", File: "key.pem",
				MediaType: "application/x-pem-file", Sensitivity: SensitivitySecret,
			},
			{
				Key: "certificate", Kind: EvidenceCryptoMaterial, ProofBasis: BasisCryptographicCheck,
				Description: "certificate", File: "cert.pem",
				MediaType: "application/x-pem-file", Sensitivity: SensitivityNormal,
			},
		},
		Links: []ImportLink{{Claim: "key-control", Evidence: "key", Role: RoleSupports}},
		Checks: []ImportCheck{{
			Type: "private_key_matches_certificate",
			Inputs: map[string]string{
				"private_key": "key",
				"certificate": "certificate",
			},
		}},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ImportPackage(context.Background(), dir, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := store.StartRun(context.Background(), findingID, actor); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.snapshot(context.Background(), store.db, findingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Evidence) != 2 {
		t.Fatalf("snapshot evidence = %#v, want key and certificate", snapshot.Evidence)
	}
	certificateID := ""
	for _, evidence := range snapshot.Evidence {
		if _, err := store.OpenEvidenceForSnapshot(evidence); err != nil {
			t.Fatalf("open dependency %q: %v", evidence.SourceKey, err)
		}
		if evidence.SourceKey == "certificate" {
			certificateID = evidence.ID
		}
	}
	if certificateID == "" {
		t.Fatal("certificate dependency was absent from the snapshot")
	}
	if err := store.vault.Remove(certificateID); err != nil {
		t.Fatal(err)
	}
	modelSourceCalls := 0
	service := newService(store, func(context.Context, int64) (Model, error) {
		modelSourceCalls++
		return nil, errors.New("model must not be requested for a missing check dependency")
	})
	processed, err := service.ProcessOne(context.Background())
	if !processed || err == nil {
		t.Fatalf("ProcessOne with a missing dependency = processed %v, error %v", processed, err)
	}
	if modelSourceCalls != 0 {
		t.Fatalf("model source was requested %d time(s) before checking all dependencies", modelSourceCalls)
	}
}
