package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	vf "github.com/Autumn-27/artex/verification"
)

type verificationAPIHarness struct {
	server    *Server
	store     *vf.Store
	db        *db.DB
	taskID    int64
	findingID int64
	principal Principal
}

func newVerificationAPIHarness(t *testing.T) *verificationAPIHarness {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	vault, err := vf.NewVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTaskWithOptions("verification API fixture", "exercise claims", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := pg.AddFinding(task.ID, 0, "cwe-121", "verification API finding", "high",
		"stack write fixture", "synthetic evidence", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	user, err := pg.CreateUser(db.NewUser{Username: fmt.Sprintf("verification-operator-%d", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	store := vf.NewStore(pg, vault)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, user.ID)
		_ = pg.Close()
	})
	s := &Server{
		m:            &Manager{pg: pg},
		verification: vf.NewService(pg, vault, nil),
	}
	return &verificationAPIHarness{
		server: s, store: store, db: pg, taskID: task.ID, findingID: findingID,
		principal: Principal{UserID: user.ID, Username: user.Username, Method: AuthPassword},
	}
}

func (h *verificationAPIHarness) importClaim(t *testing.T, findingID int64) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "proof.txt"), []byte("synthetic stack write evidence\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := vf.ImportPackage{
		FormatVersion: vf.PackageFormatVersion,
		TaskID:        h.taskID,
		FindingID:     findingID,
		Claims: []vf.ImportClaim{{
			Key: "stack-write", Kind: vf.ClaimDefectExists,
			Statement: "a packet can write past the stack buffer",
		}},
		Evidence: []vf.ImportEvidence{{
			Key: "static", Kind: vf.EvidenceStatic, ProofBasis: vf.BasisStaticAnalysis,
			Description: "decompiled parser", File: "proof.txt",
			MediaType: "text/plain", Sensitivity: vf.SensitivityNormal,
		}},
		Links: []vf.ImportLink{{Claim: "stack-write", Evidence: "static", Role: vf.RoleSupports}},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := h.store.ImportPackage(context.Background(), dir, vf.Actor{Kind: vf.ActorKindLocalCLI, Name: "test-import"})
	if err != nil {
		t.Fatal(err)
	}
	return result.ClaimIDs[0]
}

func verificationCall(handler http.HandlerFunc, method string, findingID int64, principal *Principal, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/", strings.NewReader(body))
	req.SetPathValue("id", strconv.FormatInt(findingID, 10))
	if principal != nil {
		req = withPrincipal(req, *principal)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func TestFindingVerificationRoutesRequireSessionPG(t *testing.T) {
	h := newVerificationAPIHarness(t)
	handler := h.server.Handler()
	pathID := strconv.FormatInt(h.findingID, 10)
	tests := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/exploration/findings/" + pathID + "/verification", ""},
		{http.MethodPost, "/api/exploration/findings/" + pathID + "/verification/runs", ""},
		{http.MethodPost, "/api/exploration/findings/" + pathID + "/verification/decisions", `{}`},
		{http.MethodPatch, "/api/exploration/findings/" + pathID + "/verification/claims/11111111-1111-4111-8111-111111111111", `{}`},
	}
	for _, tc := range tests {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("X-User", "spoofed-worker")
		req.Header.Set("Remote-User", "spoofed-worker")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without a session = %d %s, want 401", tc.method, tc.path, rec.Code, rec.Body)
		}
	}
}

func TestFindingVerificationWorkflowPG(t *testing.T) {
	h := newVerificationAPIHarness(t)
	actor, ok := verificationActor(withPrincipal(httptest.NewRequest(http.MethodPost, "/", nil), h.principal))
	if !ok || actor.Kind != "operator" || actor.UserID == nil || *actor.UserID != h.principal.UserID {
		t.Fatalf("operator actor = %#v, ok=%v", actor, ok)
	}
	if _, ok := verificationActor(httptest.NewRequest(http.MethodPost, "/", nil)); ok {
		t.Fatal("a request without an authenticated principal became an operator")
	}

	rec := verificationCall(h.server.startFindingVerification, http.MethodPost, h.findingID, &h.principal, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("start without claims = %d %s, want 409", rec.Code, rec.Body)
	}

	claimID := h.importClaim(t, h.findingID)
	rec = verificationCall(h.server.getFindingVerification, http.MethodGet, h.findingID, &h.principal, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET verification = %d %s", rec.Code, rec.Body)
	}
	var view vf.FindingVerification
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if len(view.Claims) != 1 || view.Claims[0].ID != claimID || len(view.Evidence) != 1 {
		t.Fatalf("verification view = %#v", view)
	}

	type startResult struct {
		code int
		run  vf.Run
	}
	start := make(chan struct{})
	results := make(chan startResult, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			resp := verificationCall(h.server.startFindingVerification, http.MethodPost, h.findingID, &h.principal, "")
			var run vf.Run
			_ = json.Unmarshal(resp.Body.Bytes(), &run)
			results <- startResult{code: resp.Code, run: run}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	var accepted, conflicts int
	var run vf.Run
	for result := range results {
		switch result.code {
		case http.StatusAccepted:
			accepted++
			run = result.run
		case http.StatusConflict:
			conflicts++
		default:
			t.Fatalf("concurrent start returned %d", result.code)
		}
	}
	if accepted != 1 || conflicts != 1 || run.ID == "" {
		t.Fatalf("concurrent starts: accepted=%d conflicts=%d run=%#v", accepted, conflicts, run)
	}

	claimed, err := h.store.ClaimNextRun(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if claimed == nil || claimed.Run.ID != run.ID {
		t.Fatalf("claimed run = %#v, want %s", claimed, run.ID)
	}
	if err := h.store.CompleteRun(context.Background(), run.ID, "fixture-model", []vf.FinalAssessment{{
		ClaimID: claimID, Verdict: vf.VerdictBlocked, ProofBasis: vf.BasisNone,
		Rationale: "the fixture did not demonstrate a reachable impact",
	}}); err != nil {
		t.Fatal(err)
	}

	rec = verificationCall(h.server.decideFindingVerification, http.MethodPost, h.findingID, nil,
		fmt.Sprintf(`{"claim_id":%q,"run_id":%q,"decision":"confirmed","proof_basis":"none","rationale":"operator review"}`, claimID, run.ID))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("decision without an operator = %d %s, want 401", rec.Code, rec.Body)
	}
	rec = verificationCall(h.server.decideFindingVerification, http.MethodPost, h.findingID, &h.principal,
		fmt.Sprintf(`{"claim_id":%q,"run_id":%q,"decision":"confirmed","proof_basis":"none","rationale":" "}`, claimID, run.ID))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("decision without rationale = %d %s, want 400", rec.Code, rec.Body)
	}

	otherFinding, err := h.db.AddFinding(h.taskID, 0, "cwe-121", "other verification API finding", "high",
		"other fixture", "synthetic", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	rec = verificationCall(h.server.decideFindingVerification, http.MethodPost, otherFinding, &h.principal,
		fmt.Sprintf(`{"claim_id":%q,"run_id":%q,"decision":"confirmed","proof_basis":"none","rationale":"cross-finding attempt"}`, claimID, run.ID))
	if rec.Code != http.StatusConflict {
		t.Fatalf("cross-finding decision = %d %s, want 409", rec.Code, rec.Body)
	}
	rec = verificationCall(h.server.decideFindingVerification, http.MethodPost, h.findingID, &h.principal,
		fmt.Sprintf(`{"claim_id":%q,"run_id":%q,"decision":"confirmed","proof_basis":"independent_reproduction","rationale":"operator reviewed the blocked claim"}`, claimID, run.ID))
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid decision = %d %s, want 201", rec.Code, rec.Body)
	}
	var recorded vf.HumanDecision
	if err := json.Unmarshal(rec.Body.Bytes(), &recorded); err != nil {
		t.Fatal(err)
	}
	if recorded.ProofBasis != vf.BasisIndependentReproduction {
		t.Fatalf("operator proof basis = %q, want independent_reproduction", recorded.ProofBasis)
	}

	req := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"statement":"a packet can overwrite the saved return address","conditions":"reachable parser input"}`))
	req.SetPathValue("id", strconv.FormatInt(h.findingID, 10))
	req.SetPathValue("claim_id", claimID)
	req = withPrincipal(req, h.principal)
	rec = httptest.NewRecorder()
	h.server.reviseFindingVerificationClaim(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("revise claim = %d %s", rec.Code, rec.Body)
	}
	var revised vf.Claim
	if err := json.Unmarshal(rec.Body.Bytes(), &revised); err != nil {
		t.Fatal(err)
	}
	if revised.Version != 2 || revised.ID == claimID {
		t.Fatalf("revised claim = %#v", revised)
	}
	rec = verificationCall(h.server.getFindingVerification, http.MethodGet, h.findingID, &h.principal, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET revised verification = %d %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if len(view.Claims) != 1 || view.Claims[0].ID != revised.ID ||
		view.Claims[0].MachineVerdict != nil || view.Claims[0].HumanDecision != nil {
		t.Fatalf("revised claim inherited an old verdict: %#v", view.Claims)
	}
	rec = verificationCall(h.server.decideFindingVerification, http.MethodPost, h.findingID, &h.principal,
		fmt.Sprintf(`{"claim_id":%q,"run_id":%q,"decision":"confirmed","proof_basis":"none","rationale":"stale decision"}`, claimID, run.ID))
	if rec.Code != http.StatusConflict {
		t.Fatalf("decision on superseded claim = %d %s, want 409", rec.Code, rec.Body)
	}
}
