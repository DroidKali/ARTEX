package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	vf "github.com/Autumn-27/artex/verification"
	"github.com/Autumn-27/norma/llm"
)

func (s *Server) startVerification(dataDir string) {
	if s == nil || s.m == nil || s.m.pg == nil || strings.TrimSpace(dataDir) == "" {
		return
	}
	vault, err := vf.NewVault(filepath.Join(dataDir, "verification"))
	if err != nil {
		s.verificationErr = err
		log.Printf("[verification] disabled: %v", err)
		return
	}
	s.verification = vf.NewService(s.m.pg, vault, s.verificationModel)
	s.verificationErr = nil
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	s.verificationWG.Add(1)
	go func() {
		defer s.verificationWG.Done()
		s.verification.RunLoop(ctx)
	}()
}

func (s *Server) verificationService(w http.ResponseWriter) (*vf.Service, bool) {
	if s.verification == nil {
		if s.verificationErr != nil {
			writeErr(w, 503, "verification unavailable: "+s.verificationErr.Error())
		} else {
			writeErr(w, 503, "verification unavailable")
		}
		return nil, false
	}
	return s.verification, true
}

func (s *Server) verificationFinding(w http.ResponseWriter, r *http.Request) (int64, bool) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "finding store unavailable")
		return 0, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return 0, false
	}
	finding, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return 0, false
	}
	if finding == nil {
		writeErr(w, 404, "finding not found")
		return 0, false
	}
	return id, true
}

func verificationActor(r *http.Request) (vf.Actor, bool) {
	p, ok := requestPrincipal(r)
	if !ok || p.UserID <= 0 || strings.TrimSpace(p.Username) == "" {
		return vf.Actor{}, false
	}
	id := p.UserID
	return vf.Actor{Kind: vf.ActorKindOperator, Name: p.Username, UserID: &id}, true
}

func decodeVerificationBody(w http.ResponseWriter, r *http.Request, out any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, 413, "verification request is too large")
		} else {
			writeErr(w, 400, "invalid verification request: "+err.Error())
		}
		return false
	}
	if err := dec.Decode(&struct{}{}); err == nil {
		writeErr(w, 400, "verification request contains trailing data")
		return false
	} else if !errors.Is(err, io.EOF) {
		writeErr(w, 400, "invalid verification request: "+err.Error())
		return false
	}
	return true
}

func (s *Server) getFindingVerification(w http.ResponseWriter, r *http.Request) {
	service, ok := s.verificationService(w)
	if !ok {
		return
	}
	id, ok := s.verificationFinding(w, r)
	if !ok {
		return
	}
	view, err := service.FindingVerification(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, view)
}

func (s *Server) startFindingVerification(w http.ResponseWriter, r *http.Request) {
	service, ok := s.verificationService(w)
	if !ok {
		return
	}
	id, ok := s.verificationFinding(w, r)
	if !ok {
		return
	}
	actor, ok := verificationActor(r)
	if !ok {
		writeErr(w, 401, "operator identity is required")
		return
	}
	run, err := service.StartRun(r.Context(), id, actor)
	switch {
	case errors.Is(err, vf.ErrNoClaims):
		writeErr(w, 409, "finding has no current verification claims")
	case errors.Is(err, vf.ErrRunActive):
		writeErr(w, 409, "a verification run is already active for this finding")
	case errors.Is(err, vf.ErrInvalidInput):
		writeErr(w, 400, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		writeJSON(w, 202, run)
	}
}

type verificationDecisionRequest struct {
	ClaimID    string        `json:"claim_id"`
	RunID      string        `json:"run_id"`
	Decision   vf.Verdict    `json:"decision"`
	ProofBasis vf.ProofBasis `json:"proof_basis"`
	Rationale  string        `json:"rationale"`
}

func (s *Server) decideFindingVerification(w http.ResponseWriter, r *http.Request) {
	service, ok := s.verificationService(w)
	if !ok {
		return
	}
	findingID, ok := s.verificationFinding(w, r)
	if !ok {
		return
	}
	actor, ok := verificationActor(r)
	if !ok {
		writeErr(w, 401, "operator identity is required")
		return
	}
	var req verificationDecisionRequest
	if !decodeVerificationBody(w, r, &req) {
		return
	}
	decision, err := service.Decision(r.Context(), findingID, vf.DecisionInput{
		ClaimID: req.ClaimID, RunID: req.RunID, Decision: req.Decision,
		ProofBasis: req.ProofBasis, Rationale: req.Rationale, Actor: actor,
	})
	switch {
	case errors.Is(err, vf.ErrNoMachineVerdict):
		writeErr(w, 409, vf.ErrNoMachineVerdict.Error())
	case errors.Is(err, vf.ErrInvalidInput):
		writeErr(w, 400, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		writeJSON(w, 201, decision)
	}
}

type verificationClaimRequest struct {
	Statement  string `json:"statement"`
	Conditions string `json:"conditions"`
}

func (s *Server) reviseFindingVerificationClaim(w http.ResponseWriter, r *http.Request) {
	service, ok := s.verificationService(w)
	if !ok {
		return
	}
	findingID, ok := s.verificationFinding(w, r)
	if !ok {
		return
	}
	actor, ok := verificationActor(r)
	if !ok {
		writeErr(w, 401, "operator identity is required")
		return
	}
	var req verificationClaimRequest
	if !decodeVerificationBody(w, r, &req) {
		return
	}
	claimID := r.PathValue("claim_id")
	claim, err := service.ReviseClaim(r.Context(), findingID, vf.ReviseClaimInput{
		ClaimID: claimID, Statement: req.Statement, Conditions: req.Conditions, Actor: actor,
	})
	if err != nil {
		status := 500
		if errors.Is(err, vf.ErrClaimNotFound) {
			status = 404
		} else if errors.Is(err, vf.ErrClaimNotCurrent) || errors.Is(err, vf.ErrInvalidInput) {
			status = 400
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, claim)
}

// verificationLLMModel is the server's tool-less adapter over ARTEX's normal
// provider configuration. It sends one system/user pair and receives text; it
// cannot call shell, MCP, target, or evidence-write tools.
type verificationLLMModel struct {
	provider llm.Provider
	model    string
}

func (m verificationLLMModel) CompleteVerification(ctx context.Context, system, input string) (string, string, error) {
	msg, _, _, err := m.provider.Complete(ctx, llm.CompletionRequest{
		System:    []string{system},
		Messages:  []llm.Message{llm.UserText(input)},
		MaxTokens: 4096,
	})
	if err != nil {
		return "", "", err
	}
	return msg.Text(), m.model, nil
}

func (s *Server) verificationModel(ctx context.Context, findingID int64) (vf.Model, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New("finding store unavailable")
	}
	taskID, err := s.m.pg.FindingTaskID(ctx, findingID)
	if err != nil {
		return nil, err
	}
	if taskID > 0 {
		task, err := s.m.pg.GetTask(taskID)
		if err != nil {
			return nil, err
		}
		if task != nil && task.ActiveLLMProfileID != nil {
			if provider, cfg, ok := s.providerForProfile(*task.ActiveLLMProfileID); ok {
				return verificationLLMModel{provider: provider, model: cfg.Model}, nil
			}
		}
	}
	if provider, cfg, ok := s.globalProvider(); ok {
		return verificationLLMModel{provider: provider, model: cfg.Model}, nil
	}
	return nil, errors.New("no configured LLM provider is available")
}
