package verification

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

type Service struct {
	store  *Store
	models ModelSource
}

func NewService(database *db.DB, vault *Vault, models ModelSource) *Service {
	return newService(NewStore(database, vault), models)
}

func newService(store *Store, models ModelSource) *Service {
	return &Service{store: store, models: models}
}

func (s *Service) StartRun(ctx context.Context, findingID int64, actor Actor) (*Run, error) {
	return s.store.StartRun(ctx, findingID, actor)
}

func (s *Service) FindingVerification(ctx context.Context, findingID int64) (*FindingVerification, error) {
	return s.store.FindingVerification(ctx, findingID)
}

func (s *Service) FindingsForTask(ctx context.Context, taskID int64) (map[int64]*FindingVerification, error) {
	return s.store.FindingsForTask(ctx, taskID)
}

func (s *Service) ImportPackage(ctx context.Context, dir string, actor Actor) (*ImportResult, error) {
	return s.store.ImportPackage(ctx, dir, actor)
}

func (s *Service) ReviseClaim(ctx context.Context, findingID int64, input ReviseClaimInput) (*Claim, error) {
	return s.store.ReviseClaim(ctx, findingID, input)
}

func (s *Service) Decision(ctx context.Context, findingID int64, input DecisionInput) (*HumanDecision, error) {
	return s.store.AddDecision(ctx, findingID, input)
}

// ProcessOne claims and completes at most one queued verification run. A
// model/configuration failure fails that run instead of manufacturing a
// verdict.
func (s *Service) ProcessOne(ctx context.Context) (bool, error) {
	claimed, err := s.store.ClaimNextRun(ctx)
	if err != nil || claimed == nil {
		return false, err
	}
	modelName := ""
	fail := func(reason string, cause error) (bool, error) {
		_ = s.store.FailRun(ctx, claimed.Run.ID, modelName, reason)
		if cause != nil {
			return true, cause
		}
		return true, errors.New(reason)
	}
	if s.models == nil {
		return fail("no verification model source is configured", nil)
	}
	excerpts := make(map[string]string)
	for _, ev := range claimed.Snapshot.Evidence {
		raw, err := s.store.OpenEvidenceForSnapshot(ev)
		if err != nil {
			return fail("could not open evidence "+ev.ID+": "+err.Error(), err)
		}
		if ev.Sensitivity == SensitivityNormal &&
			(strings.HasPrefix(ev.MediaType, "text/") || ev.MediaType == "application/json" ||
				ev.MediaType == "application/xml") {
			excerpts[ev.ID] = sanitizeForModel(string(raw))
		}
	}
	system, prompt, err := buildReviewPrompt(ReviewInput{Snapshot: claimed.Snapshot, Excerpts: excerpts})
	if err != nil {
		return fail("could not build verification input: "+err.Error(), err)
	}
	model, err := s.models(ctx, claimed.Run.FindingID)
	if err != nil {
		return fail("verification model is unavailable: "+err.Error(), err)
	}
	text, name, err := model.CompleteVerification(ctx, system, prompt)
	if err != nil {
		return fail("verification model call failed: "+err.Error(), err)
	}
	modelName = strings.TrimSpace(name)
	expected := make(map[string]bool, len(claimed.Snapshot.Claims))
	for _, c := range claimed.Snapshot.Claims {
		expected[c.ID] = true
	}
	reply, err := parseModelReply(text, expected)
	if err != nil {
		return fail("verification response was rejected: "+err.Error(), err)
	}
	assessments := applyModelReply(claimed.Snapshot, reply)
	sort.Slice(assessments, func(i, j int) bool { return assessments[i].ClaimID < assessments[j].ClaimID })
	if err := s.store.CompleteRun(ctx, claimed.Run.ID, modelName, assessments); err != nil {
		_ = s.store.FailRun(ctx, claimed.Run.ID, modelName, "could not persist verdicts: "+err.Error())
		return true, err
	}
	return true, nil
}

func (s *Service) RunLoop(ctx context.Context) {
	if s == nil || s.store == nil || s.store.db == nil {
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	var lease *WorkerLease
	defer func() {
		if lease != nil {
			lease.Release()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if lease == nil {
			var err error
			lease, err = s.store.AcquireWorkerLease(ctx)
			if err != nil {
				timer.Reset(5 * time.Second)
				continue
			}
			if lease == nil {
				timer.Reset(2 * time.Second)
				continue
			}
			_ = s.store.RecoverInterrupted(ctx)
		}
		if err := lease.Valid(ctx); err != nil {
			lease.Release()
			lease = nil
			timer.Reset(100 * time.Millisecond)
			continue
		}
		processed, err := s.ProcessOne(ctx)
		if err != nil {
			// ProcessOne already records the failed run in the database. Back
			// off so an unavailable provider cannot spin through a queue.
			timer.Reset(5 * time.Second)
			continue
		}
		if processed {
			timer.Reset(100 * time.Millisecond)
		} else {
			timer.Reset(2 * time.Second)
		}
	}
}
