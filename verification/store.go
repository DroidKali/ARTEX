package verification

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
)

var (
	ErrFindingNotFound  = errors.New("finding not found")
	ErrRunActive        = errors.New("a verification run is already active for this finding")
	ErrNoClaims         = errors.New("finding has no current verification claims")
	ErrClaimNotFound    = errors.New("claim not found")
	ErrClaimNotCurrent  = errors.New("claim revision is not current")
	ErrNoMachineVerdict = errors.New("override requires a machine verdict for that claim and run")
	ErrInvalidInput     = errors.New("invalid verification input")
)

type Store struct {
	db    *sql.DB
	pg    *db.DB
	vault *Vault
}

func NewStore(database *db.DB, vault *Vault) *Store {
	if database == nil {
		return &Store{vault: vault}
	}
	return &Store{db: database.DB, pg: database, vault: vault}
}

type ImportResult struct {
	FindingID   int64    `json:"finding_id"`
	ClaimIDs    []string `json:"claim_ids"`
	EvidenceIDs []string `json:"evidence_ids"`
}

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

type actorColumns struct {
	Kind   ActorKind
	Name   string
	UserID sql.NullInt64
}

func (c actorColumns) actor() Actor {
	actor := Actor{Kind: c.Kind, Name: c.Name}
	if c.UserID.Valid {
		id := c.UserID.Int64
		actor.UserID = &id
	}
	return actor
}

func (s *Store) ImportPackage(ctx context.Context, dir string, actor Actor) (*ImportResult, error) {
	if s.db == nil || s.vault == nil {
		return nil, errors.New("verification store is not configured")
	}
	if err := actor.Validate(); err != nil {
		return nil, err
	}
	pkg, err := LoadPackage(dir)
	if err != nil {
		return nil, err
	}
	ownerTask, err := s.pg.FindingTaskID(ctx, pkg.FindingID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingNotFound
	}
	if err != nil {
		return nil, err
	}
	if ownerTask != pkg.TaskID {
		return nil, fmt.Errorf("finding %d belongs to task %d, not task %d", pkg.FindingID, ownerTask, pkg.TaskID)
	}
	plan, err := loadPackage(dir, pkg)
	if err != nil {
		return nil, err
	}

	type storedEvidence struct {
		id      string
		storage string
		dataKey []byte
		size    int64
		digest  string
	}
	stored := make([]storedEvidence, 0, len(pkg.Evidence))
	byKey := make(map[string]storedEvidence, len(pkg.Evidence))
	cleanup := func() {
		for _, item := range stored {
			_ = s.vault.Remove(item.id)
		}
	}
	for _, ev := range pkg.Evidence {
		loaded := plan.evidence[ev.Key]
		id := uuid.NewString()
		dataKey, err := NewDataKey()
		if err != nil {
			cleanup()
			return nil, err
		}
		storage, size, digest, err := s.vault.Put(id, dataKey, loaded.plain)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("store evidence %q: %w", ev.Key, err)
		}
		// Read it back immediately so corrupt writes never reach the database.
		roundTrip, err := s.vault.Open(id, dataKey, storage, digest)
		if err != nil || len(roundTrip) != len(loaded.plain) {
			_ = s.vault.Remove(id)
			cleanup()
			return nil, fmt.Errorf("verify stored evidence %q: write-back check failed", ev.Key)
		}
		item := storedEvidence{
			id: id, storage: storage, dataKey: dataKey,
			size: size, digest: digest,
		}
		stored = append(stored, item)
		byKey[ev.Key] = item
	}

	releaseSecretKey := db.HoldSecretKeyForWrite()
	defer releaseSecretKey()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		cleanup()
		return nil, err
	}
	defer tx.Rollback()
	if err := db.LockVerificationEvidenceForSecretWrite(ctx, tx); err != nil {
		cleanup()
		return nil, err
	}
	sealedDataKeys := make(map[string]string, len(pkg.Evidence))
	for _, ev := range pkg.Evidence {
		sealed, err := db.SealVerificationDataKey(byKey[ev.Key].dataKey)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("seal verification evidence key: %w", err)
		}
		sealedDataKeys[ev.Key] = sealed
	}

	result := &ImportResult{FindingID: pkg.FindingID}
	claimIDs := make(map[string]string, len(pkg.Claims))
	for _, c := range pkg.Claims {
		id := uuid.NewString()
		lineage := uuid.NewString()
		if _, err := tx.ExecContext(ctx, `INSERT INTO verification_claims
			(id,lineage_id,finding_id,version,current,kind,statement,conditions,actor_kind,actor_name,actor_user_id)
			VALUES ($1,$2,$3,1,true,$4,$5,$6,$7,$8,$9)`,
			id, lineage, pkg.FindingID, string(c.Kind), strings.TrimSpace(c.Statement),
			strings.TrimSpace(c.Conditions), actor.Kind, actor.Name, actor.UserID); err != nil {
			cleanup()
			return nil, fmt.Errorf("insert claim %q: %w", c.Key, err)
		}
		claimIDs[c.Key] = id
		result.ClaimIDs = append(result.ClaimIDs, id)
	}
	for _, ev := range pkg.Evidence {
		item := byKey[ev.Key]
		original := strings.TrimSpace(ev.OriginalName)
		if original == "" {
			original = filepath.Base(ev.File)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO verification_evidence
			(id,finding_id,source_key,kind,proof_basis,description,media_type,original_name,
			 size_bytes,plain_sha256,sensitivity,storage_key,data_key,actor_kind,actor_name,actor_user_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
			item.id, pkg.FindingID, ev.Key, string(ev.Kind), string(ev.ProofBasis),
			strings.TrimSpace(ev.Description), strings.TrimSpace(ev.MediaType), original,
			item.size, item.digest, string(ev.Sensitivity),
			item.storage, sealedDataKeys[ev.Key], actor.Kind, actor.Name, actor.UserID); err != nil {
			cleanup()
			return nil, fmt.Errorf("insert evidence %q: %w", ev.Key, err)
		}
		result.EvidenceIDs = append(result.EvidenceIDs, item.id)
	}
	for _, link := range pkg.Links {
		if _, err := tx.ExecContext(ctx, `INSERT INTO verification_claim_evidence(claim_id,evidence_id,role)
			VALUES ($1,$2,$3)`, claimIDs[link.Claim], byKey[link.Evidence].id, string(link.Role)); err != nil {
			cleanup()
			return nil, err
		}
	}

	// Every imported artifact receives an explicit deterministic integrity
	// check. Cryptography checks cite all of their inputs so a swap cannot pass
	// a per-evidence lookup accidentally.
	for _, ev := range pkg.Evidence {
		id := uuid.NewString()
		inputs := []string{byKey[ev.Key].id}
		if _, err := tx.ExecContext(ctx, `INSERT INTO verification_checks
			(id,finding_id,evidence_ids,validator,status,summary)
			VALUES ($1,$2,ARRAY(SELECT jsonb_array_elements_text($3::jsonb)::uuid),'file_integrity','passed',$4)`,
			id, pkg.FindingID, uuidArrayJSON(inputs), "stored artifact matches SHA-256 "+byKey[ev.Key].digest); err != nil {
			cleanup()
			return nil, err
		}
	}
	for _, check := range pkg.Checks {
		got := evaluateCheck(check, plan.evidence)
		ids := make([]string, 0, len(got.InputKeys))
		for _, key := range got.InputKeys {
			if item, ok := byKey[key]; ok {
				ids = append(ids, item.id)
			}
		}
		sort.Strings(ids)
		if _, err := tx.ExecContext(ctx, `INSERT INTO verification_checks
			(id,finding_id,evidence_ids,validator,status,summary)
			VALUES ($1,$2,ARRAY(SELECT jsonb_array_elements_text($3::jsonb)::uuid),$4,$5,$6)`,
			uuid.NewString(), pkg.FindingID, uuidArrayJSON(ids), got.Validator, got.Status, got.Summary); err != nil {
			cleanup()
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		cleanup()
		return nil, err
	}
	return result, nil
}

func uuidArrayJSON(ids []string) string {
	if ids == nil {
		ids = []string{}
	}
	raw, _ := json.Marshal(ids)
	return string(raw)
}

func requireOperator(actor Actor) error {
	if err := actor.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if actor.Kind != ActorKindOperator || actor.UserID == nil || *actor.UserID <= 0 {
		return fmt.Errorf("%w: an authenticated operator user is required", ErrInvalidInput)
	}
	return nil
}

func (s *Store) ReviseClaim(ctx context.Context, findingID int64, input ReviseClaimInput) (*Claim, error) {
	if s.db == nil {
		return nil, errors.New("verification store is not configured")
	}
	if _, err := uuid.Parse(input.ClaimID); err != nil {
		return nil, fmt.Errorf("%w: claim_id must be a UUID", ErrInvalidInput)
	}
	if err := requireOperator(input.Actor); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var old Claim
	if err := tx.QueryRowContext(ctx, `SELECT id::text,lineage_id::text,finding_id,version,current,kind,statement,conditions,actor_kind,actor_name,created_at
		FROM verification_claims WHERE id=$1 AND finding_id=$2 FOR UPDATE`, input.ClaimID, findingID).Scan(
		&old.ID, &old.LineageID, &old.FindingID, &old.Version, &old.Current,
		&old.Kind, &old.Statement, &old.Conditions, &old.Actor.Kind, &old.Actor.Name, &old.CreatedAt,
	); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrClaimNotFound
	} else if err != nil {
		return nil, err
	}
	if !old.Current {
		return nil, ErrClaimNotCurrent
	}
	if err := ValidateClaim(old.Kind, input.Statement, input.Conditions); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE verification_claims SET current=false WHERE lineage_id=$1 AND current`, old.LineageID); err != nil {
		return nil, err
	}
	next := &Claim{
		ID:         uuid.NewString(),
		LineageID:  old.LineageID,
		FindingID:  old.FindingID,
		Version:    old.Version + 1,
		Current:    true,
		Kind:       old.Kind,
		Statement:  strings.TrimSpace(input.Statement),
		Conditions: strings.TrimSpace(input.Conditions),
		Actor:      input.Actor,
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO verification_claims
		(id,lineage_id,finding_id,version,current,kind,statement,conditions,actor_kind,actor_name,actor_user_id)
		VALUES ($1,$2,$3,$4,true,$5,$6,$7,$8,$9,$10)
		RETURNING created_at`,
		next.ID, next.LineageID, next.FindingID, next.Version, string(next.Kind),
		next.Statement, next.Conditions, input.Actor.Kind, input.Actor.Name, input.Actor.UserID); err != nil {
		return nil, err
	}
	// Evidence remains attached, but no previous verdict carries across: the
	// changed statement must be independently assessed again.
	if _, err := tx.ExecContext(ctx, `INSERT INTO verification_claim_evidence(claim_id,evidence_id,role)
		SELECT $1,evidence_id,role FROM verification_claim_evidence WHERE claim_id=$2`, next.ID, old.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return next, nil
}

func (s *Store) snapshot(ctx context.Context, q queryer, findingID int64) (Snapshot, error) {
	snap := Snapshot{FindingID: findingID}
	rows, err := q.QueryContext(ctx, `SELECT id::text,lineage_id::text,version,kind,statement,conditions
		FROM verification_claims
		WHERE finding_id=$1 AND current
		ORDER BY created_at,id`, findingID)
	if err != nil {
		return snap, err
	}
	var claimIDs []string
	claimIndex := make(map[string]int)
	for rows.Next() {
		var c SnapshotClaim
		if err := rows.Scan(&c.ID, &c.LineageID, &c.Version, &c.Kind, &c.Statement, &c.Conditions); err != nil {
			rows.Close()
			return snap, err
		}
		claimIndex[c.ID] = len(snap.Claims)
		claimIDs = append(claimIDs, c.ID)
		snap.Claims = append(snap.Claims, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return snap, err
	}
	if len(claimIDs) > 0 {
		rawClaims, _ := json.Marshal(claimIDs)
		rows, err = q.QueryContext(ctx, `SELECT claim_id::text,evidence_id::text,role
			FROM verification_claim_evidence
			WHERE claim_id IN (SELECT jsonb_array_elements_text($1::jsonb)::uuid)
			ORDER BY claim_id,evidence_id,role`, string(rawClaims))
		if err != nil {
			return snap, err
		}
		for rows.Next() {
			var claimID, evidenceID string
			var role EvidenceRole
			if err := rows.Scan(&claimID, &evidenceID, &role); err != nil {
				rows.Close()
				return snap, err
			}
			idx := claimIndex[claimID]
			snap.Claims[idx].Evidence = append(snap.Claims[idx].Evidence, EvidenceLink{EvidenceID: evidenceID, Role: role})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return snap, err
		}
	}
	rows, err = q.QueryContext(ctx, `SELECT id::text,to_jsonb(evidence_ids)::text,validator,status,summary,created_at
		FROM verification_checks WHERE finding_id=$1 ORDER BY created_at,id`, findingID)
	if err != nil {
		return snap, err
	}
	var checks []Check
	for rows.Next() {
		var c Check
		var rawIDs string
		if err := rows.Scan(&c.ID, &rawIDs, &c.Validator, &c.Status, &c.Summary, &c.CreatedAt); err != nil {
			rows.Close()
			return snap, err
		}
		_ = json.Unmarshal([]byte(rawIDs), &c.EvidenceIDs)
		checks = append(checks, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return snap, err
	}
	rows, err = q.QueryContext(ctx, `SELECT id::text,source_key,kind,proof_basis,description,media_type,
		original_name,size_bytes,plain_sha256,sensitivity
		FROM verification_evidence
		WHERE finding_id=$1
		ORDER BY id`, findingID)
	if err != nil {
		return snap, err
	}
	evIndex := make(map[string]int)
	for rows.Next() {
		var ev SnapshotEvidence
		if err := rows.Scan(&ev.ID, &ev.SourceKey, &ev.Kind, &ev.ProofBasis, &ev.Description,
			&ev.MediaType, &ev.OriginalName, &ev.SizeBytes, &ev.SHA256, &ev.Sensitivity); err != nil {
			rows.Close()
			return snap, err
		}
		evIndex[ev.ID] = len(snap.Evidence)
		snap.Evidence = append(snap.Evidence, ev)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return snap, err
	}
	for _, c := range checks {
		for _, id := range c.EvidenceIDs {
			if idx, ok := evIndex[id]; ok {
				snap.Evidence[idx].Checks = append(snap.Evidence[idx].Checks, c)
			}
		}
	}
	return snap, nil
}

func (s *Store) StartRun(ctx context.Context, findingID int64, actor Actor) (*Run, error) {
	if s.db == nil {
		return nil, errors.New("verification store is not configured")
	}
	if err := requireOperator(actor); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	lockedClaims, err := tx.QueryContext(ctx, `SELECT id::text
		FROM verification_claims
		WHERE finding_id=$1 AND current
		ORDER BY id
		FOR UPDATE`, findingID)
	if err != nil {
		return nil, err
	}
	for lockedClaims.Next() {
		var lockedID string
		if err := lockedClaims.Scan(&lockedID); err != nil {
			lockedClaims.Close()
			return nil, err
		}
	}
	lockedClaims.Close()
	if err := lockedClaims.Err(); err != nil {
		return nil, err
	}
	snap, err := s.snapshot(ctx, tx, findingID)
	if err != nil {
		return nil, err
	}
	if len(snap.Claims) == 0 {
		return nil, ErrNoClaims
	}
	fp, err := snap.Fingerprint()
	if err != nil {
		return nil, err
	}
	claimHashes := make(map[string]string, len(snap.Claims))
	for _, c := range snap.Claims {
		hash, err := ClaimFingerprint(snap, c.ID)
		if err != nil {
			return nil, err
		}
		claimHashes[c.ID] = hash
	}
	rawSnap, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	rawHashes, err := json.Marshal(claimHashes)
	if err != nil {
		return nil, err
	}
	run := &Run{
		ID:             uuid.NewString(),
		FindingID:      findingID,
		Status:         RunQueued,
		PolicyVersion:  PolicyVersion,
		SnapshotSHA256: fp,
		Actor:          actor,
		CreatedAt:      time.Now(),
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO verification_runs
		(id,finding_id,status,policy_version,snapshot,snapshot_sha256,claim_sha256,actor_kind,actor_name,actor_user_id)
		VALUES ($1,$2,'queued',$3,$4,$5,$6,$7,$8,$9)`,
		run.ID, findingID, PolicyVersion, rawSnap, fp, rawHashes, actor.Kind, actor.Name, actor.UserID)
	if err != nil {
		if strings.Contains(err.Error(), "idx_verification_runs_active") {
			return nil, ErrRunActive
		}
		return nil, err
	}
	var created time.Time
	_ = tx.QueryRowContext(ctx, `SELECT created_at FROM verification_runs WHERE id=$1`, run.ID).Scan(&created)
	run.CreatedAt = created
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return run, nil
}

type ClaimedRun struct {
	Run      Run
	Snapshot Snapshot
}

func (s *Store) ClaimNextRun(ctx context.Context) (*ClaimedRun, error) {
	if s.db == nil {
		return nil, errors.New("verification store is not configured")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var row *sql.Row = tx.QueryRowContext(ctx, `WITH next AS (
		SELECT id FROM verification_runs
		WHERE status='queued'
		ORDER BY created_at,id
		FOR UPDATE SKIP LOCKED LIMIT 1
	)
	UPDATE verification_runs r SET status='running',started_at=now()
	FROM next WHERE r.id=next.id
	RETURNING r.id::text,r.finding_id,r.status,r.policy_version,r.model,r.snapshot::text,
	          r.snapshot_sha256,r.actor_kind,r.actor_name,r.actor_user_id,r.error,r.created_at,r.started_at,r.finished_at`)
	var out ClaimedRun
	var rawSnapshot string
	var actorUser sql.NullInt64
	var started, finished sql.NullTime
	if err := row.Scan(&out.Run.ID, &out.Run.FindingID, &out.Run.Status, &out.Run.PolicyVersion,
		&out.Run.Model, &rawSnapshot, &out.Run.SnapshotSHA256, &out.Run.Actor.Kind,
		&out.Run.Actor.Name, &actorUser, &out.Run.Error, &out.Run.CreatedAt, &started, &finished); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if actorUser.Valid {
		id := actorUser.Int64
		out.Run.Actor.UserID = &id
	}
	setTimePtr(&out.Run.StartedAt, started)
	setTimePtr(&out.Run.FinishedAt, finished)
	if err := json.Unmarshal([]byte(rawSnapshot), &out.Snapshot); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &out, nil
}

func setTimePtr(dst **time.Time, src sql.NullTime) {
	if src.Valid {
		t := src.Time
		*dst = &t
	}
}

func (s *Store) RecoverInterrupted(ctx context.Context) error {
	if s.db == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE verification_runs
		SET status='queued',started_at=NULL,error='verification worker restarted before completion'
		WHERE status='running'`)
	return err
}

func (s *Store) CompleteRun(ctx context.Context, runID, model string, assessments []FinalAssessment) error {
	if s.db == nil {
		return errors.New("verification store is not configured")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	claimIDs := make([]string, 0, len(assessments))
	for _, assessment := range assessments {
		claimIDs = append(claimIDs, assessment.ClaimID)
	}
	sort.Strings(claimIDs)
	lastClaimID := ""
	for _, claimID := range claimIDs {
		if claimID == lastClaimID {
			continue
		}
		lastClaimID = claimID
		var locked string
		if err := tx.QueryRowContext(ctx, `SELECT id::text FROM verification_claims WHERE id=$1 FOR UPDATE`, claimID).Scan(&locked); err != nil {
			return fmt.Errorf("lock verification claim %s: %w", claimID, err)
		}
	}
	for _, a := range assessments {
		if _, err := tx.ExecContext(ctx, `INSERT INTO verification_verdicts
			(id,run_id,claim_id,verdict,proof_basis,rationale,evidence_ids)
			VALUES ($1,$2,$3,$4,$5,$6,ARRAY(SELECT jsonb_array_elements_text($7::jsonb)::uuid))`,
			uuid.NewString(), runID, a.ClaimID, string(a.Verdict), string(a.ProofBasis),
			a.Rationale, uuidArrayJSON(a.EvidenceIDs)); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE verification_runs
		SET status='completed',model=$2,error='',finished_at=now()
		WHERE id=$1 AND status='running'`, runID, model)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("verification run is not running")
	}
	return tx.Commit()
}

func (s *Store) FailRun(ctx context.Context, runID, model, reason string) error {
	if s.db == nil {
		return errors.New("verification store is not configured")
	}
	if strings.TrimSpace(reason) == "" {
		reason = "verification failed"
	}
	_, err := s.db.ExecContext(ctx, `UPDATE verification_runs
		SET status='failed',model=$2,error=$3,finished_at=now()
		WHERE id=$1 AND status='running'`, runID, model, reason)
	return err
}

func (s *Store) AddDecision(ctx context.Context, findingID int64, input DecisionInput) (*HumanDecision, error) {
	if s.db == nil {
		return nil, errors.New("verification store is not configured")
	}
	if findingID <= 0 {
		return nil, fmt.Errorf("%w: finding_id must be positive", ErrInvalidInput)
	}
	if _, err := uuid.Parse(input.ClaimID); err != nil {
		return nil, fmt.Errorf("%w: claim_id must be a UUID", ErrInvalidInput)
	}
	if _, err := uuid.Parse(input.RunID); err != nil {
		return nil, fmt.Errorf("%w: run_id must be a UUID", ErrInvalidInput)
	}
	if err := requireOperator(input.Actor); err != nil {
		return nil, err
	}
	if !input.Decision.Valid() {
		return nil, fmt.Errorf("%w: invalid decision", ErrInvalidInput)
	}
	if !input.ProofBasis.ValidHumanDecision() {
		return nil, fmt.Errorf("%w: invalid proof basis", ErrInvalidInput)
	}
	if err := validateText("override rationale", input.Rationale, 4000); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var lockedClaim string
	if err := tx.QueryRowContext(ctx, `SELECT id::text FROM verification_claims
		WHERE id=$1 AND finding_id=$2 AND current FOR UPDATE`, input.ClaimID, findingID).Scan(&lockedClaim); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNoMachineVerdict
		}
		return nil, err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT exists(
		SELECT 1
		FROM verification_verdicts v
		JOIN verification_claims c ON c.id=v.claim_id
		JOIN verification_runs r ON r.id=v.run_id
		WHERE v.claim_id=$1 AND v.run_id=$2
		  AND c.finding_id=$3 AND r.finding_id=$3 AND c.current
		  AND r.id = (
		      SELECT latest.id
		      FROM verification_runs latest
		      WHERE latest.finding_id=$3
		      ORDER BY latest.created_at DESC, latest.id DESC
		      LIMIT 1
		  )
	)`, input.ClaimID, input.RunID, findingID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNoMachineVerdict
	}
	out := &HumanDecision{
		ID:         uuid.NewString(),
		ClaimID:    input.ClaimID,
		RunID:      input.RunID,
		Decision:   input.Decision,
		ProofBasis: input.ProofBasis,
		Rationale:  strings.TrimSpace(input.Rationale),
		Actor:      input.Actor,
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO verification_decisions
		(id,claim_id,run_id,decision,proof_basis,rationale,actor_name,actor_user_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING created_at`,
		out.ID, input.ClaimID, input.RunID, string(input.Decision), string(input.ProofBasis),
		out.Rationale, input.Actor.Name, input.Actor.UserID).Scan(&out.CreatedAt)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) FindingVerification(ctx context.Context, findingID int64) (*FindingVerification, error) {
	if s.db == nil {
		return nil, errors.New("verification store is not configured")
	}
	snap, err := s.snapshot(ctx, s.db, findingID)
	if err != nil {
		return nil, err
	}
	out := &FindingVerification{FindingID: findingID, Policy: PolicyVersion}
	claimMeta := make(map[string]struct {
		actor   Actor
		created time.Time
	})
	metaRows, err := s.db.QueryContext(ctx, `SELECT id::text,actor_kind,actor_name,actor_user_id,created_at
		FROM verification_claims WHERE finding_id=$1 AND current`, findingID)
	if err != nil {
		return nil, err
	}
	for metaRows.Next() {
		var id string
		var columns actorColumns
		var meta struct {
			actor   Actor
			created time.Time
		}
		if err := metaRows.Scan(&id, &columns.Kind, &columns.Name, &columns.UserID, &meta.created); err != nil {
			metaRows.Close()
			return nil, err
		}
		meta.actor = columns.actor()
		claimMeta[id] = meta
	}
	metaRows.Close()
	if err := metaRows.Err(); err != nil {
		return nil, err
	}
	for _, c := range snap.Claims {
		view := claimViewFromSnapshot(c)
		if meta, ok := claimMeta[c.ID]; ok {
			view.Actor = meta.actor
			view.CreatedAt = meta.created
		}
		view.Evidence = append([]EvidenceLink(nil), c.Evidence...)
		if v, d, stale, err := s.claimVerdicts(ctx, c.ID, snap); err != nil {
			return nil, err
		} else {
			view.MachineVerdict, view.HumanDecision, view.Stale = v, d, stale
			view.Effective = view.EffectiveDecision()
		}
		out.Claims = append(out.Claims, view)
	}
	evidenceMeta := make(map[string]struct {
		actor    Actor
		imported time.Time
	})
	evRows, err := s.db.QueryContext(ctx, `SELECT id::text,actor_kind,actor_name,actor_user_id,imported_at
		FROM verification_evidence WHERE finding_id=$1`, findingID)
	if err != nil {
		return nil, err
	}
	for evRows.Next() {
		var id string
		var columns actorColumns
		var meta struct {
			actor    Actor
			imported time.Time
		}
		if err := evRows.Scan(&id, &columns.Kind, &columns.Name, &columns.UserID, &meta.imported); err != nil {
			evRows.Close()
			return nil, err
		}
		meta.actor = columns.actor()
		evidenceMeta[id] = meta
	}
	evRows.Close()
	if err := evRows.Err(); err != nil {
		return nil, err
	}
	for _, ev := range snap.Evidence {
		item := Evidence{
			ID: ev.ID, FindingID: findingID, SourceKey: ev.SourceKey, Kind: ev.Kind,
			ProofBasis: ev.ProofBasis, Description: ev.Description, MediaType: ev.MediaType,
			OriginalName: ev.OriginalName, SizeBytes: ev.SizeBytes, SHA256: ev.SHA256,
			Sensitivity: ev.Sensitivity, Checks: ev.Checks,
		}
		if meta, ok := evidenceMeta[ev.ID]; ok {
			item.Actor = meta.actor
			item.ImportedAt = meta.imported
		}
		out.Evidence = append(out.Evidence, item)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id::text,finding_id,status,policy_version,model,
		snapshot_sha256,actor_kind,actor_name,actor_user_id,error,created_at,started_at,finished_at
		FROM verification_runs WHERE finding_id=$1 ORDER BY created_at DESC,id DESC LIMIT 20`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r Run
		var columns actorColumns
		var started, finished sql.NullTime
		if err := rows.Scan(&r.ID, &r.FindingID, &r.Status, &r.PolicyVersion, &r.Model,
			&r.SnapshotSHA256, &columns.Kind, &columns.Name, &columns.UserID, &r.Error, &r.CreatedAt,
			&started, &finished); err != nil {
			return nil, err
		}
		r.Actor = columns.actor()
		setTimePtr(&r.StartedAt, started)
		setTimePtr(&r.FinishedAt, finished)
		out.Runs = append(out.Runs, r)
	}
	return out, rows.Err()
}

// FindingsForTask returns verification details only for findings that actually
// have current firmware claims. Report generation can therefore stay unchanged
// for ordinary HTTP findings.
func (s *Store) FindingsForTask(ctx context.Context, taskID int64) (map[int64]*FindingVerification, error) {
	if s.db == nil {
		return nil, errors.New("verification store is not configured")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT f.id
		FROM findings f
		JOIN verification_claims c ON c.finding_id=f.id AND c.current
		WHERE f.task_id=$1
		ORDER BY f.id`, taskID)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make(map[int64]*FindingVerification, len(ids))
	for _, id := range ids {
		view, err := s.FindingVerification(ctx, id)
		if err != nil {
			return nil, err
		}
		out[id] = view
	}
	return out, nil
}

func claimViewFromSnapshot(c SnapshotClaim) ClaimView {
	return ClaimView{Claim: Claim{
		ID: c.ID, LineageID: c.LineageID, Version: c.Version, Current: true,
		Kind: c.Kind, Statement: c.Statement, Conditions: c.Conditions,
	}}
}

func (s *Store) claimVerdicts(ctx context.Context, claimID string, snap Snapshot) (*MachineVerdict, *HumanDecision, bool, error) {
	var mv *MachineVerdict
	var rawEvidence string
	row := s.db.QueryRowContext(ctx, `SELECT id::text,run_id::text,claim_id::text,verdict,proof_basis,
		rationale,to_jsonb(evidence_ids)::text,created_at
		FROM verification_verdicts WHERE claim_id=$1 ORDER BY created_at DESC,id DESC LIMIT 1`, claimID)
	v := MachineVerdict{}
	err := row.Scan(&v.ID, &v.RunID, &v.ClaimID, &v.Verdict, &v.ProofBasis, &v.Rationale, &rawEvidence, &v.CreatedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, nil, false, err
	}
	if err == nil {
		_ = json.Unmarshal([]byte(rawEvidence), &v.EvidenceIDs)
		mv = &v
	}
	var hd *HumanDecision
	if mv != nil {
		var columns actorColumns
		row = s.db.QueryRowContext(ctx, `SELECT id::text,claim_id::text,run_id::text,decision,proof_basis,rationale,
			actor_name,actor_user_id,created_at
			FROM verification_decisions
			WHERE claim_id=$1 AND run_id=$2
			ORDER BY created_at DESC,id DESC LIMIT 1`, claimID, mv.RunID)
		d := HumanDecision{}
		err = row.Scan(&d.ID, &d.ClaimID, &d.RunID, &d.Decision, &d.ProofBasis, &d.Rationale,
			&columns.Name, &columns.UserID, &d.CreatedAt)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, nil, false, err
		}
		if err == nil {
			columns.Kind = ActorKindOperator
			d.Actor = columns.actor()
			hd = &d
		}
	}
	stale := false
	if mv != nil {
		currentHash, fpErr := ClaimFingerprint(snap, claimID)
		if fpErr != nil {
			stale = true
		} else {
			var stored string
			err := s.db.QueryRowContext(ctx, `SELECT COALESCE(claim_sha256->>$2,'') FROM verification_runs WHERE id=$1`, mv.RunID, claimID).Scan(&stored)
			if err != nil || stored != currentHash {
				stale = true
			}
		}
	}
	return mv, hd, stale, nil
}

// ClaimEvidenceForRun returns the exact evidence rows attached to a frozen
// snapshot. It is used by the isolated model adapter; raw bytes are opened
// separately and never persisted in the prompt transcript.
func (s *Store) OpenEvidenceForSnapshot(ev SnapshotEvidence) ([]byte, error) {
	if s.db == nil || s.vault == nil {
		return nil, errors.New("verification store is not configured")
	}
	var sealedKey, storage, digest string
	err := s.db.QueryRow(`SELECT data_key,storage_key,plain_sha256 FROM verification_evidence WHERE id=$1`, ev.ID).
		Scan(&sealedKey, &storage, &digest)
	if err != nil {
		return nil, err
	}
	key, err := db.OpenVerificationDataKey(sealedKey)
	if err != nil {
		return nil, err
	}
	if digest != ev.SHA256 {
		return nil, errors.New("frozen evidence digest no longer matches the vault metadata")
	}
	return s.vault.Open(ev.ID, key, storage, digest)
}
