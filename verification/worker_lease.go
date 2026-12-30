package verification

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const verificationWorkerLockID int64 = 0x6172746578766572

type WorkerLease struct {
	conn *sql.Conn
}

func (s *Store) AcquireWorkerLease(ctx context.Context) (*WorkerLease, error) {
	if s.db == nil {
		return nil, errors.New("verification store is not configured")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	var acquired bool
	if err := conn.QueryRowContext(ctx,
		`SELECT pg_try_advisory_lock($1)`, verificationWorkerLockID).Scan(&acquired); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !acquired {
		_ = conn.Close()
		return nil, nil
	}
	return &WorkerLease{conn: conn}, nil
}

func (l *WorkerLease) Valid(ctx context.Context) error {
	if l == nil || l.conn == nil {
		return errors.New("verification worker lease is not held")
	}
	var one int
	return l.conn.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
}

func (l *WorkerLease) Release() {
	if l == nil || l.conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = l.conn.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, verificationWorkerLockID)
	_ = l.conn.Close()
	l.conn = nil
}
