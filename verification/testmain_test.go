package verification

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("verification")
	os.Exit(m.Run())
}
