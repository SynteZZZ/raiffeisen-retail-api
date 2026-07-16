package raiffeisen

import (
	"strings"
	"testing"
	"time"
)

func TestDecodeTurnoverStrictAndSigned(t *testing.T) {
	payload := `[[[],[["", "941", "RSD", "15.01.2026 12:30:00", "", "", "SHOP", "REF-1", "1250.50", "0", "", "Purchase", "tx-1", "POS"], ["", "978", "EUR", "16.01.2026 08:00:00", "", "", "EMPLOYER", "REF-2", "0", "100.25", "", "Salary", "tx-2", "Income"]]]]`
	result, err := decodeTurnover(strings.NewReader(payload))
	if err != nil {
		t.Fatalf("decodeTurnover() error = %v", err)
	}
	if len(result.Transactions) != 2 {
		t.Fatalf("transaction count = %d, want 2", len(result.Transactions))
	}
	if got := result.Transactions[0].Amount.String(); got != "-1250.5" {
		t.Errorf("outflow amount = %s, want -1250.5", got)
	}
	if got := result.Transactions[1].Amount.String(); got != "100.25" {
		t.Errorf("inflow amount = %s, want 100.25", got)
	}
	_, offset := result.Transactions[0].Date.Zone()
	if offset != int(time.Hour.Seconds()) {
		t.Errorf("January Belgrade offset = %d, want 3600", offset)
	}
}

func TestDecodeTurnoverRejectsSchemaDrift(t *testing.T) {
	payload := `[[[],[["too", "short"]]]]`
	if _, err := decodeTurnover(strings.NewReader(payload)); err == nil {
		t.Fatal("decodeTurnover() accepted a short row")
	}
}

func TestDecodeTurnoverRejectsDuplicateIDs(t *testing.T) {
	row := `["", "941", "RSD", "15.01.2026 12:30:00", "", "", "SHOP", "REF", "10", "0", "", "Purchase", "duplicate", "POS"]`
	payload := `[[[],[` + row + `,` + row + `]]]]`
	if _, err := decodeTurnover(strings.NewReader(payload)); err == nil || !strings.Contains(err.Error(), "duplicate transaction ID") {
		t.Fatalf("decodeTurnover() error = %v, want duplicate ID error", err)
	}
}

func TestDecodeTurnoverRejectsAmbiguousAmounts(t *testing.T) {
	payload := `[[[],[["", "941", "RSD", "15.01.2026 12:30:00", "", "", "SHOP", "REF", "10", "10", "", "Purchase", "tx-1", "POS"]]]]`
	if _, err := decodeTurnover(strings.NewReader(payload)); err == nil || !strings.Contains(err.Error(), "exactly one non-zero") {
		t.Fatalf("decodeTurnover() error = %v, want amount error", err)
	}
}

func TestDecodeAccountBalancesAllowsNoLastTransaction(t *testing.T) {
	payload := `[["", "265000000000001234", "Current", "RSD", "100", "90", "", "", "", "", "", "", "", "product-1", "941"]]`
	accounts, err := decodeAccountBalances(strings.NewReader(payload))
	if err != nil {
		t.Fatalf("decodeAccountBalances() error = %v", err)
	}
	if len(accounts) != 1 || !accounts[0].LastTransactionDate.IsZero() {
		t.Fatalf("unexpected account result: %#v", accounts)
	}
}

func TestDecodeReservedTransactionsFailsClosed(t *testing.T) {
	valid := `[["", "15.01.2026 12:30:00", "SHOP", "99.90", "RSD", "941"]]`
	transactions, err := decodeReservedTransactions(strings.NewReader(valid))
	if err != nil {
		t.Fatalf("decodeReservedTransactions() error = %v", err)
	}
	if got := transactions[0].Amount.String(); got != "-99.9" {
		t.Errorf("reserved amount = %s, want -99.9", got)
	}

	invalid := `[["", "bad-date", "SHOP", "99.90", "RSD", "941"]]`
	if _, err := decodeReservedTransactions(strings.NewReader(invalid)); err == nil {
		t.Fatal("decodeReservedTransactions() accepted invalid date")
	}
}

func FuzzDecodeTurnoverDoesNotPanic(f *testing.F) {
	f.Add(`[[[],[["", "941", "RSD", "15.01.2026 12:30:00", "", "", "SHOP", "REF", "10", "0", "", "Purchase", "tx-1", "POS"]]]]`)
	f.Add(`null`)
	f.Add(`[[[]]]`)
	f.Fuzz(func(t *testing.T, payload string) {
		_, _ = decodeTurnover(strings.NewReader(payload))
	})
}
