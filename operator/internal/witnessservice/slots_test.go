package witnessservice

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mihsergeev/Sekvyr/operator/internal/e2e2"
	"github.com/mihsergeev/Sekvyr/operator/internal/journal"
)

func TestUnfinishedOrForeignRequestsDoNotHoldWitnessSlots(t *testing.T) {
	id := func(n int) string { return fmt.Sprintf("10000000-0000-4000-8000-%012d", n) }
	scope := e2e2.Scope{RealmID: id(1), ProjectID: id(2), EnvironmentID: id(3), ViewID: id(4), LogID: id(5)}
	authority := journal.Authority{Revision: "1", AdminKey: canonicalKey(t, "canonical-admin"), PublisherPolicyEpoch: "1", PublisherKeys: []journal.Key{canonicalKey(t, "publisher")}, ReadKeyEpoch: "1", WitnessEpoch: "1", WitnessKey: canonicalKey(t, "witness"), FencerEpoch: "1", FencerKeys: []journal.Key{canonicalKey(t, "canonical-fencer")}}
	genesis, err := journal.SignGenesis(journal.GenesisBody{Format: "sekvyr-journal-genesis-v1", Scope: scope, PanelOrigin: "https://panel.example.test", Authority: authority}, canonicalPrivate("canonical-admin"))
	if err != nil {
		t.Fatal(err)
	}
	record := journal.NewGenesisRecord(genesis)
	hash, _ := journal.RecordHash(record)
	registration := journal.Registration{LogID: scope.LogID, GenesisHash: hash, AdminPublicKey: authority.AdminKey.PublicKey, MinimumCursor: journal.Cursor{JournalSequence: "0", RecordHash: hash}}
	ledger, err := journal.New(&canonicalMemory{}, []journal.Registration{registration}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := journal.EncodeRecord(record)
	if _, err = ledger.InitializeCAS(context.Background(), scope.LogID, raw); err != nil {
		t.Fatal(err)
	}
	cfg := CanonicalConfig{Format: "sekvyr-witness-canonical-config-v1", Registrations: []CanonicalRegistration{{Journal: registration, StagingTokenFile: "unused"}}, SigningKeyFiles: []string{"unused"}, Clients: []journal.GatewayClient{{CommonName: "public-admin", Logs: []string{scope.LogID}, WriteKinds: []string{"snapshot"}}}}
	service, err := NewCanonical(context.Background(), ledger, cfg, []ed25519.PrivateKey{canonicalPrivate("witness")}, func(journal.CurrentState, CanonicalRegistration) (StagedFetcher, error) { return &staged{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Close)
	server := httptest.NewServer(service)
	t.Cleanup(server.Close)
	challenge := func(log string) (int, string) {
		t.Helper()
		body := `{"floor_hash":"` + e2e2.ZeroHash + `","floor_sequence":"0","request_nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`
		response, err := http.Post(server.URL+"/v1/logs/"+log+"/head-challenge", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, _ := io.ReadAll(response.Body)
		return response.StatusCode, string(raw)
	}
	before, answer := challenge(scope.LogID)
	if strings.Contains(answer, "JournalBusy") {
		t.Fatal("fixture", before, answer)
	}
	hold := func(path string) net.Conn {
		connection, err := net.Dial("tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = connection.Close() })
		_, _ = fmt.Fprintf(connection, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{", path)
		return connection
	}
	var slow net.Conn
	for range 2 * cap(service.slots) {
		slow = hold("/v1/logs/" + scope.LogID + "/head-challenge")
		// Neither an unknown log nor a missing certificate waits for the body.
		for path, want := range map[string]int{"/v1/logs/" + id(99) + "/head-challenge": http.StatusNotFound, "/v2/logs/" + scope.LogID + "/authority-challenge": http.StatusForbidden} {
			response, err := http.ReadResponse(bufio.NewReader(hold(path)), nil)
			if err != nil || response.StatusCode != want {
				t.Fatal(path, "answer", response, err)
			}
		}
	}
	time.Sleep(200 * time.Millisecond)
	if code, answer := challenge(scope.LogID); code != before || strings.Contains(answer, "JournalBusy") {
		t.Fatal("unfinished bodies blocked the witness", code, answer)
	}
	_ = slow.SetReadDeadline(time.Now().Add(bodyTimeout + 5*time.Second))
	if response, err := http.ReadResponse(bufio.NewReader(slow), nil); err != nil || response.StatusCode != http.StatusBadRequest {
		t.Fatal("an unfinished body was kept open", err)
	}
}
